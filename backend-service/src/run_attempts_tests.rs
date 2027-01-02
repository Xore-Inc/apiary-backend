use super::*;
use crate::analyzer_readiness::{BridgeIsolation, RouteProbe};

fn t(minute: i64) -> DateTime<Utc> {
    DateTime::UNIX_EPOCH + Duration::days(20_000) + Duration::minutes(minute)
}

fn at(minute: i64) -> String {
    t(minute).to_rfc3339()
}

fn run(analyzer: &str) -> WorkbenchRun {
    let mut run = WorkbenchRun {
        id: "run_a".into(),
        children: vec![WorkbenchChild {
            analyzer_id: analyzer.into(),
            state: "queued".into(),
            created_at: at(0),
            attempts: 1,
            ..Default::default()
        }],
        ..Default::default()
    };
    open(&mut run, 0, Admission::default());
    run
}

/// As the retry step does it.
fn retry(run: &mut WorkbenchRun, minute: i64) {
    let child = &mut run.children[0];
    child.attempts += 1;
    child.created_at = at(minute);
    child.state = "queued".into();
    (child.job, child.started_at, child.reason) = Default::default();
    open(run, 0, Admission::default());
}

fn end(run: &mut WorkbenchRun, state: &str, job: &str) {
    run.children[0].state = state.into();
    run.children[0].job = job.into();
}

fn receipt(job: &str, minute: i64, fresh: bool) -> Value {
    json!({"version": 1, "job": job, "run_id": "run_a", "checked_at": at(minute), "checks": {"guest_off": true, "disk_reset": fresh}})
}

fn nothing(_: &str, _: i64, _: &str, _: Option<&str>) -> Option<Value> {
    None
}

fn states(run: &WorkbenchRun) -> Vec<(&str, &str)> {
    run.attempt_log.iter().map(|a| (a.state.as_str(), a.cleanup.state.as_str())).collect()
}

#[test]
fn a_finished_analysis_does_not_mean_a_verified_clean_up() {
    let mut r = run("linux-sandbox");
    end(&mut r, "completed", "linux-1");
    assert!(track(&mut r, t(5), nothing, |_| None));
    assert_eq!(states(&r), [("completed", PENDING)]);
    assert!(r.cleanup_pending);
    assert!(!track(&mut r, t(6), nothing, |_| None), "nothing new, nothing to write");
    assert!(track(&mut r, t(7), nothing, |job| Some(receipt(job, 6, true))));
    assert_eq!(states(&r), [("completed", PASSED)]);
    assert_eq!(r.attempt_log[0].cleanup.checked_at, at(6));
    assert!(!r.cleanup_pending);
}

#[test]
fn a_late_receipt_reaches_its_own_attempt_only() {
    let mut r = run("windows-sandbox");
    end(&mut r, "failed", "windows-1");
    track(&mut r, t(5), nothing, |_| None);
    retry(&mut r, 6);
    end(&mut r, "completed", "windows-2");
    track(&mut r, t(9), nothing, |job| (job == "windows-1").then(|| receipt(job, 8, true)));
    assert_eq!(states(&r), [("failed", PASSED), ("completed", PENDING)]);
    // Another job's receipt under this job's name proves nothing.
    track(&mut r, t(10), nothing, |_| Some(receipt("windows-1", 8, true)));
    assert_eq!(states(&r)[1].1, PENDING);
    track(&mut r, t(11), nothing, |job| Some(receipt(job, 10, false)));
    assert_eq!(states(&r), [("failed", PASSED), ("completed", FAILED)]);
    assert_eq!(r.attempt_log[1].cleanup.reason, "not confirmed: disk reset");
    // Settled: a later receipt does not turn it round.
    track(&mut r, t(12), nothing, |job| Some(receipt(job, 11, true)));
    assert_eq!(states(&r)[1].1, FAILED);
}

#[test]
fn without_a_receipt_it_stays_unmeasured() {
    let mut r = run("linux-sandbox");
    end(&mut r, "completed", "linux-1");
    track(&mut r, t(5), nothing, |_| None);
    track(&mut r, t(65), nothing, |_| None);
    assert_eq!(states(&r)[0].1, PENDING);
    track(&mut r, t(66), nothing, |_| None);
    assert_eq!(states(&r)[0].1, UNMEASURED);
    assert!(!r.cleanup_pending);
}

/// apiary-sandbox#58: CAPE results name no job, so its receipt is named after
/// the sample and lies in the CAPE results.
#[test]
fn a_cape_receipt_is_found_under_the_samples_name() {
    let sha = "c".repeat(64);
    let job = format!("cape-{sha}");
    assert!(matches!(crate::run_zip::job_root(&job), crate::host_fs::Root::CapeResults));
    for by_target in [true, false] {
        let mut r = run("cape");
        if by_target {
            r.children[0].target_hash = sha.clone();
        } else {
            r.payload_sha256 = sha.clone();
        }
        end(&mut r, "completed", "");
        track(&mut r, t(5), nothing, |_| None);
        assert_eq!(states(&r), [("completed", PENDING)]);
        track(&mut r, t(7), nothing, |asked| (asked == job).then(|| receipt(&job, 6, false)));
        assert_eq!(states(&r), [("completed", FAILED)]);
        assert_eq!(r.attempt_log[0].job, "", "a receipt names no job of the run");
    }
    let mut silent = run("cape");
    silent.payload_sha256 = sha.clone();
    end(&mut silent, "completed", "");
    track(&mut silent, t(5), nothing, |_| None);
    track(&mut silent, t(66), nothing, |_| None);
    assert_eq!(states(&silent)[0].1, UNMEASURED);
}

#[test]
fn nothing_to_clean_up_is_its_own_answer() {
    let mut r = run("ghidra");
    end(&mut r, "completed", "");
    track(&mut r, t(5), nothing, |_| None);
    assert_eq!(states(&r)[0].1, NOT_APPLICABLE);
    let mut r = run("linux-sandbox");
    end(&mut r, "cancelled", "");
    track(&mut r, t(5), nothing, |_| None);
    assert_eq!(states(&r)[0].1, NOT_APPLICABLE);
    // Given up after the host had taken it: a guest may have run.
    let mut r = run("linux-sandbox");
    r.children[0].started_at = at(1);
    end(&mut r, "timed_out", "");
    track(&mut r, t(5), nothing, |_| None);
    assert_eq!(states(&r)[0].1, PENDING);
}

#[test]
fn a_result_after_the_retry_goes_to_the_attempt_it_was_made_for() {
    let mut r = run("linux-sandbox");
    r.children[0].started_at = at(1);
    end(&mut r, "timed_out", "");
    track(&mut r, t(30), nothing, |_| None);
    retry(&mut r, 31);
    // The host took it at 1 and ended at 33, while the second attempt waits.
    let late = json!({"job": "linux-1", "requested_at": at(1), "completed_at": at(33)});
    assert!(!is_result_of(&late, 2, &at(31), None));
    let find = |_: &str, number: i64, queued: &str, until: Option<&str>| is_result_of(&late, number, queued, until).then(|| late.clone());
    track(&mut r, t(34), find, |job| (job == "linux-1").then(|| receipt(job, 33, true)));
    assert_eq!(r.attempt_log[0].job, "linux-1");
    assert_eq!(states(&r), [("timed_out", PASSED), ("", "")], "the outcome stays, the second is open");
}

#[test]
fn a_named_attempt_wins_over_the_times() {
    let result = json!({"attempt": 1, "requested_at": at(40), "completed_at": at(45)});
    assert!(is_result_of(&result, 1, &at(0), Some(&at(31))));
    assert!(!is_result_of(&result, 2, &at(31), None));
    // Neither a time nor a number: nobody's.
    assert!(!is_result_of(&json!({}), 1, &at(0), None));
    // A host that writes no request time is matched by the end, as before.
    assert!(is_result_of(&json!({"requested_at": "", "completed_at": at(3)}), 1, &at(0), None));
}

#[test]
fn the_hosts_times_replace_what_was_seen_when_they_fit() {
    let result = |from: i64, to: i64| move |_: &str, _: i64, _: &str, _: Option<&str>| Some(json!({"started_at": at(from), "completed_at": at(to)}));
    let mut r = run("linux-sandbox");
    r.children[0].started_at = at(3);
    end(&mut r, "completed", "linux-1");
    let mut wrong = r.clone();
    track(&mut r, t(9), result(2, 8), |_| None);
    let a = &r.attempt_log[0];
    assert_eq!((a.started_at.clone(), a.finished_at.clone(), a.finished_source.as_str()), (at(2), at(8), "host"));
    track(&mut wrong, t(9), result(-50, 8), |_| None);
    let a = &wrong.attempt_log[0];
    assert_eq!((a.started_at.clone(), a.finished_at.clone(), a.finished_source.as_str()), (at(3), at(9), "observed"));
}

#[test]
fn a_run_from_before_gets_no_invented_record() {
    let mut r = run("linux-sandbox");
    r.attempt_log.clear();
    end(&mut r, "completed", "linux-1");
    assert!(!track(&mut r, t(5), nothing, |job| Some(receipt(job, 4, true))));
    assert!(r.attempt_log.is_empty());
}

#[test]
fn a_receipt_that_is_not_plain_is_not_read() {
    for bad in [
        json!({"version": 2, "job": "j", "checked_at": at(1), "checks": {"a": true}}),
        json!({"version": 1, "job": "j", "checked_at": at(1), "checks": {}}),
        json!({"version": 1, "job": "j", "checked_at": "soon", "checks": {"a": true}}),
        json!({"version": 1, "job": "j", "checked_at": at(1), "checks": {"<b>": false}}),
        json!({"version": 1, "job": "j", "run_id": "run_b", "checked_at": at(1), "checks": {"a": true}}),
        json!({"version": 1, "job": "j", "attempt": 2, "checked_at": at(1), "checks": {"a": true}}),
    ] {
        assert_eq!(from_receipt(&bad, "j", "run_a", 1, &at(0)), None, "{bad}");
    }
    let odd = json!({"version": 1, "job": "j", "checked_at": at(1), "checks": {"a": "true"}});
    assert_eq!(from_receipt(&odd, "j", "run_a", 1, &at(0)).unwrap().state, FAILED);
}

/// A receipt without a run or an attempt fits every attempt of the sample by name.
#[test]
fn a_receipt_from_before_the_attempt_is_not_its_own() {
    let plain = json!({"version": 1, "job": "j", "checked_at": at(5), "checks": {"a": true}});
    assert_eq!(from_receipt(&plain, "j", "run_a", 2, &at(6)), None);
    for queued in [5, 4] {
        assert_eq!(from_receipt(&plain, "j", "run_a", 2, &at(queued)).unwrap().state, PASSED, "{queued}");
    }
}

fn report(minute: i64, verified: bool, drops: u64) -> ReadinessReport {
    let mut bridge = BridgeIsolation { route: "linux-sandbox".into(), verified, ..Default::default() };
    bridge.drops.input = drops;
    ReadinessReport {
        probed_at: at(minute),
        routes: [("linux-sandbox".to_string(), RouteProbe { ready: true, reason: String::new() })].into(),
        isolation: [("br0".to_string(), bridge)].into(),
        network_modes: Default::default(),
        run_layout: Default::default(),
        guest_images: Default::default(),
        image_inventory: Default::default(),
    }
}

#[test]
fn the_admission_says_how_old_the_check_was() {
    let r = run("linux-sandbox");
    let child = &r.children[0];
    let got = |report: Option<&ReadinessReport>| {
        let a = admission(child, report, t(10), true);
        (a.observation, a.isolation)
    };
    let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(got(Some(&report(9, true, 0))), pair("fresh", PASSED));
    assert_eq!(got(Some(&report(9, false, 0))), pair("fresh", FAILED));
    assert_eq!(got(Some(&report(0, true, 0))), pair("stale", UNMEASURED));
    assert_eq!(got(None), pair("missing", UNMEASURED));
    let none = admission(&run("ghidra").children[0], None, t(10), true);
    assert_eq!((none.observation.as_str(), none.isolation.as_str()), (NOT_APPLICABLE, NOT_APPLICABLE));
}

#[test]
fn the_environment_changes_with_the_set_up_not_with_the_probe() {
    let r = run("linux-sandbox");
    let revision = |report: ReadinessReport| admission(&r.children[0], Some(&report), t(10), true).environment;
    assert_eq!(revision(report(9, true, 0)), revision(report(8, true, 5)));
    assert_ne!(revision(report(9, true, 0)), revision(report(9, false, 0)));
}

#[test]
fn a_report_is_ready_when_it_was_first_read_not_when_the_host_ended() {
    let mut r = run("linux-sandbox");
    end(&mut r, "completed", "linux-1");
    track(&mut r, t(9), |_, _, _, _| Some(json!({"started_at": at(2), "completed_at": at(8)})), |_| None);
    let a = &r.attempt_log[0];
    assert_eq!((a.finished_at.clone(), a.report_ready_at.clone()), (at(8), at(9)));
    // A failed attempt leaves no report to wait for.
    let mut r = run("linux-sandbox");
    end(&mut r, "failed", "linux-2");
    track(&mut r, t(9), nothing, |_| None);
    assert!(r.attempt_log[0].report_ready_at.is_empty());
}

/// The receipt and the result times, as the sandbox publishes them (apiary-sandbox#45).
#[test]
fn the_sandbox_receipt_and_results_are_read_as_published() {
    let examples: Value = serde_json::from_str(include_str!("../contracts/sandbox/examples.json")).unwrap();
    let schema: Value = serde_json::from_str(include_str!("../contracts/sandbox/cleanup-receipt.schema.json")).unwrap();
    for (field, kind) in [("version", Value::Null), ("job", json!("string")), ("run_id", json!("string")), ("attempt", json!("integer")), ("checked_at", json!("string")), ("checks", json!("object"))] {
        assert_eq!(schema["properties"][field]["type"], kind, "{field}");
    }
    assert_eq!(schema["properties"]["version"]["const"], 1);
    assert_eq!(schema["properties"]["checks"]["additionalProperties"]["type"], "boolean");
    let receipt = &examples["cleanup-receipt"];
    let (job, run_id) = (receipt["job"].as_str().unwrap(), receipt["run_id"].as_str().unwrap());
    let queued = "2027-01-01T00:00:00+00:00";
    assert_eq!(from_receipt(receipt, job, run_id, 1, queued).expect("read").state, PASSED);
    assert!(from_receipt(receipt, job, run_id, 2, queued).is_none(), "another attempt's");
    for name in ["linux-result", "windows-result"] {
        assert!(is_result_of(&examples[name], 1, queued, None), "{name}");
        assert!(!is_result_of(&examples[name], 2, queued, None), "{name}");
    }
}
