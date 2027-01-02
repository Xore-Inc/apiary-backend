use super::*;
use crate::workbench_domain::WorkbenchChild;

fn at(second: i64) -> String {
    (DateTime::UNIX_EPOCH + Duration::days(20_000) + Duration::seconds(second)).to_rfc3339()
}

fn attempt(number: i64, queued: i64, started: Option<i64>, finished: Option<i64>, state: &str) -> Attempt {
    Attempt {
        analyzer_id: "linux-sandbox".into(),
        number,
        queued_at: at(queued),
        started_at: started.map(at).unwrap_or_default(),
        started_source: "host".into(),
        finished_at: finished.map(at).unwrap_or_default(),
        finished_source: "host".into(),
        state: state.into(),
        ..Default::default()
    }
}

fn run(created: i64, log: Vec<Attempt>) -> WorkbenchRun {
    let attempts = log.iter().map(|a| a.number).max().unwrap_or(1);
    WorkbenchRun {
        created_at: at(created),
        payload_kind: "elf".into(),
        children: vec![WorkbenchChild { analyzer_id: "linux-sandbox".into(), display_name: "Linux".into(), attempts, ..Default::default() }],
        attempt_log: log,
        ..Default::default()
    }
}

const ALWAYS: Window = Window { from: None, to: None };

#[test]
fn a_retry_has_its_own_wait_and_its_own_work() {
    // The issue's case: the first starts at 5 and fails, the retry is queued
    // at 20, starts at 30 and has its result at 34.
    let runs = [run(0, vec![attempt(1, 0, Some(5), Some(8), "failed"), attempt(2, 20, Some(30), Some(34), "completed")])];
    let got = answer(&runs, &ALWAYS, SplitBy::Nothing);
    assert_eq!((got["runs"].as_u64(), got["attempts"].as_u64()), (Some(1), Some(2)));
    let row = &got["rows"][0];
    assert_eq!(row["retries"], 1);
    assert_eq!(row["outcomes"], json!({"completed": 1, "failed": 1}));
    assert_eq!((row["waiting"]["p50_seconds"].as_f64(), row["waiting"]["p95_seconds"].as_f64()), (Some(5.0), Some(10.0)));
    assert_eq!((row["working"]["p50_seconds"].as_f64(), row["working"]["p95_seconds"].as_f64()), (Some(3.0), Some(4.0)));
    // The person waited from the start of the run.
    assert_eq!(got["first_result"]["p50_seconds"], 34.0);
}

#[test]
fn given_up_while_waiting_is_a_wait_and_no_work() {
    let runs = [run(0, vec![attempt(1, 0, None, Some(12), "cancelled"), attempt(2, 100, Some(101), Some(105), "completed")])];
    let first = Window { from: None, to: time(&at(100)) };
    let row = &answer(&runs, &first, SplitBy::Nothing)["rows"][0];
    assert_eq!((row["attempts"].as_u64(), row["waiting"]["count"].as_u64()), (Some(1), Some(1)), "the window ends before 100");
    assert_eq!(row["waiting"]["p50_seconds"], 12.0);
    assert_eq!((row["working"]["count"].as_u64(), row["working"]["missing"].as_u64()), (Some(0), Some(0)));
    assert!(row["working"]["p50_seconds"].is_null());
    let second = Window { from: time(&at(100)), to: None };
    let got = answer(&runs, &second, SplitBy::Nothing);
    assert_eq!(got["rows"][0]["attempts"], 1, "a retry counts in the window it was queued in");
    assert_eq!(got["first_result"]["count"], 0, "its run was made before");
}

#[test]
fn missing_open_and_impossible_times_are_counted_and_stay_out() {
    let mut seen = attempt(1, 0, Some(4), Some(10), "completed");
    seen.started_source = "observed".into();
    let runs = [
        run(0, vec![seen]),
        run(0, vec![attempt(1, 0, None, Some(10), "completed")]),
        run(0, vec![attempt(1, 0, Some(20), Some(10), "completed")]),
        run(0, vec![attempt(1, 0, None, None, "")]),
        run(0, vec![]),
    ];
    let got = answer(&runs, &ALWAYS, SplitBy::Nothing);
    let row = &got["rows"][0];
    assert_eq!((row["attempts"].as_u64(), row["open"].as_u64(), got["without_record"].as_u64()), (Some(4), Some(1), Some(1)));
    let work = &row["working"];
    assert_eq!(work["p95_seconds"], 6.0);
    assert_eq!(["count", "approximate", "missing", "excluded"].map(|k| work[k].as_u64().unwrap()), [1, 1, 1, 1]);
}

#[test]
fn a_figure_is_one_that_occurred() {
    let values: Vec<f64> = (1..=20).map(f64::from).collect();
    assert_eq!((percentile(&values, 0.5), percentile(&values, 0.95)), (Some(10.0), Some(19.0)));
    assert_eq!(percentile(&[7.0], 0.95), Some(7.0));
    assert_eq!(percentile(&[], 0.5), None);
    assert_eq!([0.2, 59.0, 61.0, 3660.0].map(span_text), ["under 1 s", "59 s", "1 min 1 s", "1 h 1 min"]);
}

#[test]
fn rows_split_by_selection_revision_and_kind() {
    let mut a = run(0, vec![attempt(1, 0, Some(1), Some(2), "completed")]);
    (a.recipe_name, a.recipe_revision) = ("Quick".into(), 2);
    let b = run(0, vec![attempt(1, 0, Some(1), Some(3), "completed")]);
    let splits = |by| answer(&[a.clone(), b.clone()], &ALWAYS, by)["rows"].as_array().unwrap().iter().map(|r| r["split"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(splits(SplitBy::Recipe), ["Quick (revision 2)", "no saved selection"]);
    assert_eq!(splits(SplitBy::Kind), ["elf"]);
}

/// Two saved selections with one name and revision stay two groups, without an
/// account's name or id; a retry stays in its run's group.
#[test]
fn selections_of_one_name_are_not_one_group() {
    let mut quick = run(0, vec![attempt(1, 0, Some(1), Some(2), "failed"), attempt(2, 3, Some(4), Some(5), "completed")]);
    let mut slow = run(0, vec![attempt(1, 0, Some(1), Some(1001), "completed")]);
    for (run, id) in [(&mut quick, "recipe_a"), (&mut slow, "recipe_b")] {
        (run.recipe_id, run.recipe_name, run.recipe_revision) = (id.into(), "Quick".into(), 1);
    }
    let rows = answer(&[slow.clone(), quick.clone()], &ALWAYS, SplitBy::Recipe)["rows"].clone();
    let shown: Vec<_> = rows.as_array().unwrap().iter().map(|r| (r["split"].as_str().unwrap(), r["attempts"].as_u64().unwrap(), r["retries"].as_u64().unwrap())).collect();
    assert_eq!(shown, [("Quick (revision 1), selection 1 of 2", 2, 1), ("Quick (revision 1), selection 2 of 2", 1, 0)]);
    assert!(!rows.to_string().contains("recipe_"));
}

#[test]
fn rows_split_by_sample_size_smallest_first() {
    let of = |bytes: Option<u64>| {
        let mut r = run(0, vec![attempt(1, 0, Some(1), Some(2), "completed")]);
        r.payload_bytes = bytes;
        r
    };
    let mut address = of(None);
    address.url = Some(crate::run_target::url_target("http://example.com/", "").unwrap());
    let runs = [of(None), of(Some(20 << 20)), of(Some(64 << 10)), of(Some((64 << 10) - 1)), of(Some(3 << 20)), address];
    let splits: Vec<String> = answer(&runs, &ALWAYS, SplitBy::Size)["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["split"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(splits, ["under 64 KB", "64 KB to 1 MB", "1 MB to 10 MB", "10 MB and more", "size not recorded", "web address"]);
}

#[test]
fn the_time_until_the_report_is_there_is_its_own_figure() {
    let mut done = attempt(1, 0, Some(5), Some(8), "completed");
    done.report_ready_at = at(20);
    let runs = [
        run(0, vec![done]),
        run(0, vec![attempt(1, 0, Some(1), Some(2), "completed")]),
        run(0, vec![attempt(1, 0, Some(1), Some(2), "failed")]),
    ];
    let report = &answer(&runs, &ALWAYS, SplitBy::Nothing)["rows"][0]["report"];
    // Seen by this service, so approximate. A completed attempt from before the
    // time was kept is missing; a failed one leaves no report.
    assert_eq!(
        (report["count"].as_u64(), report["p50_seconds"].as_f64(), report["approximate"].as_u64(), report["missing"].as_u64()),
        (Some(1), Some(20.0), Some(1), Some(1))
    );
}

#[test]
fn windows_are_checked_and_counted_back_from_now() {
    let now = time(&at(0)).unwrap();
    let q = |since: &str| PerformanceQuery { since: Some(since.into()), ..Default::default() };
    assert_eq!(Window::parse(&q("2d"), now).ok().unwrap().from, Some(now - Duration::days(2)));
    assert!(Window::parse(&q("all"), now).ok().unwrap().from.is_none());
    assert!(Window::parse(&q("yesterday"), now).is_err());
}
