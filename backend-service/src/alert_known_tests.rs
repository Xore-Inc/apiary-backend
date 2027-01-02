//! apiary-backend#283: for every kind, what is new against the decision.

use super::*;
use crate::alert_findings::*;
use serde_json::json;
use std::time::Duration;

fn stored(finding: &Finding) -> Value {
    let mut record = finding.stored();
    record["Key"] = json!(finding.key());
    record
}

/// What `now` has that an alert of `then` did not, decided at noon.
fn news(then: &Finding, now: &Finding) -> Option<String> {
    Known::of(&stored(then)).news(now, moment("2026-12-24T12:00:00Z").unwrap()).map(|news| news.trim_start_matches("New since it was resolved: ").to_string())
}

fn says(then: Finding, now: Finding, expected: &str) {
    assert_eq!(news(&then, &then), None, "the same: {}", then.title);
    assert_eq!(news(&then, &now).as_deref(), Some(expected));
}

fn quiet(then: Finding, now: Finding) {
    assert_eq!(news(&then, &now), None, "{} -> {}", then.title, now.title);
}

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[test]
fn a_condition_with_a_list_is_compared_by_its_names() {
    let feed = |stalls: &[&str]| ingest_lag("zeek", &stalls.iter().map(|stall| stall.to_string()).collect::<Vec<_>>(), 3);
    // The text of a stall changes with every check; its index does not.
    quiet(feed(&["zeek-a-* has had no data for 2h", "zeek-b-* has had no data for 3h"]), feed(&["zeek-b-* is down to 3/h against a 900/h baseline"]));
    says(
        feed(&["zeek-a-* has had no data for 2h"]),
        feed(&["zeek-b-* has had no data for 2h", "zeek-a-* has had no data for 9h"]),
        "1 other index has stopped or slowed down, namely zeek-b-*.",
    );

    let job = |sha: &str, at: &str| json!({"sha256": sha, "source": "cowrie", "requested_at": at, "state": "failed"});
    let (old, again, other) = (job(A, "2026-12-24T09:00:00Z"), job(A, "2026-12-24T11:00:00Z"), job(B, "2026-12-24T08:00:00Z"));
    says(sandbox_failed(1, std::slice::from_ref(&old)), sandbox_failed(2, &[again.clone(), old.clone()]), &format!("1 other job has failed, namely 2026-12-24T11:00:00Z {A}; 2 failed jobs now, 1 then."));
    // The status names the newest jobs only: an older one that shows when a
    // newer one is removed is not new.
    quiet(sandbox_failed(9, &[again, old.clone()]), sandbox_failed(8, &[old, other]));

    let sandbox = |names: &[&str]| worker_stopped(AlertKind::SandboxWorker, "The sandbox", "It reports an error.", 0, 0).affects(Affected { names: names.iter().map(|name| name.to_string()).collect(), ..Default::default() });
    says(sandbox(&["Linux sandbox"]), sandbox(&["Linux sandbox", "Windows sandbox"]), "1 other sandbox has stopped, namely Windows sandbox.");

    says(filebeat_loss(900, 0, 0), filebeat_loss(900, 3, 0), "1 other kind of loss, namely dropped events; 903 failed or dropped events now, 900 then.");
    quiet(filebeat_loss(900, 3, 0), filebeat_loss(1_000, 3, 0));
}

#[test]
fn a_peak_is_new_with_another_large_part_or_clearly_more_events() {
    let peak = |last: u64, sensors: &[(&str, u64)]| {
        activity_spike(last, 100, 200, sensors.iter().map(|(name, more)| SensorDays { sensor: name.to_string(), last: *more, before: 0 }).collect(), String::new(), String::new())
    };
    let then = || peak(1_000, &[("cowrie", 800), ("dionaea", 120), ("conpot", 50)]);
    // A few events more or less move the small ones; one that had a part keeps quiet.
    quiet(then(), peak(1_100, &[("cowrie", 800), ("conpot", 180), ("multipot", 100)]));
    quiet(then(), peak(1_100, &[("cowrie", 500), ("dionaea", 500)]));
    says(then(), peak(1_100, &[("cowrie", 500), ("multipot", 500)]), "1 other sensor has a large part in the peak, namely multipot; 1,100 events in 24 hours now, 1,000 then.");
    says(then(), peak(1_500, &[("cowrie", 1_400)]), "1,500 events in 24 hours now, 1,000 then.");
}

#[test]
fn a_condition_without_a_list_is_new_when_it_is_half_as_much_again() {
    let failed = |n| queue_failed(AlertKind::GhidraFailed, "Ghidra", n);
    for (then, same, more) in [(1, 1, 2), (3, 4, 5), (10, 14, 15), (200, 299, 300)] {
        quiet(failed(then), failed(same));
        assert!(news(&failed(then), &failed(more)).is_some(), "{then} -> {more}");
    }
    says(failed(1), failed(2), "2 failed jobs now, 1 then.");
    let waiting = |n| handoff(AlertKind::SandboxHandoff, "the sandbox", n, Duration::from_secs(600 * n as u64));
    says(waiting(2), waiting(3), "3 waiting requests now, 2 then.");
    // A few rejected or lost events more are not clearly more.
    quiet(dead_letters(1), dead_letters(10));
    says(dead_letters(1), dead_letters(11), "11 rejected events now, 1 then.");
    let late = |minutes: u64| delivery_lag(minutes * 60, 50, Duration::from_secs(1_800));
    quiet(late(31), late(60));
    says(late(120), late(180), "a delay of 3 h now, 2 h then.");
    let log = |bytes| log_stream("x.json", "a", "b", 90, Duration::ZERO).affects(Affected { count: Some(bytes), ..Default::default() });
    quiet(log(60 << 20), log(64 << 20));
    says(log(60 << 20), log(90 << 20), "90.0 MB now, 60.0 MB then.");
}

#[test]
fn a_stopped_service_has_nothing_to_add() {
    quiet(worker_stopped(AlertKind::GhidraWorker, "Ghidra", "why", 1, 0), worker_stopped(AlertKind::GhidraWorker, "Ghidra", "why", 900, 0));
    quiet(ingestion("unreachable"), ingestion("503 Service Unavailable"));
    quiet(sandbox_validator(), sandbox_validator());
}

#[test]
fn a_record_is_new_when_it_is_later_than_the_one_known_then() {
    // Scanned before the decision at noon, stored after it.
    let scan = |at: &str| yara(&json!({"sha256": A, "matches": ["Rule_A"], "scanned_at": at}));
    says(scan("2026-12-24T10:00:00Z"), scan("2026-12-24T11:59:00Z"), "a newer scan.");
    let triage = |at: &str| ghidra_error(&json!({"sha256": A, "error": "x", "completed_at": at}));
    says(triage("2026-12-24T10:00:00.123456+00:00"), triage("2026-12-24T11:00:00+00:00"), "a newer analysis.");
    let campaign = |last: &str, events: u64| campaign(&json!({"cidr": "192.0.2.0/24", "score": 90, "events": events, "first": "2026-12-24T01:00:00Z", "last": last}), 80);
    says(campaign("2026-12-24T10:00:00Z", 100), campaign("2026-12-24T11:00:00Z", 90), "later events.");
    says(campaign("2026-12-24T10:00:00Z", 100), campaign("2026-12-24T10:00:00Z", 104), "events that were stored late (104 events now, 100 then).");
    quiet(campaign("2026-12-24T10:00:00Z", 100), campaign("2026-12-24T10:00:00Z", 60));
    says(sensor_stale("cowrie", "2026-12-24T09:00:00Z", 90, 60), sensor_stale("cowrie", "2026-12-24T10:30:00Z", 61, 60), "the sensor sent events and is silent again.");
}

#[test]
fn a_full_list_of_events_tells_only_of_later_ones() {
    let hit = |n: u32| json!({"_id": format!("e{n}"), "_source": {"@timestamp": format!("2026-12-24T10:{:02}:{:02}Z", n / 60, n % 60), "event": {"sensor": "conpot"}}});
    let of = |range: std::ops::Range<u32>| {
        let hits: Vec<Value> = range.rev().map(hit).collect();
        ot_command("192.0.2.7", "conpot", &hits.iter().collect::<Vec<_>>())
    };
    // The newest twenty of forty are named; the others show as the window moves.
    quiet(of(0..40), of(0..30));
    says(of(0..40), of(20..41), "1 control command from before the decision, which was stored too late to be on the alert.");
    says(of(0..5), of(0..7), "2 control commands from before the decision, which were stored too late to be on the alert.");
}

#[test]
fn what_is_kept_is_bounded_and_a_cut_list_claims_only_what_it_covers() {
    let of = |names: Vec<String>| Affected { count: Some(names.len() as u64), names, ..Default::default() };
    let named = |range: std::ops::Range<usize>| range.map(|n| format!("{n:064x}")).collect::<Vec<_>>();
    let many = of(named(0..5_000)).kept();
    assert_eq!((many.names.len(), many.listed, many.count), (MOST_NAMES, Listed::First, Some(5_000)));
    assert!(json!(many).to_string().len() < 5_000);
    // None of the five thousand is taken for new, whether it was kept or not.
    assert!(named(0..5_000).iter().all(|name| !many.lacks(&short(name))));
    assert!(many.lacks(&"0".to_string()));
    let (url, job) = (short(&format!("url:{A}")), short(&format!("2026-12-24T09:00:00Z {A}")));
    assert!(url.len() == 20 && url.starts_with("url:") && url != short(&format!("url:{B}")), "{url}");
    assert!(job.len() == 37 && job.starts_with("2026-12-24T09:00:00Z ") && job.ends_with(&url[4..]), "{job}");
    assert_eq!(short("zeek-proxy-*"), "zeek-proxy-*");
}

/// A file that was seen just now may still arrive, and a download that failed
/// has no name to show.
#[test]
fn a_file_on_its_way_is_no_news_and_known_afterwards() {
    let row = |missing: &[&str]| payload_capture(&crate::payload_seen::PayloadCaptureHealth { sensor: "cowrie".into(), seen_24h: 9, captured_24h: 1, truncated_24h: 0, seen_not_captured: missing.len() as u64, state: "gap".into(), missing: missing.iter().map(|name| name.to_string()).collect() });
    let url = format!("url:{B}");
    quiet(row(&[&url]), still_arriving(row(&[&url, A]), &[A.to_string()]));
    quiet(still_arriving(row(&[&url, A]), &[A.to_string()]), row(&[&url, A]));
    says(row(&[A]), row(&[A, &url]), "1 other download is missing; 2 missing downloads now, 1 then.");
    assert!(row(&[&url]).refs.facts.iter().all(|fact| !fact.value.contains("url:")));
}

#[test]
fn an_alert_that_does_not_say_what_it_affected_opens_nothing() {
    let known = Known::of(&json!({"Key": "pipeline:dead-letters"}));
    assert_eq!(known.news(&dead_letters(900), Utc::now()), None);
    assert_eq!(known.covers(AlertKind::DeadLetters), "");
}
