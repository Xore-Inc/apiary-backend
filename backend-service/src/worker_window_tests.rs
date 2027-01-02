//! APIARY#4707: the notifier during and after a maintenance window.

use super::*;
use crate::alert_windows::tests::Store;
use std::sync::{Arc, Mutex};

const WINDOWS: &str = "dashboard-alert-windows-v1";

/// A webhook that keeps what it gets.
async fn webhook(status: u16) -> (String, Arc<Mutex<Vec<String>>>) {
    webhook_of(Arc::new(std::sync::atomic::AtomicU16::new(status))).await
}

/// One whose answer can change.
async fn webhook_of(status: Arc<std::sync::atomic::AtomicU16>) -> (String, Arc<Mutex<Vec<String>>>) {
    let got = Arc::new(Mutex::new(Vec::new()));
    let seen = got.clone();
    let app = axum::Router::new().fallback(move |axum::Json(body): axum::Json<Value>| {
        let seen = seen.clone();
        let status = status.load(std::sync::atomic::Ordering::Relaxed);
        async move {
            seen.lock().unwrap().push(body["text"].as_str().unwrap_or("").to_string());
            axum::http::StatusCode::from_u16(status).unwrap()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, got)
}

fn window(id: &str, from_minutes: i64, to_minutes: i64) -> Window {
    let now = chrono::Utc::now();
    Window {
        id: id.into(),
        starts_at: now + chrono::Duration::minutes(from_minutes),
        ends_at: now + chrono::Duration::minutes(to_minutes),
        reason: "sensor move".into(),
        kinds: vec!["sensor.stale".into()],
        critical_goes_out: true,
        ..Default::default()
    }
}

fn silent(sensor: &str) -> Finding {
    let mut finding = Finding::new(AlertKind::SensorStale, sensor).sensor(sensor);
    finding.title = format!("{sensor} is silent");
    finding.reason = "No events for an hour.".into();
    finding
}

/// One pass of the notifier as far as windows go: read them, observe, send.
async fn pass(notifier: &mut Notifier, findings: &[Finding]) {
    notifier.messages.clear();
    notifier.fields_ready = true;
    notifier.windows = alert_windows::all(&notifier.state.es).await.unwrap();
    for finding in findings {
        notifier.observe(finding.clone(), false).await;
    }
    notifier.flush().await;
}

fn state(url: &str) -> AppState {
    crate::caller_limits_router_tests::state(url)
}

#[tokio::test]
async fn a_held_alert_is_not_sent_and_comes_back_once_in_a_summary() {
    let store = Store::start().await;
    let (hook, got) = webhook(200).await;
    let state = state(&store.url);
    store.put(WINDOWS, "w1", json!(window("w1", -5, 60)));
    let mut notifier = test_notifier(&state, &hook);
    let stale = |key: &str| store.get(ALERT_INDEX, &format!("stale:{key}"));
    let both = [silent("cowrie"), silent("dionaea")];
    let mut dead = Finding::new(AlertKind::DeadLetters, "");
    dead.title = "Events were rejected".into();

    pass(&mut notifier, &[silent("cowrie"), silent("dionaea"), dead.clone()]).await;
    pass(&mut notifier, &both).await;
    assert_eq!(got.lock().unwrap().len(), 1, "only the alert outside the window went out");
    assert!(got.lock().unwrap()[0].starts_with("Events were rejected"));
    let held = stale("cowrie");
    assert_eq!((held["HeldBy"].clone(), held["LastNotified"].clone(), held["Count"].clone()), (json!("w1"), Value::Null, json!(2)));

    // Acknowledged while held: not in the summary.
    let mut acknowledged = stale("dionaea");
    acknowledged["Acknowledged"] = json!(true);
    store.put(ALERT_INDEX, "stale:dionaea", acknowledged);
    // The window is over, and the worker starts again.
    store.put(WINDOWS, "w1", json!(window("w1", -60, -1)));
    let mut notifier = test_notifier(&state, &hook);
    pass(&mut notifier, &both).await;
    pass(&mut notifier, &both).await;
    let sent = got.lock().unwrap().clone();
    assert_eq!(sent.len(), 2, "one summary, no burst: {sent:?}");
    assert!(sent[1].contains("sensor move") && sent[1].contains("cowrie is silent") && !sent[1].contains("dionaea"), "{}", sent[1]);
    assert!(!stale("cowrie")["LastNotified"].is_null() && stale("cowrie")["HeldBy"].is_null() && stale("dionaea")["HeldBy"].is_null());
    let closed = store.get(WINDOWS, "w1");
    assert_eq!((closed["summary_state"].clone(), closed["released_alerts"].clone(), closed["still_open"].clone()), (json!("sent"), json!(2), json!(1)));
}

#[tokio::test]
async fn an_overlapping_window_keeps_the_alert_until_it_ends_and_a_cancelled_one_releases() {
    let store = Store::start().await;
    let (hook, got) = webhook(200).await;
    let state = state(&store.url);
    store.put(WINDOWS, "w1", json!(window("w1", -5, 30)));
    let mut notifier = test_notifier(&state, &hook);
    pass(&mut notifier, &[silent("cowrie")]).await;
    // A second, longer window appears; the first one ends.
    store.put(WINDOWS, "w2", json!(window("w2", -1, 90)));
    store.put(WINDOWS, "w1", json!(window("w1", -60, -1)));
    pass(&mut notifier, &[silent("cowrie")]).await;
    assert!(got.lock().unwrap().is_empty(), "still held");
    assert_eq!(store.get(ALERT_INDEX, "stale:cowrie")["HeldBy"], "w2");
    assert_eq!(store.get(WINDOWS, "w1")["summary_state"], "nothing");
    let mut cancelled = window("w2", -1, 90);
    cancelled.cancelled_at = Some(chrono::Utc::now());
    store.put(WINDOWS, "w2", json!(cancelled));
    pass(&mut notifier, &[silent("cowrie")]).await;
    pass(&mut notifier, &[silent("cowrie")]).await;
    let sent = got.lock().unwrap().clone();
    assert!(sent.len() == 1 && sent[0].starts_with("Maintenance window cancelled"), "{sent:?}");
}

#[tokio::test]
async fn a_retry_due_in_a_window_is_dropped_and_leaves_the_failures_as_they_are() {
    let store = Store::start().await;
    // The first try fails with an answer worth another; the window begins
    // before that other try.
    let (hook, got) = webhook(503).await;
    let state = state(&store.url);
    let before = json!("2026-01-01T00:00:00+00:00");
    store.put(ALERT_INDEX, "stale:cowrie", json!({"Key": "stale:cowrie", "LastNotified": "stamped by the observation"}));
    let mut notifier = test_notifier(&state, &hook);
    let mut soon = window("w1", 0, 60);
    soon.starts_at = chrono::Utc::now() + chrono::Duration::milliseconds(150);
    notifier.windows = vec![soon];
    notifier.messages.push(Pending { text: "cowrie is silent".into(), key: "stale:cowrie".into(), kind: AlertKind::SensorStale, sensors: Vec::new(), severity: "medium".into(), last_sent: before.clone() });
    notifier.flush().await;
    assert_eq!(got.lock().unwrap().len(), 1, "no second try");
    let held = store.get(ALERT_INDEX, "stale:cowrie");
    assert_eq!((held["HeldBy"].clone(), held["LastNotified"].clone()), (json!("w1"), before), "the last sending stays as it was");
    assert!(store.get("dashboard-webhook-delivery-v1", crate::webhook_delivery::ALERT_ID).is_null(), "neither delivered nor failed");
}

#[tokio::test]
async fn windows_that_cannot_be_read_hold_nothing() {
    let store = Store::start().await;
    let (hook, got) = webhook(200).await;
    let state = state(&store.url);
    store.put(ALERT_INDEX, "stale:cowrie", json!({"Key": "stale:cowrie", "HeldBy": "gone", "Count": 1}));
    let mut notifier = test_notifier(&state, &hook);
    notifier.windows = Vec::new();
    notifier.observe(silent("cowrie"), false).await;
    notifier.flush().await;
    assert_eq!(got.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_mark_on_an_alert_the_window_is_not_for_holds_nothing() {
    let store = Store::start().await;
    let (hook, got) = webhook(200).await;
    let state = state(&store.url);
    let mut only_cowrie = window("w1", -5, 60);
    only_cowrie.sensors = vec!["cowrie".into()];
    store.put(WINDOWS, "w1", json!(only_cowrie));
    // Alerts of attacks, one about two sensors and one acknowledged, all marked.
    let mut findings: Vec<Finding> = [AlertKind::Yara, AlertKind::SandboxRisk, AlertKind::Campaign, AlertKind::OtCommand].map(|kind| Finding::new(kind, "x").sensor("cowrie")).into();
    findings.push(silent("cowrie").sensor("dionaea"));
    let known = findings.len();
    findings.push(Finding::new(AlertKind::Yara, "seen"));
    for (n, finding) in findings.iter_mut().enumerate() {
        finding.title = format!("finding {n}");
        store.put(ALERT_INDEX, &finding.key(), json!({"Key": finding.key(), "HeldBy": "w1", "Count": 1, "Acknowledged": n == known}));
    }
    let mut notifier = test_notifier(&state, &hook);
    pass(&mut notifier, &findings).await;
    assert_eq!(got.lock().unwrap().len(), known, "{:?}", got.lock().unwrap());
    assert!(findings.iter().all(|finding| store.get(ALERT_INDEX, &finding.key())["HeldBy"].is_null()));
    // One that is not seen again is not named by the window either.
    store.put(ALERT_INDEX, "yara:old", json!({"Key": "yara:old", "HeldBy": "w1", "LastSeen": chrono::Utc::now().to_rfc3339()}));
    only_cowrie = window("w1", -60, -1);
    store.put(WINDOWS, "w1", json!(only_cowrie));
    pass(&mut notifier, &[]).await;
    assert_eq!(store.get(WINDOWS, "w1")["summary_state"], "nothing");
    assert!(store.get(ALERT_INDEX, "yara:old")["LastNotified"].is_null());
}

#[tokio::test]
async fn a_summary_that_does_not_get_out_is_tried_again_and_then_given_up() {
    let store = Store::start().await;
    let status = Arc::new(std::sync::atomic::AtomicU16::new(400));
    let (hook, got) = webhook_of(status.clone()).await;
    let state = state(&store.url);
    let mut notifier = test_notifier(&state, &hook);
    let both = [silent("cowrie"), silent("dionaea")];
    let earlier = |field: &str, minutes: i64| {
        let mut window = store.get(WINDOWS, "w1");
        window[field] = json!(chrono::Utc::now() - chrono::Duration::minutes(minutes));
        store.put(WINDOWS, "w1", window);
    };
    for given_up in [false, true] {
        store.put(WINDOWS, "w1", json!(window("w1", -5, 60)));
        pass(&mut notifier, &both).await;
        status.store(400, std::sync::atomic::Ordering::Relaxed);
        store.put(WINDOWS, "w1", json!(window("w1", -60, -1)));
        got.lock().unwrap().clear();
        pass(&mut notifier, &both).await;
        pass(&mut notifier, &both).await;
        assert_eq!(got.lock().unwrap().len(), 1, "one summary, and not again at once: {:?}", got.lock().unwrap());
        assert_eq!(store.get(WINDOWS, "w1")["summary_state"], "failed");
        let held = store.get(ALERT_INDEX, "stale:cowrie");
        assert_eq!((held["HeldBy"].clone(), held["LastNotified"].clone()), (json!("w1"), Value::Null), "not sent yet");
        earlier("summary_tried_at", 1);
        if given_up {
            earlier("released_at", 61);
        } else {
            // As a worker that stopped before the outcome was written leaves it.
            let mut cut_off = store.get(WINDOWS, "w1");
            cut_off["summary_state"] = json!("sending");
            store.put(WINDOWS, "w1", cut_off);
            status.store(200, std::sync::atomic::Ordering::Relaxed);
        }
        got.lock().unwrap().clear();
        pass(&mut notifier, &both).await;
        pass(&mut notifier, &both).await;
        let sent = got.lock().unwrap().clone();
        let after = store.get(ALERT_INDEX, "stale:cowrie");
        assert_eq!((after["HeldBy"].clone(), after["LastNotified"].is_null()), (Value::Null, false));
        if given_up {
            assert_eq!(store.get(WINDOWS, "w1")["summary_state"], "given-up");
            assert!(sent.len() == 2 && sent.iter().all(|text| !text.contains("Maintenance window")), "one by one: {sent:?}");
        } else {
            assert_eq!((store.get(WINDOWS, "w1")["summary_state"].clone(), after["LastHeldBy"].clone()), (json!("sent"), json!("w1")));
            assert!(sent.len() == 1 && sent[0].contains("cowrie is silent") && sent[0].contains("dionaea is silent"), "{sent:?}");
            for sensor in ["cowrie", "dionaea"] {
                let mut again = store.get(ALERT_INDEX, &format!("stale:{sensor}"));
                again["LastNotified"] = Value::Null;
                store.put(ALERT_INDEX, &format!("stale:{sensor}"), again);
            }
        }
    }
}

#[tokio::test]
async fn a_summary_counts_every_alert_it_stands_for() {
    let store = Store::start().await;
    let (hook, got) = webhook(200).await;
    let state = state(&store.url);
    let mut over = window("w1", -60, -1);
    over.kinds.push("pipeline.delivery-lag".into());
    store.put(WINDOWS, "w1", json!(over));
    let seen = |minutes: i64| (chrono::Utc::now() - chrono::Duration::minutes(minutes)).to_rfc3339();
    for n in 0..505 {
        store.put(ALERT_INDEX, &format!("stale:s{n}"), json!({"Key": format!("stale:s{n}"), "Title": format!("s{n} is silent"), "HeldBy": "w1", "LastSeen": seen(0)}));
    }
    // Checked every ten minutes, so seen seven minutes ago is still there.
    let late = Finding::new(AlertKind::DeliveryLag, "").key();
    store.put(ALERT_INDEX, &late, json!({"Key": late, "Title": "Events arrive late", "HeldBy": "w1", "LastSeen": seen(7)}));
    let mut notifier = test_notifier(&state, &hook);
    pass(&mut notifier, &[]).await;
    pass(&mut notifier, &[silent("s0"), silent("s504")]).await;
    let sent = got.lock().unwrap().clone();
    assert!(sent.len() == 1 && sent[0].contains("still open: 506") && sent[0].contains("and 496 more"), "{sent:?}");
    assert_eq!(store.get(WINDOWS, "w1")["released_alerts"], 506);
    assert_eq!(store.get(ALERT_INDEX, &late)["LastHeldBy"], "w1");
}

/// APIARY#4709: the pass itself opens a resolved alert again and sends it as
/// new; a condition that only lasts stays resolved.
#[tokio::test]
async fn a_resolved_alert_is_sent_again_only_for_something_new() {
    let store = Store::start().await;
    let (hook, got) = webhook(200).await;
    let mut notifier = test_notifier(&state(&store.url), &hook);
    notifier.watching_since = chrono::Utc::now() - chrono::Duration::days(1);
    pass(&mut notifier, &[silent("alpha")]).await;
    let key = silent("alpha").key();
    let resolve = |seen_ago: chrono::Duration| {
        let mut record = store.get(ALERT_INDEX, &key);
        let ago = |minutes: i64| (chrono::Utc::now() - chrono::Duration::minutes(minutes)).to_rfc3339();
        record["Acknowledged"] = json!(true);
        record["LastSeen"] = json!((chrono::Utc::now() - seen_ago).to_rfc3339());
        record["Review"] = json!({"state": "resolved", "owner": "alice", "occurrence": 1, "revision": 1, "since": ago(200)});
        store.put(ALERT_INDEX, &key, record);
    };

    resolve(chrono::Duration::minutes(1));
    pass(&mut notifier, &[silent("alpha")]).await;
    assert_eq!(store.get(ALERT_INDEX, &key)["Review"]["state"], "resolved");
    assert_eq!(got.lock().unwrap().len(), 1);

    resolve(chrono::Duration::hours(2));
    pass(&mut notifier, &[silent("alpha")]).await;
    let record = store.get(ALERT_INDEX, &key);
    assert_eq!((record["Review"]["state"].as_str(), record["Review"]["occurrence"].as_u64()), (Some("unassigned"), Some(2)));
    assert_eq!(record["Acknowledged"], false);
    assert_eq!(got.lock().unwrap().len(), 2);
}

/// APIARY#4709, decided 1 January: a resolved alert stays quiet until there is
/// new evidence, though its cause goes on and nobody marked it as seen.
#[tokio::test]
async fn a_resolved_alert_stays_quiet_while_its_cause_goes_on() {
    let store = Store::start().await;
    let (hook, got) = webhook(200).await;
    let mut notifier = test_notifier(&state(&store.url), &hook);
    notifier.watching_since = chrono::Utc::now() - chrono::Duration::days(1);
    pass(&mut notifier, &[silent("alpha")]).await;
    let key = silent("alpha").key();
    let mut record = store.get(ALERT_INDEX, &key);
    let long_ago = (chrono::Utc::now() - chrono::Duration::days(2)).to_rfc3339();
    record["LastNotified"] = json!(long_ago);
    record["Review"] = json!({"state": "resolved", "owner": "alice", "occurrence": 1, "revision": 1, "since": long_ago});
    store.put(ALERT_INDEX, &key, record);

    pass(&mut notifier, &[silent("alpha")]).await;
    pass(&mut notifier, &[silent("alpha")]).await;
    assert_eq!(got.lock().unwrap().len(), 1, "only the message from before it was resolved");
    let record = store.get(ALERT_INDEX, &key);
    assert_eq!((record["Acknowledged"].clone(), record["LastNotified"].clone()), (json!(false), json!(long_ago)));
}

#[tokio::test]
async fn an_alert_resolved_while_held_is_not_in_the_windows_summary() {
    let store = Store::start().await;
    let (hook, got) = webhook(200).await;
    let state = state(&store.url);
    store.put(WINDOWS, "w1", json!(window("w1", -5, 60)));
    let mut notifier = test_notifier(&state, &hook);
    pass(&mut notifier, &[silent("cowrie"), silent("dionaea")]).await;
    let mut record = store.get(ALERT_INDEX, "stale:dionaea");
    record["Review"] = json!({"state": "resolved", "occurrence": 1, "revision": 1, "since": chrono::Utc::now()});
    store.put(ALERT_INDEX, "stale:dionaea", record);

    store.put(WINDOWS, "w1", json!(window("w1", -60, -1)));
    pass(&mut notifier, &[silent("cowrie"), silent("dionaea")]).await;
    let sent = got.lock().unwrap().clone();
    assert!(sent.len() == 1 && sent[0].contains("cowrie is silent") && !sent[0].contains("dionaea"), "{sent:?}");
}

#[tokio::test]
async fn a_condition_back_within_the_hour_is_noted_in_the_resolved_alerts_history() {
    let store = Store::start().await;
    let (hook, got) = webhook(200).await;
    let mut notifier = test_notifier(&state(&store.url), &hook);
    notifier.watching_since = chrono::Utc::now() - chrono::Duration::days(1);
    let condition = Finding::new(AlertKind::DeadLetters, "");
    pass(&mut notifier, std::slice::from_ref(&condition)).await;
    let key = condition.key();
    let mut record = store.get(ALERT_INDEX, &key);
    let earlier = (chrono::Utc::now() - chrono::Duration::minutes(20)).to_rfc3339();
    record["LastSeen"] = json!(earlier);
    record["Review"] = json!({"state": "resolved", "occurrence": 1, "revision": 1, "since": earlier});
    store.put(ALERT_INDEX, &key, record);

    pass(&mut notifier, std::slice::from_ref(&condition)).await;
    assert_eq!(got.lock().unwrap().len(), 1);
    assert_eq!(store.get(ALERT_INDEX, &key)["Review"]["history"][0]["action"], "same-occurrence");
}

/// The ingestion checks, the delivery lag among them, run every ten minutes: a
/// condition seen at the last one never left.
#[tokio::test]
async fn a_slow_check_that_finds_it_again_notes_no_return() {
    let store = Store::start().await;
    let (hook, _got) = webhook(200).await;
    let mut notifier = test_notifier(&state(&store.url), &hook);
    notifier.watching_since = chrono::Utc::now() - chrono::Duration::days(1);
    notifier.checking_every = INGEST_CHECK_EVERY;
    let condition = Finding::new(AlertKind::DeliveryLag, "");
    pass(&mut notifier, std::slice::from_ref(&condition)).await;
    let key = condition.key();
    let mut record = store.get(ALERT_INDEX, &key);
    let earlier = (chrono::Utc::now() - INGEST_CHECK_EVERY).to_rfc3339();
    record["LastSeen"] = json!(earlier);
    record["Review"] = json!({"state": "resolved", "occurrence": 1, "revision": 1, "since": earlier});
    store.put(ALERT_INDEX, &key, record);

    pass(&mut notifier, std::slice::from_ref(&condition)).await;
    assert!(store.get(ALERT_INDEX, &key)["Review"]["history"].as_array().is_none_or(Vec::is_empty));
}

/// APIARY#4709: a resolved condition without events that is back opens again,
/// also when the worker has just started and its first pass only marks.
#[tokio::test]
async fn a_resolved_condition_back_as_the_worker_starts_opens_again() {
    let hours = |n: i64| (chrono::Utc::now() - chrono::Duration::hours(n)).to_rfc3339();
    for restart in [false, true] {
        let store = Store::start().await;
        let (hook, got) = webhook(200).await;
        let mut notifier = test_notifier(&state(&store.url), &hook);
        let feed = crate::alert_findings::ingest_lag("sensor", &["idx: stopped".to_string()], 1);
        let key = feed.key();
        // Resolved six hours ago, last seen five hours ago.
        let review = json!({"state": "resolved", "owner": "alice", "occurrence": 1, "revision": 1, "since": hours(6)});
        store.put(ALERT_INDEX, &key, json!({"Key": key, "FirstSeen": hours(30), "Count": 5, "Acknowledged": false, "LastNotified": hours(7), "LastSeen": hours(5), "Review": review}));
        notifier.fields_ready = true;
        if restart {
            // The first pass of a fresh worker only marks.
            notifier.observe(feed.clone(), true).await;
            notifier.flush().await;
        }
        notifier.watching_since = chrono::Utc::now() - chrono::Duration::minutes(10);
        for _ in 0..3 {
            pass(&mut notifier, std::slice::from_ref(&feed)).await;
        }
        let record = store.get(ALERT_INDEX, &key);
        assert_eq!((&record["Review"]["state"], got.lock().unwrap().len()), (&json!("unassigned"), 1), "restart={restart}: {record}");
    }
}
