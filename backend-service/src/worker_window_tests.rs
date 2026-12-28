//! APIARY#4707: the notifier during and after a maintenance window.

use super::*;
use crate::alert_windows::tests::Store;
use std::sync::{Arc, Mutex};

const WINDOWS: &str = "dashboard-alert-windows-v1";

/// A webhook that keeps what it gets.
async fn webhook(status: u16) -> (String, Arc<Mutex<Vec<String>>>) {
    let got = Arc::new(Mutex::new(Vec::new()));
    let seen = got.clone();
    let app = axum::Router::new().fallback(move |axum::Json(body): axum::Json<Value>| {
        let seen = seen.clone();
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
