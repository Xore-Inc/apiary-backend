//! The notifier writes a flagged session's alert, and the endpoint shows it:
//! once while its events are stored, once after they are gone, and once for an
//! alert from before references were stored.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Request, State as Shared};
use axum::response::IntoResponse;

use super::*;
use crate::{audit, config_history, es, obs, trust};

const ANALYSIS: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const KEY: &str = "llm-analysis:flagged:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Just enough Elasticsearch: the alert store with versions, one analysis, and
/// the events of its session.
#[derive(Default)]
struct Store {
    alerts: Mutex<BTreeMap<String, (Value, i64)>>,
    events_gone: std::sync::atomic::AtomicBool,
    refuses_fields: std::sync::atomic::AtomicBool,
    session_searches: std::sync::atomic::AtomicUsize,
    /// The names of the last search for a file's deliveries.
    delivery_names: Mutex<Value>,
    delivery_searches: std::sync::atomic::AtomicUsize,
    /// The payload inventory has not seen the file yet.
    unlisted: std::sync::atomic::AtomicBool,
    /// When the file was scanned, if not long ago.
    scanned_at: Mutex<Option<String>>,
    /// Look-ups of a session take longer than the worker waits.
    slow: std::sync::atomic::AtomicBool,
    /// The analysis was made again.
    analysed_again: std::sync::atomic::AtomicBool,
    /// Control commands in the last ten minutes, and in the whole store.
    commands: Mutex<(u64, u64)>,
}

fn command(number: u64) -> Value {
    json!({"_id": format!("o{number}"), "_index": "honeypot-v2-x", "_source": {"@timestamp": format!("2026-12-24T10:00:0{number}.000Z"), "source": {"ip": "192.0.2.9"},
        "event": {"sensor": "conpot"}, "honeypot": {"session_id": "s1", "canonical_severity": "critical", "canonical_command": "write coil"}}})
}

const FILE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MD5: &str = "cccccccccccccccccccccccccccccccc";

fn event(id: &str) -> Value {
    json!({"_id": id, "_index": ".ds-honeypot-v2-2026.12.24-000001", "_source": {
        "@timestamp": "2026-12-24T14:50:10.000Z", "event": {"sensor": "cowrie"}, "source": {"ip": "192.0.2.7"},
        "honeypot": {"eventid": "cowrie.command.input", "session": "0123456789ab", "canonical_command": "uname -a", "input": "uname -a"},
    }})
}

async fn elasticsearch(Shared(store): Shared<Arc<Store>>, request: Request) -> axum::response::Response {
    use std::sync::atomic::Ordering::SeqCst;
    let (parts, body) = request.into_parts();
    let path = parts.uri.path().replace("%3A", ":").replace("%20", " ");
    let body: Value = serde_json::from_slice(&axum::body::to_bytes(body, 1 << 20).await.unwrap()).unwrap_or(Value::Null);
    if body["aggs"]["commands"].is_object() && store.slow.load(SeqCst) {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    }
    let hits = |hits: Vec<Value>| json!({"_shards": {"failed": 0}, "hits": {"total": {"value": hits.len()}, "hits": hits}});
    let mut alerts = store.alerts.lock().unwrap();
    if path.ends_with("/_mapping") && store.refuses_fields.load(SeqCst) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "refused"}))).into_response();
    }
    if let Some(key) = path.strip_prefix("/dashboard-alert-state-v1/_doc/") {
        if parts.method == axum::http::Method::GET {
            return match alerts.get(key) {
                Some((doc, version)) => Json(json!({"_source": doc, "_seq_no": version, "_primary_term": 1})).into_response(),
                None => (StatusCode::NOT_FOUND, Json(json!({"found": false}))).into_response(),
            };
        }
        let version = alerts.get(key).map_or(0, |(_, version)| version + 1);
        alerts.insert(key.to_string(), (body, version));
        return Json(json!({"result": "ok"})).into_response();
    }
    if path.starts_with("/dashboard-payload-inventory-v1/_doc/") {
        if store.unlisted.load(SeqCst) {
            return (StatusCode::NOT_FOUND, Json(json!({"found": false}))).into_response();
        }
        return Json(json!({"_source": {"sha256": FILE, "md5": MD5}})).into_response();
    }
    if !path.ends_with("/_search") {
        return Json(json!({"acknowledged": true})).into_response();
    }
    let gone = store.events_gone.load(SeqCst);
    let answer = if path.starts_with("/dashboard-alert-state-v1/") {
        hits(alerts.iter().map(|(key, (doc, _))| json!({"_id": key, "_source": doc})).collect())
    } else if path.starts_with("/llm-analysis/") {
        hits(vec![json!({"_id": format!("session-{ANALYSIS}"), "_source": {
            "@timestamp": if store.analysed_again.load(SeqCst) { "2026-12-25T14:56:00Z" } else { "2026-12-24T14:56:00Z" }, "analysis_id": ANALYSIS, "doc_type": "session", "session_id": "0123456789ab", "src_ip": "192.0.2.7",
            "summary": "The session downloads a program and starts it.", "intent": "payload-deployment", "severity": "high", "model_severity": "high", "model": "m",
        }})])
    } else if path.starts_with("/yara-analysis-v1/") {
        hits(vec![json!({"_id": "y", "_source": {"yara": {"sha256": FILE, "matches": ["Rule_A"], "source": "dionaea", "scanned_at": store.scanned_at.lock().unwrap().clone().unwrap_or("2026-12-24T10:00:00Z".into())}}})])
    } else if body.to_string().contains("honeypot.canonical_shasum") {
        store.delivery_searches.fetch_add(1, SeqCst);
        *store.delivery_names.lock().unwrap() = body["query"]["bool"]["filter"][0]["terms"]["honeypot.canonical_shasum"].clone();
        // The event names the file by its MD5 only.
        let found = !gone && body.to_string().contains(MD5);
        if !found {
            return Json(hits(vec![])).into_response();
        }
        json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 4}}, "aggregations": {"before": {
            "events": {"hits": {"hits": [{"_id": "d1", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T15:20:31.654Z", "event": {"sensor": "dionaea"}}}]}},
            "sensors": {"buckets": [{"key": "dionaea"}]}, "sources": {"buckets": [{"key": "192.0.2.8"}]}, "sessions": {"ids": {"buckets": []}}}}})
    } else if body["aggs"]["sensors"]["aggs"]["last24h"].is_object() {
        let last = chrono::Utc::now() - chrono::Duration::minutes(61 + store.session_searches.load(SeqCst) as i64);
        json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 1}, "hits": []}, "aggregations": {"last24h": {"doc_count": 5}, "prev24h": {"doc_count": 5},
            "sensors": {"buckets": [{"key": "endlessh", "doc_count": 5, "last": {"value": last.timestamp_millis(), "value_as_string": "2026-12-24T12:00:00.000Z"}, "last24h": {"doc_count": 1}}]}}})
    } else if body["query"].to_string().contains(r#""event.sensor":"endlessh""#) {
        hits(vec![json!({"_id": "last-one", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T12:00:00.000Z", "event": {"sensor": "endlessh"}}})])
    } else if body["query"].to_string().contains("T1692.001") {
        let (window, all) = *store.commands.lock().unwrap();
        // The check asks for ten minutes, the look-up for everything.
        let shown = if body.to_string().contains("now-10m") { window } else { all };
        let mut answer = hits((0..all).rev().take(shown as usize).map(command).collect());
        answer["aggregations"] = json!({"first": {"value_as_string": "2026-12-24T10:00:00.000Z"}, "last": {"value_as_string": "2026-12-24T10:00:09.000Z"}});
        answer
    } else if body["aggs"]["commands"].is_object() {
        store.session_searches.fetch_add(1, SeqCst);
        if gone {
            hits(vec![])
        } else {
            json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 9}}, "aggregations": {
                "sensors": {"buckets": [{"key": "cowrie"}]}, "sources": {"buckets": [{"key": "192.0.2.7"}]},
                "commands": {"doc_count": 2, "events": {"hits": {"hits": [event("c1"), event("c2")]}}},
            }})
        }
    } else if body["query"]["ids"].is_object() && !gone {
        hits(vec![event("c1"), event("c2")])
    } else {
        hits(vec![])
    };
    Json(answer).into_response()
}

async fn setup() -> (AppState, Arc<Store>) {
    let store = Arc::new(Store::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(elasticsearch).with_state(store.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let log = std::env::temp_dir().join(format!("alert-detail-{}-{}.jsonl", std::process::id(), addr.port()));
    let state = AppState {
        es: Arc::new(es::Es::connect(&format!("http://{addr}")).unwrap()),
        trust: Arc::new(trust::Trust::bff_only(None)),
        audit: Arc::new(audit::AuditLogger::new(&log)),
        config_history: Arc::new(config_history::ConfigHistory::new(log.with_extension("history"))),
        observability: Arc::new(obs::Obs::new(String::new())),
    };
    (state, store)
}

async fn shown(state: &AppState, key: &str) -> Value {
    detail(State(state.clone()), None, Path(key.to_string()), Query(Zone::default())).await.expect("an alert").0
}

fn hrefs(value: &Value, into: &mut Vec<String>) {
    match value {
        Value::Object(map) => map.iter().for_each(|(name, value)| match value.as_str() {
            Some(href) if name == "href" && !href.is_empty() => into.push(href.to_string()),
            _ => hrefs(value, into),
        }),
        Value::Array(items) => items.iter().for_each(|item| hrefs(item, into)),
        _ => {}
    }
}

#[tokio::test]
async fn a_flagged_session_is_followed_from_the_alert_to_its_events() {
    use std::sync::atomic::Ordering::SeqCst;
    let (state, store) = setup().await;
    crate::worker::notifier_passes(&state, 3).await;
    assert_eq!(store.session_searches.load(SeqCst), 1, "looked up once, not on every pass");

    let body = shown(&state, KEY).await;
    assert_eq!(body["title"], "Payload deployment in a cowrie session from 192.0.2.7");
    assert_eq!((&body["severity"], &body["checked"]), (&json!("high"), &json!(3)));
    assert_eq!(body["events"]["count"], 9, "events, not passes");
    assert_eq!(body["events"]["more"], true, "two of nine are named");
    assert_eq!(body["counts"]["sources"], json!({"count": 1, "more": false}));
    assert_eq!(body["events"]["href"], "/sessions/0123456789ab");
    assert_eq!(body["events"]["rows"][0]["href"], "/events/c1");
    assert_eq!(body["events"]["rows"][0]["src_ip"], "192.0.2.7");
    assert_eq!(body["sensors"], json!([{"name": "cowrie", "href": "/sensors/cowrie"}]));
    assert_eq!(body["sources"], json!([{"address": "192.0.2.7", "href": "/sources/192.0.2.7"}]));
    assert_eq!(body["files"], json!([]));
    assert_eq!(body["missing"], json!([]));
    let mut links = Vec::new();
    hrefs(&body, &mut links);
    assert!(links.len() > 5 && links.iter().all(|link| crate::finding::names_one_thing(link)), "{links:?}");

    store.events_gone.store(true, SeqCst);
    let body = shown(&state, KEY).await;
    assert_eq!(body["events"]["rows"][0], json!({"id": "c1", "time": "2026-12-24T14:50:10.000Z", "sensor": "cowrie", "index": ".ds-honeypot-v2-2026.12.24-000001", "stored": false, "note": "", "href": ""}));
    assert_eq!(body["missing"].as_array().unwrap().iter().map(|missing| missing["what"].as_str().unwrap()).collect::<Vec<_>>(), ["events", "sessions"]);
    assert_eq!((&body["events"]["href"], &body["sessions"][0]["href"]), (&json!(""), &json!("")), "the session's page is empty");
}

/// The summary names addresses that are not the attacker's; a page that reads
/// addresses out of `Message` must not find them.
#[tokio::test]
async fn the_message_is_the_title_and_times_are_the_readers() {
    let (state, store) = setup().await;
    crate::worker::notifier_passes(&state, 1).await;
    let record = store.alerts.lock().unwrap()[KEY].0.clone();
    assert_eq!(record["Message"], "Payload deployment in a cowrie session from 192.0.2.7");
    for (record, _) in store.alerts.lock().unwrap().values() {
        assert_eq!(record["Message"], record["Title"]);
    }
    assert_eq!(record["Reason"], "The session downloads a program and starts it.");
    let berlin = Query(Zone { tz: Some("Europe/Berlin".into()) });
    let body = detail(State(state), None, Path(KEY.into()), berlin).await.unwrap().0;
    assert_eq!(body["last_notified"], record["LastNotified"]);
    let analysed = body["facts"].as_array().unwrap().iter().find(|fact| fact["label"] == "Analysed at").unwrap();
    assert_eq!(analysed, &json!({"label": "Analysed at", "value": "24 Dec, 15:56:00 CET", "at": "2026-12-24T14:56:00Z"}));
}

/// A worker of the version before rewrites the text and the link it knows.
#[tokio::test]
async fn an_older_worker_does_not_leave_its_text() {
    let (state, store) = setup().await;
    crate::worker::notifier_passes(&state, 1).await;
    {
        let mut alerts = store.alerts.lock().unwrap();
        let record = &mut alerts.get_mut(KEY).unwrap().0;
        record["Message"] = json!("llm-analysis flagged session");
        record["Link"] = json!("/llm-analysis");
    }
    crate::worker::notifier_passes(&state, 1).await;
    let record = store.alerts.lock().unwrap()[KEY].0.clone();
    assert_eq!((&record["Message"], &record["Link"]), (&record["Title"], &json!(format!("/llm-analysis/{ANALYSIS}"))));
}

/// The analysis is made again after the events have expired.
#[tokio::test]
async fn a_new_look_up_that_finds_nothing_takes_nothing_away() {
    use std::sync::atomic::Ordering::SeqCst;
    let (state, store) = setup().await;
    crate::worker::notifier_passes(&state, 1).await;
    let before = store.alerts.lock().unwrap()[KEY].0.clone();
    store.events_gone.store(true, SeqCst);
    store.analysed_again.store(true, SeqCst);
    crate::worker::notifier_passes(&state, 1).await;
    let after = store.alerts.lock().unwrap()[KEY].0.clone();
    assert_ne!(before["LookedUpFor"], after["LookedUpFor"], "it was looked up again");
    for part in ["events", "sensors", "sources", "sessions"] {
        assert_eq!(before["Refs"][part], after["Refs"][part], "{part}");
    }
    assert_eq!((&after["EventCount"], &after["Title"]), (&json!(9), &before["Title"]));
}

/// The check sees ten minutes. What it saw before stays, and the count is of
/// all commands.
#[tokio::test]
async fn control_commands_stay_after_their_ten_minutes() {
    let (state, store) = setup().await;
    let key = "ot-command:192.0.2.9 via conpot";
    *store.commands.lock().unwrap() = (5, 5);
    crate::worker::notifier_passes(&state, 1).await;
    *store.commands.lock().unwrap() = (1, 6);
    crate::worker::notifier_passes(&state, 1).await;
    let body = shown(&state, key).await;
    assert_eq!(body["events"]["count"], 6);
    assert_eq!(body["events"]["rows"].as_array().unwrap().len(), 6);
    // Even when no look-up can be made.
    store.alerts.lock().unwrap().get_mut(key).unwrap().0["LookedUpFor"] = json!("other");
    *store.commands.lock().unwrap() = (1, 0);
    crate::worker::notifier_passes(&state, 1).await;
    assert_eq!(shown(&state, key).await["events"]["count"], 6);
}

/// Every alert is stored before the first look-up, and a slow one ends them.
#[tokio::test]
async fn slow_look_ups_hold_up_no_alert() {
    use std::sync::atomic::Ordering::SeqCst;
    let (state, store) = setup().await;
    store.slow.store(true, SeqCst);
    *store.commands.lock().unwrap() = (1, 1);
    let started = std::time::Instant::now();
    crate::worker::notifier_passes(&state, 2).await;
    assert!(started.elapsed() < std::time::Duration::from_millis(2500), "{:?}", started.elapsed());
    {
        let alerts = store.alerts.lock().unwrap();
        assert_eq!(alerts[KEY].0["LookedUpFor"], "", "not looked up, and says so");
        assert_ne!(alerts["ot-command:192.0.2.9 via conpot"].0["LookedUpFor"], "", "the slow one comes last the next time");
    }
    // A reader does not have to wait for the worker.
    store.slow.store(false, SeqCst);
    let body = shown(&state, KEY).await;
    assert_eq!((&body["sensors"][0]["name"], &body["events"]["count"]), (&json!("cowrie"), &json!(9)));
    assert_eq!(body["missing"], json!([]));
}

/// The files of these alerts are not what their events are about.
#[test]
fn only_a_files_alert_leads_to_the_deliveries_of_a_file() {
    use crate::finding::AlertKind;
    const FILE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let seen = crate::finding::EventRef { id: "c1".into(), at: "2026-12-24T14:50:10.000Z".into(), ..Default::default() };
    let stored = || Some(HashMap::from([("c1".to_string(), json!({"_id": "c1", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T14:50:10.000Z"}}))]));
    let href = |kind| described(&Finding::new(kind, "x").file(FILE, "").event(seen.clone()).counted(31, "events"), stored(), &TimeDisplay::absolute_utc());
    assert_eq!(href(AlertKind::Yara)["events"]["href"], format!("/payloads/{FILE}/delivered-by"));
    for kind in [AlertKind::PayloadCapture, AlertKind::SandboxFailed] {
        let body = href(kind);
        assert_eq!(body["events"]["href"], "");
        assert_eq!(body["missing"][0]["what"], "events", "and says why");
    }
}

/// Dionaea's events know a file by its MD5 only.
#[tokio::test]
async fn a_matched_file_is_followed_to_the_address_that_delivered_it() {
    use std::sync::atomic::Ordering::SeqCst;
    let (state, store) = setup().await;
    crate::worker::notifier_passes(&state, 2).await;
    assert_eq!(*store.delivery_names.lock().unwrap(), json!([FILE, MD5]));
    assert_eq!(store.delivery_searches.load(SeqCst), 1, "looked up once, not on every pass");
    let body = shown(&state, &format!("yara:{FILE}")).await;
    assert_eq!(body["files"], json!([{"sha256": FILE, "md5": MD5, "href": format!("/payloads/{FILE}")}]));
    assert_eq!(body["sources"][0]["address"], "192.0.2.8");
    assert_eq!((&body["events"]["count"], &body["events"]["href"]), (&json!(4), &json!(format!("/payloads/{FILE}/delivered-by"))));
}

/// The rules changed and every file is scanned again, long after its events
/// have expired.
#[tokio::test]
async fn a_rescan_takes_no_reference_away() {
    use std::sync::atomic::Ordering::SeqCst;
    let (state, store) = setup().await;
    let key = format!("yara:{FILE}");
    crate::worker::notifier_passes(&state, 1).await;
    let before = store.alerts.lock().unwrap()[&key].0.clone();
    store.events_gone.store(true, SeqCst);
    for scanned in ["2026-12-24T23:00:00Z".to_string(), chrono::Utc::now().to_rfc3339()] {
        *store.scanned_at.lock().unwrap() = Some(scanned.clone());
        crate::worker::notifier_passes(&state, 2).await;
        let after = store.alerts.lock().unwrap()[&key].0.clone();
        for part in ["events", "sensors", "sources", "files"] {
            assert_eq!(before["Refs"][part], after["Refs"][part], "{part} after the scan of {scanned}");
        }
        assert_eq!(after["EventCount"], 4);
        let missing: Vec<&str> = after["Refs"]["missing"].as_array().unwrap().iter().filter_map(|missing| missing["what"].as_str()).collect();
        assert_eq!(missing, ["sessions"], "what is named is not missing");
    }
}

/// The scanner is faster than the inventory, which alone knows the MD5 that
/// Dionaea's events use.
#[tokio::test]
async fn a_new_file_is_looked_up_until_the_inventory_has_it() {
    use std::sync::atomic::Ordering::SeqCst;
    let (state, store) = setup().await;
    let key = format!("yara:{FILE}");
    *store.scanned_at.lock().unwrap() = Some(chrono::Utc::now().to_rfc3339());
    store.unlisted.store(true, SeqCst);
    crate::worker::notifier_passes(&state, 3).await;
    assert_eq!(store.delivery_searches.load(SeqCst), 1, "not again on every pass");
    let early = store.alerts.lock().unwrap()[&key].0.clone();
    assert_eq!(early["LookedUpFor"], "", "not final");
    assert!(early["Refs"]["missing"].to_string().contains("not in the payload inventory"), "{}", early["Refs"]["missing"]);

    store.unlisted.store(false, SeqCst);
    assert_eq!(shown(&state, &key).await["sources"][0]["address"], "192.0.2.8", "a reader sees it at once");
    crate::worker::notifier_passes(&state, 1).await;
    let later = store.alerts.lock().unwrap()[&key].0.clone();
    assert_ne!(later["LookedUpFor"], "");
    assert_eq!((&later["Refs"]["files"][0]["md5"], &later["Refs"]["sources"]), (&json!(MD5), &json!(["192.0.2.8"])));
}

/// The age in the title goes on; the last event stays the one it was.
#[tokio::test]
async fn a_silent_sensor_names_its_last_event_and_its_present_age() {
    let (state, store) = setup().await;
    crate::worker::notifier_passes(&state, 1).await;
    let before = shown(&state, "stale:endlessh").await;
    store.session_searches.store(30, std::sync::atomic::Ordering::SeqCst);
    crate::worker::notifier_passes(&state, 1).await;
    let after = shown(&state, "stale:endlessh").await;
    assert_ne!(before["title"], after["title"]);
    assert_eq!((&before["events"]["rows"][0]["id"], &after["events"]["rows"][0]["id"]), (&json!("last-one"), &json!("last-one")));
}

#[tokio::test]
async fn an_old_alert_is_read_again_from_its_analysis() {
    let (state, store) = setup().await;
    let old = |key: &str, message: &str, link: &str| (key.to_string(), (json!({"Key": key, "Message": message, "Link": link, "Count": 57, "Acknowledged": true}), 1));
    store.alerts.lock().unwrap().extend([
        old(KEY, &format!("llm-analysis flagged session: analysis_id={ANALYSIS}"), "/llm-analysis"),
        old("pipeline:something-retired", "a sentence", ""),
    ]);
    let body = shown(&state, KEY).await;
    assert_eq!(body["title"], "Payload deployment in a cowrie session from 192.0.2.7");
    assert_eq!(body["sessions"][0]["id"], "0123456789ab");
    assert_eq!((&body["checked"], &body["acknowledged"], &body["events"]["count"]), (&json!(57), &json!(true), &json!(9)));
    assert_eq!(shown(&state, "pipeline:something-retired").await["title"], "a sentence");
    let unknown = detail(State(state), None, Path("campaign:192.0.2.0/24".into()), Query(Zone::default())).await;
    assert_eq!(unknown.err().map(|(status, _)| status), Some(StatusCode::NOT_FOUND));
}

/// Elasticsearch would guess the types of fields it does not know.
#[tokio::test]
async fn without_its_fields_the_store_gets_the_alert_it_always_had() {
    let (state, store) = setup().await;
    store.refuses_fields.store(true, std::sync::atomic::Ordering::SeqCst);
    crate::worker::notifier_passes(&state, 1).await;
    let alerts = store.alerts.lock().unwrap();
    let mut names: Vec<&String> = alerts[KEY].0.as_object().unwrap().keys().collect();
    names.sort();
    assert_eq!(names, ["Acknowledged", "Count", "FirstSeen", "Key", "LastNotified", "LastSeen", "Link", "Message"]);
}

#[tokio::test]
async fn a_view_only_account_gets_no_link_to_a_page_it_cannot_open() {
    let (state, store) = setup().await;
    let finding = crate::alert_findings::dead_letters(3);
    let mut record = finding.stored();
    (record["Key"], record["Link"]) = (json!(finding.key()), json!("/dead-letters"));
    store.alerts.lock().unwrap().insert(finding.key(), (record, 0));
    let administrator = shown(&state, &finding.key()).await;
    assert_eq!(administrator["href"], "/dead-letters");
    let viewer = crate::credential_view::scope(true, shown(&state, &finding.key())).await;
    assert_eq!(viewer["href"], "");
    assert_eq!(viewer["missing"][0]["why"], "Only administrators can read the rejected events, on the dead letters page.");

    let list = |viewer: bool| {
        let (state, query, filters) = (state.clone(), serde_json::from_value(json!({})).unwrap(), serde_json::from_value(json!({})).unwrap());
        crate::credential_view::scope(viewer, crate::stores::alerts(State(state), None, axum::extract::Query(query), axum::extract::Query(filters)))
    };
    assert_eq!(list(false).await.unwrap().0["rows"][0]["Link"], "/dead-letters");
    assert_eq!(list(true).await.unwrap().0["rows"][0]["Link"], "");
}
