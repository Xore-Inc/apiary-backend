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
    let path = parts.uri.path().replace("%3A", ":");
    let body: Value = serde_json::from_slice(&axum::body::to_bytes(body, 1 << 20).await.unwrap()).unwrap_or(Value::Null);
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
            "@timestamp": "2026-12-24T14:56:00Z", "analysis_id": ANALYSIS, "doc_type": "session", "session_id": "0123456789ab", "src_ip": "192.0.2.7",
            "summary": "The session downloads a program and starts it.", "intent": "payload-deployment", "severity": "high", "model_severity": "high", "model": "m",
        }})])
    } else if path.starts_with("/yara-analysis-v1/") {
        hits(vec![json!({"_id": "y", "_source": {"yara": {"sha256": FILE, "matches": ["Rule_A"], "source": "dionaea", "scanned_at": "2026-12-24T10:00:00Z"}}})])
    } else if body.to_string().contains("honeypot.canonical_shasum") {
        store.delivery_searches.fetch_add(1, SeqCst);
        *store.delivery_names.lock().unwrap() = body["query"]["bool"]["filter"][0]["terms"]["honeypot.canonical_shasum"].clone();
        json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 4}, "hits": [
            {"_id": "d1", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T15:20:31.654Z", "event": {"sensor": "dionaea"}}}]},
            "aggregations": {"sensors": {"buckets": [{"key": "dionaea"}]}, "sources": {"buckets": [{"key": "192.0.2.8"}]}, "sessions": {"buckets": []}}})
    } else if body["aggs"]["sensors"]["aggs"]["last24h"].is_object() {
        let last = chrono::Utc::now() - chrono::Duration::minutes(61 + store.session_searches.load(SeqCst) as i64);
        json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 1}, "hits": []}, "aggregations": {"last24h": {"doc_count": 5}, "prev24h": {"doc_count": 5},
            "sensors": {"buckets": [{"key": "endlessh", "doc_count": 5, "last": {"value": last.timestamp_millis(), "value_as_string": "2026-12-24T12:00:00.000Z"}, "last24h": {"doc_count": 1}}]}}})
    } else if body["query"].to_string().contains(r#""event.sensor":"endlessh""#) {
        hits(vec![json!({"_id": "last-one", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T12:00:00.000Z", "event": {"sensor": "endlessh"}}})])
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
    detail(State(state.clone()), Path(key.to_string())).await.expect("an alert").0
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
    assert_eq!(body["events"]["rows"][0], json!({"id": "c1", "time": "2026-12-24T14:50:10.000Z", "sensor": "cowrie", "index": ".ds-honeypot-v2-2026.12.24-000001", "stored": false, "href": ""}));
    assert_eq!(body["missing"][0]["what"], "events");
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
    let unknown = detail(State(state), Path("campaign:192.0.2.0/24".into())).await;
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
