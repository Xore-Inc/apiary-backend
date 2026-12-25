//! The walk over old alerts: a dry run writes nothing, a write adds only the
//! references, and what cannot be read now is left for the next walk.

use std::sync::{Arc, Mutex};

use axum::extract::{Request, State as Shared};
use axum::http::{Method, StatusCode};
use axum::response::IntoResponse;
use axum::Json;

use super::*;
use crate::{audit, config_history, es, obs, trust};

const FRESH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OLD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GONE: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const FILE: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

#[derive(Default)]
struct Store {
    alerts: Mutex<BTreeMap<String, (Value, i64)>>,
    writes: Mutex<Vec<String>>,
    events_fail: std::sync::atomic::AtomicBool,
    /// An alert that someone acknowledges between the read and the write.
    raced: Mutex<String>,
}

async fn elasticsearch(Shared(store): Shared<Arc<Store>>, request: Request) -> axum::response::Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path().replace("%3A", ":").replace("%2F", "/");
    let body: Value = serde_json::from_slice(&axum::body::to_bytes(body, 1 << 20).await.unwrap()).unwrap_or(Value::Null);
    let hits = |hits: Vec<Value>| json!({"_shards": {"failed": 0}, "hits": {"total": {"value": hits.len()}, "hits": hits}});
    let mut alerts = store.alerts.lock().unwrap();
    if let Some(key) = path.strip_prefix("/dashboard-alert-state-v1/_doc/") {
        if parts.method == Method::GET {
            let (doc, version) = &alerts[key];
            return Json(json!({"_source": doc, "_seq_no": version, "_primary_term": 1})).into_response();
        }
        let (_, version) = &alerts[key];
        let query = parts.uri.query().unwrap_or("");
        assert!(query.contains(&format!("if_seq_no={version}")), "every write is conditional: {query}");
        if *store.raced.lock().unwrap() == key {
            return (StatusCode::CONFLICT, Json(json!({}))).into_response();
        }
        let version = version + 1;
        alerts.insert(key.into(), (body, version));
        store.writes.lock().unwrap().push(key.into());
        return Json(json!({"result": "ok"})).into_response();
    }
    if path.starts_with("/dashboard-payload-inventory-v1/") {
        return (StatusCode::NOT_FOUND, Json(json!({"found": false}))).into_response();
    }
    if !path.ends_with("/_search") {
        return Json(json!({"acknowledged": true})).into_response();
    }
    let analysis = |id: &str, at: &str| json!({"_id": id, "_source": {"@timestamp": at, "analysis_id": id, "doc_type": "session", "session_id": "0123456789ab", "src_ip": "192.0.2.7",
        "summary": "The session downloads a program.", "intent": "payload-deployment", "severity": "high", "model_severity": "high", "model": "m"}});
    Json(if path.starts_with("/dashboard-alert-state-v1/") {
        let [new, left] = [0, 1].map(|part| &body["query"]["bool"]["should"][part]["bool"]);
        assert_eq!((&new["must_not"], &left["filter"][0]), (&json!([{"exists": {"field": "RefsVersion"}}]), &json!({"term": {"LookedUpFor": ""}})));
        // The client sends the time instead of `now-1h`.
        let before: chrono::DateTime<chrono::Utc> = left["filter"][1]["range"]["LastSeen"]["lt"].as_str().unwrap().parse().unwrap();
        assert!((60..=62).contains(&(chrono::Utc::now() - before).num_minutes()), "{before}");
        let after = body["search_after"][1].as_str().unwrap_or("").to_string();
        let rows = alerts.iter().filter(|(key, (doc, _))| (doc["RefsVersion"].is_null() || doc["LookedUpFor"] == "") && **key > after);
        // Two a page, so that the walk has to turn it.
        hits(rows.take(2).map(|(key, (doc, _))| json!({"_id": key, "_source": doc, "sort": [doc["FirstSeen"], key]})).collect())
    } else if path.starts_with("/llm-analysis/") {
        let asked = body["query"]["terms"]["analysis_id"].to_string();
        let stored = [analysis(FRESH, "2026-12-24T10:00:00Z"), analysis(OLD, "2026-11-01T10:00:00Z")];
        hits(stored.into_iter().filter(|hit| asked.contains(hit["_id"].as_str().unwrap())).collect())
    } else if body["aggs"]["oldest"].is_object() {
        json!({"_shards": {"failed": 0}, "hits": {"hits": []}, "aggregations": {"oldest": {"value": 1_796_169_600_000.0}}})
    } else if store.events_fail.load(std::sync::atomic::Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "busy"}))).into_response();
    } else {
        json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 3}, "hits": [{"_id": "e1", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T09:00:00Z", "event": {"sensor": "cowrie"}}}]},
            "aggregations": {"sensors": {"buckets": [{"key": "cowrie"}]}, "sources": {"buckets": [{"key": "192.0.2.7"}]}, "commands": {"doc_count": 0},
                "before": {"events": {"hits": {"hits": [{"_id": "e1", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T09:00:00Z", "event": {"sensor": "cowrie"}}}]}}},
                "events": {"hits": {"hits": [{"_id": "e1", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T09:00:00Z", "event": {"sensor": "cowrie"}}}]}}}})
    })
    .into_response()
}

fn key(analysis: &str) -> String {
    format!("llm-analysis:flagged:{analysis}")
}

async fn setup() -> (AppState, Arc<Store>) {
    let store = Arc::new(Store::default());
    for (key, message) in [(key(FRESH), "llm"), (key(OLD), "llm"), (key(GONE), "llm"), (format!("yara:{FILE}"), "yara"), ("no-kind-we-know".to_string(), "?")] {
        let doc = json!({"Key": key, "Message": message, "Link": "/llm-analysis", "FirstSeen": "2026-12-01T00:00:00Z", "LastSeen": "2026-12-02T00:00:00Z", "LastNotified": "2026-12-01T00:00:00Z", "Count": 57, "Acknowledged": true});
        store.alerts.lock().unwrap().insert(key, (doc, 4));
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(elasticsearch).with_state(store.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let log = std::env::temp_dir().join(format!("alert-refs-{}-{}.jsonl", std::process::id(), addr.port()));
    let state = AppState {
        es: Arc::new(es::Es::connect(&format!("http://{addr}")).unwrap()),
        trust: Arc::new(trust::Trust::bff_only(None)),
        audit: Arc::new(audit::AuditLogger::new(&log)),
        config_history: Arc::new(config_history::ConfigHistory::new(log.with_extension("history"))),
        observability: Arc::new(obs::Obs::new(String::new())),
    };
    (state, store)
}

async fn walked(state: &AppState, write: bool) -> Value {
    json!(walk(state, write, Duration::ZERO).await.map_err(|(_, error)| error).unwrap())
}

#[tokio::test]
async fn a_dry_run_counts_and_writes_nothing() {
    let (state, store) = setup().await;
    let counts = walked(&state, false).await;
    assert_eq!(counts["llm-analysis.flagged"], json!({"events looked up": 1, "events expired": 1, "analysis gone": 1}));
    assert_eq!(counts["file.yara"], json!({"events looked up": 1}));
    assert_eq!(counts["unknown"], json!({"left as it is": 1}));
    assert!(store.writes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_write_adds_the_references_and_nothing_else() {
    let (state, store) = setup().await;
    let dry = walked(&state, false).await;
    assert_eq!(walked(&state, true).await, dry, "the dry run says what the write does");
    {
        let alerts = store.alerts.lock().unwrap();
        for (key, (doc, _)) in alerts.iter() {
            for (field, value) in [("LastSeen", json!("2026-12-02T00:00:00Z")), ("LastNotified", json!("2026-12-01T00:00:00Z")), ("Count", json!(57)), ("Acknowledged", json!(true))] {
                assert_eq!(doc[field], value, "{key} {field}");
            }
        }
        let fresh = &alerts[&key(FRESH)].0;
        assert_eq!((&fresh["Refs"]["sessions"], &fresh["Refs"]["sensors"], &fresh["EventCount"]), (&json!(["0123456789ab"]), &json!(["cowrie"]), &json!(3)));
        assert_eq!(fresh["LinkBefore"], "/llm-analysis", "the way back");
        assert_eq!((&fresh["Message"], &fresh["Link"]), (&json!("llm"), &json!(format!("/llm-analysis/{FRESH}"))));
        let old = &alerts[&key(OLD)].0;
        assert_eq!(old["Refs"]["sources"], json!(["192.0.2.7"]), "the analysis still knows the address");
        assert!(old["Refs"]["missing"].to_string().contains("no longer stored"));
        assert!(alerts[&key(GONE)].0["Refs"]["missing"].to_string().contains("The analysis is no longer stored."));
        let file = &alerts[&format!("yara:{FILE}")].0["Refs"];
        assert_eq!(file["events"][0]["id"], "e1");
        assert_eq!(file["made_by"], json!({"what": "alert", "at": "2026-12-01T00:00:00.000Z"}), "the deliveries before the alert come first");
    }
    store.writes.lock().unwrap().clear();
    assert_eq!(walked(&state, true).await, json!({"unknown": {"left as it is": 1}}), "a second walk finds nothing left");
    assert!(store.writes.lock().unwrap().is_empty());
}

/// Its look-ups failed until the worker no longer saw its condition.
#[tokio::test]
async fn an_alert_never_looked_up_is_not_left_behind() {
    let (state, store) = setup().await;
    let open = llm_flagged(&json!({"@timestamp": "2026-12-24T10:00:00Z", "analysis_id": FRESH, "doc_type": "session", "session_id": "0123456789ab", "src_ip": "192.0.2.7",
        "summary": "The session downloads a program.", "intent": "payload-deployment", "severity": "high", "model_severity": "high", "model": "m"}));
    let mut doc = open.stored();
    doc.as_object_mut().unwrap().extend(json!({"Key": key(FRESH), "Link": open.link, "Acknowledged": true, "FirstSeen": "2026-12-24T10:00:00Z"}).as_object().unwrap().clone());
    assert_eq!(doc["LookedUpFor"], "");
    *store.alerts.lock().unwrap() = BTreeMap::from([(key(FRESH), (doc, 4))]);
    assert_eq!(walked(&state, true).await, json!({"llm-analysis.flagged": {"events looked up": 1}}));
    let after = store.alerts.lock().unwrap()[&key(FRESH)].0.clone();
    assert_eq!((&after["Refs"]["sensors"], &after["Acknowledged"]), (&json!(["cowrie"]), &json!(true)));
    assert_ne!(after["LookedUpFor"], "");
    assert!(after["LinkBefore"].is_null(), "its link was right already");
    assert_eq!(walked(&state, true).await, json!({}), "and is not walked again");
}

#[test]
fn the_way_back_takes_out_every_field_the_walk_wrote() {
    let back: Value = serde_json::from_str(WAY_BACK).unwrap();
    let mut removed: Vec<&str> = back["script"]["params"]["fields"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let stored = llm_flagged(&json!({"analysis_id": FRESH})).stored();
    let mut written: Vec<&str> = stored.as_object().unwrap().keys().map(String::as_str).collect();
    removed.sort_unstable();
    written.sort_unstable();
    assert_eq!(removed, written);
}

#[tokio::test]
async fn an_alert_that_cannot_be_read_now_or_changes_meanwhile_is_left() {
    let (state, store) = setup().await;
    store.events_fail.store(true, std::sync::atomic::Ordering::SeqCst);
    *store.raced.lock().unwrap() = key(OLD);
    let counts = walked(&state, true).await;
    assert_eq!(counts["llm-analysis.flagged"], json!({"not read, left for the next walk": 1, "changed meanwhile": 1, "analysis gone": 1}));
    let alerts = store.alerts.lock().unwrap();
    assert!(alerts[&key(FRESH)].0["RefsVersion"].is_null() && alerts[&key(OLD)].0["RefsVersion"].is_null());
}
