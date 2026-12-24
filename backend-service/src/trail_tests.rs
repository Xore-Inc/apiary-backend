//! Every kind of record is followed to what it rests on, and back to the
//! findings that name it, against a stand-in for Elasticsearch that keeps the
//! searches it was sent.

use std::sync::{Arc, Mutex};

use axum::extract::{Request, State as Shared};
use axum::response::IntoResponse;

use super::*;
use crate::finding::Kind;
use crate::{audit, config_history, es, obs, trust};

const FILE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MD5: &str = "cccccccccccccccccccccccccccccccc";
const ANALYSIS: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SESSION: &str = "0123456789ab";
const FLOW: &str = "1:flow+id=";
const IP: &str = "192.0.2.7";

#[derive(Default)]
struct Store {
    /// Index and body of every search.
    searches: Mutex<Vec<(String, Value)>>,
    /// The index whose searches fail.
    broken: Mutex<String>,
    empty: std::sync::atomic::AtomicBool,
}

/// One id per kind that the stand-in knows.
fn id_of(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::LlmAnalysis => ANALYSIS,
        RecordKind::MlAnomaly => "anomaly-1",
        RecordKind::Detection => "detection-1",
        RecordKind::AgentCampaign => "0b4270188e284aa6",
        RecordKind::Campaign => "192.0.2.0/24",
        RecordKind::Attacker => "entity-1",
        RecordKind::File => FILE,
        RecordKind::Session => SESSION,
        RecordKind::Event => "e1",
        RecordKind::Source => IP,
    }
}

fn record(index: &str) -> Option<(&'static str, Value)> {
    Some(match index {
        "llm-analysis" => ("session-1", json!({"@timestamp": "2026-12-24T14:56:00Z", "analysis_id": ANALYSIS, "doc_type": "session", "session_id": SESSION, "src_ip": IP,
            "summary": "The session downloads a program.", "intent": "payload-deployment", "severity": "high", "model_severity": "high", "model": "m"})),
        "ml-anomalies" => ("anomaly-1", json!({"@timestamp": "2026-12-24T14:50:00Z", "source_event_id": "e1", "source_index": "honeypot-v2-x", "src_ip": IP, "sensor": "cowrie",
            "composite_score": 0.91, "severity": "high", "explanation": "Rare port and long payload", "contributing_detectors": ["hbos"], "event_type": "network"})),
        "apiary-detections-v1" => ("detection-1", json!({"@timestamp": "2026-12-24T14:50:00Z", "rule": {"id": "rule-1", "title": "Download with wget", "level": "informational", "attack": ["T1105"], "author": "A", "license": "DRL"},
            "event": {"id": "e1", "index": "honeypot-v2-x", "sensor": "cowrie"}, "session": {"id": FLOW}, "source": {"ip": IP}})),
        "agent-intrusion-campaigns" => ("0b4270188e284aa6", json!({"start": "2026-12-24T14:50:00Z", "end": "2026-12-24T14:51:00Z", "severity": "high", "matched_categories": ["encoded-egress-external"],
            "correlation_identifiers": [format!("ip:{IP}")], "event_count": 2, "events": [{"event_id": "e0", "matched_rules": []}, {"event_id": "e1", "source_index": "honeypot-v2-x", "timestamp": "2026-12-24T14:50:00Z", "matched_rules": [{"rule": "R1", "reason": "Decoded data leaves the host"}]}]})),
        "campaigns-v1" => ("192.0.2.0/24", json!({"cidr": "192.0.2.0/24", "score": 71, "explanation": "4 sources, 3 sensors", "unique_ips": 4, "events": 90, "first": "2026-12-20T00:00:00Z", "last": "2026-12-24T14:50:00Z", "sensors": ["cowrie"]})),
        "attackers-v1" => ("entity-1", json!({"ips": [IP], "sensors": ["cowrie"], "payloads": [FILE], "events": 90, "credentials": ["root/never-shown"], "first": "2026-12-20T00:00:00Z", "last": "2026-12-24T14:50:00Z",
            "evidence": [{"id": "e1", "ts": "2026-12-24T14:50:00Z"}]})),
        "dashboard-alert-state-v1" => ("yara:x", json!({"Message": "An old alert", "Severity": "high", "LastSeen": "2026-12-24T14:57:00Z"})),
        "dashboard-payload-inventory-v1" => (FILE, json!({"sha256": FILE, "md5": MD5})),
        _ => return None,
    })
}

async fn elasticsearch(Shared(store): Shared<Arc<Store>>, request: Request) -> axum::response::Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path().replace("%3A", ":").replace("%2F", "/");
    let index = path.trim_start_matches('/').split('/').next().unwrap().to_string();
    let body: Value = serde_json::from_slice(&axum::body::to_bytes(body, 1 << 20).await.unwrap()).unwrap_or(Value::Null);
    if *store.broken.lock().unwrap() == index {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "down"}))).into_response();
    }
    let none = (StatusCode::NOT_FOUND, Json(json!({"found": false})));
    if store.empty.load(std::sync::atomic::Ordering::SeqCst) {
        return if path.contains("/_doc/") { none.into_response() } else { Json(json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 0}, "hits": []}})).into_response() };
    }
    if path.contains("/_doc/") {
        return match record(&index) {
            Some((_, source)) => Json(json!({"_source": source})).into_response(),
            None => none.into_response(),
        };
    }
    store.searches.lock().unwrap().push((index.clone(), body.clone()));
    let hit = match record(&index) {
        Some((id, source)) => json!({"_id": id, "_index": index, "_source": source}),
        None => json!({"_id": "e1", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T14:50:00Z", "event": {"sensor": "cowrie"}, "source": {"ip": IP}, "session": {"id": FLOW},
            "honeypot": {"session": SESSION, "canonical_shasum": FILE, "eventid": "cowrie.command.input", "input": "uname -a"}}}),
    };
    Json(json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [hit]}, "aggregations": {
        "sensors": {"buckets": [{"key": "cowrie"}]}, "sources": {"buckets": [{"key": IP}]}, "sessions": {"buckets": [{"key": SESSION}]}, "flows": {"buckets": [{"key": FLOW}]},
        "commands": {"doc_count": 1, "events": {"hits": {"hits": [hit]}}},
        "first": {"value_as_string": "2026-12-20T00:00:00.000Z"}, "last": {"value_as_string": "2026-12-24T14:50:00.000Z"}}}))
    .into_response()
}

async fn setup() -> (AppState, Arc<Store>) {
    let store = Arc::new(Store::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(elasticsearch).with_state(store.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let log = std::env::temp_dir().join(format!("trail-{}-{}.jsonl", std::process::id(), addr.port()));
    let state = AppState {
        es: Arc::new(es::Es::connect(&format!("http://{addr}")).unwrap()),
        trust: Arc::new(trust::Trust::bff_only(None)),
        audit: Arc::new(audit::AuditLogger::new(&log)),
        config_history: Arc::new(config_history::ConfigHistory::new(log.with_extension("history"))),
        observability: Arc::new(obs::Obs::new(String::new())),
    };
    (state, store)
}

async fn followed(state: &AppState, kind: RecordKind) -> Result<Value, Failed> {
    trail(State(state.clone()), Path((kind.name().to_string(), id_of(kind).to_string()))).await.map(|answer| answer.0)
}

/// The parts of `found_by` a kind has.
fn ways_back(kind: RecordKind) -> &'static [&'static str] {
    match kind {
        RecordKind::File => &["alerts", "analyses", "attackers"],
        RecordKind::Session => &["agent_campaigns", "alerts", "analyses", "detections"],
        RecordKind::Event => &["agent_campaigns", "alerts", "analyses", "anomalies", "detections"],
        RecordKind::Source => &["agent_campaigns", "alerts", "analyses", "anomalies", "attackers", "campaigns", "detections"],
        RecordKind::LlmAnalysis | RecordKind::MlAnomaly | RecordKind::Detection | RecordKind::AgentCampaign | RecordKind::Campaign | RecordKind::Attacker => &["alerts"],
    }
}

fn hrefs(value: &Value, into: &mut Vec<String>) {
    match value {
        Value::Object(map) => map.iter().for_each(|(name, value)| match value.as_str() {
            Some(href) if name == "href" => into.push(href.to_string()),
            _ => hrefs(value, into),
        }),
        Value::Array(items) => items.iter().for_each(|item| hrefs(item, into)),
        _ => {}
    }
}

#[tokio::test]
async fn every_kind_leads_to_what_it_rests_on_and_back() {
    let (state, _) = setup().await;
    for &kind in RecordKind::ALL {
        let name = kind.name();
        let body = followed(&state, kind).await.unwrap_or_else(|error| panic!("{name}: {error:?}"));
        for text in ["title", "reason", "severity", "label"] {
            assert!(!body[text].as_str().unwrap().is_empty(), "{name} has no {text}");
        }
        for part in kind.needs() {
            let filled = match part {
                Part::Events => !body["events"]["rows"].as_array().unwrap().is_empty(),
                part => !body[part.name()].as_array().unwrap().is_empty(),
            };
            let explained = body["missing"].as_array().unwrap().iter().any(|missing| missing["what"] == part.name());
            assert!(filled || explained, "{name} has neither {} nor a reason", part.name());
        }
        assert!(!body["sensors"].as_array().unwrap().is_empty(), "{name} names no sensor");
        assert!(!body["sources"].as_array().unwrap().is_empty(), "{name} names no address");
        assert_eq!(body["found_by"].as_object().unwrap().keys().map(String::as_str).collect::<Vec<_>>(), ways_back(kind), "{name}");
        let mut links = Vec::new();
        hrefs(&body, &mut links);
        for link in links {
            assert!(!matches!(link.as_str(), "/events" | "/alerts" | "/sessions" | "/detections"), "{name} links to a whole list: {link}");
        }
        assert!(!body.to_string().contains("never-shown"), "{name} shows a credential");
    }
}

/// Cowrie's id and the flow's name one session, not two.
#[tokio::test]
async fn a_detection_names_its_session_once() {
    let (state, _) = setup().await;
    let body = followed(&state, RecordKind::Detection).await.unwrap();
    assert_eq!(body["sessions"], json!([{"id": SESSION, "href": format!("/sessions/{SESSION}")}]));
}

/// Conpot writes no session id of its own.
#[test]
fn a_session_known_by_its_flow_only_is_kept() {
    let answer = json!({"aggregations": {"sessions": {"buckets": []}, "flow_sessions": {"ids": {"buckets": [{"key": FLOW}]}}}});
    assert_eq!(source(IP, &answer).refs.sessions, [FLOW]);
}

/// The flow is what the network sensors and the rules call the session.
#[tokio::test]
async fn a_session_is_searched_by_its_flow_too() {
    let (state, store) = setup().await;
    followed(&state, RecordKind::Session).await.unwrap();
    let searches = store.searches.lock().unwrap();
    let (_, body) = searches.iter().find(|(index, _)| index == "apiary-detections-v1").unwrap();
    assert!(body.to_string().contains(&json!([SESSION, FLOW]).to_string()), "{body}");
}

#[tokio::test]
async fn a_file_is_found_by_both_its_names() {
    let (state, store) = setup().await;
    let body = followed(&state, RecordKind::File).await.unwrap();
    assert_eq!(body["files"], json!([{"sha256": FILE, "md5": MD5, "href": format!("/payloads/{FILE}")}]));
    let searches = store.searches.lock().unwrap();
    let (_, alerts) = searches.iter().find(|(index, _)| index == "dashboard-alert-state-v1").unwrap();
    assert!(alerts.to_string().contains(&format!("yara:{FILE}")), "alerts from before references are found by their key");
    assert!(alerts.to_string().contains(&json!([FILE, MD5]).to_string()));
}

#[tokio::test]
async fn one_store_that_fails_leaves_the_rest() {
    let (state, store) = setup().await;
    *store.broken.lock().unwrap() = "ml-anomalies".into();
    let body = followed(&state, RecordKind::Event).await.unwrap();
    assert!(body["found_by"]["anomalies"].is_null());
    assert_eq!(body["found_by"]["alerts"]["count"], 1);
    assert!(body["missing"].as_array().unwrap().contains(&json!({"what": "anomalies", "why": "This could not be read just now."})));
}

#[tokio::test]
async fn a_read_is_bounded() {
    let (state, store) = setup().await;
    for &kind in RecordKind::ALL {
        store.searches.lock().unwrap().clear();
        followed(&state, kind).await.unwrap();
        let searches = store.searches.lock().unwrap();
        assert!(searches.len() <= 10, "{} makes {} searches", kind.name(), searches.len());
        assert!(searches.iter().all(|(_, body)| body["size"].as_u64().is_some_and(|size| size <= 25)), "{}", kind.name());
    }
}

#[tokio::test]
async fn an_unknown_record_is_not_an_empty_trail() {
    let (state, store) = setup().await;
    store.empty.store(true, std::sync::atomic::Ordering::SeqCst);
    for &kind in RecordKind::ALL {
        let answer = followed(&state, kind).await;
        match kind {
            // An address and a checksum are what they are, seen or not.
            RecordKind::Source | RecordKind::File => assert!(!answer.unwrap()["missing"].as_array().unwrap().is_empty()),
            _ => assert_eq!(answer.unwrap_err().0, StatusCode::NOT_FOUND, "{}", kind.name()),
        }
    }
    let bad = |kind: &str, id: &str| trail(State(state.clone()), Path((kind.to_string(), id.to_string())));
    assert_eq!(bad("nothing", "x").await.unwrap_err().0, StatusCode::NOT_FOUND);
    assert_eq!(bad("source", "not-an-address").await.unwrap_err().0, StatusCode::BAD_REQUEST);
    assert_eq!(bad("file", "../x").await.unwrap_err().0, StatusCode::BAD_REQUEST);
}
