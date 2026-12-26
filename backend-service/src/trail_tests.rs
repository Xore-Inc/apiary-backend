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
    /// The addresses of the events; one if empty.
    addresses: Mutex<Vec<&'static str>>,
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
        RecordKind::Sensor => "cowrie",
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
    let addresses = store.addresses.lock().unwrap().clone();
    let addresses: Vec<Value> = if addresses.is_empty() { vec![json!({"key": IP})] } else { addresses.iter().map(|ip| json!({"key": ip})).collect() };
    let flows = json!({"buckets": [{"key": FLOW, "doc_count": 1}]});
    let first = json!({"value_as_string": "2026-12-20T00:00:00.000Z"});
    let last = json!({"value_as_string": "2026-12-24T14:50:00.000Z"});
    let events = json!({"hits": {"hits": [hit]}});
    Json(json!({"_shards": {"failed": 0}, "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [hit]}, "aggregations": {
        "own": {"doc_count": 1, "first": first, "last": last, "sensors": {"buckets": [{"key": "cowrie"}]}, "ips": {"buckets": addresses}, "flows": flows},
        "before": {"events": events, "sensors": {"buckets": [{"key": "cowrie"}]}, "sources": {"buckets": addresses}, "sessions": {"ids": {"buckets": [{"key": SESSION}]}}},
        "sensors": {"buckets": [{"key": "cowrie"}]}, "sources": {"buckets": addresses}, "sessions": {"ids": {"buckets": [{"key": SESSION}]}}, 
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

async fn asked(state: &AppState, kind: &str, id: &str) -> Result<Value, Failed> {
    trail(State(state.clone()), None, Path((kind.to_string(), id.to_string())), Query(Zone::default())).await.map(|answer| answer.0)
}

async fn followed(state: &AppState, kind: RecordKind) -> Result<Value, Failed> {
    asked(state, kind.name(), id_of(kind)).await
}

/// The parts of `found_by` a kind has.
fn ways_back(kind: RecordKind) -> &'static [&'static str] {
    match kind {
        RecordKind::File => &["alerts", "analyses", "attackers"],
        RecordKind::Sensor => &["alerts", "analyses", "anomalies", "attackers", "campaigns", "detections"],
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
        for text in ["title", "reason", "label"] {
            assert!(!body[text].as_str().unwrap().is_empty(), "{name} has no {text}");
        }
        let level = matches!(kind, RecordKind::LlmAnalysis | RecordKind::MlAnomaly | RecordKind::Detection | RecordKind::AgentCampaign);
        for text in ["severity", "severity_from"] {
            assert_eq!(!body[text].as_str().unwrap().is_empty(), level, "{name}: a record without a level is not a harmless one: {}", body[text]);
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
        // A sensor's trail is the way back only.
        assert_eq!(body["sources"].as_array().unwrap().is_empty(), kind == RecordKind::Sensor, "{name} and its addresses");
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
    let answer = json!({"aggregations": {"sessions": {"ids": {"buckets": []}}, "flow_sessions": {"ids": {"buckets": [{"key": FLOW}]}}}});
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

/// The search of one index that contains a text.
fn search_with(store: &Store, index: &str, text: &str) -> Value {
    let searches = store.searches.lock().unwrap();
    let found = searches.iter().find(|(name, body)| name.contains(index) && body.to_string().contains(text));
    found.unwrap_or_else(|| panic!("no search of {index} with {text}: {searches:?}")).1.clone()
}

#[tokio::test]
async fn a_checksum_is_the_same_in_capitals() {
    let (state, store) = setup().await;
    let body = asked(&state, "file", &FILE.to_ascii_uppercase()).await.unwrap();
    assert_eq!((&body["id"], &body["files"][0]["sha256"]), (&json!(FILE), &json!(FILE)));
    search_with(&store, "dashboard-alert-state-v1", &format!("yara:{FILE}"));
}

/// The network of a campaign goes on attacking after it, and did before.
#[tokio::test]
async fn a_campaign_shows_the_events_of_its_own_time() {
    let (state, store) = setup().await;
    followed(&state, RecordKind::Campaign).await.unwrap();
    let body = search_with(&store, "honeypot-v2-", "192.0.2.0/24");
    let filter = body["query"]["bool"]["filter"].as_array().unwrap();
    assert!(filter.contains(&json!({"range": {"@timestamp": {"gte": "2026-12-20T00:00:00+00:00", "lte": "2026-12-24T14:50:00+00:00"}}})), "{filter:?}");
    followed(&state, RecordKind::Source).await.unwrap();
    assert_eq!(search_with(&store, "honeypot-v2-", &json!({"source.ip": IP}).to_string())["query"]["bool"]["filter"], json!([{"term": {"source.ip": IP}}]), "an address has no end");
}

/// A file's YARA record and its analysis can have the same id, the checksum.
#[tokio::test]
async fn an_alert_of_another_store_with_the_same_id_is_not_named() {
    let (state, store) = setup().await;
    followed(&state, RecordKind::LlmAnalysis).await.unwrap();
    let body = search_with(&store, "dashboard-alert-state-v1", "Refs.records.id");
    let by_record = &body["query"]["bool"]["should"][0]["bool"]["filter"];
    assert_eq!(by_record, &json!([{"terms": {"Refs.records.id": [ANALYSIS]}}, {"term": {"Refs.records.store": "llm-analysis"}}]));
}

/// An alert keeps 20 events of a session. The others lead to it as well, and
/// say how.
#[tokio::test]
async fn an_event_is_led_back_through_its_session() {
    let (state, store) = setup().await;
    let body = followed(&state, RecordKind::Event).await.unwrap();
    for (index, field) in [("dashboard-alert-state-v1", "Refs.sessions"), ("llm-analysis", "session_id")] {
        let marked = json!({"bool": {"filter": [{"terms": {field: [SESSION]}}], "_name": THROUGH_SESSION}}).to_string();
        search_with(&store, index, &marked);
    }
    assert_eq!(body["found_by"]["alerts"]["rows"][0]["through"], "", "the stand-in names no query");
    assert_eq!(through(&json!({"matched_queries": [THROUGH_SESSION]})), THROUGH_SESSION);
    assert_eq!(through(&json!({"matched_queries": [ITSELF, THROUGH_SESSION]})), "", "it names the event itself");
    assert_eq!(through(&json!({"matched_queries": [THROUGH_FILE, THROUGH_SESSION]})), THROUGH_SESSION);
}

/// The same two ports meet again on the same day: two sessions, one flow.
#[tokio::test]
async fn a_session_has_the_rule_matches_of_its_own_time() {
    let (state, store) = setup().await;
    followed(&state, RecordKind::Session).await.unwrap();
    let body = search_with(&store, "apiary-detections-v1", FLOW);
    assert!(body.to_string().contains(r#""gte":"2026-12-20T00:00:00.000Z||-60s","lte":"2026-12-24T14:50:00.000Z||+60s""#), "{body}");
}

/// Mailoney starts counting again after a restart.
#[tokio::test]
async fn a_number_used_again_is_not_taken_for_one_session() {
    let mail = json!({"event": {"sensor": "mailoney"}, "source": {"ip": IP}, "session": {"id": FLOW}, "honeypot": {"session": "4722"}});
    assert_eq!(session_scope::session_of(&mail), FLOW);
    let record = with_event_details(Finding::new(RecordKind::MlAnomaly, "e1").session("4722"), [json!({"_id": "e1", "_source": mail})].iter());
    assert_eq!(record.refs.sessions, [FLOW], "an event leads to its own connection");

    let (state, store) = setup().await;
    *store.addresses.lock().unwrap() = vec![IP, "192.0.2.8"];
    let body = followed(&state, RecordKind::Session).await.unwrap();
    assert_eq!((&body["title"], &body["events"]["count_of"]), (&json!("Several sessions with one id"), &json!("events with this id")));
    assert!(body["reason"].as_str().unwrap().contains("several connections"));
    assert_eq!(body["sessions"][0]["id"], FLOW, "each connection has its own link");
    let detections = search_with(&store, "apiary-detections-v1", THROUGH_ONE);
    assert!(detections.to_string().contains(&json!({"terms": {"session.id": [SESSION]}}).to_string()), "{detections}");
}

#[test]
fn an_attacker_with_many_addresses_says_how_many() {
    let ips: Vec<String> = (1..=25).map(|n| format!("198.51.100.{n}")).collect();
    let record = attacker("entity-1", &json!({"ips": ips, "sensors": ["cowrie"]}));
    assert_eq!((record.refs.sources.len(), &record.list_counts()["sources"]), (20, &json!({"count": 25, "more": true})));
    assert_eq!(record.list_counts()["sensors"], json!({"count": 1, "more": false}));
}

/// The files of an attacker are not what its events are about.
#[tokio::test]
async fn only_a_file_leads_to_its_deliveries() {
    let (state, _) = setup().await;
    for &kind in RecordKind::ALL {
        let body = followed(&state, kind).await.unwrap();
        let href = body["events"]["href"].as_str().unwrap();
        assert_eq!(href.ends_with("/delivered-by"), kind == RecordKind::File, "{}: {href}", kind.name());
    }
    let attacker = followed(&state, RecordKind::Attacker).await.unwrap();
    assert_eq!((&attacker["events"]["count"], &attacker["events"]["href"]), (&json!(90), &json!("")));
    assert!(attacker["missing"].as_array().unwrap().iter().any(|missing| missing["what"] == "events"), "and says why");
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
        assert!(searches.len() <= 14, "{} makes {} searches", kind.name(), searches.len());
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
            // So is a sensor: nothing names it, and the answer says so.
            RecordKind::Sensor => assert_eq!(answer.unwrap()["found_by"]["alerts"]["count"], 0),
            _ => assert_eq!(answer.unwrap_err().0, StatusCode::NOT_FOUND, "{}", kind.name()),
        }
    }
    assert_eq!(asked(&state, "nothing", "x").await.unwrap_err().0, StatusCode::NOT_FOUND);
    assert_eq!(asked(&state, "source", "not-an-address").await.unwrap_err().0, StatusCode::BAD_REQUEST);
    assert_eq!(asked(&state, "sensor", "a b*").await.unwrap_err().0, StatusCode::BAD_REQUEST);
    assert_eq!(asked(&state, "file", "../x").await.unwrap_err().0, StatusCode::BAD_REQUEST);
}

/// The following tests ask a stand-in that evaluates the queries, with events
/// as the sensors write them.
mod against_stored_events {
    use super::*;
    use crate::test_store::{serve, Doc};

    const FLOW: &str = "faaaaaaaaaaaaaaaaaaaaaaaa";
    const EARLY: &str = "aaaa00000001";
    const LATE: &str = "bbbb00000002";

    fn event(index: &'static str, id: &'static str, sensor: &str, at: &str, more: Value) -> Doc {
        let mut source = json!({"@timestamp": at, "event": {"sensor": sensor}, "source": {"ip": IP}});
        source.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        (index, id, source)
    }
    fn alert(key: &'static str, refs: Value) -> Doc {
        ("dashboard-alert-state-v1", key, json!({"Key": key, "Title": key, "Severity": "high", "LastSeen": "2026-12-24T12:00:00Z", "Refs": refs}))
    }
    fn analysis(id: &'static str, more: Value) -> Doc {
        let mut source = json!({"@timestamp": "2026-12-24T12:00:00Z", "analysis_id": id, "doc_type": "session", "summary": id, "severity": "high"});
        source.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        ("llm-analysis", id, source)
    }
    fn matched(id: &'static str, of: &str, at: &str) -> Doc {
        ("apiary-detections-v1", id, json!({"@timestamp": at, "rule": {"id": "r", "title": id, "level": "high"}, "event": {"id": of, "index": "honeypot-v2-2026.12.24"}, "session": {"id": FLOW}, "source": {"ip": IP}}))
    }
    async fn over(docs: Vec<Doc>) -> AppState {
        crate::caller_limits_router_tests::state(&serve(docs).await)
    }
    /// `[id, through]` of the findings of one part, by id.
    fn found(body: &Value, part: &str) -> Vec<(String, String)> {
        let text = |value: &Value| value.as_str().unwrap().to_string();
        let mut rows: Vec<_> = body["found_by"][part]["rows"].as_array().unwrap_or_else(|| panic!("no {part}: {body}")).iter().map(|row| (text(&row["id"]), text(&row["through"]))).collect();
        rows.sort();
        rows
    }
    fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
        rows.iter().map(|(id, through)| (id.to_string(), through.to_string())).collect()
    }

    /// Two Cowrie sessions of one address over the same ports, 70 minutes apart,
    /// each with its network records, alert, analysis and rule match.
    fn two_sessions_one_flow() -> Vec<Doc> {
        let cowrie = |id, session: &str, at: &str| event("honeypot-v2-2026.12.24", id, "cowrie", at, json!({"session": {"id": FLOW}, "honeypot": {"session": session}}));
        let wire = |id, at: &str| event("zeek-v1-2026.12.24", id, "zeek", at, json!({"session": {"id": FLOW}}));
        vec![
            cowrie("a1", EARLY, "2026-12-24T10:00:00.000Z"), cowrie("a2", EARLY, "2026-12-24T10:00:20.000Z"), wire("za", "2026-12-24T10:00:21.000Z"),
            cowrie("b1", LATE, "2026-12-24T11:10:00.000Z"), wire("zb", "2026-12-24T11:10:01.000Z"),
            alert("llm-analysis:flagged:one", json!({"sessions": [EARLY], "events": [{"id": "a1"}]})), alert("llm-analysis:flagged:two", json!({"sessions": [LATE]})),
            analysis("one", json!({"session_id": EARLY})), analysis("two", json!({"session_id": LATE})),
            matched("match-a", "za", "2026-12-24T10:00:21.000Z"), matched("match-b", "zb", "2026-12-24T11:10:01.000Z"),
        ]
    }

    #[tokio::test]
    async fn a_sensor_has_the_findings_that_name_it_and_no_others() {
        let state = over(vec![
            alert("llm-analysis:flagged:one", json!({"sensors": ["cowrie"]})),
            alert("llm-analysis:flagged:two", json!({"sensors": ["dionaea"]})),
            analysis("one", json!({"sensor": "cowrie"})),
            analysis("two", json!({"sensor": "dionaea"})),
            ("apiary-detections-v1", "match", json!({"@timestamp": "2026-12-24T10:00:00Z", "rule": {"id": "r", "title": "T", "level": "high"}, "event": {"id": "e", "sensor": "cowrie"}})),
            ("ml-anomalies", "anomaly", json!({"@timestamp": "2026-12-24T10:00:00Z", "sensor": "cowrie", "explanation": "x"})),
            ("campaigns-v1", "192.0.2.0/24", json!({"last": "2026-12-24T10:00:00Z", "sensors": ["cowrie", "zeek"]})),
            ("attackers-v1", "identity", json!({"last": "2026-12-24T10:00:00Z", "sensors": ["dionaea"], "ips": [IP]})),
        ])
        .await;
        let body = asked(&state, "sensor", "cowrie").await.unwrap();
        assert_eq!(found(&body, "alerts"), pairs(&[("llm-analysis:flagged:one", "")]));
        assert_eq!(found(&body, "analyses"), pairs(&[("one", "")]));
        assert_eq!(found(&body, "detections"), pairs(&[("match", "")]));
        assert_eq!(found(&body, "anomalies"), pairs(&[("anomaly", "")]));
        assert_eq!(found(&body, "campaigns"), pairs(&[("192.0.2.0/24", "")]));
        assert_eq!(found(&body, "attackers"), pairs(&[]));
    }

    #[tokio::test]
    async fn every_finding_of_a_part_is_reached_page_by_page() {
        let docs: Vec<Doc> = (0..120)
            .map(|n| {
                let key: &'static str = Box::leak(format!("llm-analysis:flagged:{n:03}").into_boxed_str());
                alert(key, json!({"sources": [IP]}))
            })
            .collect();
        let state = over(docs).await;
        let page = |part: &str, after: Option<String>| {
            let (state, part) = (state.clone(), part.to_string());
            async move { older(State(state), Path(("source".into(), IP.into(), part)), Query(Older { after })).await.map(|answer| answer.0) }
        };
        let (mut after, mut seen, mut sizes) = (None, std::collections::BTreeSet::new(), Vec::new());
        loop {
            let body = page("alerts", after).await.unwrap();
            assert_eq!(body["count"], 120);
            let rows = body["rows"].as_array().unwrap();
            sizes.push(rows.len());
            for row in rows {
                assert!(row["href"].as_str().unwrap().starts_with("/alerts/"), "{row}");
                assert!(seen.insert(row["id"].as_str().unwrap().to_string()), "twice: {row}");
            }
            after = body["next"].as_str().map(str::to_string);
            if after.is_none() {
                break;
            }
        }
        assert_eq!((sizes, seen.len()), (vec![50, 50, 20], 120));
        assert_eq!(page("sessions", None).await.unwrap_err().0, StatusCode::NOT_FOUND);
        assert_eq!(page("alerts", Some("no cursor".into())).await.unwrap_err().0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_flow_with_several_sessions_is_not_one_connection() {
        let state = over(two_sessions_one_flow()).await;
        let body = asked(&state, "session", FLOW).await.unwrap();
        assert_eq!((&body["title"], &body["events"]["count"], &body["events"]["count_of"]), (&json!("Several sessions with one id"), &json!(5), &json!("events with this id")));
        assert_eq!(body["sessions"].as_array().unwrap().iter().map(|session| (session["href"].as_str().unwrap(), session["events"].as_u64().unwrap())).collect::<Vec<_>>(), [("/sessions/bbbb00000002", 1), ("/sessions/aaaa00000001", 2)]);
        assert_eq!(body["counts"]["sessions"], json!({"count": 2, "more": false}));
        assert_eq!(found(&body, "alerts"), pairs(&[("llm-analysis:flagged:one", THROUGH_ONE), ("llm-analysis:flagged:two", THROUGH_ONE)]));
        assert_eq!(found(&body, "analyses"), pairs(&[("one", THROUGH_ONE), ("two", THROUGH_ONE)]));
    }

    #[tokio::test]
    async fn one_of_two_sessions_on_a_flow_has_its_own_events_and_findings() {
        let state = over(two_sessions_one_flow()).await;
        let body = asked(&state, "session", EARLY).await.unwrap();
        assert_eq!((&body["title"], &body["events"]["count"]), (&json!("A recorded session"), &json!(3)), "as its page");
        assert_eq!(found(&body, "alerts"), pairs(&[("llm-analysis:flagged:one", "")]));
        assert_eq!(found(&body, "detections"), pairs(&[("match-a", "")]));
    }

    /// From a rule match or a network event, which know only the flow, to the
    /// session of their time, its alert and its analysis.
    #[tokio::test]
    async fn a_network_event_leads_to_the_session_of_its_time() {
        let state = over(two_sessions_one_flow()).await;
        let body = asked(&state, "event", "zb").await.unwrap();
        assert_eq!(body["sessions"], json!([{"id": LATE, "href": format!("/sessions/{LATE}")}]));
        assert_eq!(found(&body, "alerts"), pairs(&[("llm-analysis:flagged:two", THROUGH_SESSION)]));
        assert_eq!(found(&body, "analyses"), pairs(&[("two", THROUGH_SESSION)]));
        assert_eq!(found(&body, "detections"), pairs(&[("match-b", "")]));
        let body = asked(&state, "detection", "match-a").await.unwrap();
        assert_eq!(body["sessions"], json!([{"id": EARLY, "href": format!("/sessions/{EARLY}")}]));
    }

    #[tokio::test]
    async fn an_event_shows_the_rule_matches_of_its_session() {
        let state = over(two_sessions_one_flow()).await;
        assert_eq!(found(&asked(&state, "event", "a1").await.unwrap(), "detections"), pairs(&[("match-a", THROUGH_SESSION)]));
    }

    /// The flow's id leads to the one session on it.
    #[tokio::test]
    async fn a_session_opened_by_its_flow_has_its_alert_and_analysis() {
        let mut docs = two_sessions_one_flow();
        docs.retain(|(_, id, _)| !matches!(*id, "b1" | "zb" | "match-b"));
        let state = over(docs).await;
        let body = asked(&state, "session", FLOW).await.unwrap();
        assert_eq!((&body["title"], &body["sessions"][0]["id"]), (&json!("A recorded session"), &json!(EARLY)));
        assert_eq!(found(&body, "alerts"), pairs(&[("llm-analysis:flagged:one", "")]));
        assert_eq!(found(&body, "analyses"), pairs(&[("one", "")]));
        assert_eq!(found(&body, "detections"), pairs(&[("match-a", "")]));
    }

    #[tokio::test]
    async fn a_session_only_the_network_saw_can_be_opened() {
        let docs = vec![event("zeek-v1-2026.12.24", "z1", "zeek", "2026-12-24T10:00:00.000Z", json!({"session": {"id": FLOW}})), matched("match", "z1", "2026-12-24T10:00:00.000Z")];
        let state = over(docs).await;
        let detection = asked(&state, "detection", "match").await.unwrap();
        assert_eq!(detection["sessions"][0]["id"], FLOW);
        let session = asked(&state, "session", FLOW).await.unwrap();
        assert_eq!((&session["events"]["count"], &session["sensors"][0]["name"]), (&json!(1), &json!("zeek")));
        assert_eq!(found(&session, "detections"), pairs(&[("match", "")]));
    }

    /// The oldest of 15 deliveries by Dionaea, which names the file by its MD5.
    #[tokio::test]
    async fn a_delivery_leads_to_its_file_and_the_files_alert() {
        let delivery = |id, day: u32| event("honeypot-v2-2026.12.24", id, "dionaea", &format!("2026-12-{day:02}T10:00:00.000Z"), json!({"honeypot": {"canonical_shasum": MD5}}));
        let mut docs: Vec<Doc> = ["d01", "d02", "d03", "d04", "d05", "d06", "d07", "d08", "d09", "d10", "d11", "d12", "d13", "d14", "d15"].into_iter().zip(1..).map(|(id, day)| delivery(id, day)).collect();
        docs.push(("dashboard-payload-inventory-v1", FILE, json!({"sha256": FILE, "md5": MD5})));
        docs.push(alert("yara:one", json!({"files": [{"sha256": FILE, "md5": MD5}], "events": [{"id": "d15"}]})));
        docs.push(analysis("of-the-file", json!({"doc_type": "payload", "payload_sha256": FILE})));
        let state = over(docs).await;
        let file = json!([{"sha256": FILE, "md5": MD5, "href": format!("/payloads/{FILE}")}]);
        let oldest = asked(&state, "event", "d01").await.unwrap();
        assert_eq!(oldest["files"], file);
        assert_eq!(found(&oldest, "alerts"), pairs(&[("yara:one", THROUGH_FILE)]));
        assert_eq!(found(&oldest, "analyses"), pairs(&[("of-the-file", THROUGH_FILE)]));
        assert_eq!(found(&asked(&state, "event", "d15").await.unwrap(), "alerts"), pairs(&[("yara:one", "")]));

        let by_md5 = asked(&state, "file", MD5).await.unwrap();
        assert_eq!((&by_md5["files"], &by_md5["events"]["count"]), (&file, &json!(15)));
        assert!(!by_md5["missing"].as_array().unwrap().iter().any(|missing| missing["what"] == "files"), "{}", by_md5["missing"]);
        assert_eq!(by_md5["events"]["rows"][0]["note"], "first delivery");
    }

    #[tokio::test]
    async fn a_file_the_inventory_does_not_know_says_so() {
        let state = over(vec![event("honeypot-v2-2026.12.24", "d1", "dionaea", "2026-12-24T10:00:00.000Z", json!({"honeypot": {"canonical_shasum": MD5}}))]).await;
        let body = asked(&state, "event", "d1").await.unwrap();
        assert!(body["missing"].as_array().unwrap().contains(&json!({"what": "files", "why": NO_SHA256})), "{}", body["missing"]);
    }

    /// The analysis outlives its events and still says which ones it read.
    #[tokio::test]
    async fn an_analysis_whose_events_are_gone_names_them() {
        let gone = analysis("old", json!({"session_id": EARLY, "sensor": "cowrie", "event_ids": ["e7", "e8"], "src_ip": IP}));
        let body = asked(&over(vec![gone]).await, "llm-analysis", "old").await.unwrap();
        let rows: Vec<_> = body["events"]["rows"].as_array().unwrap().iter().map(|row| (row["id"].as_str().unwrap(), row["sensor"].as_str().unwrap(), row["stored"].as_bool().unwrap(), row["href"].as_str().unwrap())).collect();
        assert_eq!(rows, [("e7", "cowrie", false, ""), ("e8", "cowrie", false, "")]);
        let why: Vec<&str> = body["missing"].as_array().unwrap().iter().filter(|missing| missing["what"] == "events").map(|missing| missing["why"].as_str().unwrap()).collect();
        assert_eq!(why, ["These events are no longer stored. The rows show what was kept of them."]);
    }

    /// The campaign counts the sensors' events. The network sensors saw more.
    #[tokio::test]
    async fn a_campaign_shows_the_events_it_counted() {
        let mut docs = vec![
            ("campaigns-v1", "192.0.2.0/24", json!({"cidr": "192.0.2.0/24", "score": 71, "explanation": "x", "events": 2, "unique_ips": 1, "first": "2026-12-24T10:00:00.000Z", "last": "2026-12-24T11:00:00.000Z", "sensors": ["multipot"]})),
            event("honeypot-v2-2026.12.24", "m1", "multipot", "2026-12-24T10:00:00.000Z", json!({})),
            event("honeypot-v2-2026.12.24", "m2", "multipot", "2026-12-24T11:00:00.000Z", json!({})),
        ];
        for id in ["z01", "z02", "z03", "z04", "z05", "z06", "z07", "z08", "z09", "z10", "z11"] {
            docs.push(event("zeek-v1-2026.12.24", id, "zeek", "2026-12-24T10:30:00.000Z", json!({})));
        }
        docs.push(alert("campaign:192.0.2.0/24", json!({"networks": ["192.0.2.0/24"]})));
        let state = over(docs).await;
        let body = asked(&state, "campaign", "192.0.2.0/24").await.unwrap();
        assert_eq!(body["events"]["rows"].as_array().unwrap().iter().map(|row| row["id"].as_str().unwrap()).collect::<Vec<_>>(), ["m1", "m2"]);
        assert_eq!(body["events"]["count"], 2);
        // An address of the campaign leads to its alert.
        assert_eq!(found(&asked(&state, "source", IP).await.unwrap(), "alerts"), pairs(&[("campaign:192.0.2.0/24", THROUGH_NETWORK)]));
    }

    #[tokio::test]
    async fn a_number_without_a_connection_id_says_what_it_can_mean() {
        let mail = event("honeypot-v2-2026.12.24", "m1", "mailoney", "2026-12-24T10:00:00.000Z", json!({"session": {"id": "22"}, "honeypot": {"session_id": "22"}}));
        let state = over(vec![mail]).await;
        let body = asked(&state, "session", "22").await.unwrap();
        assert!(body["reason"].as_str().unwrap().contains("starts counting again after a restart"), "{}", body["reason"]);
    }
}
