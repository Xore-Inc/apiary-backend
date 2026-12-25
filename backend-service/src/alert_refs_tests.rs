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
    /// What is rejected, and how often still.
    rejects: Mutex<(&'static str, u32)>,
    /// How many searches for events there were, from which one on they are
    /// slow, and how slow.
    searches: Mutex<usize>,
    slow: Mutex<Option<(usize, Duration)>>,
    /// An alert that someone acknowledges between the read and the write.
    raced: Mutex<String>,
}

impl Store {
    fn rejected(&self, what: &str) -> bool {
        let mut rejects = self.rejects.lock().unwrap();
        let rejected = rejects.0 == what && rejects.1 > 0;
        rejects.1 -= u32::from(rejected);
        rejected
    }
}

async fn elasticsearch(Shared(store): Shared<Arc<Store>>, request: Request) -> axum::response::Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path().replace("%3A", ":").replace("%2F", "/");
    let body: Value = serde_json::from_slice(&axum::body::to_bytes(body, 1 << 20).await.unwrap()).unwrap_or(Value::Null);
    let hits = |hits: Vec<Value>| json!({"_shards": {"failed": 0}, "hits": {"total": {"value": hits.len()}, "hits": hits}});
    let busy = || (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "es_rejected_execution_exception"}))).into_response();
    if path.starts_with("/honeypot-v2-") && !body["aggs"]["oldest"].is_object() {
        let search = { let mut searches = store.searches.lock().unwrap(); *searches += 1; *searches };
        let slow = *store.slow.lock().unwrap();
        if let Some((_, delay)) = slow.filter(|(from, _)| search >= *from) {
            tokio::time::sleep(delay).await;
        }
    }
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
        if store.rejected("write") {
            return busy();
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
    if path.starts_with("/dashboard-alert-state-v1/") && store.rejected("alerts") {
        return busy();
    }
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
    } else if store.rejected("events") {
        return busy();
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

const QUICK: Pace = Pace { pause: Duration::ZERO, failures: 5, first: 4, recent: 3, times: 3, slow: Duration::from_millis(100) };

/// A store with `count` old alerts, each about another file.
async fn with_files(count: usize) -> (AppState, Arc<Store>) {
    let (state, store) = setup().await;
    let alert = |n: usize| {
        let key = format!("yara:{n:064x}");
        (key.clone(), (json!({"Key": key, "Message": "yara", "Link": "/yara", "FirstSeen": "2026-12-01T00:00:00Z", "LastSeen": "2026-12-02T00:00:00Z", "Count": 57, "Acknowledged": true}), 4))
    };
    *store.alerts.lock().unwrap() = (0..count).map(alert).collect();
    (state, store)
}

fn done(counts: &Counts) -> (u64, u64) {
    let of = |end: &str| counts.get("file.yara").and_then(|ends| ends.get(end)).copied().unwrap_or(0);
    (of(TO_LOOK_UP), of("not read, left for the next walk"))
}

async fn walked(state: &AppState, write: bool) -> Value {
    json!(walk(state, write, QUICK).await.map_err(|(_, error)| error).unwrap())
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
    *store.rejects.lock().unwrap() = ("events", 1);
    *store.raced.lock().unwrap() = key(OLD);
    let counts = walked(&state, true).await;
    assert_eq!(counts["llm-analysis.flagged"], json!({"not read, left for the next walk": 1, "changed meanwhile": 1, "analysis gone": 1}));
    let alerts = store.alerts.lock().unwrap();
    assert!(alerts[&key(FRESH)].0["RefsVersion"].is_null() && alerts[&key(OLD)].0["RefsVersion"].is_null());
}

#[tokio::test]
async fn a_store_that_keeps_rejecting_ends_the_walk_and_the_next_one_goes_on() {
    let (state, store) = with_files(12).await;
    // Three are done before it starts.
    assert!(walk(&state, true, Pace { first: 1, recent: 1, times: 0, slow: Duration::ZERO, ..QUICK }).await.is_err());
    let before = store.writes.lock().unwrap().len();
    *store.searches.lock().unwrap() = 0;
    *store.rejects.lock().unwrap() = ("events", u32::MAX);
    let (counts, error) = walk(&state, true, QUICK).await.unwrap_err();
    assert_eq!(done(&counts), (0, 5));
    assert_eq!(*store.searches.lock().unwrap(), 5, "it stops asking");
    assert!(error.to_string().starts_with("5 look-ups in a row failed, the last one with: ") && error.to_string().contains("429"), "{error}");
    *store.rejects.lock().unwrap() = ("", 0);
    assert_eq!(done(&walk(&state, true, QUICK).await.unwrap()), (12 - before as u64, 0));
    let mut written = store.writes.lock().unwrap().clone();
    written.sort();
    written.dedup();
    assert_eq!((written.len(), store.writes.lock().unwrap().len()), (12, 12), "every alert once");
}

#[tokio::test]
async fn a_few_rejections_do_not_end_the_walk() {
    for (what, left) in [("events", 4), ("alerts", 0), ("write", 0)] {
        let (state, store) = with_files(12).await;
        *store.rejects.lock().unwrap() = (what, 4);
        assert_eq!(done(&walk(&state, true, QUICK).await.unwrap()), (12 - left, left), "{what}");
        assert_eq!(done(&walk(&state, true, QUICK).await.unwrap()), (left, 0), "{what}");
    }
    for (what, written) in [("alerts", 0), ("write", 0)] {
        let (state, store) = with_files(12).await;
        *store.rejects.lock().unwrap() = (what, 5);
        let (_, error) = walk(&state, true, QUICK).await.unwrap_err();
        assert!(error.to_string().starts_with("Elasticsearch failed 5 times in a row"), "{what}: {error}");
        assert_eq!(store.writes.lock().unwrap().len(), written);
    }
}

#[tokio::test]
async fn a_store_that_becomes_slow_ends_the_walk_and_the_next_one_goes_on() {
    let (state, store) = with_files(12).await;
    *store.slow.lock().unwrap() = Some((6, Duration::from_millis(400)));
    let (counts, error) = walk(&state, true, QUICK).await.unwrap_err();
    assert!(error.to_string().starts_with("the look-ups became too slow: "), "{error}");
    let (written, left) = done(&counts);
    // One slow answer can already lift the average of three.
    assert!((7..=8).contains(&written) && left == 0, "{counts:?}");
    assert_eq!(store.writes.lock().unwrap().len() as u64, written, "what was looked up is stored");
    *store.slow.lock().unwrap() = None;
    assert_eq!(done(&walk(&state, true, QUICK).await.unwrap()), (12 - written, 0));
}

#[test]
fn the_brake_compares_with_the_start() {
    let pace = Pace::default();
    let ms = Duration::from_millis;
    let run = |start: u64, later: &[u64]| {
        let mut brake = Brake::new(pace);
        (0..pace.first).for_each(|_| brake.answered(ms(start)).unwrap());
        later.iter().position(|took| brake.answered(ms(*took)).is_err())
    };
    assert_eq!(run(100, &[299; 1000]), None, "three times as long, not less");
    assert_eq!(run(100, &[300; 1000]), Some(99), "after a hundred of them");
    assert_eq!(run(5, &[199; 1000]), None, "still quick");
    let mut one_slow = [100; 1000];
    one_slow[500] = 5_000;
    assert_eq!(run(100, &one_slow), None, "one slow look-up is none of its business");

    let mut brake = Brake::new(pace);
    let error = anyhow::anyhow!("rejected");
    for _ in 0..3 {
        (0..4).for_each(|_| brake.failed(&error).unwrap());
        brake.answered(ms(1)).unwrap();
    }
    (0..4).for_each(|_| brake.failed(&error).unwrap());
    assert!(brake.failed(&error).is_err(), "five in a row");
}

#[tokio::test]
async fn the_pause_is_a_setting_and_is_kept() {
    let read = |pause: Option<&str>| Settings::read(|name| (name == "ALERT_REFS_PAUSE_SECONDS").then(|| pause.map(String::from)).flatten());
    let seconds = |pause| read(pause).unwrap().pace.pause.as_secs();
    assert_eq!((seconds(None), seconds(Some("")), seconds(Some(" 30 ")), seconds(Some("0"))), (2, 2, 30, 0));
    assert!(!read(None).unwrap().write, "and nothing is written unless asked for");
    assert!(read(Some("2m")).is_err() && read(Some("-1")).is_err());

    // Five alerts on three pages, and the empty one after them.
    let (state, _) = with_files(5).await;
    let started = Instant::now();
    walk(&state, false, Pace { pause: Duration::from_millis(100), ..QUICK }).await.unwrap();
    assert!(started.elapsed() >= Duration::from_millis(300), "{:?}", started.elapsed());
}

/// The worker starts the job once. When it ends early it must stay ended.
#[tokio::test]
async fn an_early_end_is_reported_and_not_repeated() {
    let (state, store) = with_files(12).await;
    *store.rejects.lock().unwrap() = ("events", u32::MAX);
    run(&state, Settings { write: true, pace: QUICK }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(*store.searches.lock().unwrap(), 5);
}
