//! APIARY#4707: what a window covers, and its administration.

use super::*;
use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use axum::body::Body;
use axum::http::Request;
use axum::response::IntoResponse;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

type Docs = Arc<Mutex<BTreeMap<(String, String), (Value, i64)>>>;

/// An Elasticsearch that keeps what is written, as far as the notifier and
/// the windows use it: documents with their sequence numbers, and searches by
/// one term or for everything in an index.
pub(crate) struct Store {
    pub url: String,
    docs: Docs,
}

impl Store {
    pub(crate) async fn start() -> Self {
        let docs: Docs = Docs::default();
        let shared = docs.clone();
        let app = axum::Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri, body: String| {
            let docs = shared.clone();
            async move { answer(&docs, method, uri, &body) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { url, docs }
    }

    /// The address of the same store with somebody else at work: just before
    /// the first write of this document gets through, `change` writes it.
    pub(crate) async fn meddled(&self, index: &'static str, id: &'static str, change: impl Fn(Value) -> Value + Send + Sync + 'static) -> String {
        let docs = self.docs.clone();
        let change = std::sync::Arc::new(change);
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let app = axum::Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri, body: String| {
            let (docs, change, done) = (docs.clone(), change.clone(), done.clone());
            async move {
                if method == axum::http::Method::POST && crate::trust::percent_decode(uri.path()) == format!("/{index}/_doc/{id}") && !done.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    let mut docs = docs.lock().unwrap();
                    let (doc, seq) = docs.get(&(index.to_owned(), id.to_owned())).cloned().unwrap();
                    docs.insert((index.to_owned(), id.to_owned()), (change(doc), seq + 1));
                }
                answer(&docs, method, uri, &body)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    pub(crate) fn get(&self, index: &str, id: &str) -> Value {
        self.docs.lock().unwrap().get(&(index.to_owned(), id.to_owned())).map_or(Value::Null, |doc| doc.0.clone())
    }

    pub(crate) fn put(&self, index: &str, id: &str, doc: Value) {
        let mut docs = self.docs.lock().unwrap();
        let seq = docs.get(&(index.to_owned(), id.to_owned())).map_or(1, |doc| doc.1 + 1);
        docs.insert((index.to_owned(), id.to_owned()), (doc, seq));
    }
}

fn answer(docs: &Docs, method: axum::http::Method, uri: axum::http::Uri, body: &str) -> axum::response::Response {
    let path = crate::trust::percent_decode(uri.path());
    let parts: Vec<&str> = path.trim_start_matches('/').splitn(3, '/').collect();
    let query = uri.query().unwrap_or("");
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    let mut docs = docs.lock().unwrap();
    match parts.as_slice() {
        [index, "_doc", id] => {
            let key = ((*index).to_owned(), (*id).to_owned());
            if method == axum::http::Method::GET {
                return match docs.get(&key) {
                    Some((doc, seq)) => axum::Json(json!({"found": true, "_seq_no": seq, "_primary_term": 1, "_source": doc})).into_response(),
                    None => (StatusCode::NOT_FOUND, axum::Json(json!({"found": false}))).into_response(),
                };
            }
            let held = docs.get(&key).map(|doc| doc.1);
            let asked = query.split('&').find_map(|part| part.strip_prefix("if_seq_no=")).and_then(|v| v.parse::<i64>().ok());
            if (query.contains("op_type=create") && held.is_some()) || (asked.is_some() && asked != held) {
                return (StatusCode::CONFLICT, axum::Json(json!({"error": "conflict"}))).into_response();
            }
            docs.insert(key, (body, held.unwrap_or(0) + 1));
            axum::Json(json!({"result": "created"})).into_response()
        }
        [indices, "_pit"] if method == axum::http::Method::POST => axum::Json(json!({"id": indices})).into_response(),
        [indices, "_search", ..] => search(&docs, indices, &body),
        ["_search"] => search(&docs, body["pit"]["id"].as_str().unwrap(), &body),
        _ => axum::Json(json!({"acknowledged": true})).into_response(),
    }
}

fn search(docs: &BTreeMap<(String, String), (Value, i64)>, indices: &str, body: &Value) -> axum::response::Response {
    let mut hits: Vec<Value> = docs
        .iter()
        .filter(|((index, _), _)| indices.split(',').any(|wanted| wanted == index))
        .filter(|(_, (doc, _))| body["query"]["term"].as_object().is_none_or(|term| term.iter().all(|(field, value)| doc[field.as_str()] == *value)))
        .filter(|(_, (doc, _))| body["query"]["terms"].as_object().is_none_or(|terms| terms.iter().all(|(field, values)| values.as_array().unwrap().contains(&doc[field.as_str()]))))
        .enumerate()
        .map(|(n, ((_, id), (doc, _)))| json!({"_id": id, "_source": doc, "sort": [n]}))
        .collect();
    let total = hits.len();
    let mut buckets: BTreeMap<String, u64> = BTreeMap::new();
    for hit in &hits {
        *buckets.entry(hit["_source"]["HeldBy"].as_str().unwrap_or("").into()).or_default() += 1;
    }
    let buckets: Vec<Value> = buckets.iter().map(|(key, n)| json!({"key": key, "doc_count": n})).collect();
    hits.retain(|hit| body["search_after"][0].as_u64().is_none_or(|after| hit["sort"][0].as_u64().unwrap() > after));
    hits.truncate(body["size"].as_u64().unwrap_or(10) as usize);
    // A test says a shard failed by writing ("failed-shard", index).
    let failed = u64::from(docs.keys().any(|(kind, index)| kind == "failed-shard" && indices.contains(index.as_str())));
    axum::Json(json!({"took": 1, "timed_out": false, "_shards": {"total": 1 + failed, "successful": 1, "failed": failed},
        "hits": {"total": {"value": total, "relation": "eq"}, "hits": hits}, "aggregations": {"held": {"buckets": buckets}, "tokens": {"buckets": []}}}))
    .into_response()
}

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text).unwrap().to_utc()
}

fn window(id: &str, kinds: &[&str], from: &str, to: &str) -> Window {
    Window {
        id: id.into(),
        starts_at: at(from),
        ends_at: at(to),
        kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
        critical_goes_out: true,
        ..Default::default()
    }
}

#[test]
fn a_window_covers_its_kinds_sensors_and_time_and_nothing_of_an_attack() {
    let sensors = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    let mut one = window("one", &["sensor.stale", "campaign", "file.yara", "ot.command"], "2026-12-27T10:00:00Z", "2026-12-27T12:00:00Z");
    let noon = at("2026-12-27T11:00:00Z");
    let held = |w: &Window, kind, names: &[&str], severity| holder(std::slice::from_ref(w), noon, kind, &sensors(names), severity).is_some();
    assert!(held(&one, AlertKind::SensorStale, &["cowrie"], "medium"));
    assert!(!held(&one, AlertKind::DeadLetters, &[], "low"), "another kind");
    for kind in [AlertKind::Campaign, AlertKind::Yara, AlertKind::OtCommand] {
        assert!(!held(&one, kind, &[], "high"), "named but never held");
    }
    assert!(!held(&one, AlertKind::SensorStale, &["cowrie"], "critical"));
    one.critical_goes_out = false;
    assert!(held(&one, AlertKind::SensorStale, &["cowrie"], "critical"));
    one.sensors = sensors(&["cowrie"]);
    assert!(held(&one, AlertKind::SensorStale, &["cowrie"], "medium"));
    assert!(!held(&one, AlertKind::SensorStale, &["cowrie", "dionaea"], "medium"), "one sensor is outside");
    assert!(!held(&one, AlertKind::SensorStale, &[], "medium"), "no sensor named");
    one.sensors.clear();
    for outside in ["2026-12-27T09:59:59Z", "2026-12-27T12:00:00Z"] {
        assert!(holder(std::slice::from_ref(&one), at(outside), AlertKind::SensorStale, &[], "medium").is_none(), "{outside}");
    }
    let longer = window("longer", &["sensor.stale"], "2026-12-27T10:30:00Z", "2026-12-27T13:00:00Z");
    assert_eq!(holder(&[one.clone(), longer], noon, AlertKind::SensorStale, &[], "medium").unwrap().id, "longer");
    one.cancelled_at = Some(noon);
    assert!(!held(&one, AlertKind::SensorStale, &["cowrie"], "medium"));
}

#[test]
fn local_times_are_instants_and_a_missing_or_doubled_hour_is_refused() {
    let berlin: Tz = "Europe/Berlin".parse().unwrap();
    assert_eq!(instant("2026-12-27T12:00", berlin), Ok(at("2026-12-27T11:00:00Z")));
    // The clocks go forward on 28 March 2027 and back on 31 October.
    assert!(instant("2027-03-28T02:30", berlin).is_err());
    assert!(instant("2027-10-31T02:30", berlin).is_err());
    // Across the change a window is as long as the clock says, less the hour.
    let (from, to) = (instant("2027-03-28T01:00", berlin).unwrap(), instant("2027-03-28T04:00", berlin).unwrap());
    assert_eq!((to - from).num_hours(), 2);
    assert!(instant("tomorrow", berlin).is_err());
}

#[tokio::test]
async fn a_window_is_created_once_listed_previewed_and_cancelled() {
    let store = Store::start().await;
    let state = crate::caller_limits_router_tests::state(&store.url);
    let audit = state.audit.clone();
    let app = crate::router(state);
    let call = |method: &'static str, uri: &'static str, role: &'static str, body: Value| {
        let app = app.clone();
        async move {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header("x-service-token", "bff-token-for-limits")
                .header("x-actor-username", "alice")
                .header("x-actor-role", role)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes))))
        }
    };
    let soon = (Utc::now() + chrono::Duration::days(1)).format("%Y-%m-%dT10:00").to_string();
    let later = (Utc::now() + chrono::Duration::days(1)).format("%Y-%m-%dT12:00").to_string();
    let new = json!({"starts": soon, "ends": later, "timezone": "UTC", "reason": "sensor move", "kinds": ["sensor.stale"]});
    let uri = "/api/v1/alert-windows/move-0001?actor_username=alice";

    let (status, made) = call("PUT", uri, "admin", new.clone()).await;
    assert_eq!(status, StatusCode::OK, "{made}");
    assert_eq!((made["owner"].clone(), made["critical_goes_out"].clone()), (json!("alice"), json!(true)));
    assert_eq!(call("PUT", uri, "admin", new.clone()).await, (StatusCode::OK, made.clone()), "the same again");
    let mut other = new.clone();
    other["reason"] = json!("something else");
    assert_eq!(call("PUT", uri, "admin", other.clone()).await.0, StatusCode::CONFLICT);
    for (field, value) in [("kinds", json!(["campaign"])), ("kinds", json!([])), ("ends", json!(soon)), ("timezone", json!("Mars/Base")), ("reason", json!(" "))] {
        let mut bad = new.clone();
        bad[field] = value.clone();
        let status = call("PUT", "/api/v1/alert-windows/move-0002?actor_username=alice", "admin", bad).await.0;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field} {value}");
    }

    let (status, listed) = call("GET", "/api/v1/alert-windows", "admin", Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!((listed["windows"][0]["state"].clone(), listed["windows"][0]["held"].clone()), (json!("upcoming"), json!(0)));
    assert!(listed["kinds"].as_array().unwrap().iter().all(|k| k["name"] != "campaign"));

    store.put(ALERTS, "stale:cowrie", json!({"Key": "stale:cowrie", "Title": "cowrie is silent", "LastSeen": Utc::now().to_rfc3339(), "Refs": {"sensors": ["cowrie"]}}));
    store.put(ALERTS, "campaign:x", json!({"Key": "campaign:x", "Title": "a campaign", "LastSeen": Utc::now().to_rfc3339()}));
    let (status, preview) = call("POST", "/api/v1/alert-windows/preview", "admin", json!({"kinds": ["sensor.stale"], "sensors": ["cowrie"]})).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!((preview["count"].clone(), preview["alerts"][0]["key"].clone()), (json!(1), json!("stale:cowrie")));
    assert_eq!((preview["complete"].clone(), preview["incomplete_reason"].clone()), (json!(true), Value::Null));
    // A search that answers in part is not a whole count, however small.
    store.put("failed-shard", ALERTS, json!({}));
    let (_, partial) = call("POST", "/api/v1/alert-windows/preview", "admin", json!({"kinds": ["sensor.stale"], "sensors": ["cowrie"]})).await;
    assert_eq!((partial["complete"].clone(), partial["count"].clone(), partial["alerts"][0]["key"].clone()), (json!(false), json!(1), json!("stale:cowrie")));
    assert!(partial["incomplete_reason"].as_str().is_some_and(|reason| reason.contains("in part")), "{partial}");

    assert_eq!(call("DELETE", uri, "admin", Value::Null).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call("DELETE", uri, "admin", Value::Null).await.0, StatusCode::NO_CONTENT, "again");
    assert_eq!(call("DELETE", "/api/v1/alert-windows/no-such-one?actor_username=alice", "admin", Value::Null).await.0, StatusCode::NOT_FOUND);
    assert_eq!(store.get(INDEX, "move-0001")["cancelled_by"], "alice");
    let actions: Vec<Value> = audit.read(20).iter().map(|e| e["action"].clone()).filter(|a| a.as_str().is_some_and(|a| a.starts_with("alert-window"))).collect();
    assert!(actions.contains(&json!("alert-window.create")) && actions.contains(&json!("alert-window.cancel")), "{actions:?}");
}

#[tokio::test]
async fn a_verified_viewer_neither_reads_nor_changes_windows() {
    let store = Store::start().await;
    let user = Signer::generate();
    let mut state = crate::caller_limits_router_tests::state(&store.url);
    state.trust = Arc::new(Trust {
        bff: Some(Rotating::new("bff-token-for-limits".into())),
        mode: AssertionMode::Enforce,
        keys: Some(Rotating::new(user.public())),
        dev: None,
        callers: Vec::new(),
        identity: crate::service_identity::Identity::default(),
    });
    let app = crate::router(state);
    for (method, path) in [
        ("GET", "/api/v1/alert-windows"),
        ("PUT", "/api/v1/alert-windows/move-0001"),
        ("DELETE", "/api/v1/alert-windows/move-0001"),
        ("POST", "/api/v1/alert-windows/preview"),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-service-token", "bff-token-for-limits")
            .header("x-actor-assertion", user.mint_as("alice", "viewer", method, path, Utc::now().timestamp()))
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(app.clone().oneshot(request).await.unwrap().status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
}

#[test]
fn a_reason_calls_nobody_and_links_nowhere() {
    let shown = plain("@everyone <@17> see [this](https://h1.example/) http://h2.example");
    for bad in ["@e", "@1", "<", ">", "](", "://"] {
        assert!(!shown.contains(bad), "{bad} in {shown}");
    }
    assert_eq!(plain("sensor move, about 2 hours (rack 4)"), "sensor move, about 2 hours (rack 4)");
}

#[tokio::test]
async fn a_window_written_by_hand_is_no_longer_than_one_made_here() {
    let store = Store::start().await;
    let state = crate::caller_limits_router_tests::state(&store.url);
    store.put(INDEX, "by-hand", json!(window("by-hand", &["sensor.stale"], "2026-12-01T00:00:00Z", "2027-12-01T00:00:00Z")));
    assert_eq!(all(&state.es).await.unwrap()[0].ends_at, at("2026-12-08T00:00:00Z"));
}
