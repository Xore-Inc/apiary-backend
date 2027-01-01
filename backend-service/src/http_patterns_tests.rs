use std::sync::{Arc, Mutex};

use axum::response::IntoResponse;

use super::*;

fn sent(id: usize, sensor: &str, method: &str, path: &str) -> Request {
    Request {
        id: format!("e{id}"),
        when: format!("2027-01-01T10:00:{:02}.000Z", id % 60),
        sensor: sensor.into(),
        source: "192.0.2.7".into(),
        port: 40_000 + id as u64,
        session: format!("s{}", id % 2),
        method: method.into(),
        path: path.into(),
    }
}

/// Sixteen paths, each asked once, would never make a list of top paths. As one
/// shape they are sixteen requests; a replayed record adds nothing and another
/// method stays apart.
#[test]
fn one_shape_over_many_paths_is_one_group() {
    let mut requests: Vec<Request> =
        (0..16).map(|n| sent(n, if n < 4 { "web-b" } else { "web-a" }, "GET", &format!("/api/v1/9f{n:02}c4e1a7b2d9/status"))).collect();
    let mut replayed = requests[3].clone();
    replayed.id = "indexed-again".into();
    requests.push(replayed);
    requests.push(sent(40, "web-a", "DELETE", "/api/v1/9f99c4e1a7b2d9/status"));

    let out = group(&requests);
    assert_eq!((out.events, out.duplicates, out.groups_total), (17, 1, 2));
    let first = &out.groups[0];
    assert_eq!(first.pattern, "GET /api/v1/{hex}/status");
    assert_eq!((first.events, first.distinct_paths, first.sessions, first.events_without_session), (16, 16, 2, 0));
    assert_eq!(first.sensors, [SensorCount { key: "web-a".into(), count: 12 }, SensorCount { key: "web-b".into(), count: 4 }]);
    assert_eq!((first.first.as_str(), first.last.as_str()), ("2027-01-01T10:00:00.000Z", "2027-01-01T10:00:15.000Z"));
    assert_eq!(first.examples.len(), EXAMPLES);
    assert_eq!(out.groups[1].pattern, "DELETE /api/v1/{hex}/status");
}

#[test]
fn a_record_without_session_or_path_is_said_to_be() {
    let mut without_session = sent(1, "web-a", "GET", "/login");
    without_session.session = String::new();
    let out = group(&[without_session, sent(2, "web-a", "GET", "")]);
    assert_eq!((out.events, out.without_path), (1, 1));
    assert_eq!((out.groups[0].sessions, out.groups[0].events_without_session), (0, 1));
}

#[test]
fn shapes() {
    for (method, path, expected) in [
        ("get", "/", "GET /"),
        ("GET", "/wp-login.php", "GET /wp-login.php"),
        ("GET", "/Admin/config.PHP", "GET /admin/{text:4-7}.php"),
        ("GET", "/users/4711", "GET /users/{number}"),
        ("GET", "/files/123e4567-e89b-12d3-a456-426614174000", "GET /files/{uuid}"),
        ("GET", "/x/Kd83jfLq92mzP1", "GET /x/{token}"),
        ("GET", "/reports/summary", "GET /{text:4-7}/{text:4-7}"),
        ("GET", "/api/%2e%2e%2f", "GET /api/{encoded:8-15}"),
        ("GET", "/api//v1/", "GET /api//v1/"),
        ("GET", "/env?token=abc", "GET /env"),
        ("BREW", "/a/b/c/d/e/f/g/h/i/j", "OTHER /{text:1-3}/{text:1-3}/{text:1-3}/{text:1-3}/{text:1-3}/{text:1-3}/{text:1-3}/{text:1-3}/…"),
    ] {
        assert_eq!(shape(method, path), expected, "{method} {path}");
    }
}

/// Nothing a visitor typed is in a key, or anywhere in a group.
#[test]
fn a_group_holds_no_text_of_a_request() {
    let path = "/reset/hunter2-Sup3rSecret/someone@example.test/AKIAIOSFODNN7EXAMPLE.json";
    let out = group(&[sent(1, "web-a", "GET", path)]);
    let shown = serde_json::to_string(&out).unwrap();
    for typed in ["hunter2", "Sup3r", "someone", "example", "AKIA"] {
        assert!(!shown.to_lowercase().contains(&typed.to_lowercase()), "{typed} in {shown}");
    }
}

#[derive(Default)]
struct Store {
    asked: Mutex<Vec<Value>>,
    failed_shards: Mutex<u64>,
    total: Mutex<u64>,
}

async fn elasticsearch(State(store): State<Arc<Store>>, request: axum::extract::Request) -> axum::response::Response {
    let path = request.uri().path().to_string();
    let bytes = axum::body::to_bytes(request.into_body(), usize::MAX).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    if path.ends_with("/_pit") {
        return Json(json!({"id": "p"})).into_response();
    }
    if !path.ends_with("_search") {
        return Json(json!([{"index": "honeypot-v2-x"}])).into_response();
    }
    store.asked.lock().unwrap().push(body.clone());
    if body["pit"].is_object() {
        return Json(json!({"hits": {"hits": [{"_id": "e1", "sort": [1], "_source": {"@timestamp": "2027-01-01T10:00:00Z", "event": {"sensor": "web-a"},
            "honeypot": {"method": "GET", "path": "/users/7"}}}]}})).into_response();
    }
    Json(json!({"_shards": {"failed": *store.failed_shards.lock().unwrap()}, "hits": {"hits": []}, "aggregations": {
        "with_method": {"doc_count": *store.total.lock().unwrap()},
        "without_method": {"doc_count": 5, "sensors": {"buckets": [{"key": "web-c", "doc_count": 5}]}}}}))
    .into_response()
}

async fn setup() -> (AppState, Arc<Store>) {
    let store = Arc::new(Store::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(elasticsearch).with_state(store.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let log = std::env::temp_dir().join(format!("http-patterns-{}-{}.jsonl", std::process::id(), addr.port()));
    let state = AppState {
        es: Arc::new(crate::es::Es::connect(&format!("http://{addr}")).unwrap()),
        trust: Arc::new(crate::trust::Trust::bff_only(None)),
        audit: Arc::new(crate::audit::AuditLogger::new(&log)),
        config_history: Arc::new(crate::config_history::ConfigHistory::new(log.with_extension("history"))),
        observability: Arc::new(crate::obs::Obs::new(String::new())),
    };
    (state, store)
}

async fn read(state: &AppState, range: &str) -> Result<Value, StatusCode> {
    request_patterns(State(state.clone()), Query(PatternQuery { range: range.into() }))
        .await
        .map(|answer| serde_json::to_value(answer.0).unwrap())
        .map_err(|(status, _)| status)
}

#[tokio::test]
async fn the_read_leaves_our_own_out_and_says_when_it_is_not_whole() {
    let (state, store) = setup().await;
    *store.total.lock().unwrap() = 1;
    let answer = read(&state, "24h").await.unwrap();
    assert_eq!((&answer["complete"], &answer["events"], &answer["version"]), (&json!(true), &json!(1), &json!(1)));
    assert_eq!(answer["groups"][0]["pattern"], "GET /users/{number}");
    assert_eq!(answer["without_method"], json!([{"key": "web-c", "count": 5}]));
    for body in store.asked.lock().unwrap().iter() {
        let left_out = body["query"]["bool"]["must_not"].to_string();
        assert!(left_out.contains("honeypot.internal_probe") && left_out.contains("source.ip"), "{left_out}");
    }
    // More matched than came back, or a shard failed.
    *store.total.lock().unwrap() = 2;
    assert_eq!(read(&state, "24h").await.unwrap()["complete"], json!(false));
    *store.total.lock().unwrap() = 1;
    *store.failed_shards.lock().unwrap() = 1;
    assert_eq!(read(&state, "24h").await.unwrap()["complete"], json!(false));
    assert_eq!(read(&state, "1y").await.unwrap_err(), StatusCode::BAD_REQUEST);
}
