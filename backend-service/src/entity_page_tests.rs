//! The identity page read (apiary-dashboard#644): the cases the dashboard's
//! own join was tested for before the backend composed it.

use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Json, Router};
use serde_json::{json, Value};

/// Elasticsearch for one identity. It knows profiles for `known` only, fails
/// the events read when `events_fail`, and keeps what it was asked.
async fn store(ips: Vec<String>, known: Vec<String>, events_fail: bool) -> (crate::AppState, Arc<Mutex<Vec<Value>>>) {
    let asked: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = asked.clone();
    let app = Router::new().fallback(move |uri: axum::http::Uri, body: String| {
        let (ips, known, log) = (ips.clone(), known.clone(), log.clone());
        async move {
            let body: Value = serde_json::from_str(&body).unwrap_or_default();
            if uri.path().contains("attackers-v1") {
                let identity = json!({"id": "i1", "ips": ips, "credentials": ["root / hunter2", "root / hunter3"]});
                return Json(json!({"found": true, "_id": "i1", "_seq_no": 1, "_primary_term": 1, "_source": identity,
                    "hits": {"total": {"value": 1}, "hits": [{"_id": "i1", "_source": identity}]}}))
                .into_response();
            }
            log.lock().unwrap().push(body.clone());
            if body["aggs"]["ips"].is_object() {
                let wanted = body.to_string();
                let buckets: Vec<Value> = known
                    .iter()
                    .filter(|ip| wanted.contains(&format!("\"{ip}\"")))
                    .map(|ip| json!({"key": ip, "doc_count": 7}))
                    .collect();
                return Json(json!({"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {"ips": {"buckets": buckets}}})).into_response();
            }
            if events_fail {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            let hits: Vec<Value> = ips
                .iter()
                .take(2)
                .map(|ip| {
                    json!({"_index": "honeypot-v2-2026.12.01", "_id": ip, "_source": {"@timestamp": "2026-12-01T10:00:00Z", "event": {"sensor": "cowrie"},
                        "source": {"ip": ip}, "honeypot": {"sensor": "cowrie", "src_ip": ip, "eventid": "cowrie.login.failed", "username": "root", "password": "hunter2"}}})
                })
                .collect();
            Json(json!({"hits": {"total": {"value": hits.len()}, "hits": hits}})).into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    (crate::caller_limits_router_tests::state(&url), asked)
}

async fn page(state: crate::AppState) -> Result<(StatusCode, Value), StatusCode> {
    crate::page_compose::identity_page(State(state), Path("i1".into()))
        .await
        .map(|(status, Json(body))| (status, body))
        .map_err(|(status, _)| status)
}

fn addresses(count: usize) -> Vec<String> {
    (1..=count).map(|n| format!("198.51.100.{n}")).collect()
}

#[tokio::test]
async fn a_wide_identity_profiles_its_first_fifty_in_order_and_drops_the_unknown() {
    let ips = addresses(80);
    // Profiles for ten of the fifty asked for, and for one past them.
    let mut known: Vec<String> = ips[..10].to_vec();
    known.reverse();
    known.push(ips[60].clone());
    let (state, asked) = store(ips.clone(), known, false).await;
    let (status, body) = page(state).await.expect("page");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["identity"]["ips"], json!(ips), "every address stays on the identity");
    let members: Vec<&str> = body["group"]["members"].as_array().expect("members").iter().filter_map(|row| row["ip"].as_str()).collect();
    assert_eq!(members, ips[..10].iter().map(String::as_str).collect::<Vec<_>>());
    let asked = json!(*asked.lock().unwrap()).to_string();
    assert!(asked.contains(&ips[49]) && !asked.contains(&format!("\"{}\"", ips[50])), "{asked}");
}

#[tokio::test]
async fn an_identity_without_addresses_reads_no_events() {
    let (state, asked) = store(Vec::new(), Vec::new(), false).await;
    let (status, body) = page(state).await.expect("page");
    assert_eq!(status, StatusCode::OK);
    assert_eq!((&body["events"], &body["total"], &body["group"]["members"], &body["shared"]), (&json!([]), &json!(0), &json!([]), &json!([])));
    // An empty address list must never turn into an unfiltered read.
    assert!(asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_failed_events_read_fails_the_page() {
    let ips = addresses(2);
    let (state, _) = store(ips.clone(), ips, true).await;
    assert_eq!(page(state).await.expect_err("no page"), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn a_viewer_gets_no_password_from_two_addresses_that_share_one() {
    let ips = addresses(2);
    let (state, _) = store(ips.clone(), ips.clone(), false).await;
    let (_, admin) = page(state.clone()).await.expect("page");
    assert!(admin["shared"].to_string().contains("credential:root:hunter2"), "{admin}");
    let viewer = crate::credential_view::scope(true, async {
        let (status, body) = page(state).await.expect("page");
        let answer = crate::credential_view::redact_response((status, Json(body)).into_response()).await;
        axum::body::to_bytes(answer.into_body(), 1 << 20).await.expect("body")
    })
    .await;
    let text = String::from_utf8_lossy(&viewer);
    assert!(!text.contains("hunter"), "{text}");
    let body: Value = serde_json::from_slice(&viewer).expect("json");
    // Two pairs of one account fold to one, in the list and in its count.
    assert_eq!(body["identity"]["indicator_counts"]["credentials"], 1, "{text}");
    assert_eq!(body["identity"]["credentials"].as_array().map(Vec::len), Some(1), "{text}");
}
