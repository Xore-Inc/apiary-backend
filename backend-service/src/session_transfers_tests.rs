use super::*;
use crate::test_store::{serve, Doc};
use axum::body::{to_bytes, Body};
use axum::http::Request;
use tower::ServiceExt;

const SESSION: &str = "cccc00000001";

fn digest(n: usize) -> String {
    format!("{n:064x}")
}

/// One record of the session: `second` orders it, `micros` tells apart records
/// of the same millisecond.
fn event(id: String, second: usize, micros: usize, eventid: &str, mut record: Value) -> Doc {
    record["session"] = json!(SESSION);
    record["eventid"] = json!(eventid);
    record["timestamp"] = json!(format!("2026-12-20T10:00:{second:02}.000{micros:03}Z"));
    let at = format!("2026-12-20T10:00:{second:02}.000Z");
    let source = json!({"@timestamp": at, "event": {"sensor": "cowrie"}, "source": {"ip": "198.51.100.7"}, "session": {"id": "fccc"}, "honeypot": record});
    ("honeypot-v2-2026.12.20", Box::leak(id.into_boxed_str()), source)
}

fn download(id: &str, second: usize, micros: usize, n: usize) -> Doc {
    event(id.into(), second, micros, "cowrie.session.file_download", json!({"url": format!("http://192.0.2.1/{n}"), "shasum": digest(n)}))
}

/// The case of the issue's review: 21 files (one of them uploaded), one failed
/// attempt, one retry of a file already fetched, which arrives after the session
/// closed.
fn attempts() -> Vec<Doc> {
    let mut docs: Vec<Doc> = (1..=20).map(|n| download(&format!("d{n:02}"), n, 0, n)).collect();
    // An upload names a file and no URL.
    docs.push(event("u".into(), 21, 0, "cowrie.session.file_upload", json!({"filename": "a.sh", "outfile": "x", "shasum": digest(21)})));
    docs.push(event(
        "f".into(),
        22,
        0,
        "cowrie.session.file_download.failed",
        // Made-up words, put in here so that no scanner reads them as real.
        json!({"url": format!("http://{}@192.0.2.1/x?password={}&a=1", pair("user", "hunter2"), "hunter3"), "error": format!("timed out for ftp://{}@192.0.2.9/y", pair("bob", "hunter4")), "shasum": digest(99)}),
    ));
    docs.push(event("closed".into(), 23, 0, "cowrie.session.closed", json!({})));
    docs.push(event("log".into(), 23, 1, "cowrie.log.closed", json!({"shasum": digest(500)})));
    docs.push(event("r".into(), 30, 0, "cowrie.session.file_download", json!({"url": "http://192.0.2.1/1", "shasum": digest(1), "duplicate": true, "late": true})));
    docs
}

fn inventory(n: usize, truncated: bool) -> Doc {
    (INVENTORY_INDEX, Box::leak(digest(n).into_boxed_str()), json!({"Truncated": truncated}))
}

async fn get(docs: Vec<Doc>, address: &str) -> (u16, Value) {
    let state = crate::caller_limits_router_tests::state(&serve(docs).await);
    let request = Request::builder().uri(address).header("x-service-token", "bff-token-for-limits").header("x-actor-username", "alice").header("x-actor-role", "admin").body(Body::empty()).unwrap();
    let response = crate::router(state).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or_else(|_| json!(String::from_utf8_lossy(&body))))
}

fn address(after: &str) -> String {
    format!("/api/v1/sessions/{SESSION}/transfers?after={after}")
}

#[tokio::test]
async fn every_attempt_keeps_its_row_and_a_replay_adds_none() {
    let mut docs = attempts();
    docs.extend([inventory(1, false), inventory(2, true)]);
    // The last event delivered twice more, under ids of its own.
    for id in ["r-again", "a-first-by-id"] {
        docs.push(event(id.into(), 30, 0, "cowrie.session.file_download", json!({"url": "http://192.0.2.1/1", "shasum": digest(1), "duplicate": true, "late": true})));
    }
    let (status, body) = get(docs, &address("")).await;
    assert_eq!(status, 200, "{body}");
    let rows = body["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 23);
    assert_eq!(body["next"], Value::Null);
    assert_eq!(body["totals"], json!({"attempts": 23, "completed": 22, "failed": 1, "late": 1, "with_content": 22, "distinct_content": 21, "replayed": 2, "terminal_logs": 1}));
    assert_eq!((&rows[0]["capture"], &rows[1]["capture"], &rows[2]["capture"]), (&json!("stored"), &json!("truncated"), &json!("absent")));
    assert_eq!(rows[0]["late"], Value::Null, "nothing said is not \"not late\"");
    assert_eq!(rows[0]["session_closed_at"], "2026-12-20T10:00:23.000000Z");
    let upload = &rows[20];
    assert_eq!((&upload["direction"], &upload["outcome"], &upload["name"], &upload["url"]), (&json!("upload"), &json!("completed"), &json!("a.sh"), &Value::Null));
    assert_eq!(upload["sha256"], json!(digest(21)));
    let retry = &rows[22];
    assert_eq!(retry["id"], "a-first-by-id", "the row does not change with the order the store answers in");
    assert_eq!((&retry["late"], &retry["seen_before"], &retry["sha256"]), (&json!(true), &json!(true), &json!(digest(1))));
    assert_eq!(retry["session_closed_at"], "2026-12-20T10:00:23.000000Z", "a late result does not move the session's end");
}

#[tokio::test]
async fn a_failed_attempt_shows_no_digest_and_no_credentials() {
    let (_, body) = get(attempts(), &address("")).await;
    let failed = body["rows"].as_array().unwrap().iter().find(|row| row["outcome"] == "failed").unwrap();
    assert_eq!((&failed["sha256"], &failed["capture"]), (&Value::Null, &json!("no_digest")));
    assert!(failed["url"].as_str().unwrap().starts_with("http://192.0.2.1/x?password="), "{failed}");
    assert!(failed["error"].as_str().unwrap().contains("ftp://192.0.2.9/y"), "{failed}");
    assert!(!body.to_string().contains("hunter"), "{body}");
}

/// The part before "@" of a made-up address, joined here so that no scanner
/// reads the test data as a real login.
fn pair(left: &str, right: &str) -> String {
    [left, right].join(":")
}

/// The cursor travels to whoever reads the page.
#[tokio::test]
async fn a_cursor_and_a_viewers_page_carry_no_credentials() {
    let docs: Vec<Doc> = (0..PAGE + 1)
        .map(|i| {
            let url = format!("http://{}@192.0.2.1/x?password={}", pair("user", "hunter2"), "hunter3");
            event(format!("e{i:03}"), 1, i, "cowrie.session.file_download.failed", json!({"url": url, "destfile": format!("/tmp/{}", "hunter4")}))
        })
        .collect();
    let (status, body) = get(docs.clone(), &address("")).await;
    assert_eq!(status, 200, "{body}");
    let next = body["next"].as_str().expect("a second page");
    let carried = String::from_utf8(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(next).unwrap()).unwrap();
    assert!(!carried.contains("hunter") && !carried.contains("192.0.2.1"), "{carried}");
    let state = crate::caller_limits_router_tests::state(&serve(docs).await);
    let request = Request::builder().uri(address("")).header("x-service-token", "bff-token-for-limits").header("x-actor-username", "vera").header("x-actor-role", "viewer").body(Body::empty()).unwrap();
    let response = crate::router(state).oneshot(request).await.unwrap();
    assert_eq!(response.status().as_u16(), 200, "a viewer reads what the session page shows");
    let text = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
    assert!(!text.contains("hunter2") && !text.contains("hunter3"), "{text}");
}

#[tokio::test]
async fn attempts_of_one_millisecond_stay_apart_and_pages_cover_them_all() {
    let docs: Vec<Doc> = (0..PAGE * 2 + 3).map(|i| download(&format!("e{i:03}"), 1, i, 7)).collect();
    let mut seen = Vec::new();
    let mut next = String::new();
    loop {
        let (status, body) = get(docs.clone(), &address(&next)).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["totals"]["attempts"], PAGE * 2 + 3);
        seen.extend(body["rows"].as_array().unwrap().iter().map(|row| row["id"].as_str().unwrap().to_string()));
        match body["next"].as_str() {
            Some(cursor) => next = cursor.to_string(),
            None => break,
        }
    }
    assert_eq!(seen, (0..PAGE * 2 + 3).map(|i| format!("e{i:03}")).collect::<Vec<_>>());
}

#[tokio::test]
async fn another_sessions_transfers_stay_out_and_bad_input_is_refused() {
    let mut docs = attempts();
    let mut other = download("z", 5, 0, 77);
    other.2["honeypot"]["session"] = json!("dddd00000002");
    other.2["session"]["id"] = json!("fddd");
    docs.push(other);
    let (_, body) = get(docs.clone(), &address("")).await;
    assert_eq!(body["totals"]["attempts"], 23);
    assert_eq!(get(docs.clone(), "/api/v1/sessions/nothing-here/transfers").await.0, 404);
    assert_eq!(get(docs, &address("not%20a%20cursor")).await.0, 400);
}
