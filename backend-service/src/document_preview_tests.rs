use super::*;
use crate::test_store::{serve, Doc};
use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use axum::body::{to_bytes, Body};
use axum::http::Request;
use serde_json::json;
use std::collections::HashMap;
use tower::ServiceExt;

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PICTURE: &[u8] = b"\x89PNG\r\n\x1a\none";

fn sha(bytes: &[u8]) -> String {
    crate::mail::hex(&Sha256::digest(bytes))
}

/// What the renderer writes (apiary-analysis, `test_pages.py` checks the same fields).
fn written(state: &str, total: u32, pages: Value) -> Value {
    json!({"version": 1, "policy": 1, "sha256": HASH, "renderer": "poppler 25.12.0", "rendered_at": "2027-01-01T22:00:00+00:00",
        "state": state, "pages_total": total, "order_certain": true, "pages": pages})
}

fn four() -> Value {
    written(
        "partial",
        4,
        json!([
            {"page": 1, "state": "rendered", "width": 700, "height": 1400, "bytes": PICTURE.len(), "sha256": sha(PICTURE)},
            {"page": 2, "state": "blank", "width": 700, "height": 1400, "bytes": 5, "sha256": sha(b"blank")},
            {"page": 3, "state": "failed"},
            {"page": 4, "state": "skipped"},
        ]),
    )
}

fn files(manifest: &Value) -> HashMap<String, Vec<u8>> {
    HashMap::from([
        (format!("{HASH}.json"), manifest.to_string().into_bytes()),
        (format!("{HASH}-1.png"), PICTURE.to_vec()),
        (format!("{HASH}-2.png"), b"not what the manifest names".to_vec()),
        (format!("{HASH}-3.png"), PICTURE.to_vec()),
    ])
}

fn with<T>(files: HashMap<String, Vec<u8>>, ask: impl Fn(Read) -> T) -> T {
    ask(&|name: &str, cap: u64| {
        let bytes = files.get(name).ok_or(std::io::ErrorKind::NotFound)?;
        Ok((bytes.iter().copied().take(cap as usize).collect(), bytes.len() as u64))
    })
}

fn listed(manifest_file: &Value) -> DocumentPages {
    answer(&json!({"KindCode": "pdf"}), with(files(manifest_file), |read| manifest(read, HASH)), true)
}

#[test]
fn every_page_keeps_its_number_and_says_what_became_of_it() {
    let found = listed(&four());
    let pages: Vec<_> = found.pages.iter().map(|page| (page.page, page.state, page.has_picture)).collect();
    assert_eq!(pages, [(1, "rendered", true), (2, "blank", true), (3, "failed", false), (4, "skipped", false)]);
    assert_eq!((found.state, found.note.as_str()), ("partial", "2 of 4 pages are shown."));
    assert_eq!(found.pages[2].text, "Page 3 of 4 could not be drawn");
}

#[test]
fn the_note_names_the_limit_and_a_damaged_list_of_pages() {
    let mut cut = written("partial", 30, json!([{"page": 1, "state": "rendered", "sha256": sha(PICTURE)}]));
    cut["order_certain"] = json!(false);
    assert_eq!(
        listed(&cut).note,
        "1 of 30 pages are shown. Pictures are made only up to page 1. Its list of pages is damaged, so the numbers may differ from the document's own."
    );
    assert_eq!(listed(&written("encrypted", 0, json!([]))).state, "encrypted");
    assert_eq!(listed(&written("something new", 0, json!([]))).state, "failed");
}

/// apiary-backend#284: free text from a file.
#[test]
fn the_renderer_and_the_time_are_cut_to_64_characters() {
    let mut long = four();
    long["renderer"] = json!("\u{e9}".repeat(200));
    long["rendered_at"] = json!("\u{10000}".repeat(200));
    let found = listed(&long);
    assert_eq!(found.renderer.unwrap(), "\u{e9}".repeat(64));
    assert_eq!(found.rendered_at.unwrap(), "\u{10000}".repeat(64));
}

#[test]
fn without_a_record_the_reason_is_named() {
    let state = |row: Value, configured| answer(&row, None, configured).state;
    assert_eq!(state(json!({"KindCode": "pe"}), true), "unsupported");
    assert_eq!(state(json!({"KindCode": "pdf", "Size": 5}), false), "unavailable");
    assert_eq!(state(json!({"KindCode": "pdf", "Size": 5}), true), "waiting");
    assert_eq!(state(json!({"KindCode": "pdf", "Size": MAX_DOCUMENT + 1}), true), "too_large");
}

#[test]
fn a_record_of_something_else_is_not_read() {
    for (field, value) in [("sha256", json!("b".repeat(64))), ("version", json!(2)), ("pages", json!([{"page": 2, "state": "blank"}, {"page": 1, "state": "blank"}]))] {
        let mut other = four();
        other[field] = value;
        assert!(with(files(&other), |read| manifest(read, HASH)).is_none(), "{field}");
    }
}

#[test]
fn a_picture_is_given_only_as_the_record_names_it() {
    let picture_of = |page| with(files(&four()), |read| picture(read, HASH, page));
    assert_eq!(picture_of(1).as_deref(), Some(PICTURE));
    assert_eq!(picture_of(2), None, "other bytes than the record's");
    assert_eq!(picture_of(3), None, "a failed page has none, whatever lies there");
    assert_eq!(picture_of(9), None);
}

/// The route as production serves it: the reader is who the assertion says.
async fn ask(row: Value, role: &str, path: &str) -> (u16, Value) {
    let documents: Vec<Doc> = vec![(INVENTORY_INDEX, HASH, row)];
    let mut state = crate::caller_limits_router_tests::state(&serve(documents).await);
    let user = Signer::generate();
    state.trust = std::sync::Arc::new(Trust {
        bff: Some(Rotating::new("bff-token-for-limits".into())),
        mode: AssertionMode::Enforce,
        keys: Some(Rotating::new(user.public())),
        dev: None,
        callers: Vec::new(),
        identity: crate::service_identity::Identity::default(),
    });
    let request = Request::builder()
        .uri(path)
        .header("x-service-token", "bff-token-for-limits")
        .header("x-actor-assertion", user.mint_as("alice", role, "GET", path, chrono::Utc::now().timestamp()))
        .body(Body::empty())
        .unwrap();
    let response = crate::router(state).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn both_reads_are_an_administrators_and_end_with_the_file() {
    let held = json!({"KindCode": "pdf", "Size": 5, "Copies": 1, "sha256": HASH});
    let (list, page) = (format!("/api/v1/payloads/{HASH}/pages"), format!("/api/v1/payloads/{HASH}/pages/1"));
    let (status, body) = ask(held.clone(), "admin", &list).await;
    assert_eq!((status, &body["state"]), (200, &json!("unavailable")), "{body}");
    for path in [&list, &page] {
        assert_eq!(ask(held.clone(), "viewer", path).await.0, 403, "{path}");
        let mut gone = held.clone();
        gone["Copies"] = json!(0);
        assert_eq!(ask(gone, "admin", path).await.0, 404, "{path}");
    }
    assert_eq!(ask(held, "admin", &page).await.0, 404, "no picture");
}
