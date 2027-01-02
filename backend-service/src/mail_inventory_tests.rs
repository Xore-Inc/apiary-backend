use super::*;
use crate::test_store::{serve, Doc};
use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use axum::body::{to_bytes, Body};
use axum::http::Request;
use base64::Engine;
use tower::ServiceExt;

const SESSION: &str = "cccc00000001";

fn sha(bytes: &[u8]) -> String {
    crate::mail::hex(&Sha256::digest(bytes))
}

fn attached(name: &str, body: &str) -> String {
    format!("Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\n{body}\r\n")
}

fn mixed(boundary: &str, parts: &[String]) -> String {
    let mut out = format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n");
    for part in parts {
        out += &format!("--{boundary}\r\n{part}");
    }
    out + &format!("--{boundary}--\r\n")
}

/// The same bytes under two names, one name for two contents at two levels,
/// and a part with nothing in it.
fn mail() -> String {
    let inner = format!("Subject: inner\r\nMIME-Version: 1.0\r\n{}", mixed("IN", &[attached("a.bin", "other")]));
    let forwarded = format!("Content-Type: message/rfc822\r\n\r\n{inner}\r\n");
    format!("Subject: outer\r\nMIME-Version: 1.0\r\n{}", mixed("OUT", &[attached("a.bin", "hello"), attached("b.bin", "hello"), forwarded, attached("none.bin", "")]))
}

fn listed(found: &[Part]) -> Vec<(&str, &str)> {
    found.iter().map(|part| (part.part.as_str(), part.filename.as_str())).collect()
}

#[test]
fn every_occurrence_is_named_by_where_it_sits() {
    let (found, left_out) = parts(mail().as_bytes());
    assert_eq!(listed(&found), vec![("2", "a.bin"), ("3", "b.bin"), ("4", ""), ("4.2", "a.bin"), ("5", "none.bin")]);
    assert_eq!(left_out, 0);
    assert_eq!(found[0].sha256, found[1].sha256);
    assert_ne!(found[0].sha256, found[3].sha256);
    assert!(found.iter().all(|part| !part.unopened));
    let summary = occurrences(found, left_out, Some(&HashMap::new()), false);
    assert_eq!((summary.distinct, summary.stored, summary.unresolved), (4, 0, 5));
}

#[test]
fn a_mail_that_is_one_attachment_is_part_one() {
    let raw = format!("Subject: x\r\nMIME-Version: 1.0\r\n{}", attached("only.bin", "hello"));
    assert_eq!(listed(&parts(raw.as_bytes()).0), vec![("1", "only.bin")]);
}

#[test]
fn the_list_stops_and_says_how_many_it_left_out() {
    let many: Vec<String> = (0..MAX_OCCURRENCES + 3).map(|i| attached(&format!("{i}"), "x")).collect();
    let (found, left_out) = parts(format!("Subject: x\r\n{}", mixed("B", &many)).as_bytes());
    assert_eq!(found.len() + left_out, MAX_OCCURRENCES + 3);
    assert!(left_out >= 3, "{left_out}");
}

#[test]
fn each_answer_of_the_inventory_is_its_own() {
    let part = |bytes: &[u8]| Part {
        part: "1".into(),
        filename: String::new(),
        content_type: String::new(),
        size_bytes: bytes.len(),
        sha256: sha(bytes),
        md5: crate::mail::hex(&Md5::digest(bytes)),
        unopened: false,
    };
    let held = part(b"held");
    let records: HashMap<String, Record> = [
        (held.sha256.clone(), Record { cut: false, held: true }),
        (part(b"cut").sha256, Record { cut: true, held: true }),
        (part(b"gone").sha256, Record { cut: false, held: false }),
        (part(b"old").md5, Record { cut: false, held: true }),
    ]
    .into();
    let state = |bytes: &[u8], message_cut| {
        let (state, _, payload) = answer(&part(bytes), Some(&records), message_cut);
        (state, payload)
    };
    assert_eq!(state(b"held", false), ("stored", Some(held.sha256.clone())));
    assert_eq!(state(b"held", true).0, "stored", "the same bytes are the same bytes");
    assert_eq!(state(b"cut", false).0, "cut_copy");
    assert_eq!(state(b"gone", false).0, "record_only");
    assert_eq!(state(b"old", false), ("stored", Some(part(b"old").md5)));
    assert_eq!(state(b"new", false), ("absent", None));
    assert_eq!(state(b"new", true), ("message_cut", None));
    assert_eq!(state(b"", false), ("empty", None));
    assert_eq!(answer(&part(b"held"), None, false).0, "unavailable");
}

fn documents(eml: &str, cut: bool) -> Vec<Doc> {
    let at = "2026-12-28T10:00:00.000Z";
    let event = json!({"@timestamp": at, "event": {"sensor": "mailoney"}, "session": {"id": SESSION},
        "honeypot": {"session": SESSION, "event": "mail-body", "body_path": "one.eml", "truncated": cut}});
    let stored = json!({"body_path": "one.eml", "eml_base64": base64::engine::general_purpose::STANDARD.encode(eml), "size_bytes": eml.len()});
    let inventory = json!({"Truncated": false, "Copies": 1});
    vec![
        ("honeypot-v2-2026.12.28", "e1", event),
        ("mailoney-mail-v1", "m1", stored),
        (INVENTORY_INDEX, Box::leak(sha(b"hello").into_boxed_str()), inventory),
    ]
}

async fn read(documents: Vec<Doc>, role: &str) -> (u16, Value) {
    ask(documents, role, &format!("/api/v1/mail/{SESSION}")).await
}

/// The route as production serves it: the reader is who the assertion says.
async fn ask(documents: Vec<Doc>, role: &str, path: &str) -> (u16, Value) {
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
    let assertion = user.mint_as("alice", role, "GET", path, chrono::Utc::now().timestamp());
    let request = Request::builder()
        .uri(path)
        .header("x-service-token", "bff-token-for-limits")
        .header("x-actor-assertion", assertion)
        .body(Body::empty())
        .unwrap();
    let response = crate::router(state).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or_else(|_| json!(String::from_utf8_lossy(&body))))
}

#[tokio::test]
async fn the_mail_read_carries_the_join() {
    let (status, body) = read(documents(&mail(), false), "admin").await;
    assert_eq!(status, 200, "{body}");
    let inventory = &body["inventory"];
    assert_eq!((inventory["stored"].as_u64(), inventory["unresolved"].as_u64(), inventory["distinct"].as_u64()), (Some(2), Some(3), Some(4)), "{inventory}");
    assert_eq!(inventory["rows"][1]["payload"], sha(b"hello"));
    assert_eq!(inventory["rows"][4]["inventory"], "empty");
    // The list the mail already had is as it was.
    assert_eq!(body["attachments"].as_array().unwrap().len(), 4);

    let (_, body) = read(documents(&mail(), true), "admin").await;
    assert_eq!(body["inventory"]["rows"][3]["inventory"], "message_cut", "{body}");
}

#[tokio::test]
async fn a_viewer_learns_nothing_of_the_mail() {
    let (status, body) = read(documents(&mail(), false), "viewer").await;
    assert_eq!(status, 403);
    assert!(!body.to_string().contains(&sha(b"hello")), "{body}");
}

/// A stored mail of its own, with its event.
fn another(id: &'static str, eml: &str, cut: bool) -> Vec<Doc> {
    let path = format!("{id}.eml");
    let event = json!({"@timestamp": "2026-12-29T10:00:00.000Z", "event": {"sensor": "mailoney"}, "honeypot": {"event": "mail-body", "body_path": path, "truncated": cut}});
    let stored = json!({"body_path": path, "imported_at": "2026-12-29T10:00:00Z", "eml_base64": base64::engine::general_purpose::STANDARD.encode(eml), "size_bytes": eml.len()});
    vec![("honeypot-v2-2026.12.29", id, event), (MAIL_INDEX, id, stored)]
}

#[tokio::test]
async fn all_stored_mail_is_counted_by_occurrence_and_content() {
    let twice = format!("Subject: again\r\nMIME-Version: 1.0\r\n{}", mixed("B", &[attached("c.bin", "hello")]));
    let cut = format!("Subject: cut\r\nMIME-Version: 1.0\r\n{}", mixed("B", &[attached("d.bin", "half")]));
    let mut all = documents(&mail(), false);
    all.extend(another("m2", &twice, false));
    all.extend(another("m3", &cut, true));
    all.extend(another("m4", "Subject: text only\r\n\r\nhello\r\n", false));
    let (status, body) = ask(all.clone(), "admin", "/api/v1/mail-attachments").await;
    assert_eq!(status, 200, "{body}");
    let states: Vec<_> = body["states"].as_array().unwrap().iter().map(|row| (row["state"].as_str().unwrap(), row["count"].as_u64().unwrap())).collect();
    assert_eq!(states, [("stored", 3), ("absent", 2), ("message_cut", 1), ("empty", 1)], "{body}");
    for (field, wanted) in [("mails", 4), ("read", 4), ("with_attachments", 3), ("attachments", 7), ("distinct", 4), ("compared", 5), ("stored", 3), ("stored_percent", 60)] {
        assert_eq!(body[field], wanted, "{field}: {body}");
    }
    // The count follows the store: a deleted mail takes its part with it.
    all.retain(|(_, id, _)| *id != "m2");
    let (_, body) = ask(all, "admin", "/api/v1/mail-attachments").await;
    assert_eq!((body["stored"].as_u64(), body["mails"].as_u64()), (Some(2), Some(3)), "{body}");
}

#[tokio::test]
async fn without_an_attachment_there_is_no_rate() {
    let (status, body) = ask(another("m4", "Subject: text only\r\n\r\nhello\r\n", false), "admin", "/api/v1/mail-attachments").await;
    assert_eq!((status, body["mails"].as_u64(), body["attachments"].as_u64()), (200, Some(1), Some(0)), "{body}");
    assert_eq!(body["stored_percent"], Value::Null);
    assert_eq!(body["states"], json!([]));
}

#[tokio::test]
async fn an_empty_mail_is_read_and_a_broken_one_is_not() {
    let mut all = another("m5", "", false);
    all.push((MAIL_INDEX, "m6", json!({"imported_at": "2026-12-29T10:00:00Z", "eml_base64": "%%%", "size_bytes": 3})));
    all.push((MAIL_INDEX, "m7", json!({"imported_at": "2026-12-29T10:00:00Z", "size_bytes": 3})));
    let (_, body) = ask(all, "admin", "/api/v1/mail-attachments").await;
    assert_eq!((&body["read"], &body["unreadable"]), (&json!(3), &json!(2)), "{body}");
}

#[tokio::test]
async fn the_count_is_for_administrators() {
    let (status, body) = ask(documents(&mail(), false), "viewer", "/api/v1/mail-attachments").await;
    assert_eq!(status, 403, "{body}");
}
