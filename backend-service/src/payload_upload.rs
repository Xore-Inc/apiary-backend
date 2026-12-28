//! Operator uploads (APIARY #4222, #4223): a new sample or email as an
//! analysis target, and the files of a run's tools collection.
//!
//! Security model:
//! * Only a verified administrator (trust.rs `VerifiedActor`, role admin)
//!   may upload; a viewer, an unverified caller and a missing actor are
//!   refused before the body is read. Each account has an upload rate limit.
//! * The body is streamed to disk (upload_store.rs) with a size limit, hashed
//!   on the way, and stored under its SHA-256. The client's file name is only
//!   ever shown (sanitized), never used as a path; its content type is
//!   ignored and the file is classified by content (payload_kind.rs).
//! * The stored sample sits in the upload directory, one of the payload
//!   source directories, labelled "uploaded": the inventory lists it with
//!   that origin, the encrypted sample store picks it up like a capture, and
//!   capture statistics leave it out. Nothing here executes, opens or
//!   renders it; it runs only in a sandbox guest when a run asks for that.
//! * An email (.eml/.msg) is parsed from the stored copy (mail_upload.rs):
//!   each attachment is stored as its own payload, links become URL targets.
//! * Every upload has a receipt (who, when, name, size, hash, detected kind)
//!   in `dashboard-payload-uploads-v1`, written before the file is stored
//!   (upload_ledger.rs); without one the upload is refused.

use axum::body::Body;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::trust::{Role, VerifiedActor};
use crate::upload_ledger::{self, Kind, LedgerError, Receipt};
use crate::upload_store::{self, UploadError};
use crate::AppState;

pub const UPLOADS_INDEX: &str = "dashboard-payload-uploads-v1";
pub const TOOLS_INDEX: &str = "dashboard-run-tools-v1";
/// Default and hard ceiling of one uploaded sample.
const SAMPLE_DEFAULT_MAX: u64 = 64 << 20;
const SAMPLE_HARD_MAX: u64 = 256 << 20;
/// One tools-collection file.
pub const TOOL_MAX_BYTES: u64 = 32 << 20;
/// Uploads one account may make in `RATE_WINDOW`.
const RATE_LIMIT: usize = 30;
const RATE_WINDOW: Duration = Duration::from_secs(600);

/// The sample size limit: `UPLOAD_MAX_BYTES`, at most the hard ceiling.
pub fn sample_max_bytes() -> u64 {
    std::env::var("UPLOAD_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(SAMPLE_DEFAULT_MAX)
        .clamp(1024, SAMPLE_HARD_MAX)
}

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": message.into()})))
}

/// What a just-stored file is.
fn stored_classification(head: &[u8], size: u64, path: &std::path::Path) -> Result<crate::payload_kind::PayloadClassification, (StatusCode, Json<Value>)> {
    crate::payload_kind::classify_file(head, size, path).map_err(|reason| {
        tracing::error!(error = %reason, "stored upload not classified");
        error(StatusCode::INTERNAL_SERVER_ERROR, "the stored file could not be read")
    })
}

/// The verified administrator making the upload, or the refusal.
pub(crate) fn require_admin(headers: &HeaderMap, verified: Option<&VerifiedActor>) -> Result<String, (StatusCode, Json<Value>)> {
    let actor = crate::workbench_api::require_actor(headers)?;
    match verified {
        Some(v) if v.role == Role::Admin && v.username == actor => Ok(actor),
        Some(_) => Err(error(StatusCode::FORBIDDEN, "uploads are for administrators only")),
        None => Err(error(StatusCode::FORBIDDEN, "uploads need a verified administrator (actor assertion)")),
    }
}

fn rate_book() -> &'static Mutex<HashMap<String, VecDeque<Instant>>> {
    static BOOK: std::sync::OnceLock<Mutex<HashMap<String, VecDeque<Instant>>>> = std::sync::OnceLock::new();
    BOOK.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Counts one upload against the account; false when it is over the limit.
pub(crate) fn take_rate(actor: &str, now: Instant) -> bool {
    let mut book = rate_book().lock().unwrap_or_else(|p| p.into_inner());
    let entries = book.entry(actor.to_string()).or_default();
    while entries.front().is_some_and(|t| now.duration_since(*t) > RATE_WINDOW) {
        entries.pop_front();
    }
    if entries.len() >= RATE_LIMIT {
        return false;
    }
    entries.push_back(now);
    true
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers.get(axum::http::header::CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

fn upload_status(err: &UploadError) -> StatusCode {
    match err {
        UploadError::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        UploadError::Empty | UploadError::Interrupted(_) => StatusCode::BAD_REQUEST,
        UploadError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        UploadError::OtherContent => StatusCode::CONFLICT,
        UploadError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[derive(Deserialize, Default)]
pub struct UploadQuery {
    #[serde(default)]
    filename: String,
    #[serde(default)]
    idempotency_key: String,
}

fn ledger_error(err: LedgerError) -> (StatusCode, Json<Value>) {
    let status = match err {
        LedgerError::Key => StatusCode::BAD_REQUEST,
        LedgerError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        LedgerError::OtherContent => StatusCode::CONFLICT,
    };
    error(status, err.to_string())
}

/// Streams the body into `dir` under the receipt's terms.
async fn receive(state: &AppState, receipt: &Receipt, body: Body, dir: &std::path::Path, max: u64) -> Result<upload_store::Stored, (StatusCode, Json<Value>)> {
    match upload_store::store_stream_approved(body.into_data_stream(), dir, max, |sha256| receipt.claim(&state.es, sha256)).await {
        Ok(stored) => Ok(stored),
        Err(err) => {
            if matches!(err, UploadError::TooLarge(_) | UploadError::Empty) {
                receipt.refuse(&state.es).await;
            }
            Err(error(upload_status(&err), err.to_string()))
        }
    }
}

fn receipt_answer(receipt: &Receipt, complete: bool) -> Value {
    json!({"id": receipt.id, "state": if complete { "stored" } else { "pending" }, "repeated": receipt.repeated})
}

#[utoipa::path(
    post,
    path = "/api/v1/payloads/upload",
    summary = "Upload a new sample or email (.eml/.msg) as an analysis target (#4222). Administrators only; the body is the file, streamed to disk under its SHA-256. An email's attachments become their own payloads and its links URL targets.",
    params(
        ("filename" = inline(Option<String>), Query, description = "The client's file name, shown only (sanitized)."),
        ("idempotency_key" = inline(Option<String>), Query, description = "Names this submission (8 to 128 letters, digits, '.', '_', '-'): a retry with the same key and content gets the same receipt (APIARY#4698)."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Stored.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Empty or interrupted upload.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not a verified administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "The idempotency_key was used for other content.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 413, description = "Larger than the upload limit.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "Upload rate limit reached.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "The upload directory is not configured, or the upload could not be recorded.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn upload_sample(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(query): Query<UploadQuery>,
    body: Body,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_admin(&headers, verified.as_ref().map(|Extension(v)| v))?;
    let subject = verified.map(|Extension(v)| v.subject).unwrap_or_default();
    let max = sample_max_bytes();
    if content_length(&headers).is_some_and(|n| n > max) {
        return Err(error(StatusCode::PAYLOAD_TOO_LARGE, format!("the upload is larger than {max} bytes")));
    }
    if !take_rate(&actor, Instant::now()) {
        return Err(error(StatusCode::TOO_MANY_REQUESTS, format!("at most {RATE_LIMIT} uploads per {} minutes", RATE_WINDOW.as_secs() / 60)));
    }
    let dir = upload_store::dir_from_env(upload_store::UPLOAD_DIR_ENV, upload_store::DEFAULT_UPLOAD_DIR);
    sample_into(&state, (&subject, &actor), &query, &dir, max, body).await
}

/// The submission itself, with the directory given.
async fn sample_into(state: &AppState, (subject, actor): (&str, &str), query: &UploadQuery, dir: &std::path::Path, max: u64, body: Body) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let name = upload_store::safe_name(&query.filename);
    let opened = json!({"origin": "uploaded", "name": name, "uploaded_by": actor, "uploaded_at": chrono::Utc::now().to_rfc3339()});
    let receipt = upload_ledger::open(&state.es, Kind::Sample, subject, &query.idempotency_key, opened).await.map_err(ledger_error)?;
    let stored = receive(state, &receipt, body, dir, max).await?;
    let now = receipt.uploaded_at();
    let head = stored.head.clone();
    let classification = stored_classification(&head, stored.size, &stored.path)?;

    // An email is parsed from the stored copy, off the async runtime.
    let mail = if stored.size <= crate::mail_upload::MAX_EMAIL_BYTES && crate::mail_upload::detect(&head).is_some() {
        let path = stored.path.clone();
        let head = head.clone();
        tokio::task::spawn_blocking(move || crate::mail_upload::parse(&path, &head))
            .await
            .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .unwrap_or_else(|reason| {
                tracing::warn!(sha256 = %stored.sha256, "uploaded email not parsed: {reason}");
                None
            })
    } else {
        None
    };

    let mut attachments = Vec::new();
    let mut email = Value::Null;
    // The submission is not complete while one of its parts is not.
    let mut parts_recorded = true;
    if let Some(mail) = &mail {
        for (part_number, attachment) in mail.attachments.iter().enumerate() {
            match upload_store::store_bytes(&attachment.data, dir, max).await {
                Ok(part) => {
                    let part_head = &attachment.data[..attachment.data.len().min(crate::payload_kind::HEAD_BYTES)];
                    let kind = crate::payload_kind::classify_capture(part_head, part.size, || Ok(&attachment.data))
                        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "the attachment could not be classified"))?;
                    // The id names the submission and the part, so a retry
                    // writes the same document again.
                    let written = state.es.index_doc(UPLOADS_INDEX, &format!("{}-p{part_number}", receipt.id), json!({
                        "sha256": part.sha256, "size": part.size, "name": attachment.name, "origin": "uploaded",
                        "parent_sha256": stored.sha256, "parent_receipt": receipt.id, "part": part_number,
                        "kind": kind.code, "uploaded_by": actor, "uploaded_at": now, "state": "stored",
                    }))
                    .await;
                    if let Err(error) = written {
                        parts_recorded = false;
                        tracing::warn!("upload receipt of an attachment not written: {error:#}");
                    }
                    attachments.push(json!({"sha256": part.sha256, "name": attachment.name, "size": part.size, "classification": kind}));
                }
                Err(err) => {
                    // A file system error's own words stay in the log.
                    let reason = match err {
                        UploadError::Io(error) => {
                            parts_recorded = false;
                            tracing::error!(%error, "email attachment not stored");
                            "storing the attachment failed".to_string()
                        }
                        other => other.to_string(),
                    };
                    attachments.push(json!({"name": attachment.name, "error": reason}));
                }
            }
        }
        let subject: String = mail.subject.chars().take(300).collect();
        email = json!({
            "format": mail.format, "subject": subject, "from": mail.from.chars().take(200).collect::<String>(),
            "attachments": attachments, "urls": mail.urls, "skipped": mail.skipped,
        });
    }
    let new = receipt.first_new().unwrap_or(stored.created);
    let complete = parts_recorded
        && receipt
            .complete(&state.es, json!({
                "sha256": stored.sha256, "size": stored.size, "kind": classification.code, "new": new,
                "email": mail.as_ref().map(|m| json!({"format": m.format, "attachments": m.attachments.len(), "urls": m.urls.len()})),
            }))
            .await
            .map_err(ledger_error)?;
    tracing::info!(actor = %actor, sha256 = %stored.sha256, size = stored.size, kind = %classification.code, new = stored.created, "payload uploaded");
    Ok(Json(json!({
        "payload": {"sha256": stored.sha256, "size": stored.size, "name": name, "classification": classification, "origin": "uploaded", "new": new},
        "email": email,
        "receipt": receipt_answer(&receipt, complete),
    })))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/tools",
    summary = "Upload one file for a run's tools collection (#4223): placed into the guest before the sample starts, kept apart from samples. Administrators only; streamed to disk under its SHA-256.",
    params(
        ("filename" = inline(Option<String>), Query, description = "The name the file gets in the guest (sanitized)."),
        ("idempotency_key" = inline(Option<String>), Query, description = "Names this submission; see the sample upload (APIARY#4698)."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Stored.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Empty upload or unusable name.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not a verified administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "The idempotency_key was used for other content.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 413, description = "Larger than the tool limit.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "Upload rate limit reached.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "The tools directory is not configured, or the upload could not be recorded.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn upload_tool(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(query): Query<UploadQuery>,
    body: Body,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let actor = require_admin(&headers, verified.as_ref().map(|Extension(v)| v))?;
    let subject = verified.map(|Extension(v)| v.subject).unwrap_or_default();
    let name = upload_store::safe_name(&query.filename);
    if name.is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, "the tool needs a file name"));
    }
    if content_length(&headers).is_some_and(|n| n > TOOL_MAX_BYTES) {
        return Err(error(StatusCode::PAYLOAD_TOO_LARGE, format!("a tool is at most {TOOL_MAX_BYTES} bytes")));
    }
    if !take_rate(&actor, Instant::now()) {
        return Err(error(StatusCode::TOO_MANY_REQUESTS, format!("at most {RATE_LIMIT} uploads per {} minutes", RATE_WINDOW.as_secs() / 60)));
    }
    let dir = upload_store::dir_from_env(upload_store::TOOLS_DIR_ENV, upload_store::DEFAULT_TOOLS_DIR);
    let opened = json!({"name": name, "uploaded_by": actor, "uploaded_at": chrono::Utc::now().to_rfc3339()});
    let receipt = upload_ledger::open(&state.es, Kind::Tool, &subject, &query.idempotency_key, opened).await.map_err(ledger_error)?;
    let stored = receive(&state, &receipt, body, &dir, TOOL_MAX_BYTES).await?;
    let kind = stored_classification(&stored.head, stored.size, &stored.path)?;
    let tool = crate::run_tools::ToolRef { sha256: stored.sha256.clone(), name: name.clone(), size: stored.size, kind: kind.code.clone() };
    let complete = receipt
        .complete(&state.es, json!({"sha256": stored.sha256, "size": stored.size, "kind": kind.code, "label": kind.label}))
        .await
        .map_err(ledger_error)?;
    tracing::info!(actor = %actor, sha256 = %stored.sha256, size = stored.size, kind = %kind.code, "run tool uploaded");
    Ok(Json(json!({"tool": tool, "classification": kind, "receipt": receipt_answer(&receipt, complete)})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(actor: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-actor-username", actor.parse().unwrap());
        h
    }

    fn actor(role: Role, name: &str) -> VerifiedActor {
        VerifiedActor { subject: format!("sub-{name}"), username: name.into(), role }
    }

    #[test]
    fn only_a_verified_admin_may_upload() {
        assert!(require_admin(&headers("alice"), Some(&actor(Role::Admin, "alice"))).is_ok());
        assert_eq!(require_admin(&headers("alice"), Some(&actor(Role::Viewer, "alice"))).unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(require_admin(&headers("alice"), None).unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(require_admin(&headers("mallory"), Some(&actor(Role::Admin, "alice"))).unwrap_err().0, StatusCode::FORBIDDEN, "header must match the verified actor");
        assert_eq!(require_admin(&HeaderMap::new(), Some(&actor(Role::Admin, "alice"))).unwrap_err().0, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn the_rate_limit_counts_per_account() {
        let now = Instant::now();
        let who = format!("rate-test-{}", rand::random::<u32>());
        for _ in 0..RATE_LIMIT {
            assert!(take_rate(&who, now));
        }
        assert!(!take_rate(&who, now));
        assert!(take_rate(&format!("{who}-other"), now));
        assert!(take_rate(&who, now + RATE_WINDOW + Duration::from_secs(1)));
    }

    #[test]
    fn the_sample_limit_has_a_hard_ceiling() {
        assert!(sample_max_bytes() <= SAMPLE_HARD_MAX);
        assert_eq!(upload_status(&UploadError::TooLarge(1)), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(upload_status(&UploadError::Unavailable), StatusCode::SERVICE_UNAVAILABLE);
    }

    use axum::routing::{get, post};
    use std::sync::Arc;

    /// Enough of the search store for receipts: create, read, compare-and-swap,
    /// update and search, with a switch for an outage.
    #[derive(Default)]
    struct Store {
        docs: Mutex<std::collections::BTreeMap<String, (Value, i64)>>,
        down: std::sync::atomic::AtomicBool,
        /// Only the completion of a receipt fails.
        completing_down: std::sync::atomic::AtomicBool,
    }

    impl Store {
        fn receipts(&self) -> Vec<(String, Value)> {
            self.docs.lock().unwrap().iter().map(|(id, (doc, _))| (id.clone(), doc.clone())).collect()
        }

        fn set(&self, down: bool, completing_down: bool) {
            self.down.store(down, std::sync::atomic::Ordering::SeqCst);
            self.completing_down.store(completing_down, std::sync::atomic::Ordering::SeqCst);
        }
    }

    async fn write(State(store): State<Arc<Store>>, axum::extract::Path((index, id)): axum::extract::Path<(String, String)>, Query(params): Query<HashMap<String, String>>, Json(doc): Json<Value>) -> (StatusCode, Json<Value>) {
        let load = |flag: &std::sync::atomic::AtomicBool| flag.load(std::sync::atomic::Ordering::SeqCst);
        if load(&store.down) || (load(&store.completing_down) && params.contains_key("if_seq_no")) {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({})));
        }
        let mut docs = store.docs.lock().unwrap();
        let key = format!("{index}/{id}");
        let seq = docs.get(&key).map(|(_, seq)| *seq);
        if params.get("op_type").is_some_and(|op| op == "create") && seq.is_some() || params.get("if_seq_no").is_some_and(|want| Some(want.parse().unwrap()) != seq) {
            return (StatusCode::CONFLICT, Json(json!({})));
        }
        docs.insert(key, (doc, seq.map_or(0, |seq| seq + 1)));
        (StatusCode::OK, Json(json!({})))
    }

    async fn read(State(store): State<Arc<Store>>, axum::extract::Path((index, id)): axum::extract::Path<(String, String)>) -> (StatusCode, Json<Value>) {
        match store.docs.lock().unwrap().get(&format!("{index}/{id}")) {
            Some((doc, seq)) => (StatusCode::OK, Json(json!({"_source": doc, "_seq_no": seq, "_primary_term": 1}))),
            None => (StatusCode::NOT_FOUND, Json(json!({"found": false}))),
        }
    }

    async fn update(State(store): State<Arc<Store>>, axum::extract::Path((index, id)): axum::extract::Path<(String, String)>, Json(body): Json<Value>) -> StatusCode {
        match store.docs.lock().unwrap().get_mut(&format!("{index}/{id}")) {
            Some((doc, seq)) => {
                doc.as_object_mut().unwrap().extend(body["doc"].as_object().unwrap().clone());
                *seq += 1;
                StatusCode::OK
            }
            None => StatusCode::NOT_FOUND,
        }
    }

    struct Setup {
        store: Arc<Store>,
        state: AppState,
        dir: std::path::PathBuf,
    }

    impl Setup {
        async fn new(name: &str) -> Self {
            let store = Arc::new(Store::default());
            let app = axum::Router::new()
                .route("/{index}/_doc/{id}", get(read).post(write).put(write))
                .route("/{index}/_update/{id}", post(update))
                .with_state(store.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let dir = std::env::temp_dir().join(format!("apiary-4698-{name}-{}-{}", std::process::id(), rand::random::<u32>()));
            std::fs::create_dir_all(&dir).unwrap();
            Self { store, state: crate::caller_limits_router_tests::state(&url), dir }
        }

        async fn upload(&self, key: &str, body: Body) -> Result<Value, StatusCode> {
            let query = UploadQuery { filename: "a.bin".into(), idempotency_key: key.into() };
            sample_into(&self.state, ("sub-a", "alice"), &query, &self.dir, 1 << 20, body).await.map(|Json(v)| v).map_err(|e| e.0)
        }

        fn files(&self) -> usize {
            std::fs::read_dir(&self.dir).unwrap().count()
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn a_retry_gets_the_same_receipt_and_another_submission_its_own() {
        let s = Setup::new("retry").await;
        let (a, b) = tokio::join!(s.upload("submission-1", Body::from("inert")), s.upload("submission-1", Body::from("inert")));
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(a["receipt"]["id"], b["receipt"]["id"]);
        assert_eq!((s.files(), s.store.receipts().len()), (1, 1));
        let again = s.upload("submission-1", Body::from("inert")).await.unwrap();
        assert_eq!(again["receipt"], json!({"id": a["receipt"]["id"], "state": "stored", "repeated": true}));
        assert_eq!(again["payload"]["new"], true, "the answer of the first attempt");
        // The same content submitted again on purpose: one object, two receipts.
        let second = s.upload("submission-2", Body::from("inert")).await.unwrap();
        assert_eq!(second["payload"]["new"], false);
        assert_eq!((s.files(), s.store.receipts().len()), (1, 2));
        // A key stands for its content, and refusing other content keeps nothing.
        assert_eq!(s.upload("submission-1", Body::from("other")).await.unwrap_err(), StatusCode::CONFLICT);
        assert_eq!((s.files(), s.store.receipts().len()), (1, 2));
        assert_eq!(s.upload("bad key", Body::from("inert")).await.unwrap_err(), StatusCode::BAD_REQUEST);
    }

    /// Two contents under one key at the same time: one is kept, with the
    /// receipt, and the other leaves no file behind.
    #[tokio::test]
    async fn one_key_never_keeps_two_contents() {
        let s = Setup::new("two").await;
        for round in 0..8 {
            let key = format!("submission-{round}");
            let (one, two) = (format!("one {round}"), format!("two {round}"));
            let (a, b) = tokio::join!(s.upload(&key, Body::from(one)), s.upload(&key, Body::from(two)));
            assert_eq!([a, b].into_iter().filter_map(Result::err).collect::<Vec<_>>(), [StatusCode::CONFLICT]);
            assert_eq!((s.files(), s.store.receipts().len()), (round + 1, round + 1));
        }
        assert!(s.store.receipts().iter().all(|(_, doc)| doc["state"] == "stored" && doc["sha256"] == doc["claimed_sha256"]));
    }

    /// The attempt that did not create the file finishes the receipt first.
    #[tokio::test]
    async fn new_is_kept_when_the_other_attempt_finishes_first() {
        let s = Setup::new("order").await;
        let es = &s.state.es;
        let doc = json!({"uploaded_at": "2026-12-27T12:00:00Z"});
        let first = upload_ledger::open(es, Kind::Sample, "sub-a", "submission-1", doc.clone()).await.unwrap();
        let second = upload_ledger::open(es, Kind::Sample, "sub-a", "submission-1", doc).await.unwrap();
        let sha = "a".repeat(64);
        assert!(second.complete(es, json!({"sha256": sha, "new": false})).await.unwrap());
        assert!(first.complete(es, json!({"sha256": sha, "new": true})).await.unwrap());
        assert_eq!(s.store.receipts()[0].1["new"], true);
    }

    #[tokio::test]
    async fn an_interrupted_submission_is_not_counted_and_a_retry_completes_it() {
        let s = Setup::new("interrupted").await;
        let broken = Body::from_stream(futures::stream::iter([Ok(axum::body::Bytes::from("in")), Err(std::io::Error::other("cut"))]));
        assert_eq!(s.upload("submission-1", broken).await.unwrap_err(), StatusCode::BAD_REQUEST);
        assert_eq!(s.files(), 0, "no temporary file left");
        assert_eq!(s.store.receipts()[0].1["state"], "pending");
        // Stored, then the search store fails before the receipt is completed.
        s.store.set(false, true);
        let stored = s.upload("submission-1", Body::from("inert")).await.unwrap();
        assert_eq!((stored["receipt"]["state"].as_str(), s.files()), (Some("pending"), 1));
        assert_eq!(s.store.receipts()[0].1["sha256"], Value::Null);
        s.store.set(false, false);
        let done = s.upload("submission-1", Body::from("inert")).await.unwrap();
        assert_eq!(done["receipt"]["state"], "stored");
        assert_eq!((s.files(), s.store.receipts().len()), (1, 1));
        // A refusal is not an interrupted upload.
        assert_eq!(s.upload("submission-9", Body::empty()).await.unwrap_err(), StatusCode::BAD_REQUEST);
        assert!(s.store.receipts().iter().any(|(_, doc)| doc["state"] == "refused"));
    }

    #[tokio::test]
    async fn without_a_receipt_nothing_is_stored() {
        let s = Setup::new("outage").await;
        s.store.set(true, false);
        assert_eq!(s.upload("submission-1", Body::from("inert")).await.unwrap_err(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(s.files(), 0);
        s.store.set(false, false);
        s.upload("submission-1", Body::from("inert")).await.unwrap();
        assert_eq!((s.files(), s.store.receipts().len()), (1, 1));
    }

    #[tokio::test]
    async fn attachments_are_parts_of_their_submission() {
        let s = Setup::new("parts").await;
        let mail = "From: a@example.test\r\nSubject: inert\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=x.bin\r\n\r\nattached inert bytes\r\n--b--\r\n";
        let first = s.upload("submission-1", Body::from(mail)).await.unwrap();
        s.upload("submission-1", Body::from(mail)).await.unwrap();
        let receipts = s.store.receipts();
        assert_eq!(receipts.len(), 2, "{receipts:?}");
        let parent = first["receipt"]["id"].as_str().unwrap();
        let part = &receipts.iter().find(|(id, _)| id.ends_with(&format!("{parent}-p0"))).expect("part").1;
        assert_eq!((part["parent_receipt"].as_str(), part["part"].as_u64(), part["state"].as_str()), (Some(parent), Some(0), Some("stored")));
        assert_eq!(s.files(), 2);
    }
}
