//! What became of a minted canarytoken: where it was put (APIARY#4474) and
//! taking it out of service at the token service (APIARY#4475).
//!
//! Both live on the token's own record, as `placements` and `retirement`
//! (stored, not indexed). Nothing is written to a record until one of the two
//! happens to it, so a token without them reads "placement unknown".
//!
//! A placement is either an administrator's word, or the decoy file writer's:
//! a bait credential's file was written and the written text names the token.
//! Neither says the file is still there, and a firing is not assigned to one.
//!
//! Retiring asks the token service for the token before and after the delete,
//! so a lost answer is settled by looking, not by assuming.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::canarytokens::{self, CANARY_INDEX};
use crate::es::WriteError;
use crate::trust::{ActorBinding, ActorField};
use crate::AppState;

type Refused = (StatusCode, String);

/// Kinds of place a token can be put, as the page offers them.
const CATEGORIES: &[(&str, &str)] = &[
    ("ssh_files", "SSH decoy files"),
    ("web_decoy", "Web decoy"),
    ("file_share", "File share or document store"),
    ("mail", "Mail"),
    ("endpoint", "Workstation or server"),
    ("code", "Code or configuration repository"),
    ("other", "Other"),
];
/// The kind of place the decoy file writer writes to.
const WRITTEN_CATEGORY: &str = "ssh_files";
const BY_OPERATOR: &str = "operator";
const BY_WRITER: &str = "receipt";

const MOST_PLACEMENTS: usize = 200;
const MOST_ATTEMPTS: usize = 20;
const MOST_TOKENS: usize = 10_000;
const LISTED_TOKENS: usize = 1_000;
const LISTED_FIRINGS: u64 = 50;
const WRITE_RETRIES: u32 = 8;
/// A retirement in progress is left alone this long: longer than its three
/// calls to the token service can take.
const BUSY_SECONDS: i64 = 90;

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn new_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn entries(record: &Value) -> impl Iterator<Item = &Value> {
    record["placements"].as_array().into_iter().flatten()
}

fn active(entry: &Value) -> bool {
    text(entry, "removed_at").is_empty()
}

pub fn retired(record: &Value) -> bool {
    !text(record, "retired_at").is_empty()
}

/// Whether a token is retired or may be: no new download, link or placement.
pub fn out_of_service(record: &Value) -> bool {
    retired(record) || matches!(text(&record["retirement"], "state"), "requested" | "unconfirmed")
}

/// What the list says about where a token is. It never says "not placed":
/// nothing measures that.
fn placement_text(record: &Value) -> String {
    match entries(record).filter(|e| active(e)).count() {
        0 if entries(record).next().is_some() => "removed".into(),
        0 => "unknown".into(),
        n => format!("{n} confirmed"),
    }
}

fn retirement_text(record: &Value) -> &'static str {
    if retired(record) {
        return "retired";
    }
    match text(&record["retirement"], "state") {
        "requested" => "being retired",
        "unconfirmed" => "retirement unconfirmed",
        "unavailable" => "retirement not done",
        _ => "",
    }
}

fn category_label(id: &str) -> &'static str {
    CATEGORIES.iter().find(|(key, _)| *key == id).map_or("Other", |(_, label)| label)
}

fn evidence(entry: &Value) -> String {
    let by = text(entry, "confirmed_by");
    if text(entry, "source") == BY_WRITER {
        format!("written by the decoy file writer, started by {by}")
    } else {
        format!("confirmed by {by}")
    }
}

/// The parts that are set, as one line.
fn line(parts: &[&str]) -> String {
    parts.iter().filter(|part| !part.is_empty()).copied().collect::<Vec<_>>().join(" · ")
}

fn placement_answer(entry: &Value) -> Value {
    json!({
        "about": line(&[category_label(text(entry, "category")), text(entry, "team"), &evidence(entry)]),
        "id": text(entry, "id"),
        "category": category_label(text(entry, "category")),
        "label": text(entry, "label"),
        "team": text(entry, "team"),
        "evidence": evidence(entry),
        "confirmedAt": text(entry, "confirmed_at"),
        "removedAt": text(entry, "removed_at"),
        "removedBy": text(entry, "removed_by"),
        "removedWhy": text(entry, "removed_why"),
    })
}

/// A short free text an operator types about a token. Paths, mail, IP and
/// host addresses and the token's own id are refused: they are never stored or
/// answered. A dotted word that ends in letters counts as a host name.
fn words(value: &str, field: &str, most: usize, token_id: &str) -> Result<String, Refused> {
    let value = value.trim();
    let bad = |why: String| Err((StatusCode::BAD_REQUEST, why));
    if value.chars().count() > most {
        return bad(format!("{field} must be at most {most} characters"));
    }
    // Line and direction marks are not control characters, but change how a line reads.
    if value.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')) {
        return bad(format!("{field} must be one line of text"));
    }
    let names_the_token = !token_id.is_empty() && value.to_lowercase().contains(&token_id.to_lowercase());
    if value.contains(['/', '\\', '@']) || names_the_token || names_a_host(value) {
        return bad(format!("{field} must not hold a path or an address"));
    }
    Ok(value.to_string())
}

/// Whether a word of the text is an IP address or looks like a host name.
fn names_a_host(value: &str) -> bool {
    value.split(|c: char| !(c.is_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))).any(|word| {
        let word = word.trim_matches(['.', ':', '-']);
        let bare = word.rsplit_once(':').filter(|(host, port)| host.contains('.') && port.parse::<u16>().is_ok()).map_or(word, |(host, _)| host);
        bare.parse::<std::net::IpAddr>().is_ok()
            || bare.rsplit_once('.').is_some_and(|(before, last)| {
                !before.is_empty() && !before.ends_with('.') && last.chars().count() >= 2 && last.chars().all(char::is_alphabetic)
            })
    })
}

fn push_placement(record: &mut Value, entry: Value) -> Result<(), Refused> {
    let mut list = record["placements"].as_array().cloned().unwrap_or_default();
    if list.len() >= MOST_PLACEMENTS {
        return Err((StatusCode::CONFLICT, "this token has the most placements a record holds".into()));
    }
    list.push(entry);
    record["placements"] = Value::Array(list);
    Ok(())
}

/// An administrator's confirmation. Confirming the same place again changes
/// nothing. Returns the entry and whether the record changed.
fn confirm(record: &mut Value, category: &str, label: &str, team: &str, by: &str, at: &str) -> Result<(Value, bool), Refused> {
    let same = |e: &&Value| {
        active(e) && text(e, "source") == BY_OPERATOR && text(e, "category") == category && text(e, "label").eq_ignore_ascii_case(label)
    };
    if let Some(entry) = entries(record).find(same) {
        return Ok((entry.clone(), false));
    }
    if out_of_service(record) {
        return Err((StatusCode::CONFLICT, "this token is retired or being retired".into()));
    }
    let entry = json!({
        "id": new_id("pl"), "source": BY_OPERATOR, "category": category, "label": label, "team": team,
        "confirmed_by": by, "confirmed_at": at,
    });
    push_placement(record, entry.clone())?;
    Ok((entry, true))
}

/// Ends the entries `which` picks; a removed entry stays in the history.
fn end(record: &mut Value, which: impl Fn(&Value) -> bool, by: &str, at: &str, why: &str) -> bool {
    let mut changed = false;
    for entry in record["placements"].as_array_mut().into_iter().flatten() {
        if active(entry) && which(entry) {
            entry["removed_by"] = json!(by);
            entry["removed_at"] = json!(at);
            entry["removed_why"] = json!(why);
            changed = true;
        }
    }
    changed
}

/// What a write of a bait file means for one token: earlier receipts of the
/// same file end, and a new one begins if the written text names the token.
fn written(record: &mut Value, same_file: &[String], credential: &str, names_it: bool, by: &str, at: &str) -> Result<bool, Refused> {
    let of_this_file =
        |e: &Value| text(e, "source") == BY_WRITER && same_file.iter().any(|id| id == text(e, "credential_id"));
    let mut changed = end(record, of_this_file, by, at, "the file was written again");
    if names_it && !out_of_service(record) {
        push_placement(
            record,
            json!({
                "id": new_id("pl"), "source": BY_WRITER, "category": WRITTEN_CATEGORY, "label": "bait credential file",
                "credential_id": credential, "confirmed_by": by, "confirmed_at": at,
            }),
        )?;
        changed = true;
    }
    Ok(changed)
}

/// Reads a token's record, changes it and writes it back, only if nobody else
/// wrote it in between; otherwise again on the fresh record.
async fn change<T>(
    state: &AppState,
    id: &str,
    mut apply: impl FnMut(&mut Value) -> Result<(bool, T), Refused>,
) -> Result<(Value, T), Refused> {
    let unreachable = |error: anyhow::Error| {
        tracing::warn!(%error, "canarytoken record not read or written");
        (StatusCode::BAD_GATEWAY, "the token records could not be read or written".to_string())
    };
    for _ in 0..WRITE_RETRIES {
        let (mut record, seq_no, primary_term) = state
            .es
            .get_doc_meta(CANARY_INDEX, id)
            .await
            .map_err(unreachable)?
            .ok_or((StatusCode::NOT_FOUND, "no such token".to_string()))?;
        let (changed, out) = apply(&mut record)?;
        if !changed {
            return Ok((record, out));
        }
        match state.es.index_doc_cas_listed(CANARY_INDEX, id, record.clone(), seq_no, primary_term).await {
            Ok(()) => return Ok((record, out)),
            Err(WriteError::Conflict) => continue,
            Err(WriteError::Other(error)) => return Err(unreachable(error)),
        }
    }
    Err((StatusCode::CONFLICT, "the token changed while it was being saved; try again".into()))
}

async fn account(binding: &ActorBinding, field: &str) -> Result<(String, String), Refused> {
    let username = binding.bind(field, ActorField::Username, "")?;
    Ok((binding.bind("actor_subject", ActorField::Subject, "")?, username))
}

#[derive(Deserialize)]
pub struct PlaceBody {
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub team: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/canarytokens/{id}/placements",
    summary = "Confirm where a canarytoken was put (APIARY#4474); administrators only, audited.",
    params(("id" = inline(String), Path, description = "Canarytoken id.")),
    request_body(content = inline(serde_json::Value), description = "`{category, label, team}`; `category` one of the detail answer's `categories`, `label` and `team` short names, never a path or an address."),
    responses(
        (status = 200, description = "`{changed, placement}`; `changed` is false when this place was already confirmed.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such token.", body = String, content_type = "text/plain"),
        (status = 409, description = "The token is retired or being retired.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn place(
    State(state): State<AppState>,
    binding: ActorBinding,
    Path(id): Path<String>,
    Json(body): Json<PlaceBody>,
) -> Result<Json<Value>, Refused> {
    let account = account(&binding, "confirmed_by").await?;
    // Refused input goes on the audit trail like any other attempt.
    let done = async {
        let category = body.category.trim();
        if !CATEGORIES.iter().any(|(key, _)| *key == category) {
            return Err((StatusCode::BAD_REQUEST, "unknown kind of place".into()));
        }
        let label = words(&body.label, "The name of the place", 80, &id)?;
        if label.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "The place needs a short name.".into()));
        }
        let team = words(&body.team, "The team", 40, &id)?;
        let at = now();
        change(&state, &id, |record| {
            confirm(record, category, &label, &team, &account.1, &at).map(|(entry, changed)| (changed, (entry, changed)))
        })
        .await
    }
    .await;
    canarytokens::record(&state, "canarytokens.place", account.clone(), id, done.is_ok());
    let (_, (entry, changed)) = done?;
    Ok(Json(json!({"changed": changed, "placement": placement_answer(&entry)})))
}

#[utoipa::path(
    post,
    path = "/api/v1/canarytokens/{id}/placements/{placement_id}/remove",
    summary = "Record that a placement is gone (APIARY#4474); it stays in the history. Administrators only, audited.",
    params(
        ("id" = inline(String), Path, description = "Canarytoken id."),
        ("placement_id" = inline(String), Path, description = "Placement id."),
    ),
    responses(
        (status = 200, description = "`{changed}`; false when it was already removed.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such token or placement.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn unplace(
    State(state): State<AppState>,
    binding: ActorBinding,
    Path((id, placement_id)): Path<(String, String)>,
) -> Result<Json<Value>, Refused> {
    let account = account(&binding, "removed_by").await?;
    let at = now();
    let done = change(&state, &id, |record| {
        if !entries(record).any(|e| text(e, "id") == placement_id) {
            return Err((StatusCode::NOT_FOUND, "no such placement".into()));
        }
        let changed = end(record, |e| text(e, "id") == placement_id, &account.1, &at, "removed by an administrator");
        Ok((changed, changed))
    })
    .await;
    canarytokens::record(&state, "canarytokens.unplace", account, id, done.is_ok());
    let (_, changed) = done?;
    Ok(Json(json!({"changed": changed})))
}

/// Called after the decoy file writer wrote `content` for a bait credential.
/// `same_file` are the credentials that wrote this file before, this one
/// included. A token is named when its id is in the text (its hostname and URL
/// carry it). Best effort: on a failure the placement stays unknown.
pub async fn record_write(state: &AppState, same_file: &[String], credential: &str, content: &str, account: (String, String)) {
    let found = state
        .es
        .search_index(&[CANARY_INDEX], json!({"size": MOST_TOKENS, "_source": ["id", "placements"]}))
        .await;
    let found = match found {
        Ok(found) => found,
        Err(error) => {
            tracing::warn!(%error, "placement receipt not recorded: the token records could not be read");
            return;
        }
    };
    let content = content.to_ascii_lowercase();
    for hit in found["hits"]["hits"].as_array().into_iter().flatten() {
        let token = &hit["_source"];
        let id = text(token, "id").to_string();
        let names_it = id.len() >= crate::credential_view::CANARY_ID_MIN_LEN && content.contains(&id.to_ascii_lowercase());
        let had_one = entries(token).any(|e| active(e) && same_file.iter().any(|c| c == text(e, "credential_id")));
        if !names_it && !had_one {
            continue;
        }
        let at = now();
        let done = change(state, &id, |record| {
            written(record, same_file, credential, names_it, &account.1, &at).map(|changed| (changed, changed))
        })
        .await;
        match done {
            Ok((_, false)) => {}
            Ok(_) => canarytokens::record(state, "canarytokens.place", account.clone(), id, true),
            Err((status, _)) => {
                tracing::warn!(%status, "placement receipt not recorded");
                canarytokens::record(state, "canarytokens.place", account.clone(), id, false);
            }
        }
    }
}

// --- Retiring ---

/// What the token service answered to a delete. The credential travels in the
/// request body only, never in an address, so no request line carries it.
#[derive(Debug, PartialEq)]
enum Answer {
    Deleted,
    /// Refused as unknown with this credential.
    Unknown,
    /// The request did not reach the service.
    NotSent,
    /// Sent, and it is not known whether it happened.
    Lost,
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Confirmed(&'static str),
    /// Nothing was deleted.
    Unavailable(&'static str),
    Unconfirmed,
    /// The service does not know the pair, which proves nothing here.
    Unclear,
}

const ACKNOWLEDGED: &str = "the token service acknowledged the delete";
const GONE: &str = "the token service no longer knows it, after a delete whose answer was lost";
const UNKNOWN_THERE: &str = "the token service does not know this token with the stored credential";
const NOT_REACHED: &str = "the token service could not be reached; nothing was changed";
const NO_ANSWER: &str = "a delete was sent and it is not known whether it happened";
const UNCLEAR: &str = "the token service does not know this token with the stored credential; whether an earlier delete removed it is unclear";

enum Claim {
    Done,
    Busy,
    Go(String),
}

/// Takes a token's retirement for one request. A second request while one runs
/// is only noted.
fn claim(record: &mut Value, by: &str, reason: &str, at: chrono::DateTime<chrono::Utc>) -> (bool, Claim) {
    if retired(record) {
        return (false, Claim::Done);
    }
    let old = record["retirement"].clone();
    let mut attempts = old["attempts"].as_array().cloned().unwrap_or_default();
    attempts.push(json!({"by": by, "at": at.to_rfc3339(), "reason": reason}));
    if attempts.len() > MOST_ATTEMPTS {
        attempts.drain(..attempts.len() - MOST_ATTEMPTS);
    }
    let running = text(&old, "state") == "requested"
        && chrono::DateTime::parse_from_rfc3339(text(&old, "attempted_at"))
            .is_ok_and(|since| (at - since.with_timezone(&chrono::Utc)).num_seconds() < BUSY_SECONDS);
    if running {
        record["retirement"]["attempts"] = Value::Array(attempts);
        return (true, Claim::Busy);
    }
    let operation = new_id("op");
    // An unfinished retirement keeps who asked for it first.
    let open = matches!(text(&old, "state"), "requested" | "unconfirmed");
    let first = |key: &str, value: String| if open { old[key].clone() } else { json!(value) };
    let mut next = Map::new();
    next.insert("state".into(), json!("requested"));
    next.insert("operation_id".into(), json!(operation));
    next.insert("requested_by".into(), first("requested_by", by.to_string()));
    next.insert("requested_at".into(), first("requested_at", at.to_rfc3339()));
    next.insert("reason".into(), first("reason", reason.to_string()));
    next.insert("attempted_at".into(), json!(at.to_rfc3339()));
    next.insert("attempts".into(), Value::Array(attempts));
    if let Some(value) = old.get("delete_sent_at") {
        next.insert("delete_sent_at".into(), value.clone());
    }
    record["retirement"] = Value::Object(next);
    (true, Claim::Go(operation))
}

/// Writes an operation's outcome, unless another operation has taken over or
/// the token is already retired.
fn finish(record: &mut Value, operation: &str, outcome: &Outcome, at: &str) -> bool {
    if retired(record) || text(&record["retirement"], "operation_id") != operation {
        return false;
    }
    let (state, note) = match outcome {
        Outcome::Confirmed(note) => ("confirmed", *note),
        Outcome::Unavailable(note) => ("unavailable", *note),
        Outcome::Unconfirmed => ("unconfirmed", NO_ANSWER),
        Outcome::Unclear => ("unconfirmed", UNCLEAR),
    };
    record["retirement"]["state"] = json!(state);
    record["retirement"]["outcome"] = json!(note);
    match outcome {
        Outcome::Confirmed(_) => {
            record["retirement"]["confirmed_at"] = json!(at);
            record["retired_at"] = json!(at);
            record["retired_by"] = record["retirement"]["requested_by"].clone();
        }
        // Nothing was deleted: no delete of this token is open.
        Outcome::Unavailable(_) => {
            if let Some(object) = record["retirement"].as_object_mut() {
                object.remove("delete_sent_at");
            }
        }
        Outcome::Unconfirmed | Outcome::Unclear => {}
    }
    true
}

struct Service {
    base: String,
    client: reqwest::Client,
}

impl Service {
    async fn delete(&self, id: &str, auth: &str) -> Answer {
        let sent = self.client.post(format!("{}/delete", self.base)).json(&json!({"token": id, "auth": auth})).send().await;
        match sent {
            Ok(answer) if answer.status().is_success() => Answer::Deleted,
            // The service's own refusal of an unknown token and credential
            // pair; any other 403 is not an answer about the token.
            Ok(answer) if answer.status() == reqwest::StatusCode::FORBIDDEN => match answer.text().await {
                Ok(body) if body.contains("Token not found") => Answer::Unknown,
                _ => Answer::Lost,
            },
            Ok(_) => Answer::Lost,
            Err(error) if error.is_connect() => Answer::NotSent,
            Err(_) => Answer::Lost,
        }
    }
}

/// Retires the token at the token service. A repeat on a retired token answers
/// the stored record; an unfinished retirement is settled by sending the delete
/// again, which the service answers either way.
pub async fn withdraw(state: &AppState, id: &str, by: &str, reason: &str) -> Result<Value, Refused> {
    let missing = |what: &str| (StatusCode::SERVICE_UNAVAILABLE, what.to_string());
    let stored = state
        .es
        .get_doc(CANARY_INDEX, id)
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "the token records could not be read".to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "no such token".to_string()))?;
    let reason = words(reason, "The reason", 200, id)?;
    if reason.is_empty() && stored["self_test"].as_bool() != Some(true) {
        return Err((StatusCode::BAD_REQUEST, "Say why the token is retired.".into()));
    }
    if retired(&stored) {
        return Ok(canarytokens::redact_record(stored));
    }
    // Everything that could stop this is checked before the claim, so a
    // misconfigured host leaves no retirement half done.
    let service = Service {
        base: canarytokens::base_url().ok_or_else(|| missing("canarytoken management is not configured on this host"))?,
        client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|_| missing("no client"))?,
    };
    let auth = canarytokens::open_secret(text(&stored, "auth_token"))
        .ok_or_else(|| missing("canary credential could not be read on this host"))?;

    retire_with(state, &service, &auth, id, by, &reason).await
}

/// [`withdraw`] once the service and the token's credential are known.
async fn retire_with(state: &AppState, service: &Service, auth: &str, id: &str, by: &str, reason: &str) -> Result<Value, Refused> {
    let at = chrono::Utc::now();
    let (record, claimed) = change(state, id, |record| Ok(claim(record, by, reason, at))).await?;
    let operation = match claimed {
        Claim::Done => return Ok(canarytokens::redact_record(record)),
        Claim::Busy => return Err((StatusCode::CONFLICT, "this token is being retired right now; look again shortly".into())),
        Claim::Go(operation) => operation,
    };

    // A delete sent earlier and not answered may have happened.
    let earlier = !text(&record["retirement"], "delete_sent_at").is_empty();
    // Written down before the delete leaves: after a crash the next request
    // knows that it may have happened.
    let sent = now();
    let (_, ours) = change(state, id, |record| {
        if text(&record["retirement"], "operation_id") != operation {
            return Ok((false, false));
        }
        record["retirement"]["delete_sent_at"] = json!(sent);
        Ok((true, true))
    })
    .await?;
    if !ours {
        return Err((StatusCode::CONFLICT, "another request took this retirement over".into()));
    }
    let outcome = match service.delete(id, auth).await {
        Answer::Deleted => Outcome::Confirmed(ACKNOWLEDGED),
        // "Unknown" means gone only for a pair the service itself handed
        // out; without that record it may never have matched.
        Answer::Unknown if earlier && !text(&record, "pair_issued_at").is_empty() => Outcome::Confirmed(GONE),
        Answer::Unknown if earlier => Outcome::Unclear,
        Answer::Unknown => Outcome::Unavailable(UNKNOWN_THERE),
        Answer::NotSent if !earlier => Outcome::Unavailable(NOT_REACHED),
        Answer::NotSent | Answer::Lost => Outcome::Unconfirmed,
    };
    let done = now();
    let (record, ()) = change(state, id, |record| Ok((finish(record, &operation, &outcome, &done), ()))).await?;
    if retired(&record) {
        return Ok(canarytokens::redact_record(record));
    }
    Err((StatusCode::BAD_GATEWAY, text(&record["retirement"], "outcome").to_string()))
}

// --- Reading ---

/// Every token record, without its credential, newest first, and whether that
/// is all of them.
async fn all_tokens(state: &AppState) -> Result<(Vec<Value>, bool), Refused> {
    let found = state
        .es
        .search_index(
            &[CANARY_INDEX],
            json!({"size": MOST_TOKENS, "track_total_hits": true, "_source": {"excludes": ["auth_token"]}}),
        )
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let mut records: Vec<Value> =
        found["hits"]["hits"].as_array().into_iter().flatten().map(|hit| hit["_source"].clone()).collect();
    records.sort_by(|a, b| text(b, "created_at").cmp(text(a, "created_at")));
    let complete = found["hits"]["total"]["value"].as_u64().is_none_or(|total| total <= records.len() as u64);
    Ok((records, complete))
}

/// The counts, over every token. Benchmark tokens are in none of them. A
/// place counts while it is not removed and its token is not retired.
fn totals(records: &[Value], complete: bool) -> Value {
    let real: Vec<&Value> = records.iter().filter(|r| r["self_test"].as_bool() != Some(true)).collect();
    let live: Vec<&&Value> = real.iter().filter(|r| !retired(r)).collect();
    let places = |r: &Value| entries(r).filter(|e| active(e)).count();
    let placed = live.iter().filter(|r| places(r) > 0).count();
    // One target per written file, or per kind and name an operator gave.
    let targets: std::collections::HashSet<String> = live
        .iter()
        .flat_map(|r| entries(r).filter(|e| active(e)))
        .map(|e| match text(e, "credential_id") {
            "" => format!("{}\n{}", text(e, "category"), text(e, "label").to_lowercase()),
            file => file.to_string(),
        })
        .collect();
    json!({
        "targets": targets.len(),
        "minted": real.len(),
        "retired": real.len() - live.len(),
        "placed": placed,
        "placementUnknown": live.len() - placed,
        "placements": live.iter().map(|r| places(r)).sum::<usize>(),
        "complete": complete,
        "asOf": now(),
    })
}

fn totals_text(totals: &Value) -> String {
    let n = |key: &str| totals[key].as_u64().unwrap_or(0);
    let mut out = format!(
        "{} minted, {} retired. Of the {} in service, {} with a confirmed placement ({} places, {} distinct targets) and {} with placement unknown. Benchmark tokens are not counted.",
        n("minted"),
        n("retired"),
        n("minted") - n("retired"),
        n("placed"),
        n("placements"),
        n("targets"),
        n("placementUnknown"),
    );
    if totals["complete"].as_bool() != Some(true) {
        out.push_str(" There are more tokens than were read: these numbers are lower bounds.");
    }
    out
}

/// A token as the list and its own page show it.
pub fn page_token(record: &Value) -> Value {
    let mut out = canarytokens::page_token(record);
    out["placement"] = json!(placement_text(record));
    out["retirement"] = json!(retirement_text(record));
    out
}

/// The token part of the canarytokens page: the newest tokens, the current
/// places and the counts over all of them. For administrators only.
pub async fn overview(state: &AppState) -> Result<Value, Refused> {
    let (records, complete) = all_tokens(state).await?;
    let counted = totals(&records, complete);
    let places: Vec<Value> = records
        .iter()
        .filter(|r| r["self_test"].as_bool() != Some(true) && !retired(r))
        .flat_map(|record| {
            entries(record).filter(|e| active(e)).map(|entry| {
                let mut row = placement_answer(entry);
                row["tokenId"] = json!(text(record, "id"));
                row["memo"] = json!(text(record, "memo"));
                row
            })
        })
        .collect();
    let mut note = totals_text(&counted);
    if records.len() > LISTED_TOKENS {
        note.push_str(&format!(" The newest {LISTED_TOKENS} tokens are listed."));
    }
    Ok(json!({
        "tokens": records.iter().take(LISTED_TOKENS).map(page_token).collect::<Vec<_>>(),
        "placements": places,
        "totals": counted,
        "totalsText": note,
    }))
}

/// What an unconfirmed retirement means and what to do about it, in the
/// words the token's page shows.
fn headline(state: &str, outcome: &str) -> String {
    if outcome.is_empty() {
        return state.to_string();
    }
    if outcome != NO_ANSWER && outcome != UNCLEAR {
        return format!("{state}: {outcome}");
    }
    let next = if outcome == UNCLEAR {
        " If the answer stays the same, treat the token as still working and remove the placed copies."
    } else {
        ""
    };
    format!(
        "{state}: {outcome}. It is not known whether the token still works, so nothing new can be downloaded or placed. \
         Choose Check again to ask the token service once more.{next}"
    )
}

fn retirement_answer(record: &Value) -> Value {
    let r = &record["retirement"];
    let started = r.is_object() || retired(record);
    if !started {
        return Value::Null;
    }
    let state = retirement_text(record);
    let outcome = text(r, "outcome");
    let by = if r.is_object() { text(r, "requested_by") } else { text(record, "retired_by") };
    json!({
        "state": state,
        "headline": headline(state, outcome),
        "about": line(&[&format!("asked by {by}"), text(r, "reason")]),
        "requestedAt": text(r, "requested_at"),
        "reason": text(r, "reason"),
        "retiredAt": text(record, "retired_at"),
        "attempts": r["attempts"].as_array().cloned().unwrap_or_default(),
    })
}

/// What the page may offer for this token.
fn actions(record: &Value) -> Value {
    json!({
        "place": !out_of_service(record),
        "retire": !retired(record),
        // A retirement that was asked for and is not confirmed.
        "recheck": out_of_service(record) && !retired(record),
        "replace": retired(record),
        "download": !out_of_service(record) && canarytokens::has_artifact(text(record, "token_type")),
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/canarytokens/{id}",
    summary = "One canarytoken with its placements, retirement and firings (APIARY#4474, #4475); administrators only.",
    params(("id" = inline(String), Path, description = "Canarytoken id.")),
    responses(
        (status = 200, description = "`{token, placements, retirement, actions, categories, replaces, replacedBy, firings: {total, rows}}`; `placements` includes the removed ones, `total` counts every firing on record.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such token.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed a query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn detail(State(state): State<AppState>, Path(id): Path<String>) -> Result<Json<Value>, Refused> {
    let failed = |error: anyhow::Error| (StatusCode::BAD_GATEWAY, error.to_string());
    let record = state
        .es
        .get_doc(CANARY_INDEX, &id)
        .await
        .map_err(failed)?
        .ok_or((StatusCode::NOT_FOUND, "no such token".to_string()))?;
    let record = canarytokens::redact_record(record);
    let self_test = record["self_test"].as_bool() == Some(true);
    let query = |sensor: Option<&str>| {
        let mut filter = vec![json!({"term": {"honeypot.token": id}})];
        if let Some(sensor) = sensor {
            filter.push(json!({"term": {"event.sensor": sensor}}));
        }
        json!({
            "size": LISTED_FIRINGS, "track_total_hits": true,
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
            "query": {"bool": {"filter": filter}},
        })
    };
    let fired = if self_test {
        state.es.search_index(&[canarytokens::SELF_TEST_INDEX_PATTERN], query(None)).await.map_err(failed)?
    } else {
        state.es.search(query(Some("canarytokens"))).await.map_err(failed)?
    };
    let rows: Vec<Value> = fired["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hit| {
            let mut row = if self_test {
                canarytokens::page_self_test(hit)
            } else {
                let row = serde_json::to_value(crate::events::row_from_hit(hit)).unwrap_or_default();
                canarytokens::page_trigger(&row)
            };
            // A benchmark firing is not an event of its own.
            row["hasEvent"] = json!(!self_test);
            row["about"] = json!(line(&[text(&row, "type"), text(&row, "srcIp"), text(&row, "location"), text(&row, "userAgent")]));
            row
        })
        .collect();
    let successors = state
        .es
        .search_index(&[CANARY_INDEX], json!({"size": 20, "_source": ["id", "replaces"], "query": {"match": {"replaces": id}}}))
        .await
        .map_err(failed)?;
    let replaced_by: Vec<&Value> = successors["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|hit| text(&hit["_source"], "replaces") == id)
        .map(|hit| &hit["_source"]["id"])
        .collect();
    Ok(Json(json!({
        "token": page_token(&record),
        "placements": entries(&record).map(placement_answer).collect::<Vec<_>>(),
        "retirement": retirement_answer(&record),
        "actions": actions(&record),
        "categories": CATEGORIES.iter().map(|(id, label)| json!({"value": id, "label": label})).collect::<Vec<_>>(),
        "replaces": text(&record, "replaces"),
        "replacedBy": replaced_by,
        "firings": {"total": fired["hits"]["total"]["value"].as_u64().unwrap_or(rows.len() as u64), "rows": rows},
    })))
}


#[cfg(test)]
#[path = "canary_lifecycle_tests.rs"]
mod tests;
