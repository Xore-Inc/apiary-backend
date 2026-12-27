//! APIARY#4373: every stored field of a payload or analysis record, as rows the
//! dashboard only has to show. Each leaf of each stored document is one row,
//! under a plain label and its stored path, whether or not anything knows the
//! field; a field a new worker or add-on writes appears without a change here.
//! Nothing is cut: a long answer is paged.
//!
//! What a reader is not shown is named, with the reason: file bytes; for a
//! viewer, passwords, credential pairs and canarytokens (the same scrub every
//! viewer answer goes through, run before a row exists, so a search cannot
//! probe them), our own addresses, and the records only an administrator
//! reads. The rows are `{path, value}`, which the answer-wide redaction cannot
//! judge, so the scrub here is the boundary.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::TimeDisplay;
use crate::trust::VerifiedActor;
use crate::AppState;

type Failure = (StatusCode, String);

const PAGE: usize = 100;
const MAX_PAGE: usize = 500;
/// A value longer than this, or with a line break, is shown as a block.
const BLOCK_AT: usize = 160;
/// The most stored documents read into one source; a source that holds more
/// says so.
const MAX_DOCS: usize = 500;

const HIDDEN: &str = "Not shown to your role: this holds a password, a credential pair or a canarytoken.";
const ADMIN_ONLY: &str = "Stored, and read by administrators only.";
const NONE_READABLE: &str = "Nothing this account may read is stored here.";

#[derive(Deserialize)]
pub struct FieldsQuery {
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub size: Option<usize>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub tz: Option<String>,
}

/// The stored documents of one record from one store.
struct Source {
    title: &'static str,
    doc: Option<Value>,
    note: String,
}

impl Source {
    fn one(title: &'static str, doc: Option<Value>) -> Self {
        let note = if doc.is_some() { String::new() } else { "Nothing is stored for this record.".into() };
        Source { title, doc, note }
    }

    /// `docs` as a list, or alone when the store holds one per record.
    fn found(title: &'static str, (mut docs, total): (Vec<Value>, u64)) -> Self {
        let cut = total > docs.len() as u64;
        let shown = docs.len();
        let doc = match docs.len() {
            0 => None,
            1 => docs.pop(),
            _ => Some(Value::Array(docs)),
        };
        let mut source = Source::one(title, doc);
        if cut {
            source.note = format!("Showing {shown} of {total} stored documents.");
        }
        source
    }

    /// Runs are read in the run list's own scope. For anyone but an
    /// administrator an empty answer is not an empty store, and says so
    /// without telling whether there is more.
    fn scoped(mut self, admin: bool) -> Self {
        if !admin && self.doc.is_none() {
            self.note = NONE_READABLE.into();
        }
        self
    }

    fn admin_only(title: &'static str) -> Self {
        Source { title, doc: None, note: ADMIN_ONLY.into() }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/record-fields/{kind}/{id}",
    summary = "Every stored field of one payload or analysis record, as display rows (#4373).",
    params(
        ("kind" = inline(String), Path, description = "payload, sandbox, ghidra, revdeck, cape, github-analysis, llm-analysis or ml-anomaly."),
        ("id" = inline(String), Path, description = "The payload hash, the sandbox job id or payload hash, or the document id."),
        ("offset" = inline(Option<usize>), Query, description = "First row of the page."),
        ("size" = inline(Option<usize>), Query, description = "Rows per page, default 100, at most 500."),
        ("q" = inline(Option<String>), Query, description = "Only rows whose path or value contains this, ignoring case."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "Success: `{sources: [{title, fields, note}], rows: [{id, source, label, path, value, state, block}], total, offset, size, next, prev, range_text, empty_text}`. `state` is `value`, `empty` or `redacted`; `next` and `prev` are offsets or null.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Unknown kind or unusable id.", body = String, content_type = "text/plain"),
        (status = 404, description = "No sandbox run with this job id is visible to the caller.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn fields(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((kind, id)): Path<(String, String)>,
    Query(q): Query<FieldsQuery>,
) -> Result<Json<Value>, Failure> {
    let subject = verified.as_ref().map(|Extension(v)| v.subject.clone());
    let sources = read(&state, headers, verified, &kind, id).await?;
    let time = crate::preferences::time_display(&state, subject.as_deref(), q.tz.as_deref()).await;
    Ok(Json(answer(&sources, &time, &q, crate::credential_view::accounts_only())))
}

async fn read(
    state: &AppState,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    kind: &str,
    id: String,
) -> Result<Vec<Source>, Failure> {
    let failed = |error: anyhow::Error| {
        tracing::warn!(error = %error, "record fields: read failed");
        (StatusCode::BAD_GATEWAY, "the record could not be read".to_string())
    };
    // The artifact and upload records have no read a viewer may use.
    let admin = verified.as_ref().is_some_and(|Extension(v)| v.role == crate::trust::Role::Admin);
    Ok(match kind {
        "payload" => {
            let hash = checked_hash(&id)?;
            let (inventory, analysis, yara, sample) = tokio::try_join!(
                hits(state, "dashboard-payload-inventory-v1", json!({"term": {"Hash": hash}})),
                hits(state, "dashboard-static-analysis-v1", json!({"term": {"Fingerprint": hash}})),
                hits(
                    state,
                    "yara-analysis-v1",
                    json!({"bool": {"minimum_should_match": 1, "should": [
                        {"term": {"file.hash.sha256": hash}},
                        {"term": {"file.hash.md5": hash}}
                    ]}}),
                ),
                artifacts(state, "dashboard-payload-bytes-v1", json!({"term": {"hash": hash}})),
            )
            .map_err(failed)?;
            let mut out = vec![
                Source::found("Payload inventory", inventory),
                Source::found("Static analysis", analysis),
                Source::found("YARA matches", yara),
                Source::found("Stored sample", sample),
            ];
            out.push(if admin {
                Source::found("Uploads", hits(state, crate::payload_upload::UPLOADS_INDEX, json!({"term": {"sha256": hash}})).await.map_err(failed)?)
            } else {
                Source::admin_only("Uploads")
            });
            out.push(Source::found("Analysis runs", runs(state, &headers, verified.as_ref(), &hash).await.map_err(failed)?).scoped(admin));
            out
        }
        "sandbox" => {
            let jobs: Vec<Value>;
            let run = if let Some(sha) = crate::detail::sandbox_sha_key(&id) {
                let actor = crate::workbench_api::require_actor(&headers).ok();
                let scope = actor
                    .as_deref()
                    .map(|name| crate::workbench_api::run_list_scope(verified.as_ref().map(|v| &v.0), name));
                let found = crate::payload_sandbox::all(state, &sha, scope, MAX_DOCS).await.map_err(failed)?;
                jobs = found.0.iter().map(|doc| doc["sandbox"]["job"].clone()).filter(Value::is_string).collect();
                Source::found("Sandbox runs", found).scoped(admin)
            } else {
                // The page's own handler, so a run stays visible only to who may see it.
                let Json(doc) =
                    crate::detail::sandbox_run(State(state.clone()), headers, verified, Path(id)).await?;
                jobs = doc["sandbox"]["job"].as_str().map(|job| json!(job)).into_iter().collect();
                Source::one("Sandbox run", Some(doc))
            };
            let files = if !admin {
                Source::admin_only("Exported files")
            } else {
                let found = artifacts(state, "sandbox-export-artifacts-v1", json!({"terms": {"job": jobs}})).await.map_err(failed)?;
                Source::found("Exported files", found)
            };
            vec![run, files]
        }
        "ghidra" => {
            let hash = checked_hash(&id)?;
            let found = hits(state, "ghidra-analysis-v1", json!({"term": {"file.hash.sha256": hash}}))
                .await
                .map_err(failed)?;
            let files = if !admin {
                Source::admin_only("Report files")
            } else {
                let found = artifacts(state, "ghidra-report-artifacts-v1", json!({"term": {"sha256": hash}})).await.map_err(failed)?;
                Source::found("Report files", found)
            };
            vec![Source::found("Ghidra analysis", found), files]
        }
        "revdeck" | "cape" | "github-analysis" => {
            let hash = checked_hash(&id)?;
            let (title, index, key) = match kind {
                "revdeck" => ("RevDeck analysis", "revdeck-analysis-v1", "revdeck"),
                "cape" => ("CAPE analysis", "cape-analysis-v1", "cape"),
                _ => ("GitHub analysis", "github-analysis-v1", "github_analysis"),
            };
            let doc = state.es.get_doc(index, &format!("{key}:{hash}")).await.map_err(failed)?;
            vec![Source::one(title, doc)]
        }
        "llm-analysis" | "ml-anomaly" => {
            let (title, store) = match kind {
                "llm-analysis" => ("LLM analysis", "llm-analysis"),
                _ => ("ML anomaly", "ml-anomalies"),
            };
            let (status, Json(doc)) =
                crate::entity_details::store_detail(State(state.clone()), Path((store.to_string(), id.clone()))).await?;
            let mut out = vec![Source::one(title, (status == StatusCode::OK).then_some(doc))];
            if kind == "ml-anomaly" {
                let decision = state.es.get_doc(crate::detail::ML_ACK_INDEX, &id).await.map_err(failed)?;
                out.push(Source::one("Analyst decision", decision));
            }
            out
        }
        _ => return Err((StatusCode::BAD_REQUEST, "unknown record kind".into())),
    })
}

/// Stored files without their content, which is named in its place.
async fn artifacts(state: &AppState, index: &str, query: Value) -> anyhow::Result<(Vec<Value>, u64)> {
    let body = json!({"size": MAX_DOCS, "track_total_hits": true, "_source": {"excludes": ["data_base64"]}, "query": query});
    let result = state.es.search_index(&[index], body).await?;
    Ok(name_bytes((sources_of(&result), total_of(&result))))
}

/// Puts the content's field back, so it has its row; the value is never read.
fn name_bytes((mut docs, total): (Vec<Value>, u64)) -> (Vec<Value>, u64) {
    for doc in &mut docs {
        if let Some(map) = doc.as_object_mut().filter(|map| map.get("too_large") != Some(&Value::Bool(true))) {
            map.insert("data_base64".into(), Value::Bool(true));
        }
    }
    (docs, total)
}

/// The run search. A run's tag history says who added and removed each tag,
/// which only administrators read (APIARY#4399, `run_tags`).
fn runs_body(administrator: bool, filter: Value) -> Value {
    let mut body = json!({
        "size": crate::workbench_domain::MAX_RUNS,
        "track_total_hits": true,
        "sort": [{"created_at": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"bool": {"filter": filter}},
    });
    if !administrator {
        body["_source"] = json!({"excludes": ["tag_log"]});
    }
    body
}

/// The payload's analysis runs as stored, newest first, in the run list's own
/// scope: an administrator reads every account's runs, anyone else their own.
async fn runs(
    state: &AppState,
    headers: &HeaderMap,
    verified: Option<&Extension<VerifiedActor>>,
    hash: &str,
) -> anyhow::Result<(Vec<Value>, u64)> {
    let Ok(actor) = crate::workbench_api::require_actor(headers) else {
        return Ok((Vec::new(), 0));
    };
    let scope = crate::workbench_api::run_list_scope(verified.map(|Extension(v)| v), &actor);
    let filter = crate::workbench_es::runs_filter(scope, hash, None, crate::workbench_es::Archived::Include);
    let body = runs_body(scope == crate::workbench_es::RunScope::AllAccounts, json!(filter));
    let result = state.es.search_index(&[crate::workbench_es::RUNS_INDEX], body).await?;
    Ok((sources_of(&result), total_of(&result)))
}

fn sources_of(result: &Value) -> Vec<Value> {
    result["hits"]["hits"]
        .as_array()
        .map(|hits| hits.iter().map(|hit| hit["_source"].clone()).collect())
        .unwrap_or_default()
}

fn total_of(result: &Value) -> u64 {
    result["hits"]["total"]["value"].as_u64().unwrap_or(0)
}

async fn hits(state: &AppState, index: &str, query: Value) -> anyhow::Result<(Vec<Value>, u64)> {
    let body = json!({"size": MAX_DOCS, "track_total_hits": true, "query": query});
    let result = state.es.search_index(&[index], body).await?;
    Ok((sources_of(&result), total_of(&result)))
}

fn checked_hash(id: &str) -> Result<String, Failure> {
    let hash = crate::payload_paths::canonical_key(id);
    if matches!(hash.len(), 32 | 64) && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(hash)
    } else {
        Err((StatusCode::BAD_REQUEST, "not a payload hash".into()))
    }
}

struct Row {
    source: &'static str,
    path: String,
    label: String,
    value: String,
    state: &'static str,
}

struct Walk<'a> {
    source: &'static str,
    time: &'a TimeDisplay,
    viewer: bool,
    out: Vec<Row>,
}

impl Walk<'_> {
    fn row(&mut self, path: &str, value: String, state: &'static str) {
        let (mut path, mut value, mut state) = (path.to_string(), value, state);
        if self.viewer {
            // Canarytoken names go before the row exists, as our own addresses
            // do: the search below runs over what is sent, or a part of an id
            // would answer it.
            if let std::borrow::Cow::Owned(clean) = crate::canary_values::blank_now(&value) {
                (value, state) = (clean, "redacted");
            }
            if let std::borrow::Cow::Owned(clean) = crate::canary_values::blank_now(&path) {
                path = clean;
            }
            // Our own addresses, in a value or in a key.
            if let std::borrow::Cow::Owned(masked) = crate::dashboard::mask_own_addresses(&value) {
                (value, state) = (masked, "redacted");
            }
            if let std::borrow::Cow::Owned(masked) = crate::dashboard::mask_own_addresses(&path) {
                path = masked;
            }
        }
        let label = label(&path);
        self.out.push(Row { source: self.source, path, label, value, state })
    }

    /// `safe` is what this reader may see of `value`; `None` is nothing.
    fn value(&mut self, path: &str, value: &Value, safe: Option<&Value>) {
        // A password stays one under a `_b64` name, where the scrub does not
        // look.
        let coded = last_key(path).strip_suffix("_b64").is_some_and(crate::credential_view::is_secret_key);
        let Some(safe) = safe.filter(|_| !(self.viewer && coded)) else {
            return self.row(path, HIDDEN.into(), "left_out");
        };
        match (value, safe) {
            (Value::Object(map), Value::Object(kept)) if !map.is_empty() => {
                for (key, inner) in map {
                    let next = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                    if key == "data_base64" {
                        self.row(&next, bytes_left_out(map), "left_out");
                        continue;
                    }
                    self.value(&next, inner, kept.get(key));
                }
            }
            (Value::Array(list), Value::Array(kept)) if list.iter().any(|item| item.is_object() || item.is_array()) => {
                // Entries taken out shift the ones behind them, so what is
                // left is shown by itself, with the number that is not.
                let whole = list.len() == kept.len();
                for (index, inner) in kept.iter().enumerate() {
                    let original = if whole { &list[index] } else { inner };
                    self.value(&format!("{path}[{index}]"), original, Some(inner));
                }
                if !whole {
                    let gone = list.len().saturating_sub(kept.len());
                    self.row(path, format!("{gone} of {} entries: {HIDDEN}", list.len()), "left_out");
                }
            }
            _ => self.leaf(path, safe, value != safe),
        }
    }

    fn leaf(&mut self, path: &str, value: &Value, changed: bool) {
        let marked = |text: &str| changed || text.contains(crate::secrets_boundary::REDACT_MARKER);
        match value {
            Value::Null => self.row(path, "no value (null)".into(), "empty"),
            Value::String(text) if text.is_empty() => self.row(path, "empty text".into(), "empty"),
            Value::Object(map) if map.is_empty() => self.row(path, "empty object".into(), "empty"),
            Value::Array(list) if list.is_empty() => self.row(path, "empty list".into(), "empty"),
            Value::Array(list) => {
                let joined: Vec<String> = list.iter().map(|item| plain(path, item, self.time)).collect();
                let joined = joined.join("\n");
                let state = if marked(&joined) { "redacted" } else { "value" };
                self.row(path, joined, state)
            }
            Value::String(text) => match decoded(path, text) {
                Some(mut bytes) => {
                    let mut changed = changed;
                    // The scrub did not see inside the coded text.
                    if self.viewer {
                        if let Some(clean) = crate::credential_view::redact_login_message(&bytes) {
                            (bytes, changed) = (clean, true);
                        }
                    }
                    self.row(path, bytes, if changed { "redacted" } else { "value" });
                    if let Some(row) = self.out.last_mut() {
                        row.label.push_str(" (decoded from base64)");
                    }
                }
                None => {
                    let state = if marked(text) { "redacted" } else { "value" };
                    self.row(path, plain(path, value, self.time), state)
                }
            },
            scalar => {
                let state = if changed { "redacted" } else { "value" };
                self.row(path, plain(path, scalar, self.time), state)
            }
        }
    }
}

/// Why a file's bytes are not a value here, with what the record stores about
/// them. Only the stored sample is kept under its own checksum (`hash`).
fn bytes_left_out(doc: &serde_json::Map<String, Value>) -> String {
    let size = match doc.get("size_bytes").and_then(Value::as_u64) {
        Some(n) => format!("{} ({n} bytes)", crate::display::bytes(n)),
        None => "none is stored for this file".into(),
    };
    let checksum = match doc.get("hash").and_then(Value::as_str) {
        Some(hash) if hash.len() == 64 => format!("SHA-256 {hash}"),
        Some(hash) => hash.to_string(),
        None => "none is stored for this file".into(),
    };
    format!("Not written into this table: the raw bytes of a captured or produced file. Size: {size}. Checksum: {checksum}.")
}

/// A `*_b64` field as the text it carries; bytes that are no text show as
/// replacement characters.
fn decoded(path: &str, text: &str) -> Option<String> {
    use base64::Engine;
    if !last_key(path).ends_with("_b64") {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(text).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// One scalar as an operator reads it. The stored form stays in brackets
/// wherever the reading differs from it.
fn plain(path: &str, value: &Value, time: &TimeDisplay) -> String {
    let key = last_key(path).to_ascii_lowercase();
    match value {
        Value::Null => "no value (null)".into(),
        Value::Bool(flag) => if *flag { "yes" } else { "no" }.into(),
        Value::String(text) if is_timestamp(text) => format!("{} (stored {text})", time.absolute(text)),
        Value::String(text) => text.clone(),
        Value::Number(number) => match number.as_u64() {
            Some(n) if n >= 1000 && key.ends_with("_ms") => {
                format!("{} (stored {n})", crate::display::duration_ms(n as i64))
            }
            Some(n) if n >= 1024 && (key.ends_with("bytes") || key == "size") => {
                format!("{} (stored {n})", crate::display::bytes(n))
            }
            _ => number.to_string(),
        },
        other => other.to_string(),
    }
}

fn is_timestamp(text: &str) -> bool {
    text.len() >= 19
        && text.as_bytes().get(10) == Some(&b'T')
        && chrono::DateTime::parse_from_rfc3339(text).is_ok()
}

/// `a.b[2].created_at` -> `created_at`.
fn last_key(path: &str) -> &str {
    let tail = path.rsplit('.').next().unwrap_or(path);
    tail.split('[').next().unwrap_or(tail)
}

/// `created_at` -> `Created at`, `StaticRiskScore` -> `Static risk score`.
fn label(path: &str) -> String {
    let key = last_key(path);
    let mut words = String::new();
    let mut previous_lower = false;
    for ch in key.chars() {
        if matches!(ch, '_' | '-' | '@') {
            words.push(' ');
            previous_lower = false;
            continue;
        }
        if ch.is_uppercase() && previous_lower {
            words.push(' ');
        }
        previous_lower = ch.is_lowercase() || ch.is_ascii_digit();
        words.extend(ch.to_lowercase());
    }
    let words = words.trim();
    let mut chars = words.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => "Value".into(),
    }
}

fn answer(sources: &[Source], time: &TimeDisplay, q: &FieldsQuery, viewer: bool) -> Value {
    let mut rows = Vec::new();
    let mut summaries = Vec::new();
    for source in sources {
        let before = rows.len();
        if let Some(doc) = &source.doc {
            let mut safe = doc.clone();
            if viewer {
                crate::credential_view::strip_secrets(&mut safe);
            }
            let mut walk = Walk { source: source.title, time, viewer, out: Vec::new() };
            walk.value("", doc, Some(&safe));
            rows.append(&mut walk.out);
        }
        summaries.push(json!({
            "title": source.title,
            "fields": rows.len() - before,
            "note": source.note,
        }));
    }
    let needle = q.q.as_deref().unwrap_or("").trim().to_lowercase();
    if !needle.is_empty() {
        rows.retain(|row| {
            row.path.to_lowercase().contains(&needle) || row.value.to_lowercase().contains(&needle)
        });
    }
    let size = q.size.unwrap_or(PAGE).clamp(1, MAX_PAGE);
    let total = rows.len();
    let offset = q.offset.unwrap_or(0).min(total.saturating_sub(1) / size * size);
    let page: Vec<Value> = rows
        .iter()
        .enumerate()
        .skip(offset)
        .take(size)
        .map(|(index, row)| {
            json!({
                "id": index.to_string(),
                "source": row.source,
                "label": row.label,
                "path": row.path,
                "value": row.value,
                "state": row.state,
                "block": row.value.len() > BLOCK_AT || row.value.contains('\n'),
            })
        })
        .collect();
    let end = offset + page.len();
    json!({
        "sources": summaries,
        "rows": page,
        "total": total,
        "offset": offset,
        "size": size,
        "next": (end < total).then_some(end),
        "prev": (offset > 0).then(|| offset.saturating_sub(size)),
        "range_text": if total == 0 { String::new() } else { format!("{}–{end} of {} fields", offset + 1, crate::display::count(total as u64)) },
        "empty_text": match () {
            _ if !needle.is_empty() => "No field matches this text.",
            _ if sources.iter().all(|source| source.doc.is_none()) => {
                if sources.iter().any(|source| source.note == NONE_READABLE) {
                    "Nothing this account may read is stored for this record."
                } else {
                    "Nothing is stored for this record."
                }
            }
            _ => "The record has no fields.",
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(doc: Value, q: FieldsQuery) -> Value {
        let sources = [Source::one("Test", Some(doc)), Source::one("Absent", None)];
        answer(&sources, &TimeDisplay::absolute_utc(), &q, false)
    }

    fn viewer(doc: Value, q: Option<&str>) -> Value {
        let q = FieldsQuery { q: q.map(String::from), ..all() };
        answer(&[Source::one("Test", Some(doc))], &TimeDisplay::absolute_utc(), &q, true)
    }

    fn row<'a>(out: &'a Value, path: &str) -> &'a Value {
        out["rows"].as_array().unwrap().iter().find(|r| r["path"] == path).unwrap_or_else(|| panic!("no row {path}: {out}"))
    }

    #[test]
    fn a_viewer_reads_no_secret_and_is_told_what_is_left_out() {
        let _own = crate::dashboard::override_self_ips("203.0.113.9");
        let token = "abcdefghijklmnopqrstuvwxy";
        let doc = json!({
            "login": {"password": "s3cret-one", "username": "root"},
            "credentials": ["root / s3cret-two"],
            "kinds": {"credential": ["root:s3cret-three"]},
            "iocs": [{"kind": "password", "value": "s3cret-four"}, {"kind": "url", "value": "http://x"}],
            "note": "login attempt [root/s3cret-five] failed",
            "fire": {"sensor": "canarytokens", "token_type": "dns", "token": token},
            "peer": "connect to 203.0.113.9:443",
        });
        let out = viewer(doc.clone(), None);
        let text = out.to_string();
        // No message here quotes what it looks for: it would be the planted
        // password in a test log.
        for (index, planted) in ["s3cret", token, "203.0.113.9"].into_iter().enumerate() {
            assert!(!text.contains(planted), "planted value {index} reached a viewer");
        }
        for path in ["login.password", "kinds.credential", "fire.token", "iocs"] {
            assert_eq!(row(&out, path)["state"], "left_out", "{path}");
        }
        assert_eq!(row(&out, "login.username")["value"], "root");
        assert_eq!(row(&out, "iocs[0].value")["value"], "http://x");
        assert_eq!(row(&out, "peer")["state"], "redacted");
        // A search answers from what is shown, so it cannot probe the rest.
        assert_eq!(viewer(doc.clone(), Some("s3cret"))["total"], 0);
        let admin = rows(doc, all());
        assert_eq!(row(&admin, "login.password")["value"], "s3cret-one");
        assert_eq!(row(&admin, "peer")["value"], "connect to 203.0.113.9:443");

        use base64::Engine;
        let code = |text: &str| base64::engine::general_purpose::STANDARD.encode(text);
        let coded = json!({"password_b64": code("s3cret-six"), "body_b64": code("login attempt [root/s3cret-seven] failed")});
        let out = viewer(coded, None);
        assert_eq!(row(&out, "password_b64")["state"], "left_out");
        assert_eq!(row(&out, "body_b64")["state"], "redacted");
        assert!(!out.to_string().contains("s3cret"), "a coded password reached a viewer");
    }

    #[test]
    fn file_bytes_are_named_and_base64_fields_are_read() {
        let (docs, total) = name_bytes((vec![json!({"filename": "a.bin", "size_bytes": 3}), json!({"too_large": true})], 2));
        let out = rows(json!({"files": docs, "body": {"preview_b64": "aGVsbG8="}}), all());
        assert_eq!(total, 2);
        assert_eq!(row(&out, "files[0].data_base64")["state"], "left_out");
        let named = row(&out, "files[0].data_base64")["value"].as_str().unwrap();
        assert!(named.contains("(3 bytes)") && named.contains("Checksum: none"), "{named}");
        assert!(!out["rows"].as_array().unwrap().iter().any(|r| r["path"] == "files[1].data_base64"));
        assert_eq!(row(&out, "body.preview_b64")["value"], "hello");
        assert_eq!(row(&out, "body.preview_b64")["label"], "Preview b64 (decoded from base64)");
    }

    #[test]
    fn only_an_administrators_rows_carry_the_tag_history() {
        assert_eq!(runs_body(false, json!([]))["_source"], json!({"excludes": ["tag_log"]}));
        assert!(runs_body(true, json!([])).get("_source").is_none());
    }

    #[test]
    fn a_source_holding_more_than_is_read_says_so() {
        let source = Source::found("Runs", (vec![json!({"a": 1})], 9));
        assert_eq!(source.note, "Showing 1 of 9 stored documents.");
        assert_eq!(Source::admin_only("Uploads").note, ADMIN_ONLY);
        // Runs are read in the reader's own scope, so an empty answer to
        // anyone else does not claim that nothing is stored.
        let runs = || Source::found("Analysis runs", (Vec::new(), 0));
        assert_eq!(runs().scoped(true).note, "Nothing is stored for this record.");
        assert_eq!(runs().scoped(false).note, NONE_READABLE);
        let out = answer(&[runs().scoped(false)], &TimeDisplay::absolute_utc(), &serde_json::from_value(json!({})).unwrap(), false);
        assert_eq!(out["empty_text"], "Nothing this account may read is stored for this record.");
    }

    fn all() -> FieldsQuery {
        FieldsQuery { offset: None, size: Some(500), q: None, tz: None }
    }

    #[test]
    fn every_leaf_of_an_unknown_record_gets_a_row() {
        let doc = json!({
            "new_addon": {"nested": [{"a": 1}, {"a": [2, 3]}], "Some-Flag": false},
            "nothing": null, "blank": "", "none": [], "bare": {},
        });
        let out = rows(doc, all());
        let paths: Vec<&str> = out["rows"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
        for path in ["new_addon.nested[0].a", "new_addon.nested[1].a", "new_addon.Some-Flag", "nothing", "blank", "none", "bare"] {
            assert!(paths.contains(&path), "{path} has no row: {paths:?}");
        }
        assert_eq!(out["total"], 7);
        assert_eq!(out["sources"][0]["fields"], 7);
        assert_eq!(out["sources"][1]["note"], "Nothing is stored for this record.");
        let none = answer(&[Source::one("Absent", None)], &TimeDisplay::absolute_utc(), &all(), false);
        assert_eq!(none["empty_text"], "Nothing is stored for this record.");
    }

    #[test]
    fn empty_and_redacted_values_are_told_apart() {
        let out = rows(json!({"a": "", "b": format!("user {}", crate::secrets_boundary::REDACT_MARKER)}), all());
        assert_eq!(out["rows"][0]["state"], "empty");
        assert_eq!(out["rows"][1]["state"], "redacted");
    }

    #[test]
    fn values_are_readable_and_keep_the_stored_form() {
        let out = rows(
            json!({"duration_ms": 65000, "size_bytes": 4096, "done": true, "StaticRiskScore": 3}),
            all(),
        );
        let row = |path: &str| out["rows"].as_array().unwrap().iter().find(|r| r["path"] == path).unwrap().clone();
        assert_eq!(row("duration_ms")["value"], "1 m 5 s (stored 65000)");
        assert_eq!(row("size_bytes")["value"], "4.0 KB (stored 4096)");
        assert_eq!(row("done")["value"], "yes");
        assert_eq!(row("StaticRiskScore")["label"], "Static risk score");
    }

    #[test]
    fn long_records_are_paged_and_searched_without_cutting() {
        let long = "x".repeat(10_000);
        let doc = json!({"list": (0..250).map(|n| json!({"n": n})).collect::<Vec<_>>(), "long": long});
        let first = rows(doc.clone(), FieldsQuery { offset: None, size: None, q: None, tz: None });
        assert_eq!((first["total"].clone(), first["next"].clone(), first["prev"].clone()), (json!(251), json!(100), Value::Null));
        let found = rows(doc.clone(), FieldsQuery { offset: None, size: None, q: Some("LONG".into()), tz: None });
        assert_eq!(found["rows"][0]["value"].as_str().unwrap().len(), 10_000);
        assert_eq!(found["rows"][0]["block"], true);
        let past = rows(doc, FieldsQuery { offset: Some(9_999), size: Some(100), q: None, tz: None });
        assert_eq!(past["offset"], 200);
    }
}
