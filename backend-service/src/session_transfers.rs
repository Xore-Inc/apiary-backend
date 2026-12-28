//! `GET /api/v1/sessions/{id}/transfers` (APIARY#4664): every download and
//! upload a session's sensor reported, one row per attempt.
//!
//! Cowrie gives an attempt no id of its own, and a failed one no digest. So a
//! row is one reported event, and two events are never joined by URL or
//! address. What the sensor reported, whether the bytes are in the inventory
//! and whether the report came late are told apart. Nothing is fetched.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{session_scope, AppState};

const INVENTORY_INDEX: &str = "dashboard-payload-inventory-v1";
/// Events read per session; a session with more says so (`truncated`).
const MAX_EVENTS: usize = 1000;
const PAGE: usize = 50;

#[derive(Deserialize)]
pub struct TransfersQuery {
    #[serde(default)]
    after: String,
}

/// What makes one reported attempt: the sensor's time to the microsecond, its
/// session, the event and what it names. The same event delivered again has all
/// of them and is one row; `@timestamp` alone would merge a loop's retries.
/// The last part is a digest of what the event names: a page cursor carries the
/// key, and a URL can hold a password.
type Key = (String, String, String, String);

#[derive(Default)]
struct History {
    rows: BTreeMap<Key, Value>,
    /// Events that arrived more than once, past their first arrival.
    replayed: u64,
    /// When the sensor closed each session.
    closed: HashMap<String, String>,
    /// Digests of terminal recordings. The session's `payloads` tally counts
    /// them beside the transfers; they are not transferred files.
    terminal_logs: HashSet<String>,
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn sha256(value: &Value) -> Option<String> {
    let digest = text(value);
    (digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())).then(|| digest.to_ascii_lowercase())
}

/// A URL without the name and password in front of its host.
fn without_userinfo(url: &str) -> String {
    let start = url.find("://").map_or(0, |at| at + 3);
    let rest = &url[start..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..end].rfind('@') {
        Some(at) => format!("{}{}", &url[..start], &rest[at + 1..]),
        None => url.to_string(),
    }
}

/// An attacker's text as it is shown: no credentials in it.
fn shown(value: &Value) -> Option<String> {
    let raw = value.as_str().filter(|text| !text.is_empty())?;
    let words: Vec<String> = raw.split(' ').map(|word| if word.contains("://") { without_userinfo(word) } else { word.to_string() }).collect();
    Some(crate::secrets_boundary::redact_values(&words.join(" ")))
}

fn history(hits: &[Value]) -> History {
    let mut history = History::default();
    for hit in hits {
        let source = &hit["_source"];
        let record = &source["honeypot"];
        let session = text(&record["session"]).to_string();
        let at = Some(text(&record["timestamp"])).filter(|at| !at.is_empty()).unwrap_or_else(|| text(&source["@timestamp"])).to_string();
        let event = text(&record["eventid"]);
        let (direction, outcome) = match event {
            "cowrie.session.file_download" => ("download", "completed"),
            "cowrie.session.file_download.failed" => ("download", "failed"),
            "cowrie.session.file_upload" => ("upload", "completed"),
            "cowrie.session.closed" => {
                history.closed.insert(session, at);
                continue;
            }
            "cowrie.log.closed" => {
                history.terminal_logs.extend(sha256(&record["shasum"]));
                continue;
            }
            _ => continue,
        };
        // A failed attempt has no content, whatever its record carries.
        let digest = sha256(&record["shasum"]).filter(|_| outcome == "completed");
        let url = without_userinfo(text(&record["url"]));
        let url_shown = (!url.is_empty()).then(|| crate::secrets_boundary::redact_values(&url));
        let named = [text(&record["url"]), digest.as_deref().unwrap_or_default(), text(&record["filename"]), text(&record["destfile"])].join("\0");
        let key = (at.clone(), session.clone(), event.to_string(), Sha256::digest(named).iter().map(|b| format!("{b:02x}")).collect());
        let row = json!({
            "id": hit["_id"], "at": at, "session": session, "sensor": source["event"]["sensor"],
            "direction": direction, "outcome": outcome, "error": shown(&record["error"]), "url": url_shown,
            "name": shown(&record["filename"]), "destination": shown(&record["destfile"]), "sha256": digest,
            // Cowrie: the content was on its disk before this attempt.
            "seen_before": record["duplicate"].as_bool(),
            // Only a late event says so; an older sensor says nothing at all.
            "late": (record["late"] == true).then_some(true),
        });
        match history.rows.entry(key) {
            Entry::Vacant(free) => {
                free.insert(row);
            }
            // The same row whichever delivery the store names first.
            Entry::Occupied(mut kept) => {
                history.replayed += 1;
                if row["id"].as_str() < kept.get()["id"].as_str() {
                    kept.insert(row);
                }
            }
        }
    }
    history
}

impl History {
    /// The digests to look up in the inventory.
    fn digests(&self) -> HashSet<String> {
        self.rows.values().filter_map(|row| row["sha256"].as_str()).map(String::from).collect()
    }

    /// Writes each row's own capture status and session end; `inventory` holds
    /// the digests stored, and whether each is cut.
    fn complete(&mut self, inventory: &HashMap<String, bool>) {
        for row in self.rows.values_mut() {
            let capture = match row["sha256"].as_str() {
                None => "no_digest",
                Some(digest) => match inventory.get(digest) {
                    Some(false) => "stored",
                    Some(true) => "truncated",
                    None => "absent",
                },
            };
            row["capture"] = json!(capture);
            row["session_closed_at"] = json!(self.closed.get(row["session"].as_str().unwrap_or_default()));
        }
    }

    fn totals(&self) -> Value {
        let count = |wanted: fn(&Value) -> bool| self.rows.values().filter(|row| wanted(row)).count();
        json!({
            "attempts": self.rows.len(),
            "completed": count(|row| row["outcome"] == "completed"),
            "failed": count(|row| row["outcome"] == "failed"),
            "late": count(|row| row["late"] == true),
            "with_content": count(|row| row["sha256"].is_string()),
            "distinct_content": self.digests().len(),
            "replayed": self.replayed,
            "terminal_logs": self.terminal_logs.len(),
        })
    }
}

fn cursor(key: &Key) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json!(key).to_string())
}

fn after(text: &str) -> Option<Key> {
    serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).ok()?).ok()
}

fn store_failed(error: impl std::fmt::Display) -> (StatusCode, String) {
    tracing::error!(error = %error, "session transfer read failed");
    (StatusCode::BAD_GATEWAY, "session store unavailable".to_string())
}

fn hits(answer: &Value) -> Result<&Vec<Value>, (StatusCode, String)> {
    match answer["hits"]["hits"].as_array() {
        Some(hits) if answer["timed_out"] != true && crate::es::shards_failed(answer) == 0 => Ok(hits),
        _ => Err(store_failed("partial answer")),
    }
}

/// Which of `digests` the inventory holds, and whether each is cut.
async fn stored(state: &AppState, digests: HashSet<String>) -> Result<HashMap<String, bool>, (StatusCode, String)> {
    if digests.is_empty() {
        return Ok(HashMap::new());
    }
    let body = json!({"size": digests.len(), "_source": ["Truncated"], "query": {"ids": {"values": digests}}});
    let answer = state.es.search_index(&[INVENTORY_INDEX], body).await.map_err(store_failed)?;
    Ok(hits(&answer)?.iter().filter_map(|hit| Some((hit["_id"].as_str()?.to_string(), hit["_source"]["Truncated"] == true))).collect())
}

#[utoipa::path(
    get,
    path = "/api/v1/sessions/{id}/transfers",
    summary = "Every download and upload the session's sensor reported, one row per attempt, oldest first (APIARY#4664).",
    params(
        ("id" = inline(String), Path, description = "The sensor's own session id, or the flow id (`session.id`) of a record."),
        ("after" = inline(Option<String>), Query, description = "The `next` of the page before."),
    ),
    responses(
        (status = 200, description = "Success: `{session, rows: [{id, at, session, sensor, direction, outcome, error, url, name, destination, sha256, capture, seen_before, late, session_closed_at}], next, totals: {attempts, completed, failed, late, with_content, distinct_content, replayed, terminal_logs}, truncated}`. `outcome` is what the sensor reported; `capture` is `stored`, `truncated`, `absent` (not in the inventory) or `no_digest`; `late` is true or null (not said).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: not a session id or a `next` of this route.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such session.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// Readable by whoever reads the session itself.
pub async fn transfers(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(asked): Query<TransfersQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let refused = |what: &str| (StatusCode::BAD_REQUEST, what.to_string());
    let id = id.trim().to_string();
    if id.is_empty() || id.len() > 256 {
        return Err(refused("invalid session id"));
    }
    let from = match asked.after.as_str() {
        "" => Bound::Unbounded,
        text => Bound::Excluded(after(text).ok_or_else(|| refused("not a page cursor"))?),
    };
    let scope = session_scope::resolve(&state, &id).await.map_err(store_failed)?;
    if !scope.known {
        return Err((StatusCode::NOT_FOUND, "no such session".into()));
    }
    let body = json!({
        "size": MAX_EVENTS,
        "track_total_hits": true,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "_source": ["@timestamp", "event.sensor", "honeypot.eventid", "honeypot.session", "honeypot.timestamp", "honeypot.url",
            "honeypot.shasum", "honeypot.filename", "honeypot.destfile", "honeypot.error", "honeypot.duplicate", "honeypot.late"],
        "query": {"bool": {"filter": [scope.clause(), {"terms": {"honeypot.eventid": [
            "cowrie.session.file_download", "cowrie.session.file_download.failed", "cowrie.session.file_upload",
            "cowrie.session.closed", "cowrie.log.closed"]}}]}}
    });
    let answer = state.es.search_index(crate::es::EVENT_INDICES, body).await.map_err(store_failed)?;
    let found = hits(&answer)?;
    let truncated = answer["hits"]["total"]["value"].as_u64().unwrap_or_default() > found.len() as u64;
    let mut history = history(found);
    let inventory = stored(&state, history.digests()).await?;
    history.complete(&inventory);
    let mut page = history.rows.range((from, Bound::Unbounded));
    let shown: Vec<(&Key, &Value)> = page.by_ref().take(PAGE).collect();
    let next = page.next().and(shown.last()).map(|(key, _)| cursor(key));
    let rows: Vec<&Value> = shown.iter().map(|(_, row)| *row).collect();
    Ok(Json(json!({"session": id, "rows": rows, "next": next, "totals": history.totals(), "truncated": truncated})))
}

#[cfg(test)]
#[path = "session_transfers_tests.rs"]
mod tests;
