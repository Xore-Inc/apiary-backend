//! Analysts' notes on exact moments of a finished sandbox run (APIARY#4666).
//!
//! A note holds on to what it was written on: an event of the recorded feed, a
//! screen frame, or a time, each with the revision (SHA-256) of that file. When
//! the file is replaced or gone the note says so and is never moved to another
//! place. Verified administrators only, on runs in their scope. Notes live in an
//! index of their own, so no run answer, share link, export, search or model
//! input holds them; they go when retention deletes their run.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::audit::AuditEvent;
use crate::es::WriteError;
use crate::trust::{Role, VerifiedActor};
use crate::workbench_api::{require_actor, run_list_scope, share_write_scope};
use crate::workbench_domain::WorkbenchRun;
use crate::workbench_es;
use crate::AppState;

pub const NOTES_INDEX: &str = "dashboard-workbench-run-notes-v1";
const MAX_CHARS: usize = 1000;
/// Removed ones included, so a run's document stays bounded.
const MAX_NOTES: usize = 200;
const MAX_HISTORY: usize = 20;
const FEED_CAP: u64 = 50 << 20;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Anchor {
    /// This event of the feed, counted in the file's order from 0, hello and
    /// end lines not counted.
    Event { index: usize },
    /// A screen frame the run kept (`shot-NN`, `dom-NNN-<target>`).
    Frame {
        shot: String,
        #[serde(default)]
        at_ms: u64,
    },
    /// Only a time: less precise, for a moment without an event or a frame.
    Time { at_ms: u64 },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Version {
    pub text: String,
    pub by: String,
    pub at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Note {
    pub id: String,
    pub analyzer_id: String,
    pub anchor: Anchor,
    pub revision: String,
    /// Milliseconds after the recording's first event.
    pub at_ms: u64,
    /// Where the noted stretch ends, when the note is about more than a moment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_ms: Option<u64>,
    pub text: String,
    pub created_by: String,
    pub created_at: String,
    /// Counts the edits; an edit names the one it was made on.
    pub version: u32,
    #[serde(default)]
    pub history: Vec<Version>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub removed_by: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub removed_at: String,
}

#[derive(Default)]
struct Notes {
    run_id: String,
    notes: Vec<Note>,
}

/// The stored document. The notes are one JSON text in it: nothing in them is
/// ever searched, and no mapping is guessed from what somebody writes.
#[derive(Serialize, Deserialize)]
struct Held {
    run_id: String,
    notes_json: String,
}

type Failure = (StatusCode, Json<Value>);

fn error(status: StatusCode, message: impl Into<String>) -> Failure {
    (status, Json(json!({"error": message.into()})))
}

fn storage(err: impl std::fmt::Display) -> Failure {
    tracing::warn!(error = %err, "run notes: storage failed");
    error(StatusCode::BAD_GATEWAY, "the notes could not be read or written")
}

/// A character that is not seen, or that changes the order of the others.
pub(crate) fn unseen(c: char) -> bool {
    c.is_control() || matches!(c, '\u{00ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

/// [`unseen`] and the rest that leaves no mark of its own: the soft hyphen's
/// kin, fillers and the selectors that only change how a neighbour looks.
pub(crate) fn invisible(c: char) -> bool {
    unseen(c)
        || matches!(
            c,
            '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{2065}' | '\u{206a}'..='\u{206f}'
                | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}'
        )
}

/// The text as it is stored: trimmed, 1 to [`MAX_CHARS`] characters, lines
/// allowed, no other invisible or reordering characters.
fn clean(raw: &str) -> Result<String, Failure> {
    let text = raw.replace("\r\n", "\n").trim().to_string();
    let hidden = |c: char| unseen(c) && c != '\n' && c != '\t';
    if text.is_empty() || text.chars().count() > MAX_CHARS || text.chars().any(hidden) {
        return Err(error(StatusCode::BAD_REQUEST, format!("a note has 1 to {MAX_CHARS} visible characters")));
    }
    Ok(text)
}

/// The times of the recording's events, in the file's order, as milliseconds
/// after its first one.
fn event_times(feed: &[u8]) -> Vec<u64> {
    let mut times = Vec::new();
    let mut first = 0.0;
    for line in feed.split(|byte| *byte == b'\n') {
        let Ok(event) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let Some(event) = event.as_object() else {
            continue;
        };
        match event.get("k").and_then(Value::as_str) {
            Some("hello") => first = event.get("first_event").and_then(Value::as_f64).unwrap_or(0.0),
            Some("end") => {}
            _ => times.push(match event.get("t") {
                Some(Value::String(text)) => seconds(text),
                other => other.and_then(Value::as_f64).unwrap_or(0.0),
            }),
        }
    }
    if first <= 0.0 {
        first = times.iter().copied().filter(|t| *t > 0.0).min_by(f64::total_cmp).unwrap_or(0.0);
    }
    times.into_iter().map(|t| ((t - first).max(0.0) * 1000.0).round() as u64).collect()
}

/// An alert's time is Suricata's (`...+0000`), which is not RFC 3339.
fn seconds(text: &str) -> f64 {
    chrono::DateTime::parse_from_rfc3339(text)
        .or_else(|_| chrono::DateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .map_or(0.0, |t| t.timestamp_millis() as f64 / 1000.0)
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Digests of files already read, by path, length and time of change.
static DIGESTS: Mutex<BTreeMap<PathBuf, (u64, SystemTime, String)>> = Mutex::new(BTreeMap::new());
const MAX_DIGESTS: usize = 256;

/// The revision of a recorded file: its SHA-256, read once while the file
/// stays as it is.
pub(crate) async fn revision_of(path: PathBuf) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        let mut file = crate::host_fs::local::open_plain(&path).map_err(|err| err.to_string())?;
        let meta = file.metadata().map_err(|err| err.to_string())?;
        let stamp = (meta.len(), meta.modified().map_err(|err| err.to_string())?);
        if stamp.0 > FEED_CAP {
            return Err("the recorded file is over the read limit".to_string());
        }
        let cache = || DIGESTS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((len, at, held)) = cache().get(&path) {
            if (*len, *at) == stamp {
                return Ok(held.clone());
            }
        }
        let mut bytes = Vec::with_capacity(stamp.0 as usize);
        std::io::Read::take(&mut file, FEED_CAP).read_to_end(&mut bytes).map_err(|err| err.to_string())?;
        let held = digest(&bytes);
        let mut cache = cache();
        if cache.len() >= MAX_DIGESTS {
            cache.clear();
        }
        cache.insert(path, (stamp.0, stamp.1, held.clone()));
        Ok(held)
    })
    .await
    .map_err(|err| err.to_string())?
}

/// Whether a kind of the artifact route is a file a note can be written on.
pub(crate) fn takes_notes(kind: &str) -> bool {
    kind == "feed" || crate::live_view::screen_frame(kind)
}

/// Where the run keeps the file, `None` when it does not (any more).
async fn kept(run: &WorkbenchRun, analyzer_id: &str, kind: &str) -> Result<Option<PathBuf>, Failure> {
    match crate::live_view::run_file(run, analyzer_id, kind).await {
        Ok((path, _)) => Ok(Some(path)),
        Err((StatusCode::NOT_FOUND, _)) => Ok(None),
        Err(failure) => Err(failure),
    }
}

async fn current(run: &WorkbenchRun, analyzer_id: &str, kind: &str) -> Result<Option<String>, Failure> {
    match kept(run, analyzer_id, kind).await? {
        Some(path) => revision_of(path).await.map(Some).map_err(storage),
        None => Ok(None),
    }
}

/// The recording as it is now: its revision and its events, from one read.
struct Feed {
    revision: String,
    times: Vec<u64>,
}

async fn feed_of(run: &WorkbenchRun, analyzer_id: &str) -> Result<Option<Feed>, Failure> {
    let Some(path) = kept(run, analyzer_id, "feed").await? else {
        return Ok(None);
    };
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut bytes = Vec::new();
        crate::host_fs::local::open_plain(&path)?.take(FEED_CAP + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > FEED_CAP {
            return Err(std::io::Error::other("the recording is over the read limit"));
        }
        Ok(Some(Feed { revision: digest(&bytes), times: event_times(&bytes) }))
    })
    .await
    .map_err(storage)?
    .map_err(storage)
}

/// Where a new note goes: the revision of the file it is on and its time.
/// `seen` is the revision the writer was looking at.
fn place(anchor: &Anchor, end_ms: Option<u64>, seen: &str, feed: Option<Feed>, frame: Option<String>) -> Result<(String, u64), Failure> {
    let gone = || error(StatusCode::NOT_FOUND, "the run keeps no such recording");
    let length = feed.as_ref().and_then(|feed| feed.times.iter().copied().max());
    let within = |at_ms: u64| match length {
        Some(length) if at_ms > length => Err(error(StatusCode::BAD_REQUEST, "that time is after the recording's end")),
        _ => Ok(at_ms),
    };
    let (revision, at_ms) = match anchor {
        Anchor::Event { index } => {
            let feed = feed.ok_or_else(gone)?;
            let at = *feed.times.get(*index).ok_or_else(|| error(StatusCode::BAD_REQUEST, "no such event"))?;
            (feed.revision, at)
        }
        Anchor::Time { at_ms } => {
            let at = within(*at_ms)?;
            (feed.ok_or_else(gone)?.revision, at)
        }
        Anchor::Frame { at_ms, .. } => (frame.ok_or_else(gone)?, within(*at_ms)?),
    };
    if revision != seen {
        return Err(error(StatusCode::CONFLICT, "the recording was replaced; load it again"));
    }
    if let Some(end) = end_ms {
        match length {
            Some(length) if end > at_ms && end <= length => {}
            _ => return Err(error(StatusCode::BAD_REQUEST, "an interval ends after its start and within the recording")),
        }
    }
    Ok((revision, at_ms))
}

fn admin(verified: Option<&VerifiedActor>) -> Result<&VerifiedActor, Failure> {
    verified.filter(|actor| actor.role == Role::Admin).ok_or_else(|| error(StatusCode::FORBIDDEN, "administrator role required"))
}

async fn run_in_scope(state: &AppState, id: &str, scope: workbench_es::RunScope<'_>) -> Result<WorkbenchRun, Failure> {
    workbench_es::view_run_in_scope(&state.es, id, scope)
        .await
        .map_err(storage)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))
}

async fn stored(state: &AppState, run_id: &str) -> Result<(Notes, Option<(i64, i64)>), Failure> {
    match state.es.get_doc_meta(NOTES_INDEX, run_id).await.map_err(storage)? {
        Some((doc, seq_no, term)) => {
            let held: Held = serde_json::from_value(doc).map_err(storage)?;
            let notes = serde_json::from_str(&held.notes_json).map_err(storage)?;
            Ok((Notes { run_id: held.run_id, notes }, Some((seq_no, term))))
        }
        None => Ok((Notes { run_id: run_id.into(), notes: Vec::new() }, None)),
    }
}

/// One bounded answer: the analyzer's notes in the order of the recording, each
/// with whether what it was written on is still the same file, and where to seek.
async fn answer(state: &AppState, run: &WorkbenchRun, analyzer_id: &str) -> Result<Value, Failure> {
    let (held, _) = stored(state, &run.id).await?;
    let feed = current(run, analyzer_id, "feed").await?;
    let mut notes: Vec<&Note> = held.notes.iter().filter(|note| note.analyzer_id == analyzer_id && note.removed_at.is_empty()).collect();
    // The recording's order: events of one millisecond in the file's order.
    let place = |note: &Note| match note.anchor {
        Anchor::Event { index } => index,
        _ => usize::MAX,
    };
    notes.sort_by(|a, b| (a.at_ms, place(a), &a.created_at).cmp(&(b.at_ms, place(b), &b.created_at)));
    let mut frames = BTreeMap::new();
    let mut rows = Vec::new();
    for note in notes {
        let now = match &note.anchor {
            Anchor::Frame { shot, .. } => {
                if !frames.contains_key(shot) {
                    frames.insert(shot.clone(), current(run, analyzer_id, shot).await?);
                }
                frames[shot].as_deref()
            }
            _ => feed.as_deref(),
        };
        let mut row = serde_json::to_value(note).map_err(storage)?;
        row["available"] = json!(now == Some(note.revision.as_str()));
        row["precision"] = json!(match note.anchor {
            Anchor::Event { .. } => "event",
            Anchor::Frame { .. } => "frame",
            Anchor::Time { .. } => "time",
        });
        rows.push(row);
    }
    Ok(json!({"notes": rows, "revision": feed, "max_chars": MAX_CHARS}))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/notes",
    summary = "Analysts' notes on moments of a run's recording, in its order; administrators only (APIARY#4666).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox child."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{notes: [{id, anchor, precision, at_ms, end_ms, text, available, version, created_by, created_at, history}], revision, max_chars}`. `available` is false when the file a note was written on was replaced or is gone; `revision` is null when the run keeps no recording.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 421, description = "This backend does not hold the runs' files: ask the backend that submits runs.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 501, description = "This backend reaches host files through a gateway.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch or the file read failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
) -> Result<Json<Value>, Failure> {
    let actor = require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    admin(verified)?;
    let run = run_in_scope(&state, &id, run_list_scope(verified, &actor)).await?;
    answer(&state, &run, &analyzer_id).await.map(Json)
}

#[derive(Deserialize)]
pub struct AddBody {
    pub anchor: Anchor,
    /// The revision of the recording the writer was looking at.
    pub revision: String,
    pub text: String,
    #[serde(default)]
    pub end_ms: Option<u64>,
}

#[derive(Deserialize)]
pub struct EditBody {
    pub text: String,
    pub version: u32,
}

enum Change {
    Add(AddBody),
    Edit(String, EditBody),
    Remove(String),
}

/// One change by a verified administrator, audited whatever comes of it.
async fn change(state: &AppState, headers: &HeaderMap, verified: Option<&VerifiedActor>, run_id: &str, analyzer_id: &str, change: Change) -> Result<Json<Value>, Failure> {
    let actor = require_actor(headers)?;
    let action = match &change {
        Change::Add(_) => "workbench_run.note_add",
        Change::Edit(..) => "workbench_run.note_edit",
        Change::Remove(_) => "workbench_run.note_remove",
    };
    let result = apply(state, verified, &actor, run_id, analyzer_id, change).await;
    // The note's text stays out of the audit log.
    state.audit.log(AuditEvent {
        actor_subject: verified.map(|v| v.subject.clone()).unwrap_or_default(),
        actor_username: verified.map_or_else(|| actor.clone(), |v| v.username.clone()),
        action: action.into(),
        fields: vec![run_id.chars().take(80).collect(), result.as_ref().map(|(_, note)| note.clone()).unwrap_or_default()],
        result: match &result {
            Ok(_) => "success".into(),
            Err((status, _)) => status.as_u16().to_string(),
        },
        ..Default::default()
    });
    result.map(|(answer, _)| Json(answer))
}

/// The change on a run's notes: the note's id, and whether anything changed.
fn merge(held: &mut Notes, analyzer_id: &str, change: &Change, added: Option<&Note>, by: &str, now: &str) -> Result<(String, bool), Failure> {
    let missing = || error(StatusCode::NOT_FOUND, "no such note");
    let find = |held: &Notes, id: &str| held.notes.iter().position(|n| n.id == id && n.analyzer_id == analyzer_id);
    match change {
        Change::Add(_) => {
            let note = added.ok_or_else(|| storage("no note"))?;
            // Sent twice (a slow answer): the note that is there.
            if let Some(same) = held.notes.iter().find(|n| {
                n.removed_at.is_empty() && n.analyzer_id == note.analyzer_id && n.anchor == note.anchor && n.end_ms == note.end_ms && n.revision == note.revision && n.text == note.text && n.created_by == note.created_by
            }) {
                return Ok((same.id.clone(), false));
            }
            if held.notes.len() >= MAX_NOTES {
                return Err(error(StatusCode::BAD_REQUEST, "this run's notes are full"));
            }
            held.notes.push(note.clone());
            Ok((note.id.clone(), true))
        }
        Change::Edit(id, body) => {
            let text = clean(&body.text)?;
            let at = find(held, id).filter(|at| held.notes[*at].removed_at.is_empty()).ok_or_else(missing)?;
            let note = &mut held.notes[at];
            if note.text == text {
                return Ok((id.clone(), false));
            }
            if note.version != body.version {
                return Err(error(StatusCode::CONFLICT, "the note was changed by someone else; load it again"));
            }
            if note.history.len() >= MAX_HISTORY {
                return Err(error(StatusCode::BAD_REQUEST, "this note was edited too often; write a new one"));
            }
            // Each entry is an earlier text, with who replaced it and when.
            note.history.push(Version { text: std::mem::replace(&mut note.text, text), by: by.into(), at: now.into() });
            note.version += 1;
            Ok((id.clone(), true))
        }
        Change::Remove(id) => {
            let at = find(held, id).ok_or_else(missing)?;
            let note = &mut held.notes[at];
            if !note.removed_at.is_empty() {
                return Ok((id.clone(), false));
            }
            (note.removed_by, note.removed_at) = (by.into(), now.into());
            Ok((id.clone(), true))
        }
    }
}

async fn apply(state: &AppState, verified: Option<&VerifiedActor>, actor: &str, run_id: &str, analyzer_id: &str, change: Change) -> Result<(Value, String), Failure> {
    let by = admin(verified)?.username.clone();
    let run = run_in_scope(state, run_id, share_write_scope(verified, actor)).await?;
    let now = chrono::Utc::now().to_rfc3339();

    // A new note's place is checked against the file as it is now.
    let added = match &change {
        Change::Add(body) => {
            let text = clean(&body.text)?;
            let frame = match &body.anchor {
                Anchor::Frame { shot, .. } if !crate::live_view::screen_frame(shot) => return Err(error(StatusCode::BAD_REQUEST, "no such frame")),
                Anchor::Frame { shot, .. } => current(&run, analyzer_id, shot).await?,
                _ => None,
            };
            let (revision, at_ms) = place(&body.anchor, body.end_ms, &body.revision, feed_of(&run, analyzer_id).await?, frame)?;
            let mut id = [0u8; 8];
            aws_lc_rs::rand::fill(&mut id).map_err(storage)?;
            Some(Note {
                id: id.iter().map(|byte| format!("{byte:02x}")).collect(),
                analyzer_id: analyzer_id.into(),
                anchor: body.anchor.clone(),
                revision,
                at_ms,
                end_ms: body.end_ms,
                text,
                created_by: by.clone(),
                created_at: now.clone(),
                version: 1,
                history: Vec::new(),
                removed_by: String::new(),
                removed_at: String::new(),
            })
        }
        _ => None,
    };

    // Two writers: the later one reads again.
    for _ in 0..4 {
        let (mut held, seen) = stored(state, run_id).await?;
        let (id, changed) = merge(&mut held, analyzer_id, &change, added.as_ref(), &by, &now)?;
        if !changed {
            return Ok((answer(state, &run, analyzer_id).await?, id));
        }
        let doc = Held { run_id: held.run_id.clone(), notes_json: serde_json::to_string(&held.notes).map_err(storage)? };
        let doc = serde_json::to_value(doc).map_err(storage)?;
        let written = match seen {
            Some((seq_no, term)) => state.es.index_doc_cas(NOTES_INDEX, run_id, doc, seq_no, term).await,
            None => state.es.index_doc_create(NOTES_INDEX, run_id, doc).await,
        };
        match written {
            Ok(()) => return Ok((answer(state, &run, analyzer_id).await?, id)),
            Err(WriteError::Conflict) => continue,
            Err(err) => return Err(storage(err)),
        }
    }
    Err(error(StatusCode::CONFLICT, "the notes are being changed; try again"))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/notes",
    summary = "Write a note on an event, frame or time of a run's recording; administrators only, audited (APIARY#4666).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox child."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    request_body(content = inline(serde_json::Value), description = "`{anchor, revision, text, end_ms?}` (`end_ms` when the note is about a stretch): the anchor is `{kind: \"event\", index}` (the feed's events in file order, from 0, hello and end not counted), `{kind: \"frame\", shot, at_ms}` or `{kind: \"time\", at_ms}`; `revision` is the `X-Artifact-Revision` the writer's copy of that file came with.", content_type = "application/json"),
    responses(
        (status = 200, description = "Success: the notes after the change.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: text, anchor, or the run has no room.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run, or it keeps no such recording.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "The recording was replaced, or the notes changed meanwhile.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "Not sent as JSON.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body is not a note.", body = String, content_type = "text/plain"),
        (status = 421, description = "This backend does not hold the runs' files: ask the backend that submits runs.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 501, description = "This backend reaches host files through a gateway.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch or the file read failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Json(body): Json<AddBody>,
) -> Result<Json<Value>, Failure> {
    change(&state, &headers, verified.as_ref().map(|Extension(v)| v), &id, &analyzer_id, Change::Add(body)).await
}

#[utoipa::path(
    put,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/notes/{note_id}",
    summary = "Change a note's text; the earlier text is kept with who replaced it (APIARY#4666).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox child."),
        ("note_id" = inline(String), Path, description = "The note's id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    request_body(content = inline(serde_json::Value), description = "`{text, version}`, the version the writer read.", content_type = "application/json"),
    responses(
        (status = 200, description = "Success: the notes after the change.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run or note.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "Changed by someone else meanwhile.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "Not sent as JSON.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body is not `{text, version}`.", body = String, content_type = "text/plain"),
        (status = 421, description = "This backend does not hold the runs' files: ask the backend that submits runs.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 501, description = "This backend reaches host files through a gateway.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch or the file read failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn edit(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id, note_id)): Path<(String, String, String)>,
    Json(body): Json<EditBody>,
) -> Result<Json<Value>, Failure> {
    change(&state, &headers, verified.as_ref().map(|Extension(v)| v), &id, &analyzer_id, Change::Edit(note_id, body)).await
}

#[utoipa::path(
    delete,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/notes/{note_id}",
    summary = "Remove a note; it stays stored with who removed it (APIARY#4666).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox child."),
        ("note_id" = inline(String), Path, description = "The note's id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: the notes after the change.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run or note.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "The notes are being changed.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 421, description = "This backend does not hold the runs' files: ask the backend that submits runs.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 501, description = "This backend reaches host files through a gateway.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch or the file read failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id, note_id)): Path<(String, String, String)>,
) -> Result<Json<Value>, Failure> {
    change(&state, &headers, verified.as_ref().map(|Extension(v)| v), &id, &analyzer_id, Change::Remove(note_id)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_events_of_one_time_are_two_places_in_the_files_order() {
        let feed = br#"{"k":"hello","first_event":100}
{"k":"proc","t":101.5,"n":"a"}
{"k":"proc","t":101.5,"n":"b"}
not json
{"k":"alert","t":"1970-01-01T00:01:40.250999+0000"}
{"k":"end","t":200}
"#;
        // File order, and Suricata's own time format on the alert.
        assert_eq!(event_times(feed), [1500, 1500, 250]);
    }

    #[test]
    fn a_note_s_text_is_bounded_and_visible() {
        assert_eq!(clean("  first\r\nsecond ").ok().as_deref(), Some("first\nsecond"));
        for bad in ["", "   ", "a\u{202e}b", "a\u{0}b", &"x".repeat(MAX_CHARS + 1)] {
            assert!(clean(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_anchor_names_one_kind_of_place() {
        let read = |text: &str| serde_json::from_str::<Anchor>(text);
        assert_eq!(read(r#"{"kind":"event","index":2}"#).unwrap(), Anchor::Event { index: 2 });
        assert!(read(r#"{"kind":"event","index":2,"shot":"x"}"#).is_err());
        assert!(read(r#"{"kind":"run"}"#).is_err());
    }

    fn feed_at(revision: &str) -> Option<Feed> {
        Some(Feed { revision: revision.into(), times: vec![250, 1500, 1500] })
    }

    #[test]
    fn a_note_is_only_written_on_the_file_the_writer_read() {
        let status = |result: Result<(String, u64), Failure>| result.map_err(|(status, _)| status);
        let second = Anchor::Event { index: 2 };
        assert_eq!(status(place(&second, None, "r1", feed_at("r1"), None)), Ok(("r1".into(), 1500)));
        assert_eq!(status(place(&second, None, "r1", feed_at("r2"), None)), Err(StatusCode::CONFLICT));
        assert_eq!(status(place(&second, None, "r1", None, None)), Err(StatusCode::NOT_FOUND));
        assert_eq!(status(place(&Anchor::Event { index: 3 }, None, "r1", feed_at("r1"), None)), Err(StatusCode::BAD_REQUEST));
        assert_eq!(status(place(&Anchor::Time { at_ms: 1501 }, None, "r1", feed_at("r1"), None)), Err(StatusCode::BAD_REQUEST));
        let frame = Anchor::Frame { shot: "shot-01".into(), at_ms: 7 };
        assert_eq!(status(place(&frame, None, "f1", feed_at("r1"), Some("f1".into()))), Ok(("f1".into(), 7)));
        assert_eq!(status(place(&second, Some(1500), "r1", feed_at("r1"), None)), Err(StatusCode::BAD_REQUEST));
        assert_eq!(status(place(&Anchor::Time { at_ms: 1 }, Some(1500), "r1", feed_at("r1"), None)), Ok(("r1".into(), 1)));
        assert!(takes_notes("shot-01") && takes_notes("feed"));
        assert!(!["pcap", "sslkeys", "bodies", "webpages", "stream-tcp-00000000000000"].iter().any(|kind| takes_notes(kind)));
    }

    #[test]
    fn repeated_and_competing_changes_end_in_one_known_state() {
        let note = |id: &str, position: usize, by: &str| Note {
            id: id.into(), analyzer_id: "windows-sandbox".into(), anchor: Anchor::Event { index: position }, revision: "r1".into(), at_ms: 1500, end_ms: None,
            text: "look here".into(), created_by: by.into(), created_at: "t0".into(), version: 1, history: Vec::new(), removed_by: String::new(), removed_at: String::new(),
        };
        let add = |held: &mut Notes, note: &Note| {
            let body = AddBody { anchor: note.anchor.clone(), revision: "r1".into(), text: note.text.clone(), end_ms: None };
            merge(held, "windows-sandbox", &Change::Add(body), Some(note), &note.created_by, "t0").ok()
        };
        let mut held = Notes::default();
        // Two events of one time are two places; the same note twice is one.
        assert_eq!(add(&mut held, &note("a", 1, "ann")), Some(("a".into(), true)));
        assert_eq!(add(&mut held, &note("b", 2, "ben")), Some(("b".into(), true)));
        assert_eq!(add(&mut held, &note("c", 1, "ann")), Some(("a".into(), false)));
        let edit = |held: &mut Notes, text: &str, version: u32, by: &str| {
            let change = Change::Edit("a".into(), EditBody { text: text.into(), version });
            merge(held, "windows-sandbox", &change, None, by, "t1").map(|r| r.1).map_err(|(status, _)| status)
        };
        assert_eq!(edit(&mut held, "ben's words", 1, "ben"), Ok(true));
        assert_eq!(edit(&mut held, "ann's words", 1, "ann"), Err(StatusCode::CONFLICT));
        assert_eq!((held.notes[0].history[0].text.as_str(), held.notes[0].history[0].by.as_str()), ("look here", "ben"));
        let remove = |held: &mut Notes, analyzer: &str| merge(held, analyzer, &Change::Remove("a".into()), None, "ann", "t2").map(|r| r.1).map_err(|(status, _)| status);
        assert_eq!(remove(&mut held, "linux-sandbox"), Err(StatusCode::NOT_FOUND));
        assert_eq!((remove(&mut held, "windows-sandbox"), remove(&mut held, "windows-sandbox")), (Ok(true), Ok(false)));
        assert_eq!(held.notes[0].removed_by, "ann");
        assert_eq!(edit(&mut held, "again", 2, "ann"), Err(StatusCode::NOT_FOUND));
    }

    /// Elasticsearch for one run: its document, and whatever is written to the
    /// notes index, which is not there before the first note.
    async fn elasticsearch(run: Value) -> String {
        use axum::extract::Request;
        let written: std::sync::Arc<Mutex<Option<Value>>> = Default::default();
        let app = axum::Router::new().fallback(move |request: Request| {
            let (run, written) = (run.clone(), written.clone());
            async move {
                let (method, path) = (request.method().clone(), request.uri().path().to_string());
                let body = axum::body::to_bytes(request.into_body(), 1 << 20).await.unwrap_or_default();
                let found = |source: Value| (StatusCode::OK, Json(json!({"found": true, "_source": source, "_seq_no": 1, "_primary_term": 1})));
                if path.starts_with(&format!("/{NOTES_INDEX}/")) {
                    let mut written = written.lock().unwrap();
                    if method == axum::http::Method::POST {
                        *written = serde_json::from_slice(&body).ok();
                        return (StatusCode::OK, Json(json!({})));
                    }
                    return written.clone().map_or_else(|| (StatusCode::NOT_FOUND, Json(json!({"found": false}))), found);
                }
                found(run)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }

    #[tokio::test]
    async fn a_note_is_written_and_read_back_in_the_recording_s_order() {
        let results = std::env::temp_dir().join(format!("apiary-4666-{}", std::process::id()));
        std::fs::create_dir_all(&results).unwrap();
        let feed = "{\"k\":\"hello\",\"first_event\":100}\n{\"k\":\"proc\",\"t\":101}\n{\"k\":\"file\",\"t\":101}\n";
        std::fs::write(results.join("job-4666.feed.jsonl"), feed).unwrap();
        std::env::set_var("WINDOWS_SANDBOX_RESULTS_DIR", &results);
        let child = json!({"analyzer_id": "windows-sandbox", "display_name": "w", "state": "completed", "job": "job-4666", "options": {"timeout_seconds": 60, "max_queue_age_seconds": 60, "retry_limit": 0}, "created_at": "", "updated_at": "", "deadline": "", "queue_deadline": "", "attempts": 1, "retryable": false, "cancelable": false, "detonates": true, "gpu_consuming": false, "local_only": true, "stale": false});
        let run_id = format!("run_{}", "4".repeat(64));
        let run = json!({"id": run_id, "payload_sha256": "a", "payload_kind": "pe", "owner": "ann", "idempotency_key": "k", "state": "completed", "created_at": "", "updated_at": "", "children": [child]});
        let es = crate::es::Es::connect(&elasticsearch(run).await).unwrap();
        let state = AppState {
            es: std::sync::Arc::new(es),
            trust: std::sync::Arc::new(crate::trust::Trust { bff: None, mode: crate::trust::AssertionMode::Off, keys: None, dev: None, callers: Vec::new(), identity: Default::default() }),
            audit: std::sync::Arc::new(crate::audit::AuditLogger::new(results.join("audit.jsonl"))),
            config_history: std::sync::Arc::new(crate::config_history::ConfigHistory::new(results.join("history.jsonl"))),
            observability: std::sync::Arc::new(crate::obs::Obs::new(String::new())),
        };
        let ann = || Some(Extension(VerifiedActor { subject: "s".into(), username: "ann".into(), role: Role::Admin }));
        let mut headers = HeaderMap::new();
        headers.insert("x-actor-username", "ann".parse().unwrap());
        let at = || Path((run_id.clone(), "windows-sandbox".to_string()));

        let Json(empty) = list(State(state.clone()), headers.clone(), ann(), at()).await.unwrap();
        assert_eq!((&empty["notes"], empty["revision"].as_str()), (&json!([]), Some(digest(feed.as_bytes()).as_str())));
        let revision = digest(feed.as_bytes());
        for (index, text) in [(1, "the file"), (0, "the process")] {
            let body = AddBody { anchor: Anchor::Event { index }, revision: revision.clone(), text: text.into(), end_ms: None };
            let _ = create(State(state.clone()), headers.clone(), ann(), at(), Json(body)).await.unwrap();
        }
        let Json(after) = list(State(state.clone()), headers.clone(), ann(), at()).await.unwrap();
        let rows: Vec<_> = after["notes"].as_array().unwrap().iter().map(|n| (n["text"].as_str().unwrap(), n["at_ms"].as_u64().unwrap(), n["available"].as_bool().unwrap())).collect();
        assert_eq!(rows, [("the process", 1000, true), ("the file", 1000, true)]);

        // The recording is replaced: the notes say so and stay where they were.
        std::fs::write(results.join("job-4666.feed.jsonl"), format!("{feed}{{\"k\":\"end\",\"t\":101}}\n")).unwrap();
        let Json(replaced) = list(State(state.clone()), headers.clone(), ann(), at()).await.unwrap();
        assert!(replaced["notes"].as_array().unwrap().iter().all(|n| n["available"] == false), "{replaced}");

        // A viewer is told nothing, not even how many there are.
        let viewer = Some(Extension(VerifiedActor { subject: "v".into(), username: "v".into(), role: Role::Viewer }));
        let (status, Json(refused)) = list(State(state), headers, viewer, at()).await.unwrap_err();
        assert_eq!((status, refused), (StatusCode::FORBIDDEN, json!({"error": "administrator role required"})));
    }
}
