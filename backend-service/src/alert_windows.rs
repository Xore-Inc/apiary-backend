//! APIARY#4707: maintenance windows for alert sending.
//!
//! A window holds the sending of chosen operational alerts for a bounded time,
//! on every route. Checks go on and alerts are stored, counted and listed; a
//! held alert says which window holds it (`HeldBy`) and its acknowledgement
//! and last sending stay as they are. When the window ends or is cancelled,
//! what is still there and not acknowledged goes out as one summary. A summary
//! that does not get out is tried again for [`SUMMARY_FOR`]; only once it is
//! delivered do its alerts count as sent, and when it is given up they go out
//! one by one.
//!
//! Alerts that stand for an attack, a captured file or a safety check are
//! never held ([`may_be_held`]). When the windows cannot be read, everything
//! is sent.

use std::time::Duration;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::audit::AuditEvent;
use crate::es::{Es, WriteError};
use crate::finding::{shorten, AlertKind, Kind};
use crate::trust::ActorBinding;
use crate::AppState;

const INDEX: &str = "dashboard-alert-windows-v1";
const ALERTS: &str = crate::worker::ALERT_INDEX;
const MAX_WINDOW: chrono::Duration = chrono::Duration::days(7);
const MAX_AHEAD: chrono::Duration = chrono::Duration::days(90);
const MAX_REASON_CHARS: usize = 200;
const MOST_WINDOWS: usize = 500;
/// Held alerts read at a time.
const HELD_PAGE: u64 = 500;
/// Alerts a preview looks at.
const MOST_PREVIEWED: usize = 500;
/// How long a summary that does not get out is tried again, and how long a
/// window that is over keeps its alerts back for it.
const SUMMARY_FOR: chrono::Duration = chrono::Duration::hours(1);
/// Longer than one delivery takes with all its tries.
const SUMMARY_AGAIN: chrono::Duration = chrono::Duration::seconds(30);
/// An alert last seen longer ago than this has stopped by itself.
const STILL_SEEN: Duration = Duration::from_secs(5 * 60);
const NAMED_IN_SUMMARY: usize = 10;
const PREVIEW_DAYS: i64 = 7;
const PREVIEW_NAMED: usize = 50;
const CAS_ATTEMPTS: usize = 3;

/// Whether an alert of this kind may be held. Every kind is named: a new one
/// does not compile until it is decided.
pub fn may_be_held(kind: AlertKind) -> bool {
    use AlertKind::*;
    match kind {
        SensorStale | DeadLetters | LogStreamSize | SandboxHandoff | SandboxWorker | SandboxFailed | PayloadCapture | GhidraWorker | GhidraFailed | CapeWorker
        | CapeFailed | GithubHandoff | GithubWorker | GithubFailed | Ingestion | FilebeatLoss | IngestLag | DeliveryLag => true,
        // Attacks, captured files and the check of what goes into the sandbox.
        Campaign | ActivitySpike | Yara | SandboxRisk | LlmFlagged | OtCommand | SandboxValidator | GhidraError | GhidraFlagged | GithubVerdict => false,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Window {
    pub id: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    /// The zone its times were given in.
    pub timezone: String,
    pub reason: String,
    /// Alert kinds by name.
    pub kinds: Vec<String>,
    /// Only alerts whose sensors are all named here; empty means any alert of
    /// the kinds.
    pub sensors: Vec<String>,
    pub critical_goes_out: bool,
    pub owner: String,
    pub owner_subject: String,
    pub created_at: DateTime<Utc>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub cancelled_by: String,
    /// When what it held was released, and what became of the summary:
    /// `nothing`, `sending`, `sent`, `failed`, `given-up` or `no-webhook`.
    pub released_at: Option<DateTime<Utc>>,
    pub released_alerts: usize,
    pub still_open: usize,
    pub summary_state: String,
    pub summary_text: String,
    pub summary_tried_at: Option<DateTime<Utc>>,
}

impl Window {
    /// Whether it is for an alert of this kind, these sensors and severity.
    pub fn covers(&self, kind: AlertKind, sensors: &[String], severity: &str) -> bool {
        may_be_held(kind)
            && self.kinds.iter().any(|name| name == kind.name())
            && (self.sensors.is_empty() || (!sensors.is_empty() && sensors.iter().all(|sensor| self.sensors.contains(sensor))))
            && !(self.critical_goes_out && severity == "critical")
    }

    pub fn open_at(&self, at: DateTime<Utc>) -> bool {
        self.cancelled_at.is_none() && self.starts_at <= at && at < self.ends_at
    }

    pub fn over(&self, at: DateTime<Utc>) -> bool {
        self.cancelled_at.is_some() || at >= self.ends_at
    }

    fn summary_waits(&self) -> bool {
        self.released_at.is_some() && ["sending", "failed"].contains(&self.summary_state.as_str())
    }

    /// Whether an alert it holds is still kept back: while it is open, and
    /// after it until its summary is out, for a limited time.
    pub fn keeps_back(&self, now: DateTime<Utc>) -> bool {
        match self.released_at {
            Some(at) => self.summary_waits() && now - at < SUMMARY_FOR,
            None if self.over(now) => now - self.cancelled_at.unwrap_or(self.ends_at) < SUMMARY_FOR,
            None => self.open_at(now),
        }
    }

    fn state(&self, now: DateTime<Utc>) -> &'static str {
        match () {
            _ if self.cancelled_at.is_some() => "cancelled",
            _ if now >= self.ends_at => "ended",
            _ if now >= self.starts_at => "active",
            _ => "upcoming",
        }
    }
}

/// The window that holds such an alert at `at`: of several the one that ends
/// last, so that the alert comes back once.
pub fn holder<'a>(windows: &'a [Window], at: DateTime<Utc>, kind: AlertKind, sensors: &[String], severity: &str) -> Option<&'a Window> {
    windows.iter().filter(|window| window.open_at(at) && window.covers(kind, sensors, severity)).max_by_key(|window| window.ends_at)
}

/// A wall-clock time of a zone as an instant.
fn instant(text: &str, zone: Tz) -> Result<DateTime<Utc>, &'static str> {
    let local = NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M").map_err(|_| "times are YYYY-MM-DDTHH:MM")?;
    match zone.from_local_datetime(&local) {
        chrono::LocalResult::Single(at) => Ok(at.with_timezone(&Utc)),
        chrono::LocalResult::Ambiguous(..) => Err("that time happens twice in this zone, the clocks go back; pick another"),
        chrono::LocalResult::None => Err("that time does not exist in this zone, the clocks go forward; pick another"),
    }
}

pub async fn all(es: &Es) -> anyhow::Result<Vec<Window>> {
    // The newest first, should there ever be more than are read.
    let sort = json!([{"starts_at": {"order": "desc", "unmapped_type": "date"}}]);
    let result = es.search_index(&[INDEX], json!({"size": MOST_WINDOWS, "sort": sort, "query": {"match_all": {}}})).await?;
    let hits = result["hits"]["hits"].as_array().into_iter().flatten();
    let read = |hit: &Value| {
        let mut window: Window = serde_json::from_value(hit["_source"].clone()).ok()?;
        // One written by hand is not longer than one made here.
        window.ends_at = window.ends_at.min(window.starts_at.checked_add_signed(MAX_WINDOW)?);
        Some(window)
    };
    Ok(hits.filter_map(read).collect())
}

/// What a stored alert is to a window.
fn parts(record: &Value) -> Option<(AlertKind, Vec<String>, String)> {
    let (kind, _) = AlertKind::of_key(record["Key"].as_str()?)?;
    let sensors = record["Refs"]["sensors"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect();
    let severity = record["Severity"].as_str().filter(|s| !s.is_empty()).unwrap_or(kind.severity()).to_owned();
    Some((kind, sensors, severity))
}

fn title(record: &Value) -> String {
    let text = |name: &str| record[name].as_str().filter(|s| !s.is_empty());
    shorten(text("Title").or_else(|| text("Message")).or_else(|| text("Key")).unwrap_or(""), 150)
}

/// Words in a message that call nobody and link nowhere.
fn plain(text: &str) -> String {
    text.replace('@', "@\u{200b}").replace("://", ":\u{200b}//").replace('<', "\u{2039}").replace('>', "\u{203a}").replace("](", "]\u{200b}(")
}

/// Every alert a window holds.
async fn held_by(es: &Es, window: &str) -> anyhow::Result<Vec<Value>> {
    let body = json!({"track_total_hits": true, "sort": [{"_shard_doc": "asc"}], "query": {"term": {"HeldBy": window}}});
    let (mut records, mut after) = (Vec::new(), None);
    loop {
        let page = es.search_cursor(&[ALERTS], body.clone(), HELD_PAGE, after.as_deref()).await?;
        records.extend(page.hits.iter().map(|hit| hit["_source"].clone()));
        after = page.next;
        if after.is_none() {
            return Ok(records);
        }
    }
}

/// Takes `window`'s mark off an alert, and notes which window it was. With
/// `sent` it counts as sent then.
async fn free(es: &Es, key: &str, window: &str, sent: Option<DateTime<Utc>>) -> anyhow::Result<()> {
    let freed = change(es, ALERTS, key, |record| {
        if record["HeldBy"] != window {
            return false;
        }
        record["HeldBy"] = Value::Null;
        record["LastHeldBy"] = json!(window);
        if let Some(at) = sent {
            record["LastNotified"] = json!(at.to_rfc3339());
        }
        true
    });
    freed.await.map(drop)
}

/// Changes one stored record, retried when another write lands first.
async fn change(es: &Es, index: &str, id: &str, apply: impl Fn(&mut Value) -> bool) -> anyhow::Result<bool> {
    for _ in 0..CAS_ATTEMPTS {
        let Some((mut record, seq_no, primary_term)) = es.get_doc_meta(index, id).await? else { return Ok(false) };
        if !apply(&mut record) {
            return Ok(false);
        }
        match es.index_doc_cas_listed(index, id, record, seq_no, primary_term).await {
            Ok(()) => return Ok(true),
            Err(WriteError::Conflict) => continue,
            Err(WriteError::Other(error)) => return Err(error),
        }
    }
    anyhow::bail!("{index} kept changing")
}

/// Marks a stored alert as held by `window`. `last_sent` puts back the time of
/// its last sending, for a message that was stamped and then not sent.
pub async fn hold(es: &Es, key: &str, window: &str, last_sent: Option<&Value>) -> anyhow::Result<()> {
    let marked = change(es, ALERTS, key, |record| {
        record["HeldBy"] = json!(window);
        record["HeldAt"] = json!(Utc::now().to_rfc3339());
        if let Some(at) = last_sent {
            record["LastNotified"] = at.clone();
        }
        true
    });
    marked.await.map(drop)
}

/// The one message of a window that is over.
pub struct Summary {
    pub window: String,
    pub text: String,
}

/// Releases what finished windows held. An alert another open window covers
/// moves to it; what is still seen and unacknowledged is named in the window's
/// summary and stays marked until [`settle`]. A summary that did not get out
/// comes again here, with the same text.
pub async fn release(es: &Es, windows: &[Window], now: DateTime<Utc>, slow_check: Duration) -> Vec<Summary> {
    let mut summaries = Vec::new();
    for window in windows.iter().filter(|window| window.over(now)) {
        let summary = match window.released_at {
            None => release_one(es, windows, window, now, slow_check).await,
            Some(at) if window.summary_waits() && now - at >= SUMMARY_FOR => {
                settle(es, &window.id, "given-up", now).await;
                Ok(None)
            }
            Some(_) if window.summary_waits() => again(es, window, now).await,
            Some(_) => Ok(None),
        };
        match summary {
            Ok(summary) => summaries.extend(summary),
            Err(error) => tracing::warn!(%error, window = window.id, "a finished maintenance window could not be released; tried again next pass"),
        }
    }
    summaries
}

/// A summary whose sending failed, or was cut off by a restart.
async fn again(es: &Es, window: &Window, now: DateTime<Utc>) -> anyhow::Result<Option<Summary>> {
    let recent = |record: &Value| record["summary_tried_at"].as_str().and_then(|at| DateTime::parse_from_rfc3339(at).ok()).is_some_and(|at| now - at.to_utc() < SUMMARY_AGAIN);
    let claimed = change(es, INDEX, &window.id, |record| {
        let waits = ["sending", "failed"].iter().any(|state| record["summary_state"] == *state) && !recent(record);
        if waits {
            record["summary_tried_at"] = json!(now);
        }
        waits
    });
    Ok(claimed.await?.then(|| Summary { window: window.id.clone(), text: window.summary_text.clone() }))
}

async fn release_one(es: &Es, windows: &[Window], window: &Window, now: DateTime<Utc>, slow_check: Duration) -> anyhow::Result<Option<Summary>> {
    let held = held_by(es, &window.id).await?;
    let (mut released, mut open) = (0, Vec::new());
    for record in &held {
        let Some(key) = record["Key"].as_str() else { continue };
        let about = parts(record);
        if let Some((kind, sensors, severity)) = &about {
            if let Some(next) = holder(windows, now, *kind, sensors, severity) {
                hold(es, key, &next.id, None).await?;
                continue;
            }
        }
        released += 1;
        // What the window is not for was marked by mistake: it goes out by itself.
        let still = about.filter(|(kind, sensors, severity)| window.covers(*kind, sensors, severity)).is_some_and(|(kind, ..)| {
            // A check that runs less often than every pass is seen less recently.
            let slow = matches!(kind, AlertKind::IngestLag | AlertKind::DeliveryLag);
            let patience = STILL_SEEN + if slow { slow_check } else { Duration::ZERO };
            let seen = record["LastSeen"].as_str().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
            !record["Acknowledged"].as_bool().unwrap_or(false) && !crate::alert_review::silences(record) && seen.is_some_and(|at| (now - at.to_utc()).to_std().unwrap_or_default() <= patience)
        });
        if still {
            open.push(title(record));
        } else {
            free(es, key, &window.id, None).await?;
        }
    }
    let ended = if window.cancelled_at.is_some() { "cancelled" } else { "ended" };
    let mut text = format!("Maintenance window {ended}: {}. Held alerts still open: {}.", plain(window.reason.trim_end_matches('.')), open.len());
    for title in open.iter().take(NAMED_IN_SUMMARY) {
        text += &format!("\n- {}", plain(title));
    }
    if open.len() > NAMED_IN_SUMMARY {
        text += &format!("\n- and {} more", open.len() - NAMED_IN_SUMMARY);
    }
    let claimed = change(es, INDEX, &window.id, |record| {
        if !record["released_at"].is_null() {
            return false;
        }
        record["released_at"] = json!(now);
        record["released_alerts"] = json!(released);
        record["still_open"] = json!(open.len());
        record["summary_state"] = json!(if open.is_empty() { "nothing" } else { "sending" });
        if !open.is_empty() {
            record["summary_text"] = json!(text);
            record["summary_tried_at"] = json!(now);
        }
        true
    });
    if !claimed.await? {
        return Ok(None);
    }
    tracing::info!(window = window.id, ended, released, still_open = open.len(), "a maintenance window was released");
    Ok((!open.is_empty()).then(|| Summary { window: window.id.clone(), text }))
}

/// Records what became of a summary. Once it is out, or nobody is there to
/// get it, its alerts count as sent; given up, they go out by themselves.
pub async fn settle(es: &Es, window: &str, state: &str, now: DateTime<Utc>) {
    let written = change(es, INDEX, window, |record| {
        record["summary_state"] = json!(state);
        true
    });
    if let Err(error) = written.await {
        return tracing::warn!(%error, window, "a maintenance summary's outcome could not be recorded");
    }
    let sent = match state {
        "failed" => return,
        "given-up" => {
            tracing::error!(window, "a maintenance summary did not get out; its alerts are sent one by one");
            None
        }
        _ => Some(now),
    };
    let freed = async {
        for record in held_by(es, window).await? {
            if let Some(key) = record["Key"].as_str() {
                free(es, key, window, sent).await?;
            }
        }
        anyhow::Ok(())
    };
    if let Err(error) = freed.await {
        tracing::warn!(%error, window, "a released alert could not be marked");
    }
}

// ---------------------------------------------------------------------------
// Administration.

type Refusal = (StatusCode, String);

fn bad_gateway(error: anyhow::Error) -> Refusal {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

fn refused(message: impl Into<String>) -> Refusal {
    (StatusCode::BAD_REQUEST, message.into())
}

fn audit(state: &AppState, actor: &(String, String), action: &str, id: &str) {
    state.audit.log(AuditEvent {
        actor_subject: actor.0.clone(),
        actor_username: actor.1.clone(),
        action: action.to_string(),
        fields: vec![id.to_string()],
        result: "success".to_string(),
        ..Default::default()
    });
}

#[derive(Debug, Deserialize)]
pub struct Actor {
    #[serde(default)]
    actor_subject: String,
    #[serde(default)]
    actor_username: String,
}

/// What a window is for.
#[derive(Debug, Deserialize)]
pub struct Scope {
    kinds: Vec<String>,
    #[serde(default)]
    sensors: Vec<String>,
    /// Whether a critical alert goes out all the same.
    #[serde(default = "yes")]
    critical_goes_out: bool,
}

fn yes() -> bool {
    true
}

impl Scope {
    /// The kinds and sensors in order, or why they are not accepted.
    fn checked(mut self) -> Result<Self, Refusal> {
        for list in [&mut self.kinds, &mut self.sensors] {
            list.sort();
            list.dedup();
        }
        if self.kinds.is_empty() {
            return Err(refused("name at least one kind of alert"));
        }
        if let Some(kind) = self.kinds.iter().find(|name| !AlertKind::ALL.iter().any(|k| may_be_held(*k) && k.name() == name.as_str())) {
            return Err(refused(format!("alerts of the kind {kind:?} cannot be held")));
        }
        let plain = |sensor: &String| (1..=64).contains(&sensor.len()) && sensor.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
        if self.sensors.len() > 50 || !self.sensors.iter().all(plain) {
            return Err(refused("that is not a list of sensor names"));
        }
        Ok(self)
    }
}

#[derive(Debug, Deserialize)]
pub struct NewWindow {
    /// Wall-clock times of `timezone`, `YYYY-MM-DDTHH:MM`.
    starts: String,
    ends: String,
    /// An IANA zone name such as `Europe/Berlin`.
    timezone: String,
    reason: String,
    #[serde(flatten)]
    scope: Scope,
}

#[utoipa::path(
    get,
    path = "/api/v1/alert-windows",
    summary = "Maintenance windows for alert sending (APIARY#4707), and the kinds of alert one may hold.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list(State(state): State<AppState>) -> Result<Json<Value>, Refusal> {
    let now = Utc::now();
    let mut windows = all(&state.es).await.map_err(bad_gateway)?;
    windows.sort_by(|a, b| b.starts_at.cmp(&a.starts_at).then_with(|| a.id.cmp(&b.id)));
    let waiting: Vec<&str> = windows.iter().filter(|window| window.released_at.is_none()).map(|window| window.id.as_str()).collect();
    let by_window = json!({"size": 0, "query": {"terms": {"HeldBy": waiting}}, "aggs": {"held": {"terms": {"field": "HeldBy", "size": MOST_WINDOWS}}}});
    let counted = if waiting.is_empty() { Value::Null } else { state.es.search_index(&[ALERTS], by_window).await.map_err(bad_gateway)? };
    let mut rows = Vec::new();
    for window in &windows {
        let held = match window.released_at {
            Some(_) => window.released_alerts as u64,
            None => counted["aggregations"]["held"]["buckets"].as_array().into_iter().flatten().find(|bucket| bucket["key"] == window.id.as_str()).and_then(|bucket| bucket["doc_count"].as_u64()).unwrap_or(0),
        };
        let mut row = json!(window);
        row["state"] = json!(window.state(now));
        row["held"] = json!(held);
        rows.push(row);
    }
    let kinds: Vec<Value> = AlertKind::ALL.iter().filter(|k| may_be_held(**k)).map(|k| json!({"name": k.name(), "label": k.label()})).collect();
    Ok(Json(json!({"windows": rows, "kinds": kinds})))
}

#[utoipa::path(
    put,
    path = "/api/v1/alert-windows/{id}",
    summary = "Schedule a maintenance window. The caller picks the id; the same request again changes nothing.",
    params(("id" = String, Path, description = "8 to 64 letters, digits, '-' or '_'.")),
    request_body = inline(serde_json::Value),
    responses(
        (status = 200, description = "The window.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 409, description = "The id names another window.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body is not the expected shape; the extractor refused it before the handler ran.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create(
    State(state): State<AppState>,
    binding: ActorBinding,
    axum::extract::Query(actor): axum::extract::Query<Actor>,
    Path(id): Path<String>,
    Json(new): Json<NewWindow>,
) -> Result<Json<Value>, Refusal> {
    let actor = binding.bind_pair(&actor.actor_subject, &actor.actor_username)?;
    if !(8..=64).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(refused("an id is 8 to 64 letters, digits, '-' or '_'"));
    }
    let reason = new.reason.trim().to_string();
    if reason.is_empty() || reason.chars().count() > MAX_REASON_CHARS {
        return Err(refused(format!("a window needs a reason of at most {MAX_REASON_CHARS} characters")));
    }
    let scope = new.scope.checked()?;
    let zone: Tz = new.timezone.parse().map_err(|_| refused("unknown time zone"))?;
    let now = Utc::now();
    let window = Window {
        id: id.clone(),
        starts_at: instant(&new.starts, zone).map_err(refused)?,
        ends_at: instant(&new.ends, zone).map_err(refused)?,
        timezone: new.timezone,
        reason,
        kinds: scope.kinds,
        sensors: scope.sensors,
        critical_goes_out: scope.critical_goes_out,
        owner: actor.1.clone(),
        owner_subject: actor.0.clone(),
        created_at: now,
        ..Default::default()
    };
    let same = |other: &Window| {
        let asked = |w: &Window| (w.starts_at, w.ends_at, w.timezone.clone(), w.reason.clone(), w.kinds.clone(), w.sensors.clone(), w.critical_goes_out);
        asked(other) == asked(&window)
    };
    let existing = state.es.get_doc(INDEX, &id).await.map_err(bad_gateway)?;
    if existing.is_none() {
        if window.ends_at <= window.starts_at || window.ends_at <= now {
            return Err(refused("a window ends after it starts and after now"));
        }
        if window.ends_at - window.starts_at > MAX_WINDOW || window.starts_at - now > MAX_AHEAD {
            return Err(refused("a window lasts at most 7 days and starts within 90 days"));
        }
        match state.es.index_doc_create(INDEX, &id, json!(window)).await {
            Ok(()) => {
                audit(&state, &actor, "alert-window.create", &id);
                return Ok(Json(json!(window)));
            }
            Err(WriteError::Conflict) => {}
            Err(WriteError::Other(error)) => return Err(bad_gateway(error)),
        }
    }
    let stored = state.es.get_doc(INDEX, &id).await.map_err(bad_gateway)?.and_then(|doc| serde_json::from_value::<Window>(doc).ok());
    match stored {
        Some(stored) if same(&stored) => Ok(Json(json!(stored))),
        _ => Err((StatusCode::CONFLICT, "another window has that id".to_string())),
    }
}

#[utoipa::path(
    delete,
    path = "/api/v1/alert-windows/{id}",
    summary = "Cancel a maintenance window. What it held is summed up once, as at its end.",
    params(("id" = String, Path, description = "The window's id.")),
    responses(
        (status = 204, description = "Cancelled, or already over."),
        (status = 404, description = "No such window.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn cancel(
    State(state): State<AppState>,
    binding: ActorBinding,
    axum::extract::Query(actor): axum::extract::Query<Actor>,
    Path(id): Path<String>,
) -> Result<StatusCode, Refusal> {
    let actor = binding.bind_pair(&actor.actor_subject, &actor.actor_username)?;
    let stored = state.es.get_doc(INDEX, &id).await.map_err(bad_gateway)?;
    let window: Window = stored.and_then(|doc| serde_json::from_value(doc).ok()).ok_or_else(|| (StatusCode::NOT_FOUND, "no such window".to_string()))?;
    let now = Utc::now();
    if !window.over(now) {
        change(&state.es, INDEX, &id, |record| {
            record["cancelled_at"] = json!(now);
            record["cancelled_by"] = json!(actor.1);
            true
        })
        .await
        .map_err(bad_gateway)?;
        audit(&state, &actor, "alert-window.cancel", &id);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/api/v1/alert-windows/preview",
    summary = "Which alerts seen in the last 7 days a window with this scope would have held. Changes nothing.",
    request_body = inline(serde_json::Value),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body is not the expected shape; the extractor refused it before the handler ran.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn preview(State(state): State<AppState>, Json(scope): Json<Scope>) -> Result<Json<Value>, Refusal> {
    let scope = scope.checked()?;
    let window = Window { kinds: scope.kinds, sensors: scope.sensors, critical_goes_out: scope.critical_goes_out, ..Default::default() };
    let since = Utc::now() - chrono::Duration::days(PREVIEW_DAYS);
    let found = state
        .es
        .search_index(
            &[ALERTS],
            json!({"size": MOST_PREVIEWED, "track_total_hits": true, "sort": [{"LastSeen": {"order": "desc"}}], "query": {"range": {"LastSeen": {"gte": since.to_rfc3339()}}}}),
        )
        .await
        .map_err(bad_gateway)?;
    let mut matching = Vec::new();
    for hit in found["hits"]["hits"].as_array().into_iter().flatten() {
        let record = &hit["_source"];
        let Some((kind, sensors, severity)) = parts(record) else { continue };
        if window.covers(kind, &sensors, &severity) {
            matching.push(json!({"key": record["Key"], "kind": kind.name(), "label": kind.label(), "title": title(record), "severity": severity, "last_seen": record["LastSeen"]}));
        }
    }
    let count = matching.len();
    matching.truncate(PREVIEW_NAMED);
    // A failed shard or a timeout leaves alerts out without lowering anything else.
    let incomplete = if crate::es::shards_failed(&found) > 0 || found["timed_out"] == true {
        Some("The search answered only in part, so alerts can be missing here. Preview again.")
    } else if found["hits"]["total"]["value"].as_u64().unwrap_or(0) > MOST_PREVIEWED as u64 {
        Some("There were more alerts than one preview looks at.")
    } else {
        None
    };
    Ok(Json(json!({"since": since, "count": count, "complete": incomplete.is_none(), "incomplete_reason": incomplete, "alerts": matching})))
}

#[cfg(test)]
#[path = "alert_windows_tests.rs"]
pub(crate) mod tests;
