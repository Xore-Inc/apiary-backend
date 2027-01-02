//! APIARY#4709: who is looking at an alert, what was decided, and the way there.
//!
//! The review lives in the alert's own record under `Review`, so that a change
//! and its history are one write. Its `revision` counts reviews only: the
//! worker writes the record every pass. Claiming silences nothing. Resolving
//! does: no message is sent for the alert until something new opens it again.
//! That is not an acknowledgement, which stays an action of its own.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::alert_known::Known;
use crate::audit::AuditEvent;
use crate::display::TimeDisplay;
use crate::es::WriteError;
use crate::events::{any_of, SESSION_FIELDS};
use crate::finding::{is_sha256, page, AlertKind, Finding, Kind};
use crate::trust::{ActorBinding, Role, VerifiedActor};
use crate::AppState;

const ALERT_INDEX: &str = crate::worker::ALERT_INDEX;

pub(crate) const UNASSIGNED: &str = "unassigned";
pub(crate) const IN_REVIEW: &str = "in_review";
pub(crate) const RESOLVED: &str = "resolved";

/// How long a condition without events of its own must have been gone, with the
/// worker watching, for its return to open a resolved alert again.
const QUIET: chrono::Duration = chrono::Duration::hours(1);

/// How long a worker watches before it says that a condition was gone. What
/// lasts through a restart is seen in the first pass; this covers that pass
/// failing. Longer would hide a return behind a resolved alert for good.
const SETTLE: chrono::Duration = chrono::Duration::minutes(3);

/// The history's entry for a return that is no new occurrence.
const SAME_OCCURRENCE: &str = "same-occurrence";
const MAX_REASON_CHARS: usize = 500;
const MAX_EVIDENCE: usize = 10;
/// How many references of a history are looked up when it is read.
const MOST_LOOKED_UP: usize = 30;
const CAS_ATTEMPTS: usize = 3;
const CHANGED: &str = "the review changed since you read it; load it again";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Evidence {
    /// `alert`, `file` or `session`.
    pub kind: String,
    pub id: String,
}

/// The decision a new occurrence follows.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Decision {
    pub at: Option<DateTime<Utc>>,
    pub by: String,
    pub reason: String,
    pub occurrence: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub at: Option<DateTime<Utc>>,
    /// `claim`, `takeover`, `assign`, `release`, `resolve`, `reopen` or
    /// `new-evidence`.
    pub action: String,
    pub by: String,
    pub by_subject: String,
    /// The state and holder after it.
    pub state: String,
    pub owner: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub previous_owner: String,
    /// Of `new-evidence`: what is new, in the worker's words.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    pub occurrence: u64,
    /// This step stopped the messages: it resolved the alert.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub silenced: bool,
    /// The caller's id of the change: the same one again writes nothing.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub request: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follows: Option<Decision>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Review {
    pub state: String,
    pub owner_subject: String,
    pub owner: String,
    pub occurrence: u64,
    pub since: Option<DateTime<Utc>>,
    pub revision: u64,
    pub history: Vec<Entry>,
    /// What the alert said when it was resolved; only while it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known: Option<Known>,
}

impl Default for Review {
    fn default() -> Self {
        Review { state: UNASSIGNED.into(), owner_subject: String::new(), owner: String::new(), occurrence: 1, since: None, revision: 0, history: Vec::new(), known: None }
    }
}

impl Review {
    /// An alert nobody has touched is the first occurrence, unassigned.
    pub fn of(record: &Value) -> Review {
        record.get("Review").and_then(|review| serde_json::from_value(review.clone()).ok()).unwrap_or_default()
    }

    fn record(&mut self, mut entry: Entry, now: DateTime<Utc>) {
        entry.at = Some(now);
        entry.state = self.state.clone();
        entry.owner = self.owner.clone();
        entry.occurrence = self.occurrence;
        self.since = Some(now);
        self.revision += 1;
        self.history.push(entry);
    }
}

/// The review's fields of the alert store. Names and the history are stored and
/// not searchable: a viewer's search reaches every searchable field.
pub(crate) fn mapping() -> Value {
    let keyword = json!({"type": "keyword", "ignore_above": 1024});
    json!({"properties": {
        "state": keyword,
        "owner_subject": keyword,
        "owner": {"type": "keyword", "index": false, "doc_values": false},
        "occurrence": {"type": "long"},
        "since": {"type": "date"},
        "revision": {"type": "long"},
        "history": {"type": "object", "enabled": false},
        "known": {"type": "object", "enabled": false},
    }})
}

fn parsed(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.to_utc())
}

/// The newest time of what the finding is built on. None when it has none: the
/// finding is about a condition, not about events.
fn newest_evidence<K: Kind>(finding: &Finding<K>) -> Option<DateTime<Utc>> {
    let events = finding.refs.events.iter().filter_map(|event| parsed(&event.at));
    let facts = finding.refs.facts.iter().filter(|fact| fact.time && !fact.label.starts_with("First")).filter_map(|fact| parsed(&fact.value));
    let version = finding.looked_up_for.split_once(' ').and_then(|(_, at)| parsed(at));
    events.chain(facts).chain(version).max()
}

/// Completes what was known at the decision, for one that was made before that
/// was kept: as the alert says now, and for what an alert did not store then, as
/// this pass finds it. What changed between the decision and now is not told.
/// Before anything of this pass is written into `record`.
pub(crate) fn remember(record: &mut Value, seen: &Finding) {
    let mut review = Review::of(record);
    if review.state != RESOLVED {
        return;
    }
    let mut known = review.known.clone().unwrap_or_else(|| Known::of(record));
    if known.affected.is_none() {
        known.affected = seen.affected.as_ref().map(crate::alert_known::Affected::kept);
    }
    if review.known.as_ref() != Some(&known) {
        review.known = Some(known);
        record["Review"] = json!(review);
    }
}

/// Opens a resolved alert again when `seen` has something that was not known at
/// the decision ([`Known::news`]), or, for a condition without events, when it
/// is back after a time without it, and says what is new. The new occurrence
/// starts unacknowledged and names the decision it follows. `record` is the
/// alert as it was before this pass.
pub(crate) fn reopen(record: &mut Value, seen: &Finding, watching_since: DateTime<Utc>, now: DateTime<Utc>) -> Option<String> {
    let mut review = Review::of(record);
    if review.state != RESOLVED {
        return None;
    }
    let decided = review.since.unwrap_or(now);
    let back = || {
        let gone = record["LastSeen"].as_str().and_then(parsed).map(|last| now - last).filter(|gone| *gone > QUIET)?;
        let returns = newest_evidence(seen).is_none() && now - watching_since > SETTLE;
        returns.then(|| format!("It was gone for {} and is back.", crate::alert_findings::span(gone.num_seconds().max(0) as u64)))
    };
    let news = review.known.take().unwrap_or_default().news(seen, decided).or_else(back)?;
    let follows = review.history.iter().rev().find(|entry| entry.action == "resolve").map(|entry| Decision {
        at: entry.at,
        by: entry.by.clone(),
        reason: entry.reason.clone(),
        occurrence: entry.occurrence,
    });
    let previous_owner = std::mem::take(&mut review.owner);
    review.owner_subject.clear();
    review.state = UNASSIGNED.into();
    review.occurrence += 1;
    review.record(Entry { action: "new-evidence".into(), by: "system".into(), previous_owner, reason: news.clone(), follows, ..Default::default() }, now);
    record["Review"] = json!(review);
    record["Acknowledged"] = json!(false);
    record["LastNotified"] = Value::Null;
    Some(news)
}

/// Notes that a resolved condition without events went away and came back
/// within the hour: the same occurrence, so it stays quiet, and the history
/// says so, so that nobody takes it for lost. One entry, moved to the latest
/// return; the decision, its time and its revision stay. Gone for longer than
/// `absent_after` means a check did not find it, by a worker that was watching
/// all that time.
pub(crate) fn back_within<K: Kind>(record: &mut Value, seen: &Finding<K>, absent_after: chrono::Duration, watching_since: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    let mut review = Review::of(record);
    let Some(gone) = record["LastSeen"].as_str().and_then(parsed).map(|last| now - last) else { return false };
    if review.state != RESOLVED || newest_evidence(seen).is_some() || gone <= absent_after || gone > QUIET || now - watching_since <= gone {
        return false;
    }
    match review.history.last_mut().filter(|entry| entry.action == SAME_OCCURRENCE) {
        Some(entry) => entry.at = Some(now),
        None => review.history.push(Entry {
            action: SAME_OCCURRENCE.into(),
            by: "system".into(),
            at: Some(now),
            state: review.state.clone(),
            owner: review.owner.clone(),
            occurrence: review.occurrence,
            ..Default::default()
        }),
    }
    record["Review"] = json!(review);
    true
}

/// Whether a resolved condition without events was last seen over an hour ago
/// and `reopen` has not judged its return yet (the first pass of a worker, or a
/// worker younger than `SETTLE`). Its `LastSeen` must stay until then: moving
/// it forward would make the return look like the same occurrence for good.
pub(crate) fn awaits_reopen<K: Kind>(record: &Value, seen: &Finding<K>, now: DateTime<Utc>) -> bool {
    silences(record) && newest_evidence(seen).is_none() && record["LastSeen"].as_str().and_then(parsed).is_some_and(|last| now - last > QUIET)
}

/// Whether no message is sent for the alert: it is resolved, whatever its cause
/// does, until [`reopen`] finds something new.
pub(crate) fn silences(record: &Value) -> bool {
    Review::of(record).state == RESOLVED
}

/// What `/api/v1/alerts` gives of a row's review: where it stands, and for an
/// administrator who holds it. The history is on the alert's own page.
pub(crate) fn row_view(row: &mut Value, viewer: bool) {
    let review = Review::of(row);
    let mut shown = json!({"state": review.state, "state_label": state_label(&review.state), "occurrence": review.occurrence, "since": review.since});
    if !viewer {
        shown["owner"] = json!(review.owner);
        shown["owner_subject"] = json!(review.owner_subject);
        shown["revision"] = json!(review.revision);
    }
    row["Review"] = shown;
}

fn state_label(state: &str) -> &'static str {
    match state {
        IN_REVIEW => "In review",
        RESOLVED => "Resolved",
        _ => "Unassigned",
    }
}

fn action_label(entry: &Entry) -> &'static str {
    if entry.silenced {
        return "Resolved it; quiet until there is new evidence";
    }
    match entry.action.as_str() {
        SAME_OCCURRENCE => "Back within an hour, counted as the same occurrence",
        "claim" => "Took it",
        "takeover" => "Took it over",
        "assign" => "Assigned it",
        "release" => "Gave it up",
        "resolve" => "Resolved it",
        "reopen" => "Opened it again",
        "new-evidence" => "New evidence opened it again",
        _ => "Changed it",
    }
}

/// The list filter for `?review=`. `mine` is what `subject` holds.
pub(crate) fn filter(review: Option<&str>, subject: Option<&str>) -> Result<Option<Value>, String> {
    let state = |state: &str| json!({"term": {"Review.state": state}});
    Ok(match review.map(str::trim) {
        None | Some("") | Some("all") => None,
        Some(UNASSIGNED) => Some(unassigned()),
        Some(IN_REVIEW) => Some(state(IN_REVIEW)),
        Some(RESOLVED) => Some(state(RESOLVED)),
        Some("mine") => Some(match subject.filter(|subject| !subject.is_empty()) {
            Some(subject) => json!({"bool": {"filter": [state(IN_REVIEW), {"term": {"Review.owner_subject": subject}}]}}),
            None => json!({"match_none": {}}),
        }),
        Some(_) => return Err("review must be unassigned, in_review, resolved, mine or all".into()),
    })
}

/// Also every alert without a review.
fn unassigned() -> Value {
    json!({"bool": {"must_not": [{"terms": {"Review.state": [IN_REVIEW, RESOLVED]}}]}})
}

/// The counts by review state over the window, and how long the unassigned and
/// unacknowledged alerts of each severity have waited.
pub(crate) fn count_aggs(subject: Option<&str>) -> Value {
    let of = |name: &str| filter(Some(name), subject).ok().flatten().unwrap_or_else(|| json!({"match_all": {}}));
    json!({
        "review": {"filters": {"filters": {UNASSIGNED: of(UNASSIGNED), IN_REVIEW: of(IN_REVIEW), RESOLVED: of(RESOLVED), "mine": of("mine")}}},
        "waiting": {
            "filter": {"bool": {"filter": [unassigned()], "must_not": [{"term": {"Acknowledged": true}}]}},
            "aggs": {"severity": {"terms": {"field": "Severity", "size": 10, "missing": "info"}, "aggs": {
                // Never reviewed: since it was first seen. Given back or opened
                // again: since then.
                "new": {"filter": {"bool": {"must_not": [{"exists": {"field": "Review.since"}}]}}, "aggs": {"at": {"min": {"field": "FirstSeen"}}}},
                "back": {"min": {"field": "Review.since"}}
            }}}
        }
    })
}

/// `review_counts` and `unassigned_by_severity` of [`count_aggs`]' answer.
pub(crate) fn counts(aggs: &Value) -> (Value, Value) {
    let count = |name: &str| aggs["review"]["buckets"][name]["doc_count"].as_u64().unwrap_or(0);
    let states = json!({UNASSIGNED: count(UNASSIGNED), IN_REVIEW: count(IN_REVIEW), RESOLVED: count(RESOLVED), "mine": count("mine")});
    let mut rows: Vec<(usize, Value)> = aggs["waiting"]["severity"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|bucket| {
            let severity = bucket["key"].as_str().unwrap_or("");
            let oldest = [&bucket["new"]["at"], &bucket["back"]].iter().filter_map(|at| at["value_as_string"].as_str().and_then(parsed)).min();
            let rank = crate::finding::SEVERITIES.iter().position(|known| *known == severity).unwrap_or(crate::finding::SEVERITIES.len());
            (rank, json!({"severity": severity, "count": bucket["doc_count"], "oldest": oldest}))
        })
        .collect();
    rows.sort_by_key(|(rank, _)| *rank);
    (states, rows.into_iter().map(|(_, row)| row).collect())
}

struct Caller {
    subject: String,
    username: String,
}

#[derive(Debug, Deserialize)]
pub struct Change {
    /// `claim`, `assign`, `release`, `resolve` or `reopen`.
    action: String,
    /// The review's revision as the caller read it.
    revision: u64,
    /// The caller's id of this change.
    request: String,
    #[serde(default)]
    reason: String,
    /// The subject `assign` gives it to.
    #[serde(default)]
    assignee: String,
    #[serde(default)]
    evidence: Vec<Evidence>,
}

type Refusal = (StatusCode, String);

fn refused(message: impl Into<String>) -> Refusal {
    (StatusCode::BAD_REQUEST, message.into())
}

fn conflict(message: &str) -> Refusal {
    (StatusCode::CONFLICT, message.to_string())
}

fn bad_gateway(error: anyhow::Error) -> Refusal {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

fn checked(change: &mut Change) -> Result<(), Refusal> {
    change.reason = change.reason.trim().to_string();
    if !(8..=64).contains(&change.request.len()) || !change.request.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(refused("request is 8 to 64 letters, digits, '-' or '_'"));
    }
    if change.reason.chars().count() > MAX_REASON_CHARS {
        return Err(refused(format!("a reason has at most {MAX_REASON_CHARS} characters")));
    }
    if change.evidence.len() > MAX_EVIDENCE {
        return Err(refused(format!("at most {MAX_EVIDENCE} references")));
    }
    for item in &change.evidence {
        let id_ok = !item.id.is_empty() && item.id.len() <= 200 && !item.id.chars().any(char::is_control);
        let kind_ok = match item.kind.as_str() {
            "alert" | "session" => true,
            "file" => is_sha256(&item.id),
            _ => false,
        };
        if !id_ok || !kind_ok {
            return Err(refused("a reference is an alert key, a file's SHA-256 or a session id"));
        }
    }
    Ok(())
}

/// The review after `change`, or None when it already is as asked. `assignee`
/// is the account `assign` names, when it may hold an alert.
fn apply(review: &Review, caller: &Caller, change: &Change, assignee: Option<&Caller>, now: DateTime<Utc>) -> Result<Option<Review>, Refusal> {
    let resolved = review.state == RESOLVED;
    let held = review.state == IN_REVIEW;
    let by_other = held && review.owner_subject != caller.subject;
    let reason_needed = |what: &str| if change.reason.is_empty() { Err(refused(format!("{what} needs a reason"))) } else { Ok(()) };
    let mut next = review.clone();
    let mut action = change.action.as_str();
    let hold = |next: &mut Review, who: &Caller| {
        next.state = IN_REVIEW.into();
        next.owner = who.username.clone();
        next.owner_subject = who.subject.clone();
    };
    if resolved && action != "reopen" {
        return Err(conflict("it is resolved; open it again first"));
    }
    match action {
        "claim" => {
            if held && !by_other {
                return Ok(None);
            }
            if by_other {
                reason_needed("taking over somebody else's alert")?;
                action = "takeover";
            }
            hold(&mut next, caller);
        }
        "assign" => {
            let to = assignee.ok_or_else(|| refused("only an administrator's account can hold an alert"))?;
            if held && review.owner_subject == to.subject {
                return Ok(None);
            }
            if by_other {
                reason_needed("taking over somebody else's alert")?;
            }
            hold(&mut next, to);
        }
        "release" => {
            if !held {
                return Ok(None);
            }
            if by_other {
                reason_needed("taking over somebody else's alert")?;
            }
            next.state = UNASSIGNED.into();
            next.owner.clear();
            next.owner_subject.clear();
        }
        "resolve" => {
            reason_needed("resolving")?;
            hold(&mut next, caller);
            next.state = RESOLVED.into();
        }
        "reopen" => {
            if !resolved {
                return Err(conflict("it is not resolved"));
            }
            reason_needed("opening it again")?;
            hold(&mut next, caller);
        }
        _ => return Err(refused("action is claim, assign, release, resolve or reopen")),
    }
    let previous_owner = if held && review.owner_subject != next.owner_subject { review.owner.clone() } else { String::new() };
    next.record(
        Entry {
            action: action.to_string(),
            silenced: action == "resolve",
            by: caller.username.clone(),
            by_subject: caller.subject.clone(),
            previous_owner,
            reason: change.reason.clone(),
            evidence: change.evidence.clone(),
            request: change.request.clone(),
            ..Default::default()
        },
        now,
    );
    Ok(Some(next))
}

/// The entry this caller's request already wrote, if the same one is asked
/// again; an error when the id was used for something else.
fn replayed<'a>(review: &'a Review, caller: &Caller, change: &Change) -> Result<Option<&'a Entry>, Refusal> {
    let Some(entry) = review.history.iter().find(|entry| entry.request == change.request && entry.by_subject == caller.subject) else { return Ok(None) };
    let same_action = entry.action == change.action || (entry.action == "takeover" && change.action == "claim");
    if same_action && entry.reason == change.reason && entry.evidence == change.evidence {
        Ok(Some(entry))
    } else {
        Err(conflict("this request id was used for another change"))
    }
}

fn log(state: &AppState, caller: &Caller, action: &str, fields: Vec<String>, revision: u64, result: &str) {
    state.audit.log(AuditEvent {
        actor_subject: caller.subject.clone(),
        actor_username: caller.username.clone(),
        action: format!("alert.review.{action}"),
        fields,
        revision: revision as i64,
        result: result.to_string(),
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

#[utoipa::path(
    post,
    path = "/api/v1/alerts/{key}/review",
    summary = "Claim, hand over, release, resolve or open again an alert's review (APIARY#4709). Resolving keeps the alert quiet until there is new evidence; nothing else silences it.",
    params(("key" = String, Path, description = "The alert's key.")),
    request_body = inline(serde_json::Value),
    responses(
        (status = 200, description = "The review as it is now.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such alert.", body = String, content_type = "text/plain"),
        (status = 409, description = "The review changed since it was read, or its state does not allow this.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body is not the expected shape; the extractor refused it before the handler ran.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn change(
    State(state): State<AppState>,
    binding: ActorBinding,
    Query(actor): Query<Actor>,
    Path(key): Path<String>,
    Json(mut change): Json<Change>,
) -> Result<Json<Value>, Refusal> {
    let (subject, username) = binding.bind_pair(&actor.actor_subject, &actor.actor_username)?;
    let caller = Caller { subject, username };
    if caller.subject.is_empty() {
        return Err(refused("the change names no account"));
    }
    match changed(&state, &caller, &key, &mut change).await {
        Ok(review) => {
            let subject = Some(caller.subject.as_str());
            let time = crate::preferences::time_display(&state, subject, None).await;
            Ok(Json(admin_view(&state, &review, kind_of(&key), &caller.subject, &time).await))
        }
        Err(refusal) => {
            let result = match refusal.0 {
                StatusCode::CONFLICT => "conflict",
                StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND => "invalid",
                _ => "error",
            };
            let action = match change.action.as_str() {
                known @ ("claim" | "assign" | "release" | "resolve" | "reopen") => known,
                _ => "unknown",
            };
            log(&state, &caller, action, vec![key], change.revision, result);
            Err(refusal)
        }
    }
}

async fn changed(state: &AppState, caller: &Caller, key: &str, change: &mut Change) -> Result<Review, Refusal> {
    checked(change)?;
    let assignee = match change.action.as_str() {
        "assign" => crate::preferences::administrators(state)
            .await
            .map_err(bad_gateway)?
            .into_iter()
            .find(|(subject, _)| *subject == change.assignee)
            .map(|(subject, username)| Caller { subject, username }),
        _ => None,
    };
    // Before the first write: a mapping Elasticsearch guessed could not be
    // changed afterwards. The worker may not have run yet.
    state.es.add_fields(ALERT_INDEX, &json!({"properties": {"Review": mapping()}})).await.map_err(bad_gateway)?;
    let mut known: Option<Known> = None;
    for _ in 0..CAS_ATTEMPTS {
        let found = state.es.get_doc_meta(ALERT_INDEX, key).await.map_err(bad_gateway)?;
        let (mut record, seq_no, primary_term) = found.ok_or_else(|| (StatusCode::NOT_FOUND, "no such alert".to_string()))?;
        let review = Review::of(&record);
        if replayed(&review, caller, change)?.is_some() {
            return Ok(review);
        }
        if change.revision != review.revision {
            return Err(conflict(CHANGED));
        }
        let Some(mut next) = apply(&review, caller, change, assignee.as_ref(), Utc::now())? else { return Ok(review) };
        // As the alert was when the decision came in: what a pass of the worker
        // adds before this write gets through is new to whoever decided.
        let known = known.get_or_insert_with(|| Known::of(&record));
        next.known = (next.state == RESOLVED).then(|| known.clone());
        record["Review"] = json!(next);
        // The worker writes the record every pass; its write loses nothing of
        // ours, so a lost race is read again.
        match state.es.index_doc_cas_listed(ALERT_INDEX, key, record, seq_no, primary_term).await {
            Ok(()) => {
                if let Some(entry) = next.history.last() {
                    let mut fields = vec![key.to_string()];
                    if !entry.previous_owner.is_empty() {
                        fields.push(format!("from:{}", entry.previous_owner));
                    }
                    if !next.owner.is_empty() {
                        fields.push(format!("to:{}", next.owner));
                    }
                    if entry.silenced {
                        fields.push("silenced".into());
                    }
                    log(state, caller, &entry.action, fields, next.revision, "success");
                }
                return Ok(next);
            }
            Err(WriteError::Conflict) => continue,
            Err(WriteError::Other(error)) => return Err(bad_gateway(error)),
        }
    }
    Err(conflict(CHANGED))
}

fn kind_of(key: &str) -> Option<AlertKind> {
    AlertKind::of_key(key).map(|(kind, _)| kind)
}

/// The alert page's review. A viewer learns where it stands and nothing about
/// who: names, reasons and the history are an administrator's.
pub(crate) async fn view(state: &AppState, record: &Value, reader: Option<&VerifiedActor>, time: &TimeDisplay) -> Value {
    let review = Review::of(record);
    let kind = kind_of(record["Key"].as_str().unwrap_or(""));
    match reader {
        Some(reader) if reader.role == Role::Admin && !crate::credential_view::accounts_only() => admin_view(state, &review, kind, &reader.subject, time).await,
        _ => standing(&review, kind, time),
    }
}

/// What opened the present occurrence, if the worker did.
fn new_evidence(review: &Review) -> Option<&str> {
    let entry = review.history.iter().rev().find(|entry| entry.action == "new-evidence")?;
    (review.state != RESOLVED && entry.occurrence == review.occurrence && !entry.reason.is_empty()).then_some(entry.reason.as_str())
}

fn standing(review: &Review, kind: Option<AlertKind>, time: &TimeDisplay) -> Value {
    let mut shown = json!({
        "state": review.state,
        "state_label": state_label(&review.state),
        "occurrence": review.occurrence,
        "since_label": review.since.map(|at| time.absolute(&at.to_rfc3339())),
    });
    if review.state == RESOLVED {
        let back = review.history.last().is_some_and(|entry| entry.action == SAME_OCCURRENCE);
        let covers = kind.zip(review.known.as_ref()).map(|(kind, known)| known.covers(kind)).filter(|covers| !covers.is_empty());
        let quiet = format!("{}No message is sent for it until there is new evidence.", covers.map(|covers| format!("{covers} ")).unwrap_or_default());
        shown["quiet"] = json!(if back { format!("It was back within an hour and counts as the same occurrence. {quiet}") } else { quiet });
    }
    if let Some(news) = new_evidence(review) {
        shown["new_evidence"] = json!(news);
    }
    shown
}

/// What the caller may do now, and whether it asks for a reason.
fn actions(review: &Review, subject: &str) -> Value {
    let action = |action: &str, label: &str, reason: bool| json!({"action": action, "label": label, "reason_required": reason});
    let mine = review.owner_subject == subject;
    let list = match review.state.as_str() {
        RESOLVED => vec![action("reopen", "Open again", true)],
        IN_REVIEW if mine => vec![action("release", "Give up", false), action("assign", "Hand over", false), action("resolve", "Resolve", true)],
        IN_REVIEW => vec![action("claim", "Take over", true), action("assign", "Assign", true), action("release", "Release", true), action("resolve", "Resolve", true)],
        _ => vec![action("claim", "Take", false), action("assign", "Assign", false), action("resolve", "Resolve", true)],
    };
    json!(list)
}

async fn admin_view(state: &AppState, review: &Review, kind: Option<AlertKind>, subject: &str, time: &TimeDisplay) -> Value {
    let mut shown = standing(review, kind, time);
    shown["owner"] = json!(review.owner);
    shown["mine"] = json!(!subject.is_empty() && review.owner_subject == subject);
    shown["revision"] = json!(review.revision);
    shown["actions"] = actions(review, subject);
    let assignees = crate::preferences::administrators(state).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "the accounts to hand an alert to could not be read");
        Vec::new()
    });
    shown["assignees"] = assignees
        .iter()
        .filter(|(who, _)| *who != review.owner_subject)
        .map(|(subject, username)| json!({"subject": subject, "username": username}))
        .collect();
    let mut looked_up: Vec<(Evidence, Value)> = Vec::new();
    let mut history = Vec::new();
    for entry in &review.history {
        let mut row = json!({
            "at_label": entry.at.map(|at| time.absolute(&at.to_rfc3339())),
            "action": entry.action,
            "label": action_label(entry),
            "by": entry.by,
            "owner": entry.owner,
            "previous_owner": entry.previous_owner,
            "reason": entry.reason,
            "occurrence": entry.occurrence,
            "follows": entry.follows.as_ref().map(|earlier| json!({
                "by": earlier.by, "reason": earlier.reason, "occurrence": earlier.occurrence,
                "at_label": earlier.at.map(|at| time.absolute(&at.to_rfc3339())),
            })),
        });
        let mut evidence = Vec::new();
        for item in &entry.evidence {
            let known = looked_up.iter().find(|(seen, _)| seen == item).map(|(_, found)| found.clone());
            let found = match known {
                Some(found) => found,
                None if looked_up.len() < MOST_LOOKED_UP => {
                    let found = look_up(state, item).await;
                    looked_up.push((item.clone(), found.clone()));
                    found
                }
                None => json!({"kind": item.kind, "id": item.id, "href": "", "note": "not checked"}),
            };
            evidence.push(found);
        }
        row["evidence"] = json!(evidence);
        history.push(row);
    }
    history.reverse();
    shown["history"] = json!(history);
    shown
}

/// A reference as it can be read now: its page, or why it has none.
async fn look_up(state: &AppState, item: &Evidence) -> Value {
    let one = |query: Value| json!({"size": 0, "terminate_after": 1, "track_total_hits": 1, "query": query});
    let id = item.id.as_str();
    let found: anyhow::Result<(bool, String)> = match item.kind.as_str() {
        "alert" => state.es.get_doc(ALERT_INDEX, id).await.map(|doc| (doc.is_some(), page::alert(id))),
        "file" => state
            .es
            .search_index(&["dashboard-payload-inventory-v1"], one(json!({"term": {"Hash": id}})))
            .await
            .map(|answer| (answer["hits"]["total"]["value"].as_u64() > Some(0), page::file(id))),
        _ => state
            .es
            .search_index(&["honeypot-v2-*"], one(any_of(SESSION_FIELDS, id)))
            .await
            .map(|answer| (answer["hits"]["total"]["value"].as_u64() > Some(0), page::session(id))),
    };
    match found {
        Ok((true, href)) => json!({"kind": item.kind, "id": id, "href": href, "note": ""}),
        Ok((false, _)) => json!({"kind": item.kind, "id": id, "href": "", "note": "no longer stored"}),
        Err(error) => {
            tracing::warn!(%error, "a review's reference could not be looked up");
            json!({"kind": item.kind, "id": id, "href": "", "note": "could not be checked"})
        }
    }
}

#[cfg(test)]
#[path = "alert_review_tests.rs"]
mod tests;
