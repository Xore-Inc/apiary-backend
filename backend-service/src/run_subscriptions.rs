//! Following finished runs (APIARY#4705): an account saves a filter and gets
//! every run that finishes from then on and fits it in an inbox of its own.
//!
//! **Handed over, not looked for.** `workbench_es::update_run_in_scope` and
//! `create_or_reuse_run` write a run. When the write finishes the run, or
//! changes a finished run's outcome or adds a tag to it, the same write marks it
//! (`updates_due`), and the run is handed to [`spawn`]'s task at once. That
//! compares it with the active subscriptions, writes the inbox items and only
//! then takes the mark away. A mark whose task died with its process is found
//! by the reconcile loop's [`sweep`] and reported there. One finished run
//! costs one search, however many subscriptions there are.
//!
//! **Once.** An item's id is its subscription, revision, run and outcome, so
//! a replay writes nothing twice. A new tag is news only to who asks for that
//! tag, and nothing older than the subscription's start is delivered.
//!
//! **Rights.** An item names a run and says nothing else about it. Every read
//! looks the runs up in the caller's scope of that moment, before anything is
//! counted: a run the caller may no longer open is gone from the rows and
//! from the numbers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::audit::AuditEvent;
use crate::display::{count, TimeDisplay};
use crate::es::{Es, WriteError};
use crate::trust::VerifiedActor;
use crate::workbench_api::{require_actor, run_list_scope};
use crate::workbench_domain::{WorkbenchRun, MAX_RUNS};
use crate::workbench_es::{self, Archived, RunScope, RUNS_INDEX};
use crate::AppState;

pub const SUBSCRIPTIONS_INDEX: &str = "dashboard-run-subscriptions-v1";
pub const UPDATES_INDEX: &str = "dashboard-run-updates-v1";

const MAX_PER_ACCOUNT: usize = 20;
/// Subscriptions read at a time.
const READ_PAGE: usize = 2000;
const MAX_NAME_CHARS: usize = 80;
/// The newest updates an inbox reads; older ones stay stored until they expire.
const INBOX: usize = 1000;
const PAGE_SIZE: usize = 25;
const MAX_READ: usize = 100;
const KEEP_DAYS: i64 = 90;
/// A mark older than this was not handed over at once.
const LATE_MINUTES: i64 = 5;
const SWEEP: usize = 200;
/// A mark that still cannot be delivered after this long never will be.
const GIVE_UP_HOURS: i64 = 24;
const CAS_RETRIES: usize = 5;
/// How a run can have finished, with the word the filter shows.
const OUTCOMES: &[(&str, &str)] = &[
    ("completed", "Completed"),
    ("partial", "Partly completed"),
    ("failed", "Failed"),
    ("timed_out", "Timed out"),
    ("cancelled", "Cancelled"),
    ("skipped", "Skipped"),
];

/// The workbench catalog's analyzers, by the names it gives them.
const ANALYZERS: &[(&str, &str)] = &[
    ("deterministic", "Deterministic local analysis"),
    ("ghidra", "Ghidra headless"),
    ("linux-sandbox", "Linux sandbox"),
    ("windows-sandbox", "Windows sandbox"),
    ("windows-ghosts", "Windows sandbox (WAN-permitted, GHOSTS)"),
    ("revdeck", "Rev\u{b7}Deck / GhidrAssist"),
    ("cape", "CAPE sandbox"),
    ("statictools", "Static tools (capa, FLOSS, LIEF)"),
    ("browser-check", "Browser-only check"),
    ("github", "GitHub analysis (public)"),
];

type Failure = (StatusCode, Json<Value>);

fn error(status: StatusCode, message: impl Into<String>) -> Failure {
    (status, Json(json!({"error": message.into()})))
}

fn storage(err: anyhow::Error) -> Failure {
    error(StatusCode::BAD_GATEWAY, err.to_string())
}

/// Which finished runs a subscription asks for. An empty field asks for any.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq, utoipa::ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RunFilter {
    /// `own` (also when empty) or `all`: every account's, for an administrator.
    pub scope: String,
    pub payload_sha256: String,
    pub payload_kind: String,
    pub analyzer_id: String,
    pub outcome: String,
    pub tag: String,
}

impl RunFilter {
    fn all(&self) -> bool {
        self.scope == "all"
    }

    /// The filter as it is stored, or why it is not one.
    fn checked(mut self) -> Result<Self, String> {
        for field in [&mut self.scope, &mut self.payload_sha256, &mut self.payload_kind, &mut self.analyzer_id, &mut self.outcome] {
            *field = field.trim().to_string();
        }
        if self.scope.is_empty() {
            self.scope = "own".into();
        }
        if !["own", "all"].contains(&self.scope.as_str()) {
            return Err("scope is own or all".into());
        }
        self.payload_sha256.make_ascii_lowercase();
        if !self.payload_sha256.is_empty() && !(self.payload_sha256.len() == 64 && self.payload_sha256.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err("payload_sha256 is 64 hex characters".into());
        }
        if self.payload_kind.len() > 64 || !self.payload_kind.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
            return Err("payload_kind is not a file type".into());
        }
        if !self.analyzer_id.is_empty() && analyzer_label(&self.analyzer_id).is_none() {
            return Err("no such analyzer".into());
        }
        if !self.outcome.is_empty() && outcome_label(&self.outcome).is_none() {
            return Err("outcome is not how a run can finish".into());
        }
        if !self.tag.trim().is_empty() {
            self.tag = crate::run_tags::clean_label(&self.tag)?;
        } else {
            self.tag.clear();
        }
        Ok(self)
    }

    /// Whether `owner`'s subscription asks for this finished run. The scope
    /// and the archive follow the run list (`workbench_es::runs_filter`).
    fn fits(&self, owner: &str, run: &WorkbenchRun) -> bool {
        (self.all() || RunScope::Owner(owner).includes(&run.owner))
            && !run.archived
            && (self.payload_sha256.is_empty() || run.payload_sha256.eq_ignore_ascii_case(&self.payload_sha256))
            && (self.payload_kind.is_empty() || run.payload_kind == self.payload_kind)
            && (self.analyzer_id.is_empty() || run.children.iter().any(|child| child.analyzer_id == self.analyzer_id))
            && (self.outcome.is_empty() || run.state == self.outcome)
            && (self.tag.is_empty() || crate::run_tags::live(&run.tag_log).any(|tag| tag.label.to_lowercase() == self.tag.to_lowercase()))
    }

    fn words(&self) -> String {
        let mut parts = vec![if self.all() { "every account's runs".to_string() } else { "your runs".to_string() }];
        if !self.payload_sha256.is_empty() {
            parts.push(format!("of sample {}…", &self.payload_sha256[..16]));
        }
        if !self.payload_kind.is_empty() {
            parts.push(format!("of type {}", self.payload_kind));
        }
        if !self.analyzer_id.is_empty() {
            parts.push(format!("with {}", analyzer_label(&self.analyzer_id).unwrap_or(&self.analyzer_id)));
        }
        if !self.outcome.is_empty() {
            parts.push(format!("that end as {}", outcome_label(&self.outcome).unwrap_or(&self.outcome).to_lowercase()));
        }
        if !self.tag.is_empty() {
            parts.push(format!("tagged {}", self.tag));
        }
        parts.join(" ")
    }
}

fn analyzer_label(id: &str) -> Option<&'static str> {
    ANALYZERS.iter().find(|(known, _)| *known == id).map(|(_, label)| *label)
}

fn outcome_label(state: &str) -> Option<&'static str> {
    OUTCOMES.iter().find(|(known, _)| *known == state).map(|(_, label)| *label)
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
struct Subscription {
    id: String,
    owner: String,
    name: String,
    /// Counts the filters it has had; a new one starts anew.
    revision: u64,
    filter: RunFilter,
    paused: bool,
    /// Only runs that finish at or after this moment are delivered.
    starts_at: String,
    created_at: String,
    updated_at: String,
}

/// One inbox item: which run, for which filter. Nothing of the run itself.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
struct Update {
    id: String,
    owner: String,
    subscription_id: String,
    revision: u64,
    run_id: String,
    outcome: String,
    /// What the subscription asked for then.
    why: String,
    /// When the run became news, and when this was written.
    due_at: String,
    delivered_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_at: Option<String>,
}

/// Gives both stores the fields the owner is asked by, and fails when `owner`
/// is there as anything but one whole word: a search would then match a part of
/// an account's name. Asked once per cluster while this process runs.
async fn ready(es: &Es) -> anyhow::Result<()> {
    static READY: Mutex<Option<HashSet<String>>> = Mutex::new(None);
    if READY.lock().unwrap_or_else(PoisonError::into_inner).as_ref().is_some_and(|known| known.contains(es.base_url())) {
        return Ok(());
    }
    let (word, date) = (json!({"type": "keyword"}), json!({"type": "date"}));
    es.add_fields(SUBSCRIPTIONS_INDEX, &json!({"dynamic": false, "properties": {"id": word, "owner": word, "paused": {"type": "boolean"}, "created_at": date}})).await?;
    es.add_fields(UPDATES_INDEX, &json!({"dynamic": false, "properties": {"id": word, "owner": word, "subscription_id": word, "run_id": word, "due_at": date, "delivered_at": date}})).await?;
    READY.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert_default().insert(es.base_url().to_string());
    Ok(())
}

/// The ids an account's subscriptions can have, one for each it may keep:
/// creating one takes its place, also against a request at the same moment.
fn places(owner: &str) -> impl Iterator<Item = String> + '_ {
    (0..MAX_PER_ACCOUNT).map(move |place| {
        let key = Sha256::digest(format!("run subscription\n{place}\n{owner}").as_bytes());
        format!("sub_{}", key[..16].iter().map(|b| format!("{b:02x}")).collect::<String>())
    })
}

fn instant(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

// ---------------------------------------------------------------------------
// The mark on the run.

/// What followers of a finished run are not told of yet.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Due {
    /// When it became news.
    pub at: String,
    /// The run finished, or finished in another way.
    pub outcome: bool,
    /// The tags a finished run was given: news only to who asks for one.
    pub tags: Vec<String>,
}

/// How a run stands for its followers; `None` while it runs.
pub(crate) struct Standing {
    outcome: String,
    tags: Vec<String>,
}

pub(crate) fn standing(run: &WorkbenchRun) -> Option<Standing> {
    outcome_label(&run.state)?;
    Some(Standing { outcome: outcome_of(run), tags: crate::run_tags::live(&run.tag_log).map(|tag| tag.label.to_lowercase()).collect() })
}

/// The outcome an item stands for: the state, and how often the analyzers had
/// been started, so that a retry that ends the same way is told again.
fn outcome_of(run: &WorkbenchRun) -> String {
    format!("{}:{}", run.state, run.children.iter().map(|child| child.attempts).sum::<i64>())
}

/// Marks `run` when this write is news compared with `before`. What is still
/// due from an earlier write stays due.
pub(crate) fn mark(run: &mut WorkbenchRun, before: Option<Standing>) -> bool {
    let Some(now) = standing(run) else { return false };
    let outcome = before.as_ref().is_none_or(|before| before.outcome != now.outcome);
    let known = before.map(|before| before.tags).unwrap_or_default();
    let tags: Vec<String> = now.tags.into_iter().filter(|tag| !known.contains(tag)).collect();
    if !outcome && tags.is_empty() {
        return false;
    }
    let due = run.updates_due.get_or_insert_default();
    due.at = Utc::now().to_rfc3339();
    due.outcome |= outcome;
    due.tags.extend(tags);
    due.tags.sort();
    due.tags.dedup();
    true
}

// ---------------------------------------------------------------------------
// The delivery.

static QUEUE: OnceLock<tokio::sync::mpsc::UnboundedSender<String>> = OnceLock::new();

/// Hands a marked run over. Without [`spawn`]'s task the mark stays for the sweep.
pub(crate) fn hand_over(run_id: &str) {
    if let Some(queue) = QUEUE.get() {
        let _ = queue.send(run_id.to_string());
    }
}

/// The task every process that writes runs keeps for its own marks.
pub fn spawn(state: AppState) {
    let (sender, mut runs) = tokio::sync::mpsc::unbounded_channel::<String>();
    if QUEUE.set(sender).is_err() {
        return;
    }
    let es: Arc<Es> = state.es.clone();
    tokio::spawn(async move {
        while let Some(id) = runs.recv().await {
            if let Some(Err(err)) = crate::isolate::item("run-subscriptions", &id, deliver(&es, &id)).await {
                tracing::warn!(run_id = %id, %err, "run-subscriptions: not delivered, the sweep tries again");
            }
        }
    });
}

/// Every active subscription, however many there are.
async fn active(es: &Es) -> anyhow::Result<Vec<Subscription>> {
    let mut body = json!({"size": READ_PAGE, "query": {"bool": {"filter": [{"term": {"paused": false}}]}}, "sort": [{"created_at": "asc"}, {"id": "asc"}]});
    let mut all = Vec::new();
    loop {
        let found = es.search_index(&[SUBSCRIPTIONS_INDEX], body.clone()).await?;
        all.extend(sources(&found));
        let hits = found["hits"]["hits"].as_array().map(Vec::as_slice).unwrap_or_default();
        match hits.last() {
            Some(last) if hits.len() == READ_PAGE => body["search_after"] = last["sort"].clone(),
            _ => return Ok(all),
        }
    }
}

fn sources<T: serde::de::DeserializeOwned>(result: &Value) -> Vec<T> {
    result["hits"]["hits"].as_array().into_iter().flatten().filter_map(|hit| serde_json::from_value(hit["_source"].clone()).ok()).collect()
}

/// The items a marked run gives, compared with the active subscriptions.
fn updates_for(run: &WorkbenchRun, subscriptions: &[Subscription], now: &str) -> Vec<Update> {
    let Some(due) = &run.updates_due else { return Vec::new() };
    let Some(at) = instant(&due.at).filter(|_| standing(run).is_some()) else { return Vec::new() };
    subscriptions
        .iter()
        .filter(|sub| instant(&sub.starts_at).is_some_and(|start| at >= start))
        .filter(|sub| due.outcome || due.tags.contains(&sub.filter.tag.to_lowercase()))
        .filter(|sub| sub.filter.fits(&sub.owner, run))
        .map(|sub| {
            let outcome = outcome_of(run);
            let key = Sha256::digest(format!("{}\n{}\n{}\n{}\n{outcome}", sub.id, sub.created_at, sub.revision, run.id).as_bytes());
            Update {
                id: key.iter().map(|b| format!("{b:02x}")).collect(),
                owner: sub.owner.clone(),
                subscription_id: sub.id.clone(),
                revision: sub.revision,
                run_id: run.id.clone(),
                outcome,
                why: sub.filter.words(),
                due_at: due.at.clone(),
                delivered_at: now.to_string(),
                read_at: None,
            }
        })
        .collect()
}

/// Writes the items of a marked run, then takes the mark away. Safe to repeat.
async fn deliver(es: &Es, run_id: &str) -> anyhow::Result<usize> {
    let Some(run) = workbench_es::view_run_in_scope(es, run_id, RunScope::AllAccounts).await? else { anyhow::bail!("there is no such run") };
    if run.updates_due.is_none() {
        return Ok(0);
    }
    ready(es).await?;
    let updates = updates_for(&run, &active(es).await?, &Utc::now().to_rfc3339());
    let written = futures::future::join_all(updates.iter().map(|update| async move {
        match es.index_doc_create(UPDATES_INDEX, &update.id, json!(update)).await {
            Ok(()) => Ok(1),
            Err(WriteError::Conflict) => Ok(0),
            Err(WriteError::Other(err)) => Err(err),
        }
    }))
    .await
    .into_iter()
    .sum::<anyhow::Result<usize>>()?;
    let due = run.updates_due.clone();
    let cleared = workbench_es::update_run_in_scope(es, run_id, RunScope::AllAccounts, |run| {
        // Marked again meanwhile: that is another delivery.
        let same = run.updates_due == due;
        if same {
            run.updates_due = None;
        }
        Ok(same)
    })
    .await;
    if let Err(err) = cleared {
        anyhow::bail!("the mark stays: {err:?}");
    }
    Ok(written)
}

/// Delivers the marks that were not handed over (a process ended in between).
pub(crate) async fn sweep(state: &AppState) {
    let body = json!({"size": SWEEP, "_source": ["id", "updates_due.at"], "query": {"bool": {"filter": [
        {"range": {"updates_due.at": {"lt": (Utc::now() - chrono::Duration::minutes(1)).to_rfc3339()}}}
    ]}}, "sort": [{"updates_due.at": {"order": "asc", "unmapped_type": "date"}}]});
    let found = match state.es.search_index(&[RUNS_INDEX], body).await {
        Ok(found) => found,
        Err(err) => return tracing::warn!(%err, "run-subscriptions: the sweep could not look"),
    };
    let missed: Vec<(String, String)> = found["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| Some((hit["_source"]["id"].as_str()?.to_string(), hit["_source"]["updates_due"]["at"].as_str().unwrap_or_default().to_string())))
        .collect();
    if missed.is_empty() {
        return;
    }
    tracing::warn!(runs = missed.len(), "run-subscriptions: finished runs were not handed over; delivering them now");
    let given_up = Utc::now() - chrono::Duration::hours(GIVE_UP_HOURS);
    for (id, at) in missed {
        let failed = match crate::isolate::item("run-subscriptions", &id, deliver(&state.es, &id)).await {
            Some(Ok(_)) => continue,
            Some(Err(err)) => err.to_string(),
            None => "it panicked".to_string(),
        };
        if instant(&at).is_some_and(|at| at < given_up) {
            give_up(state, &id, &at, &failed).await;
        } else {
            tracing::warn!(run_id = %id, err = %failed, "run-subscriptions: not delivered");
        }
    }
}

/// Takes away a mark that could not be delivered for [`GIVE_UP_HOURS`], so that
/// it is not first in every sweep and "Delayed" for good. The document is
/// changed where it is: it may be one this program cannot read.
async fn give_up(state: &AppState, id: &str, at: &str, failed: &str) {
    let marked = json!({"bool": {"filter": [{"term": {"id": id}}, {"range": {"updates_due.at": {"lte": at}}}]}});
    match state.es.update_by_query(&[RUNS_INDEX], marked, "ctx._source.remove('updates_due')", json!({}), Some(1)).await {
        Ok(_) => tracing::error!(run_id = %id, err = %failed, "run-subscriptions: given up; who follows this run is not told of it"),
        Err(err) => tracing::warn!(run_id = %id, %err, "run-subscriptions: a mark that cannot be delivered stays"),
    }
}

/// Deletes the inbox items older than [`KEEP_DAYS`].
pub(crate) async fn expire(state: &AppState) {
    let before = (Utc::now() - chrono::Duration::days(KEEP_DAYS)).to_rfc3339();
    match state.es.indices_exist(&[UPDATES_INDEX]).await {
        Ok(true) => {}
        _ => return,
    }
    if let Err(err) = state.es.delete_by_query(UPDATES_INDEX, json!({"range": {"delivered_at": {"lt": before}}})).await {
        tracing::warn!(%err, "run-subscriptions: old updates were not deleted");
    }
}

// ---------------------------------------------------------------------------
// The inbox, looked up in the caller's scope of the moment.

/// The account's own. The search finds them, the comparison here decides.
async fn subscriptions_of(es: &Es, owner: &str) -> anyhow::Result<Vec<Subscription>> {
    ready(es).await?;
    let body = json!({"size": READ_PAGE, "query": {"bool": {"filter": [{"term": {"owner": owner}}]}}, "sort": [{"created_at": {"order": "asc", "unmapped_type": "date"}}]});
    let mut own: Vec<Subscription> = sources(&es.search_index(&[SUBSCRIPTIONS_INDEX], body).await?);
    own.retain(|sub| sub.owner == owner);
    Ok(own)
}

struct Inbox {
    /// Each with its run, newest first; what the caller may not see is not here.
    items: Vec<(Update, WorkbenchRun)>,
    full: bool,
}

async fn inbox(es: &Es, owner: &str, subscriptions: &[Subscription], scope: RunScope<'_>) -> anyhow::Result<Inbox> {
    let known: HashMap<&str, &Subscription> = subscriptions.iter().map(|sub| (sub.id.as_str(), sub)).collect();
    if known.is_empty() {
        return Ok(Inbox { items: Vec::new(), full: false });
    }
    let body = json!({"size": INBOX, "query": {"bool": {"filter": [{"term": {"owner": owner}}, {"terms": {"subscription_id": known.keys().collect::<Vec<_>>()}}]}},
        "sort": [{"due_at": {"order": "desc", "unmapped_type": "date"}}, {"id": {"order": "asc", "unmapped_type": "keyword"}}]});
    let mut updates: Vec<Update> = sources(&es.search_index(&[UPDATES_INDEX], body).await?);
    let full = updates.len() == INBOX;
    // An item from before the subscription was made is one of an earlier
    // subscription that had its place.
    let since: HashMap<&str, DateTime<Utc>> = subscriptions.iter().filter_map(|sub| Some((sub.id.as_str(), instant(&sub.created_at)?))).collect();
    updates.retain(|update| update.owner == owner && since.get(update.subscription_id.as_str()).zip(instant(&update.due_at)).is_some_and(|(since, due)| due >= *since));
    let mut ids: Vec<&str> = updates.iter().map(|update| update.run_id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    let mut runs: HashMap<String, WorkbenchRun> = HashMap::new();
    for ids in ids.chunks(MAX_RUNS) {
        let mut filter = workbench_es::runs_filter(scope, "", None, Archived::Include);
        filter.push(json!({"ids": {"values": ids}}));
        let body = json!({"size": ids.len(), "_source": {"excludes": ["children.result", "purge", "shares"]}, "query": {"bool": {"filter": filter}}});
        runs.extend(sources::<WorkbenchRun>(&es.search_index(&[RUNS_INDEX], body).await?).into_iter().map(|run| (run.id.clone(), run)));
    }
    let items = updates
        .into_iter()
        .filter_map(|update| {
            let sub = known.get(update.subscription_id.as_str())?;
            let run = runs.get(&update.run_id).filter(|run| scope.includes(&run.owner) && (sub.filter.all() || run.owner == owner))?;
            Some((update, run.clone()))
        })
        .collect();
    Ok(Inbox { items, full })
}

/// Whether a finished run in the caller's scope has waited too long.
async fn is_late(es: &Es, scope: RunScope<'_>) -> anyhow::Result<bool> {
    let mut filter = workbench_es::runs_filter(scope, "", None, Archived::Include);
    filter.push(json!({"range": {"updates_due.at": {"lt": (Utc::now() - chrono::Duration::minutes(LATE_MINUTES)).to_rfc3339()}}}));
    let found = es.search_index(&[RUNS_INDEX], json!({"size": 1, "_source": false, "query": {"bool": {"filter": filter}}})).await?;
    Ok(found["hits"]["hits"].as_array().is_some_and(|hits| !hits.is_empty()))
}

fn status(sub: &Subscription, scope: RunScope<'_>, late: bool) -> (&'static str, String) {
    if sub.paused {
        ("paused", "Runs that finish now are not delivered later either.".into())
    } else if sub.filter.all() && scope != RunScope::AllAccounts {
        ("limited", "You may no longer open every account's runs, so only your own are shown.".into())
    } else if late {
        ("delayed", format!("A run that finished more than {LATE_MINUTES} minutes ago is not delivered yet."))
    } else {
        ("active", "A run is delivered when it finishes.".into())
    }
}

fn subscription_row(sub: &Subscription, scope: RunScope<'_>, late: bool, unread: usize, total: usize, time: &TimeDisplay) -> Value {
    let (state, text) = status(sub, scope, late);
    json!({
        "id": sub.id,
        "name": sub.name,
        "revision": sub.revision,
        "filter": sub.filter,
        "filter_text": sub.filter.words(),
        "paused": sub.paused,
        "state": state,
        "state_label": match state {
            "paused" => "Paused",
            "limited" => "Limited",
            "delayed" => "Delayed",
            _ => "Active",
        },
        "state_text": text,
        "since_text": format!("Runs that finish after {}", time.absolute(&sub.starts_at)),
        "unread": unread,
        "total": total,
        "unread_text": count(unread as u64),
    })
}

struct Caller<'a> {
    actor: String,
    verified: Option<&'a VerifiedActor>,
}

impl<'a> Caller<'a> {
    fn of(headers: &HeaderMap, verified: &'a Option<Extension<VerifiedActor>>) -> Result<Self, Failure> {
        Ok(Self { actor: require_actor(headers)?, verified: verified.as_ref().map(|Extension(v)| v) })
    }

    fn scope(&self) -> RunScope<'_> {
        run_list_scope(self.verified, &self.actor)
    }

    fn audit(&self, state: &AppState, action: &str, fields: Vec<String>, result: &str) {
        state.audit.log(AuditEvent {
            actor_subject: self.verified.map(|v| v.subject.clone()).unwrap_or_default(),
            actor_username: self.verified.map_or_else(|| self.actor.clone(), |v| v.username.clone()),
            action: format!("run_subscription.{action}"),
            fields,
            result: result.into(),
            ..Default::default()
        });
    }

    /// The filter as this caller may save it.
    fn may(&self, filter: RunFilter) -> Result<RunFilter, Failure> {
        let filter = filter.checked().map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        if filter.all() && self.scope() != RunScope::AllAccounts {
            return Err(error(StatusCode::FORBIDDEN, "only an administrator follows every account's runs"));
        }
        Ok(filter)
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/subscriptions",
    summary = "The caller's own run subscriptions with their unread counts, and what a filter can be (APIARY#4705).",
    params(
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{subscriptions: [{id, name, revision, filter, filter_text, paused, state, state_label, state_text, since_text, unread, total, unread_text}], unread, unread_text, empty_text, options: {scopes, analyzers, outcomes: [{value, label}], max, kept_text}}`. Counts hold only runs the caller may open now.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed a read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list(State(state): State<AppState>, headers: HeaderMap, verified: Option<Extension<VerifiedActor>>, Query(q): Query<TzQuery>) -> Result<Json<Value>, Failure> {
    let caller = Caller::of(&headers, &verified)?;
    let subscriptions = subscriptions_of(&state.es, &caller.actor).await.map_err(storage)?;
    let (found, late) = tokio::try_join!(inbox(&state.es, &caller.actor, &subscriptions, caller.scope()), is_late(&state.es, caller.scope())).map_err(storage)?;
    let time = crate::preferences::time_display(&state, caller.verified.map(|v| v.subject.as_str()), q.tz.as_deref()).await;
    let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (update, _) in &found.items {
        let entry = counts.entry(update.subscription_id.as_str()).or_default();
        entry.0 += usize::from(update.read_at.is_none());
        entry.1 += 1;
    }
    let unread: usize = counts.values().map(|(unread, _)| unread).sum();
    let choice = |value: &str, label: &str| json!({"value": value, "label": label});
    let mut scopes = vec![choice("own", "My runs")];
    if caller.scope() == RunScope::AllAccounts {
        scopes.push(choice("all", "Every account's runs"));
    }
    Ok(Json(json!({
        "subscriptions": subscriptions.iter().map(|sub| {
            let (unread, total) = counts.get(sub.id.as_str()).copied().unwrap_or_default();
            subscription_row(sub, caller.scope(), late, unread, total, &time)
        }).collect::<Vec<_>>(),
        "unread": unread,
        "unread_text": count(unread as u64),
        "empty_text": "You follow no runs yet. Pinning a page does not follow it.",
        "options": {
            "scopes": scopes,
            "analyzers": ANALYZERS.iter().map(|(id, label)| choice(id, label)).collect::<Vec<_>>(),
            "outcomes": OUTCOMES.iter().map(|(id, label)| choice(id, label)).collect::<Vec<_>>(),
            "max": MAX_PER_ACCOUNT,
            "kept_text": format!("Updates are kept for {KEEP_DAYS} days. An account follows at most {MAX_PER_ACCOUNT} filters."),
        },
    })))
}

#[derive(Deserialize, Default)]
pub struct TzQuery {
    #[serde(default)]
    pub tz: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/subscriptions/preview",
    summary = "What a filter would follow, before it is saved (APIARY#4705): its words, when it starts, and how many finished runs fit it today.",
    params(
        ("scope" = inline(Option<String>), Query, description = "`own` (default) or `all`, for an administrator."),
        ("payload_sha256" = inline(Option<String>), Query, description = "One sample."),
        ("payload_kind" = inline(Option<String>), Query, description = "One file type."),
        ("analyzer_id" = inline(Option<String>), Query, description = "One analyzer."),
        ("outcome" = inline(Option<String>), Query, description = "How the run ended."),
        ("tag" = inline(Option<String>), Query, description = "One tag."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{filter, filter_text, starts_text, cadence_text, today, today_text}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the filter is not acceptable.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Every account's runs asked for by someone who is no administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed a read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn preview(State(state): State<AppState>, headers: HeaderMap, verified: Option<Extension<VerifiedActor>>, Query(filter): Query<RunFilter>) -> Result<Json<Value>, Failure> {
    let caller = Caller::of(&headers, &verified)?;
    let filter = caller.may(filter)?;
    let runs = workbench_es::list_runs_in_scope(&state.es, caller.scope(), &filter.payload_sha256, MAX_RUNS, None, Archived::Exclude).await.map_err(storage)?;
    let today = runs.iter().filter(|run| standing(run).is_some() && filter.fits(&caller.actor, run)).count();
    Ok(Json(json!({
        "filter_text": filter.words(),
        "filter": filter,
        "starts_text": "Starts when you save it. Runs that finished before are not delivered.",
        "cadence_text": "A run is delivered when it finishes, and again only if it ends in another way or after a retry. A finished run that gets the tag you ask for is delivered too.",
        "today": today,
        "today_text": match today { 1 => "1 finished run fits this today.".to_string(), n => format!("{} finished runs fit this today.", count(n as u64)) },
    })))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionBody {
    pub name: String,
    #[serde(default)]
    pub filter: RunFilter,
    #[serde(default)]
    pub paused: bool,
}

fn clean_name(raw: &str) -> Result<String, Failure> {
    let name = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS || name.chars().any(crate::run_tags::hidden) {
        return Err(error(StatusCode::BAD_REQUEST, format!("a name has 1 to {MAX_NAME_CHARS} visible characters")));
    }
    Ok(name)
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix("sub_").is_some_and(|rest| rest.len() == 32 && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/subscriptions",
    summary = "Follow the runs that finish from now on and fit a filter (APIARY#4705). Audited.",
    params(("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards.")),
    request_body(content = inline(SubscriptionBody), description = "`{name, filter: {scope, payload_sha256, payload_kind, analyzer_id, outcome, tag}, paused}`; an empty filter field asks for any.", content_type = "application/json"),
    responses(
        (status = 200, description = "Success: `{id, revision}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the name or the filter is not acceptable, or the account follows as many as it may.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Every account's runs asked for by someone who is no administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "The account already follows this filter.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "Not sent as JSON.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body does not have the documented fields.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create(State(state): State<AppState>, headers: HeaderMap, verified: Option<Extension<VerifiedActor>>, Json(body): Json<SubscriptionBody>) -> Result<Json<Value>, Failure> {
    let caller = Caller::of(&headers, &verified)?;
    let refused = |failure: Failure| {
        caller.audit(&state, "create", Vec::new(), if failure.0 == StatusCode::FORBIDDEN { "denied" } else { "invalid" });
        failure
    };
    let name = clean_name(&body.name).map_err(refused)?;
    let filter = caller.may(body.filter).map_err(refused)?;
    let mine = subscriptions_of(&state.es, &caller.actor).await.map_err(storage)?;
    if let Some(same) = mine.iter().find(|sub| sub.filter == filter) {
        return Err(refused(error(StatusCode::CONFLICT, format!("you already follow this as {}", same.name))));
    }
    let now = Utc::now().to_rfc3339();
    let mut sub = Subscription {
        id: String::new(),
        owner: caller.actor.clone(),
        name,
        revision: 1,
        filter,
        paused: body.paused,
        starts_at: now.clone(),
        created_at: now.clone(),
        updated_at: now,
    };
    for place in places(&caller.actor).filter(|place| mine.iter().all(|sub| sub.id != *place)) {
        sub.id = place;
        let saved = match state.es.index_doc_create(SUBSCRIPTIONS_INDEX, &sub.id, json!(sub)).await {
            Ok(()) => Ok(()),
            // Taken at the same moment: the next place.
            Err(WriteError::Conflict) => continue,
            Err(WriteError::Other(err)) => Err(err),
        };
        caller.audit(&state, "create", vec![sub.id.clone(), sub.filter.words()], if saved.is_ok() { "success" } else { "error" });
        saved.map_err(storage)?;
        return Ok(Json(json!({"id": sub.id, "revision": sub.revision})));
    }
    Err(refused(error(StatusCode::BAD_REQUEST, format!("an account follows at most {MAX_PER_ACCOUNT} filters; remove one first"))))
}

/// What a change makes of a subscription. A new filter is a new revision; a
/// new filter and the end of a pause both start anew, so what finished in
/// between is not delivered. A new name alone changes nothing else.
fn changed(mut sub: Subscription, name: String, filter: RunFilter, paused: bool, now: &str) -> Subscription {
    if sub.filter != filter {
        sub.revision += 1;
        sub.starts_at = now.into();
    } else if sub.paused && !paused {
        sub.starts_at = now.into();
    }
    Subscription { name, filter, paused, updated_at: now.into(), ..sub }
}

#[utoipa::path(
    put,
    path = "/api/v1/workbench/subscriptions/{id}",
    summary = "Rename, pause or refilter one of the caller's own run subscriptions (APIARY#4705). A new filter, and the end of a pause, start anew. Audited.",
    params(
        ("id" = inline(String), Path, description = "Subscription id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    request_body(content = inline(SubscriptionBody), description = "The whole subscription: `{name, filter, paused}`.", content_type = "application/json"),
    responses(
        (status = 200, description = "Success: `{id, revision}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the name or the filter is not acceptable.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Every account's runs asked for by someone who is no administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "The caller has no such subscription.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "It was changed at the same moment; read it again.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "Not sent as JSON.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body does not have the documented fields.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
    Json(body): Json<SubscriptionBody>,
) -> Result<Json<Value>, Failure> {
    let caller = Caller::of(&headers, &verified)?;
    let refused = |failure: Failure| {
        let result = match failure.0 {
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => "denied",
            StatusCode::BAD_REQUEST => "invalid",
            _ => "error",
        };
        caller.audit(&state, "update", Vec::new(), result);
        failure
    };
    let name = clean_name(&body.name).map_err(refused)?;
    let filter = caller.may(body.filter).map_err(refused)?;
    let (sub, seq_no, term) = own(&state.es, &caller.actor, &id).await.map_err(refused)?;
    let paused = match (sub.paused, body.paused) {
        (false, true) => Some("paused".to_string()),
        (true, false) => Some("resumed".to_string()),
        _ => None,
    };
    let sub = changed(sub, name, filter, body.paused, &Utc::now().to_rfc3339());
    let saved = state.es.index_doc_cas_listed(SUBSCRIPTIONS_INDEX, &id, json!(sub), seq_no, term).await;
    caller.audit(&state, "update", [id.clone(), sub.filter.words()].into_iter().chain(paused).collect(), if saved.is_ok() { "success" } else { "error" });
    match saved {
        Ok(()) => Ok(Json(json!({"id": id, "revision": sub.revision}))),
        Err(WriteError::Conflict) => Err(error(StatusCode::CONFLICT, "this was changed at the same moment; load it again")),
        Err(WriteError::Other(err)) => Err(storage(err)),
    }
}

/// The caller's own subscription; anyone else's is not there.
async fn own(es: &Es, actor: &str, id: &str) -> Result<(Subscription, i64, i64), Failure> {
    let missing = || error(StatusCode::NOT_FOUND, "no such subscription");
    if !valid_id(id) {
        return Err(missing());
    }
    ready(es).await.map_err(storage)?;
    let (doc, seq_no, term) = es.get_doc_meta(SUBSCRIPTIONS_INDEX, id).await.map_err(storage)?.ok_or_else(missing)?;
    let sub: Subscription = serde_json::from_value(doc).map_err(|err| storage(err.into()))?;
    (sub.owner == actor).then_some((sub, seq_no, term)).ok_or_else(missing)
}

#[utoipa::path(
    delete,
    path = "/api/v1/workbench/subscriptions/{id}",
    summary = "Stop following: deletes one of the caller's own run subscriptions with its updates (APIARY#4705). Audited.",
    params(
        ("id" = inline(String), Path, description = "Subscription id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{deleted}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "The caller has no such subscription.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn delete(State(state): State<AppState>, headers: HeaderMap, verified: Option<Extension<VerifiedActor>>, Path(id): Path<String>) -> Result<Json<Value>, Failure> {
    let caller = Caller::of(&headers, &verified)?;
    let (sub, ..) = own(&state.es, &caller.actor, &id).await?;
    let now = Utc::now().to_rfc3339();
    let deleted = state.es.delete_doc_listed(SUBSCRIPTIONS_INDEX, &id).await;
    caller.audit(&state, "delete", vec![id.clone(), sub.filter.words()], if deleted.is_ok() { "success" } else { "error" });
    deleted.map_err(storage)?;
    // Without their subscription they are in no inbox; what stays expires.
    if state.es.indices_exist(&[UPDATES_INDEX]).await.is_ok_and(|exists| exists) {
        if let Err(err) = state.es.delete_by_query(UPDATES_INDEX, json!({"bool": {"filter": [{"term": {"subscription_id": id}}, {"range": {"due_at": {"lte": now}}}]}})).await {
            tracing::warn!(%err, "run-subscriptions: the updates of a deleted subscription stay until they expire");
        }
    }
    Ok(Json(json!({"deleted": id})))
}

#[derive(Deserialize, Default)]
pub struct UpdatesQuery {
    #[serde(default)]
    pub subscription: String,
    #[serde(default)]
    pub unread: bool,
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub tz: Option<String>,
}

fn updates_answer(found: &Inbox, subscriptions: &[Subscription], q: &UpdatesQuery, time: &TimeDisplay) -> Value {
    let names: HashMap<&str, &Subscription> = subscriptions.iter().map(|sub| (sub.id.as_str(), sub)).collect();
    let kept: Vec<&(Update, WorkbenchRun)> = found
        .items
        .iter()
        .filter(|(update, _)| (q.subscription.is_empty() || update.subscription_id == q.subscription) && (!q.unread || update.read_at.is_none()))
        .collect();
    let pages = kept.len().div_ceil(PAGE_SIZE).max(1);
    let page = q.page.unwrap_or(1).clamp(1, pages);
    let rows: Vec<Value> = kept
        .iter()
        .skip((page - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .map(|(update, run)| {
            let sub = names.get(update.subscription_id.as_str());
            let state = update.outcome.split(':').next().unwrap_or("");
            json!({
                "id": update.id,
                "subscription_id": update.subscription_id,
                "subscription": sub.map(|sub| sub.name.as_str()).unwrap_or(""),
                "why": update.why,
                "older_filter": sub.is_some_and(|sub| sub.revision != update.revision),
                "run_id": run.id,
                "href": format!("/payloads/{}/runs?run={}", run.payload_sha256, run.id),
                "target": run.url.as_ref().map_or_else(|| run.payload_sha256.clone(), |url| url.url.clone()),
                "analyzers": run.children.iter().map(|child| child.display_name.as_str()).collect::<Vec<_>>().join(", "),
                "outcome": state,
                "outcome_text": outcome_label(state).unwrap_or(state),
                "matched": time.absolute(&update.due_at),
                "unread": update.read_at.is_none(),
            })
        })
        .collect();
    json!({
        "rows": rows,
        "pager": {"page": page, "pages": pages, "total": kept.len(), "size": PAGE_SIZE},
        "note": if found.full { format!("Only the newest {} updates are listed.", count(INBOX as u64)) } else { String::new() },
        "empty_text": if q.unread { "Nothing unread." } else { "Nothing yet: runs appear here when they finish." },
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/subscriptions/updates",
    summary = "The caller's inbox of finished runs it follows, newest first (APIARY#4705).",
    params(
        ("subscription" = inline(Option<String>), Query, description = "Only this subscription's."),
        ("unread" = inline(Option<bool>), Query, description = "`true` leaves out what was marked as read."),
        ("page" = inline(Option<usize>), Query, description = "1-based page; 25 rows each."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{rows: [{id, subscription_id, subscription, why, older_filter, run_id, href, target, analyzers, outcome, outcome_text, matched, unread}], pager: {page, pages, total, size}, note, empty_text}`. Only runs the caller may open now are listed and counted.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed a read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn updates(State(state): State<AppState>, headers: HeaderMap, verified: Option<Extension<VerifiedActor>>, Query(q): Query<UpdatesQuery>) -> Result<Json<Value>, Failure> {
    let caller = Caller::of(&headers, &verified)?;
    let subscriptions = subscriptions_of(&state.es, &caller.actor).await.map_err(storage)?;
    let found = inbox(&state.es, &caller.actor, &subscriptions, caller.scope()).await.map_err(storage)?;
    let time = crate::preferences::time_display(&state, caller.verified.map(|v| v.subject.as_str()), q.tz.as_deref()).await;
    Ok(Json(updates_answer(&found, &subscriptions, &q, &time)))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadBody {
    /// The updates to mark, at most 100. Opening the list marks none.
    pub ids: Vec<String>,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/subscriptions/updates/read",
    summary = "Mark some of the caller's own updates as read, and no others (APIARY#4705). Safe to repeat.",
    params(("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards.")),
    request_body(content = inline(ReadBody), description = "`{ids}`, 1 to 100.", content_type = "application/json"),
    responses(
        (status = 200, description = "Success: `{marked}`, how many were unread until now.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: no id, or more than 100.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "Not sent as JSON.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body is not `{ids}`.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn mark_read(State(state): State<AppState>, headers: HeaderMap, verified: Option<Extension<VerifiedActor>>, Json(body): Json<ReadBody>) -> Result<Json<Value>, Failure> {
    let caller = Caller::of(&headers, &verified)?;
    if body.ids.is_empty() || body.ids.len() > MAX_READ {
        return Err(error(StatusCode::BAD_REQUEST, format!("name 1 to {MAX_READ} updates")));
    }
    ready(&state.es).await.map_err(storage)?;
    let now = Utc::now().to_rfc3339();
    let mut marked = 0;
    for id in body.ids.iter().filter(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())) {
        marked += usize::from(mark_one(&state.es, &caller.actor, id, &now).await.map_err(storage)?);
    }
    caller.audit(&state, "read", vec![count(marked as u64)], "success");
    Ok(Json(json!({"marked": marked})))
}

async fn mark_one(es: &Es, actor: &str, id: &str, now: &str) -> anyhow::Result<bool> {
    for _ in 0..CAS_RETRIES {
        let Some((doc, seq_no, term)) = es.get_doc_meta(UPDATES_INDEX, id).await? else { return Ok(false) };
        let mut update: Update = serde_json::from_value(doc)?;
        if update.owner != actor || update.read_at.is_some() {
            return Ok(false);
        }
        update.read_at = Some(now.to_string());
        match es.index_doc_cas_listed(UPDATES_INDEX, id, json!(update), seq_no, term).await {
            Ok(()) => return Ok(true),
            Err(WriteError::Conflict) => {}
            Err(WriteError::Other(err)) => return Err(err),
        }
    }
    anyhow::bail!("an update kept changing while it was marked")
}

#[cfg(test)]
#[path = "run_subscriptions_tests.rs"]
mod tests;
