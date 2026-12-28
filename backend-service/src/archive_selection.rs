//! Choosing members of a captured archive for analysis (APIARY#4675).
//!
//! Creating a selection only reads the archive: it lists the members and waits,
//! for a day, without a run, a queue entry or a guest. Approving names members
//! by id. The archive is read and listed again, so a listing that is no longer
//! the same is refused, and only then are the chosen members unpacked, stored
//! as samples of their own (linked to the archive like an email attachment to
//! its email) and queued as ordinary Workbench runs.
//!
//! * A member is its place in the archive, never its name or content: two
//!   members with one name, or with the same bytes, are two choices.
//! * One approval starts runs once. The record is claimed by compare-and-swap,
//!   and the same approval sent again answers what was started the first time.
//! * No member is chosen by default and at most `MAX_SELECTED` at a time.
//! * Approving stores files like an upload does, so creating, approving and
//!   declining take what an upload takes: a verified administrator, and the
//!   account's upload rate limit for the two that unpack.
//! * The record holds names, hashes and ids: no file contents, no passwords
//!   (encrypted members cannot be chosen).
//!
//! If the process stops between the claim and the end of the queueing, the
//! record stays "starting" until it expires; runs already queued are listed in
//! the Workbench, and a new selection can be made.

use std::collections::HashMap;
use std::future::Future;
use std::path::Path as FsPath;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::archive_zip;
use crate::es::{Es, WriteError};
use crate::payload_kind::PayloadClassification;
use crate::payload_upload::{require_admin, take_rate};
use crate::run_options::RunPrivacy;
use crate::trust::VerifiedActor;
use crate::workbench_api::require_actor;
use crate::workbench_domain::{self, WorkbenchSelection};
use crate::{upload_ledger, AppState};

pub const INDEX: &str = "dashboard-archive-selections-v1";
/// Part of the listing's revision: raise it when the listing is made differently.
const VERSION: u32 = 1;
const MAX_LISTED: usize = 200;
const MAX_SELECTED: usize = 5;
/// The largest archive read, and the most unpacked while listing one.
const MAX_ARCHIVE: u64 = 256 << 20;
const MAX_UNPACKED: u64 = 256 << 20;
const NAME_CHARS: usize = 200;
const HOURS: i64 = 24;

type Refusal = (StatusCode, Json<Value>);

fn refuse(status: StatusCode, message: impl Into<String>) -> Refusal {
    (status, Json(json!({"error": message.into()})))
}

/// The administrator behind a write, verified as for an upload.
fn writer(headers: &HeaderMap, verified: &Option<Extension<VerifiedActor>>) -> Result<String, Refusal> {
    require_admin(headers, verified.as_ref().map(|Extension(v)| v))
}

/// A write that unpacks counts against the account's uploads.
fn counted(actor: &str) -> Result<(), Refusal> {
    take_rate(actor, Instant::now())
        .then_some(())
        .ok_or_else(|| refuse(StatusCode::TOO_MANY_REQUESTS, "too many uploads and listings; try again later"))
}

fn storage(error: impl std::fmt::Display) -> Refusal {
    tracing::error!(%error, "archive selection storage");
    refuse(StatusCode::BAD_GATEWAY, "the selection could not be read or written")
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Selection {
    pub id: String,
    pub owner: String,
    pub parent_sha256: String,
    /// The listing the choice was made from.
    pub revision: String,
    /// awaiting | starting | approved | declined; "expired" is read from the time.
    pub state: String,
    pub created_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub decided_at: String,
    #[serde(default)]
    pub chosen: Vec<Chosen>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Chosen {
    pub member: String,
    pub analyzers: Vec<String>,
    pub name: String,
    pub sha256: String,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub error: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Analyzer {
    pub id: String,
    pub name: String,
    pub detonates: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct Member {
    pub id: String,
    /// Its place in the archive, from 1.
    pub number: usize,
    pub name: String,
    pub name_clipped: bool,
    pub size: u64,
    pub compressed: u64,
    pub sha256: Option<String>,
    pub kind: Option<String>,
    pub analyzers: Vec<Analyzer>,
    pub selectable: bool,
    /// Why it cannot be chosen.
    pub reason: Option<&'static str>,
    /// What decides which analyzers take it.
    #[serde(skip)]
    classification: Option<PayloadClassification>,
}

#[derive(Clone, Debug)]
pub struct Listing {
    pub revision: String,
    pub total: usize,
    pub members: Vec<Member>,
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn shown_name(raw: &[u8]) -> (String, bool) {
    let name = String::from_utf8_lossy(raw);
    // Control characters, and the invisible ones that reorder or hide text.
    let hidden = |c: char| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    let mut chars = name.chars().map(|c| if hidden(c) { '\u{fffd}' } else { c });
    let shown: String = chars.by_ref().take(NAME_CHARS).collect();
    (shown, chars.next().is_some())
}

/// The revision covers everything the choice rests on: the entries as the
/// directory states them, and the limits that decide which can be chosen.
fn revision(parent: &str, directory: &archive_zip::Directory, max_member: u64) -> String {
    let mut hash = Sha256::new();
    hash.update(format!("{VERSION} {MAX_LISTED} {max_member} {MAX_UNPACKED} {parent} {}", directory.total));
    for e in &directory.entries {
        hash.update(format!(" {} {} {} {} {} {} {} ", e.ordinal, e.size, e.compressed, e.method, e.flags, e.crc, e.header));
        hash.update((e.name.len() as u64).to_le_bytes());
        hash.update(&e.name);
    }
    hash.finalize().iter().take(16).map(|b| format!("{b:02x}")).collect()
}

fn listing(
    parent: &str,
    data: &[u8],
    max_member: u64,
    analyzers: impl Fn(&PayloadClassification) -> Vec<Analyzer>,
) -> Result<Listing, &'static str> {
    let directory = archive_zip::read(data, MAX_LISTED)?;
    let revision = revision(parent, &directory, max_member);
    let mut unpacked = 0;
    let mut by_kind: HashMap<String, Vec<Analyzer>> = HashMap::new();
    let members = directory
        .entries
        .iter()
        .map(|entry| {
            let (name, name_clipped) = shown_name(&entry.name);
            let mut member = Member {
                id: digest(format!("{parent}:{revision}:{}", entry.ordinal).as_bytes())[..32].to_string(),
                number: entry.ordinal + 1,
                name,
                name_clipped,
                size: entry.size,
                compressed: entry.compressed,
                sha256: None,
                kind: None,
                analyzers: Vec::new(),
                selectable: false,
                reason: archive_zip::refusal(entry, max_member),
                classification: None,
            };
            if member.reason.is_none() && unpacked + entry.size > MAX_UNPACKED {
                member.reason = Some("past the most one listing unpacks");
            }
            if member.reason.is_some() {
                return member;
            }
            unpacked += entry.size;
            match archive_zip::unpack(data, &directory, entry, max_member) {
                Ok(bytes) => {
                    let head = &bytes[..bytes.len().min(crate::payload_kind::HEAD_BYTES)];
                    member.sha256 = Some(digest(&bytes));
                    match crate::payload_kind::classify_capture(head, bytes.len() as u64, || Ok(&bytes)) {
                        Ok(classification) => {
                            member.analyzers = by_kind
                                .entry(format!("{classification:?}"))
                                .or_insert_with(|| analyzers(&classification))
                                .clone();
                            member.kind = Some(classification.label.clone());
                            member.classification = Some(classification);
                            member.selectable = true;
                        }
                        Err(_) => member.reason = Some("it could not be classified"),
                    }
                }
                Err(why) => member.reason = Some(why),
            }
            member
        })
        .collect();
    Ok(Listing { revision, total: directory.total, members })
}

/// The analyzers a run over such a file can take now.
fn ready_analyzers(classification: &PayloadClassification) -> Vec<Analyzer> {
    workbench_domain::registry(classification)
        .into_iter()
        .filter(|a| a.applicable && a.available)
        .map(|a| Analyzer { id: a.id, name: a.display_name, detonates: a.detonates })
        .collect()
}

/// The stored archive, checked to still be the file of that hash, and its listing.
async fn read_archive(parent: String) -> Result<(Vec<u8>, Listing), Refusal> {
    tokio::task::spawn_blocking(move || {
        let gone = || refuse(StatusCode::NOT_FOUND, "the archive is not stored here");
        let payload = crate::payload_paths::resolve_payload(&parent).map_err(|_| gone())?;
        let (data, size) = crate::host_fs::host().read_payload(&payload, MAX_ARCHIVE).map_err(|_| gone())?;
        if size > MAX_ARCHIVE {
            return Err(refuse(StatusCode::UNPROCESSABLE_ENTITY, "the archive is too large to list"));
        }
        if digest(&data) != parent {
            return Err(refuse(StatusCode::CONFLICT, "the stored file does not match its hash"));
        }
        let max_member = crate::payload_upload::sample_max_bytes();
        let listed = listing(&parent, &data, max_member, ready_analyzers)
            .map_err(|why| refuse(StatusCode::UNPROCESSABLE_ENTITY, why))?;
        Ok((data, listed))
    })
    .await
    .map_err(storage)?
}

/// Listings of the last archives, by digest and size limit: the file under a
/// digest does not change, and reading a selection must not unpack it again.
static KEPT: Mutex<Vec<(String, u64, Instant, Listing)>> = Mutex::new(Vec::new());
const KEPT_MOST: usize = 16;
const KEPT_FOR: std::time::Duration = std::time::Duration::from_secs(HOURS as u64 * 3600);
/// Archives are read into memory one at a time for a listing.
static ONE_LISTING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

fn kept(parent: &str, max_member: u64) -> Option<Listing> {
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    kept.retain(|(_, _, at, _)| at.elapsed() < KEPT_FOR);
    kept.iter().find(|(digest, most, ..)| digest == parent && *most == max_member).map(|(.., listed)| listed.clone())
}

fn keep(parent: String, max_member: u64, listed: Listing) {
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    kept.retain(|(digest, ..)| *digest != parent);
    if kept.len() >= KEPT_MOST {
        kept.remove(0);
    }
    kept.push((parent, max_member, Instant::now(), listed));
}

/// The listing of a stored archive, for reading only: an approval reads the
/// archive itself again. Which analyzers can take a member is asked now.
async fn listed(parent: &str) -> Result<Listing, Refusal> {
    let max_member = crate::payload_upload::sample_max_bytes();
    let known = |parent: &str| {
        crate::payload_paths::resolve_payload(parent).map_err(|_| refuse(StatusCode::NOT_FOUND, "the archive is not stored here"))?;
        Ok::<_, Refusal>(kept(parent, max_member).map(|mut listed| {
            let mut by_kind: HashMap<String, Vec<Analyzer>> = HashMap::new();
            for member in &mut listed.members {
                if let Some(classification) = &member.classification {
                    member.analyzers = by_kind.entry(format!("{classification:?}")).or_insert_with(|| ready_analyzers(classification)).clone();
                }
            }
            listed
        }))
    };
    if let Some(listed) = known(parent)? {
        return Ok(listed);
    }
    let _one = ONE_LISTING.acquire().await.map_err(storage)?;
    // Another request may have listed it meanwhile.
    if let Some(listed) = known(parent)? {
        return Ok(listed);
    }
    let (_, listed) = read_archive(parent.to_string()).await?;
    keep(parent.to_string(), max_member, listed.clone());
    Ok(listed)
}

/// Gives a selection back when nothing was started from it.
async fn reopen(es: &Es, record: &mut Selection) -> Result<(), Refusal> {
    record.state = "awaiting".into();
    record.chosen.clear();
    es.index_doc_listed(INDEX, &record.id, json!(record)).await.map_err(storage)
}

fn time(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn state_at(record: &Selection, now: DateTime<Utc>) -> &str {
    let open = matches!(record.state.as_str(), "awaiting" | "starting");
    let over = DateTime::parse_from_rfc3339(&record.expires_at).map_or(true, |at| now >= at);
    if open && over {
        "expired"
    } else {
        &record.state
    }
}

fn state_label(state: &str) -> &'static str {
    match state {
        "awaiting" => "Waiting for a choice",
        "starting" => "Starting",
        "approved" => "Started",
        "declined" => "Declined",
        _ => "Expired",
    }
}

async fn fetch(es: &Es, id: &str, actor: &str) -> Result<(Selection, i64, i64), Refusal> {
    let missing = || refuse(StatusCode::NOT_FOUND, "no such selection");
    let (source, seq_no, primary_term) = es.get_doc_meta(INDEX, id).await.map_err(storage)?.ok_or_else(missing)?;
    let record: Selection = serde_json::from_value(source).map_err(storage)?;
    // Another account's selection answers like one that is not there.
    (record.owner == actor).then_some((record, seq_no, primary_term)).ok_or_else(missing)
}

/// Writes the record only if nobody else did since it was read.
async fn claim(es: &Es, record: &Selection, seq_no: i64, primary_term: i64) -> Result<(), Refusal> {
    match es.index_doc_cas_listed(INDEX, &record.id, json!(record), seq_no, primary_term).await {
        Ok(()) => Ok(()),
        Err(WriteError::Conflict) => Err(refuse(StatusCode::CONFLICT, "the selection changed; read it again")),
        Err(error) => Err(storage(error)),
    }
}

#[derive(Deserialize)]
pub struct Choice {
    pub member: String,
    pub analyzers: Vec<WorkbenchSelection>,
}

#[derive(Deserialize)]
pub struct ApproveBody {
    pub revision: String,
    pub members: Vec<Choice>,
    #[serde(default)]
    pub privacy: RunPrivacy,
}

/// What a choice asks for, in an order that does not depend on the request's.
fn asked<'a>(choices: impl Iterator<Item = (&'a str, Vec<&'a str>)>) -> Vec<(&'a str, Vec<&'a str>)> {
    let mut all: Vec<_> = choices
        .map(|(member, mut analyzers)| {
            analyzers.sort_unstable();
            (member, analyzers)
        })
        .collect();
    all.sort_unstable();
    all
}

/// The approval. `read` gives the archive and its listing, `queue` starts one
/// run and answers its id and share links.
#[allow(clippy::too_many_arguments)]
async fn approve_selection<R, Q>(
    es: &Es,
    id: &str,
    actor: &str,
    body: ApproveBody,
    now: DateTime<Utc>,
    upload_dir: &FsPath,
    read: impl FnOnce(String) -> R,
    mut queue: impl FnMut(String, Vec<WorkbenchSelection>, RunPrivacy) -> Q,
) -> Result<(Selection, bool, Vec<Value>), Refusal>
where
    R: Future<Output = Result<(Vec<u8>, Listing), Refusal>>,
    Q: Future<Output = Result<(String, Vec<Value>), String>>,
{
    let ApproveBody { revision, members, privacy } = body;
    if members.is_empty() || members.len() > MAX_SELECTED {
        return Err(refuse(StatusCode::BAD_REQUEST, format!("choose between one and {MAX_SELECTED} members")));
    }
    let mut choices = Vec::new();
    for choice in members {
        if choices.iter().any(|(member, _)| member == &choice.member) {
            return Err(refuse(StatusCode::BAD_REQUEST, "a member is named twice"));
        }
        let analyzers = workbench_domain::validate_selections(choice.analyzers)
            .map_err(|why| refuse(StatusCode::BAD_REQUEST, why))?;
        choices.push((choice.member, analyzers));
    }
    let wanted = asked(choices.iter().map(|(m, a)| (m.as_str(), a.iter().map(|s| s.analyzer_id.as_str()).collect())));

    let (mut record, seq_no, primary_term) = fetch(es, id, actor).await?;
    match state_at(&record, now) {
        "awaiting" => {}
        "approved" => {
            let done = asked(record.chosen.iter().map(|c| (c.member.as_str(), c.analyzers.iter().map(String::as_str).collect())));
            if done == wanted && revision == record.revision {
                return Ok((record, true, Vec::new()));
            }
            return Err(refuse(StatusCode::CONFLICT, "this selection already started another choice"));
        }
        "expired" => return Err(refuse(StatusCode::GONE, "the selection expired; make a new one")),
        "starting" => return Err(refuse(StatusCode::CONFLICT, "this selection is being started")),
        _ => return Err(refuse(StatusCode::CONFLICT, "this selection was declined")),
    }

    let (data, listed) = read(record.parent_sha256.clone()).await?;
    if revision != record.revision || listed.revision != record.revision {
        return Err(refuse(StatusCode::CONFLICT, "the listing changed; make a new selection and review it"));
    }
    let directory = archive_zip::read(&data, MAX_LISTED).map_err(|why| refuse(StatusCode::UNPROCESSABLE_ENTITY, why))?;
    let max_member = crate::payload_upload::sample_max_bytes();
    // Everything is checked and unpacked before anything is stored or queued.
    let mut picked = Vec::new();
    for (member_id, analyzers) in &choices {
        let (index, member) = listed
            .members
            .iter()
            .enumerate()
            .find(|(_, m)| &m.id == member_id)
            .ok_or_else(|| refuse(StatusCode::BAD_REQUEST, "no such member in this listing"))?;
        if let Some(why) = member.reason {
            return Err(refuse(StatusCode::BAD_REQUEST, format!("member {} cannot be chosen: {why}", member.number)));
        }
        if let Some(other) = analyzers.iter().find(|s| !member.analyzers.iter().any(|a| a.id == s.analyzer_id)) {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                format!("{} cannot be queued for member {} now", other.analyzer_id, member.number),
            ));
        }
        let bytes = archive_zip::unpack(&data, &directory, &directory.entries[index], max_member)
            .map_err(|why| refuse(StatusCode::CONFLICT, why))?;
        picked.push((member.clone(), analyzers.clone(), bytes));
    }
    drop(data);

    record.state = "starting".into();
    claim(es, &record, seq_no, primary_term).await?;

    // A receipt for every member before any of them is stored, as for an upload.
    // It is named after the selection and the member, so approving once more
    // after a failure finds the same one.
    let mut receipts = Vec::new();
    for (member, ..) in &picked {
        let opened = json!({
            "name": crate::upload_store::safe_name(&member.name), "origin": "uploaded", "parent_sha256": record.parent_sha256,
            "selection_id": record.id, "uploaded_by": actor, "uploaded_at": time(now),
        });
        match upload_ledger::open(es, upload_ledger::Kind::Sample, &format!("archive:{}", record.id), &member.id, opened).await {
            Ok(receipt) => receipts.push(receipt),
            Err(error) => {
                tracing::error!(selection = %record.id, ?error, "no receipt for an archive member; nothing stored");
                reopen(es, &mut record).await?;
                return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, "uploads cannot be recorded now; nothing was stored"));
            }
        }
    }
    let mut stored = Vec::new();
    for ((member, _, bytes), receipt) in picked.iter().zip(&receipts) {
        match crate::upload_store::store_bytes(bytes, upload_dir, max_member).await {
            Ok(part) => {
                let fields = json!({"sha256": part.sha256, "size": part.size, "kind": member.classification.as_ref().map(|c| &c.code), "new": part.created});
                // Not completed, it stays pending, and the reconciliation read counts it.
                match receipt.complete(es, fields).await {
                    Ok(true) => {}
                    other => tracing::warn!(selection = %record.id, receipt = %receipt.id, ?other, "receipt of an archive member not completed"),
                }
                stored.push(part);
            }
            Err(error) => {
                tracing::error!(selection = %record.id, %error, "archive member not stored");
                reopen(es, &mut record).await?;
                return Err(refuse(StatusCode::INTERNAL_SERVER_ERROR, format!("member {} could not be stored", member.number)));
            }
        }
    }

    let mut shares = Vec::new();
    for ((member, analyzers, _), part) in picked.into_iter().zip(stored) {
        let mut chosen = Chosen {
            member: member.id,
            analyzers: analyzers.iter().map(|s| s.analyzer_id.clone()).collect(),
            name: member.name,
            sha256: part.sha256.clone(),
            run_id: String::new(),
            error: String::new(),
        };
        match queue(part.sha256, analyzers, privacy.clone()).await {
            Ok((run_id, links)) => {
                chosen.run_id = run_id;
                shares.extend(links);
            }
            Err(why) => chosen.error = why,
        }
        record.chosen.push(chosen);
    }

    if record.chosen.iter().all(|c| c.run_id.is_empty()) {
        let why = record.chosen.first().map(|c| c.error.clone()).unwrap_or_default();
        reopen(es, &mut record).await?;
        return Err(refuse(StatusCode::CONFLICT, format!("nothing was started: {why}")));
    }
    record.state = "approved".into();
    record.decided_at = time(now);
    es.index_doc_listed(INDEX, &record.id, json!(record)).await.map_err(storage)?;
    tracing::info!(actor, selection = %record.id, parent = %record.parent_sha256, members = record.chosen.len(), "archive members queued");
    Ok((record, false, shares))
}

fn view(record: &Selection, listed: Result<&Listing, String>, q: &str, now: DateTime<Utc>) -> Value {
    let state = state_at(record, now);
    let mut out = json!({
        "id": record.id, "parent_sha256": record.parent_sha256, "revision": record.revision,
        "state": state, "state_label": state_label(state),
        "created_at": record.created_at, "expires_at": record.expires_at, "decided_at": record.decided_at,
        "chosen": record.chosen, "max_selected": MAX_SELECTED,
        "total": null, "omitted": null, "changed": false, "unavailable": null, "members": [],
    });
    match listed {
        Ok(listed) => {
            let needle = q.trim().to_lowercase();
            out["total"] = json!(listed.total);
            out["omitted"] = json!(listed.total - listed.members.len());
            out["changed"] = json!(listed.revision != record.revision);
            out["members"] = json!(listed.members.iter().filter(|m| m.name.to_lowercase().contains(&needle)).collect::<Vec<_>>());
        }
        Err(why) => out["unavailable"] = json!(why),
    }
    out
}

fn error_text(refusal: &Refusal) -> String {
    refusal.1["error"].as_str().unwrap_or("the archive cannot be listed").to_string()
}

#[derive(Deserialize)]
pub struct CreateBody {
    sha256: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/archive-selections",
    summary = "List a captured ZIP and wait for a choice of its members (#4675). Nothing is queued.",
    params(("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards.")),
    request_body(content = inline(serde_json::Value), description = "`{sha256}` of the archive."),
    responses(
        (status = 200, description = "The selection and its listing.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Not a SHA-256.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such stored file.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "The stored file does not match its hash.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The body is not `application/json`.", body = String, content_type = "text/plain"),
        (status = 422, description = "Not an archive that can be listed.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not a verified administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "Upload rate limit reached.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Json(body): Json<CreateBody>,
) -> Result<Json<Value>, Refusal> {
    let actor = writer(&headers, &verified)?;
    let parent = body.sha256.trim().to_ascii_lowercase();
    if !crate::payload_paths::is_valid_hash(&parent) || parent.len() != 64 {
        return Err(refuse(StatusCode::BAD_REQUEST, "sha256 takes a SHA-256"));
    }
    counted(&actor)?;
    let listed = listed(&parent).await?;
    let now = Utc::now();
    let record = Selection {
        id: workbench_domain::random_id("archive"),
        owner: actor.clone(),
        parent_sha256: parent,
        revision: listed.revision.clone(),
        state: "awaiting".into(),
        created_at: time(now),
        expires_at: time(now + Duration::hours(HOURS)),
        decided_at: String::new(),
        chosen: Vec::new(),
    };
    state.es.index_doc_create(INDEX, &record.id, json!(record)).await.map_err(storage)?;
    tracing::info!(actor = %actor, selection = %record.id, parent = %record.parent_sha256, "archive listed for a choice");
    Ok(Json(view(&record, Ok(&listed), "", now)))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/archive-selections",
    summary = "The caller's archive selections, newest first (#4675).",
    params(("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards.")),
    responses(
        (status = 200, description = "`{selections}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, Refusal> {
    let actor = require_actor(&headers)?;
    let query = json!({
        "size": 50,
        "query": {"term": {"owner.keyword": actor}},
        "sort": [{"created_at": {"order": "desc", "unmapped_type": "date"}}],
    });
    let found = state.es.search_index(&[INDEX], query).await.map_err(storage)?;
    let now = Utc::now();
    let selections: Vec<Value> = found["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| serde_json::from_value::<Selection>(hit["_source"].clone()).ok())
        .filter(|record| record.owner == actor)
        .map(|record| {
            let status = state_at(&record, now);
            json!({
                "id": record.id, "parent_sha256": record.parent_sha256, "state": status,
                "state_label": state_label(status), "created_at": record.created_at,
                "expires_at": record.expires_at, "chosen": record.chosen.len(),
            })
        })
        .collect();
    Ok(Json(json!({"selections": selections})))
}

#[derive(Deserialize)]
pub struct ReadQuery {
    #[serde(default)]
    q: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/archive-selections/{id}",
    summary = "One archive selection with its members, read from the stored archive (#4675).",
    params(
        ("id" = String, Path, description = "The selection."),
        ("q" = inline(Option<String>), Query, description = "Only members whose shown name holds this text."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "The selection and its listing.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Unreadable query.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such selection of this account.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<ReadQuery>,
) -> Result<Json<Value>, Refusal> {
    let actor = require_actor(&headers)?;
    let (record, ..) = fetch(&state.es, &id, &actor).await?;
    let listed = listed(&record.parent_sha256).await;
    let listed = listed.as_ref().map_err(error_text);
    Ok(Json(view(&record, listed, &query.q, Utc::now())))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/archive-selections/{id}/approve",
    summary = "Queue runs over the chosen members, once (#4675).",
    params(
        ("id" = String, Path, description = "The selection."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    request_body(content = inline(serde_json::Value), description = "`{revision, members: [{member, analyzers: [{analyzer_id, ...}]}], privacy?}`, as a run takes them."),
    responses(
        (status = 200, description = "`{selection, reused, shares}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "A choice that cannot be queued.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such selection, or the archive is gone.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "The listing changed, the selection was already decided, or nothing could be started.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 410, description = "The selection expired.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The body is not `application/json`.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body or the archive is not readable.", body = String, content_type = "text/plain"),
        (status = 500, description = "A member could not be stored.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "The upload cannot be recorded; nothing was stored.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not a verified administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 429, description = "Upload rate limit reached.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
    Json(body): Json<ApproveBody>,
) -> Result<Json<Value>, Refusal> {
    let actor = writer(&headers, &verified)?;
    counted(&actor)?;
    let dir = crate::upload_store::dir_from_env(crate::upload_store::UPLOAD_DIR_ENV, crate::upload_store::DEFAULT_UPLOAD_DIR);
    let queue = |sha256: String, analyzers: Vec<WorkbenchSelection>, privacy: RunPrivacy| {
        let (state, actor) = (state.clone(), actor.clone());
        async move { queue_member(&state, &actor, sha256, analyzers, privacy).await }
    };
    let now = Utc::now();
    let (record, reused, shares) = approve_selection(&state.es, &id, &actor, body, now, &dir, read_archive, queue).await?;
    let status = state_at(&record, now);
    Ok(Json(json!({
        "selection": {"id": record.id, "state": status, "state_label": state_label(status), "chosen": record.chosen},
        "reused": reused,
        "shares": shares,
    })))
}

async fn queue_member(
    state: &AppState,
    actor: &str,
    sha256: String,
    analyzers: Vec<WorkbenchSelection>,
    privacy: RunPrivacy,
) -> Result<(String, Vec<Value>), String> {
    use crate::workbench_orchestrator::{CreateRunError, CreateRunRequest};
    let request = CreateRunRequest {
        payload_sha256: sha256,
        target_url: String::new(),
        url_mode: String::new(),
        tools: Vec::new(),
        owner: actor.to_string(),
        recipe_id: String::new(),
        recipe_revision: 0,
        recipe_name: String::new(),
        analyzers,
        privacy,
        repeats: None,
    };
    match crate::workbench_api::queue_run(state, request, actor).await {
        Ok(Json(queued)) => Ok((
            queued["run"]["id"].as_str().unwrap_or_default().to_string(),
            queued["shares"].as_array().cloned().unwrap_or_default(),
        )),
        Err(CreateRunError::Validation(why)) => Err(why),
        Err(CreateRunError::Limited(_)) => Err("the account is at its run limit".into()),
        Err(CreateRunError::NotFound) => Err("the stored member was not found".into()),
        Err(CreateRunError::Storage(error)) => {
            tracing::error!(%error, "run of an archive member not stored");
            Err("the run could not be stored".into())
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/archive-selections/{id}/decline",
    summary = "Close an archive selection without any run (#4675).",
    params(
        ("id" = String, Path, description = "The selection."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "`{id, state}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such selection of this account.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "Already started.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 410, description = "The selection expired.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not a verified administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn decline(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, Refusal> {
    let actor = writer(&headers, &verified)?;
    decline_selection(&state.es, &id, &actor, Utc::now()).await?;
    Ok(Json(json!({"id": id, "state": "declined"})))
}

async fn decline_selection(es: &Es, id: &str, actor: &str, now: DateTime<Utc>) -> Result<(), Refusal> {
    let (mut record, seq_no, primary_term) = fetch(es, id, actor).await?;
    match state_at(&record, now) {
        "awaiting" => {}
        "declined" => return Ok(()),
        "expired" => return Err(refuse(StatusCode::GONE, "the selection already expired")),
        _ => return Err(refuse(StatusCode::CONFLICT, "this selection was already started")),
    }
    record.state = "declined".into();
    record.decided_at = time(now);
    claim(es, &record, seq_no, primary_term).await?;
    tracing::info!(actor, selection = %record.id, parent = %record.parent_sha256, "archive selection declined");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_zip::build::{member, zip, Member as Part};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    type Docs = Arc<Mutex<HashMap<String, (Value, i64)>>>;

    /// The store whose receipts are refused.
    static REFUSED: Mutex<Option<Docs>> = Mutex::new(None);

    /// Elasticsearch's document reads and writes, with create and
    /// compare-and-swap.
    async fn store() -> (Es, Docs) {
        use axum::extract::State;
        use axum::http::{Method, Uri};
        async fn answer(State(docs): State<Docs>, method: Method, uri: Uri, body: String) -> (StatusCode, Json<Value>) {
            let path = uri.path().to_string();
            let query = uri.query().unwrap_or_default().to_string();
            let store = docs.clone();
            let mut docs = docs.lock().unwrap();
            let held = docs.get(&path).cloned();
            if method == Method::GET {
                return match held {
                    Some((source, seq)) => (StatusCode::OK, Json(json!({"_source": source, "_seq_no": seq, "_primary_term": 1}))),
                    None => (StatusCode::NOT_FOUND, Json(json!({"found": false}))),
                };
            }
            let refused = REFUSED.lock().unwrap().as_ref().is_some_and(|of| Arc::ptr_eq(of, &store));
            if refused && path.contains(crate::payload_upload::UPLOADS_INDEX) {
                return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({})));
            }
            let seq = held.map(|(_, seq)| seq);
            let expected = query.split('&').find_map(|p| p.strip_prefix("if_seq_no=")).and_then(|v| v.parse().ok());
            if (query.contains("op_type=create") && seq.is_some()) || expected.is_some_and(|e: i64| seq != Some(e)) {
                return (StatusCode::CONFLICT, Json(json!({})));
            }
            docs.insert(path, (serde_json::from_str(&body).unwrap(), seq.unwrap_or(0) + 1));
            (StatusCode::OK, Json(json!({})))
        }
        let docs = Docs::default();
        let app = axum::Router::new().fallback(axum::routing::any(answer)).with_state(docs.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Es::connect(&address).unwrap(), docs)
    }

    fn one_analyzer(_: &PayloadClassification) -> Vec<Analyzer> {
        vec![Analyzer { id: "deterministic".into(), name: "Deterministic".into(), detonates: false }]
    }

    fn parent_of(data: &[u8]) -> String {
        digest(data)
    }

    /// Two members of one name and equal size, and one that is encrypted.
    fn archive() -> Vec<u8> {
        zip(&[
            member("a.txt", b"first"),
            member("a.txt", b"other"),
            Part { flags: 1, ..member("locked", b"x") },
        ])
    }

    fn listed(data: &[u8]) -> Listing {
        listing(&parent_of(data), data, 1 << 20, one_analyzer).unwrap()
    }

    async fn selection(es: &Es, data: &[u8], id: &str, expires: DateTime<Utc>) -> Listing {
        let listed = listed(data);
        let record = Selection {
            id: id.into(),
            owner: "ada".into(),
            parent_sha256: parent_of(data),
            revision: listed.revision.clone(),
            state: "awaiting".into(),
            created_at: time(Utc::now()),
            expires_at: time(expires),
            decided_at: String::new(),
            chosen: Vec::new(),
        };
        es.index_doc_create(INDEX, id, json!(record)).await.unwrap();
        listed
    }

    fn body(revision: &str, members: &[&str]) -> ApproveBody {
        ApproveBody {
            revision: revision.into(),
            members: members
                .iter()
                .map(|m| Choice {
                    member: m.to_string(),
                    analyzers: vec![WorkbenchSelection { analyzer_id: "deterministic".into(), ..Default::default() }],
                })
                .collect(),
            privacy: RunPrivacy::default(),
        }
    }

    /// Approves as `actor`, counting the runs queued.
    async fn approve_as(es: &Es, id: &str, actor: &str, data: &[u8], request: ApproveBody, queued: &Arc<Mutex<Vec<String>>>) -> Result<(Selection, bool), StatusCode> {
        let dir = std::env::temp_dir().join(format!("apiary-archive-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let data = data.to_vec();
        let read = move |parent: String| async move {
            assert_eq!(parent, parent_of(&data));
            let listed = listed(&data);
            Ok((data, listed))
        };
        let queue = |sha256: String, _, _| {
            let queued = queued.clone();
            async move {
                let mut queued = queued.lock().unwrap();
                queued.push(sha256);
                Ok((format!("run-{}", queued.len()), Vec::new()))
            }
        };
        let answer = approve_selection(es, id, actor, request, Utc::now(), &dir, read, queue).await;
        answer.map(|(record, reused, _)| (record, reused)).map_err(|refusal| refusal.0)
    }

    /// Every route through the served router, as a verified viewer and as an
    /// administrator. Elasticsearch is a closed port, so an administrator's
    /// request is let in and fails later.
    #[tokio::test]
    async fn a_viewer_reaches_none_of_the_routes() {
        use crate::trust::{testkit::Signer, AssertionMode, Rotating, Trust};
        use tower::ServiceExt;
        let signer = Signer::generate();
        let mut state = crate::caller_limits_router_tests::state("http://127.0.0.1:9");
        state.trust = Arc::new(Trust {
            bff: Some(Rotating::new("bff-token-for-archives".into())),
            mode: AssertionMode::Enforce,
            keys: Some(Rotating::new(signer.public())),
            dev: None,
            callers: Vec::new(),
            identity: crate::service_identity::Identity::default(),
        });
        let base = "/api/v1/workbench/archive-selections";
        for (method, path, body) in [
            ("GET", base.to_string(), ""),
            ("POST", base.to_string(), r#"{"sha256":""}"#),
            ("GET", format!("{base}/s1"), ""),
            ("POST", format!("{base}/s1/approve"), r#"{"revision":"r","members":[]}"#),
            ("POST", format!("{base}/s1/decline"), ""),
        ] {
            for (role, refused) in [("viewer", true), ("admin", false)] {
                let assertion = signer.mint(role, method, &path, Utc::now().timestamp());
                let request = axum::http::Request::builder()
                    .method(method)
                    .uri(&path)
                    .header("x-service-token", "bff-token-for-archives")
                    .header("x-actor-assertion", assertion)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body))
                    .unwrap();
                let status = crate::router(state.clone()).oneshot(request).await.unwrap().status();
                assert_eq!(status == StatusCode::FORBIDDEN, refused, "{role} {method} {path}: {status}");
                assert_ne!(status, StatusCode::UNAUTHORIZED, "{role} {method} {path}");
            }
        }
    }

    #[test]
    fn hidden_characters_of_a_name_are_shown_as_such() {
        assert_eq!(shown_name("gpj\u{202e}exe\n.txt".as_bytes()).0, "gpj\u{fffd}exe\u{fffd}.txt");
    }

    #[test]
    fn a_listing_keeps_occurrences_apart_and_says_why_not() {
        let data = archive();
        let listed = listed(&data);
        let [a, b, locked] = &listed.members[..] else { panic!("three members") };
        assert_eq!((a.name.as_str(), b.name.as_str(), a.size, b.size), ("a.txt", "a.txt", 5, 5));
        assert_ne!(a.id, b.id);
        assert_ne!(a.sha256, b.sha256);
        assert!(a.selectable && b.selectable);
        assert_eq!((locked.selectable, locked.reason), (false, Some("encrypted; archive passwords are not taken")));
        assert!(locked.sha256.is_none() && locked.analyzers.is_empty());
    }

    #[test]
    fn names_that_differ_after_the_shown_part_stay_two_members() {
        let (one, two) = ("n".repeat(200) + "1", "n".repeat(200) + "2");
        let data = zip(&[member(&one, b"same"), member(&two, b"same")]);
        let listed = listed(&data);
        assert_eq!(listed.members[0].name, listed.members[1].name);
        assert!(listed.members.iter().all(|m| m.name_clipped));
        assert_ne!(listed.members[0].id, listed.members[1].id);
    }

    #[test]
    fn the_revision_follows_the_limits() {
        let data = archive();
        let parent = parent_of(&data);
        let other = listing(&parent, &data, 4, one_analyzer).unwrap();
        assert_ne!(other.revision, listed(&data).revision);
        assert_eq!(other.members[0].reason, Some("larger than the limit for one sample"));
    }

    #[tokio::test]
    async fn one_approval_queues_the_chosen_occurrence_once() {
        let (es, _) = store().await;
        let data = archive();
        let listed = selection(&es, &data, "s1", Utc::now() + Duration::hours(1)).await;
        let queued = Arc::new(Mutex::new(Vec::new()));
        let second = listed.members[1].id.clone();

        let (record, reused) = approve_as(&es, "s1", "ada", &data, body(&listed.revision, &[&second]), &queued).await.unwrap();
        assert_eq!((record.state.as_str(), reused), ("approved", false));
        assert_eq!(*queued.lock().unwrap(), vec![digest(b"other")]);
        assert_eq!(record.chosen[0].run_id, "run-1");

        // The same approval again, as after a restart: the receipt, no new run.
        let (again, reused) = approve_as(&es, "s1", "ada", &data, body(&listed.revision, &[&second]), &queued).await.unwrap();
        assert_eq!((reused, again.chosen[0].run_id.as_str(), queued.lock().unwrap().len()), (true, "run-1", 1));

        let other = listed.members[0].id.clone();
        let refused = approve_as(&es, "s1", "ada", &data, body(&listed.revision, &[&other]), &queued).await;
        assert_eq!((refused.unwrap_err(), queued.lock().unwrap().len()), (StatusCode::CONFLICT, 1));
    }

    #[tokio::test]
    async fn what_may_not_start_starts_nothing() {
        let (es, _) = store().await;
        let data = archive();
        let listed = selection(&es, &data, "s2", Utc::now() + Duration::hours(1)).await;
        selection(&es, &data, "old", Utc::now() - Duration::seconds(1)).await;
        let queued = Arc::new(Mutex::new(Vec::new()));
        let first = listed.members[0].id.as_str();
        let locked = listed.members[2].id.as_str();

        for (id, actor, request, status) in [
            ("s2", "ada", body("stale", &[first]), StatusCode::CONFLICT),
            ("s2", "eve", body(&listed.revision, &[first]), StatusCode::NOT_FOUND),
            ("s2", "ada", body(&listed.revision, &[locked]), StatusCode::BAD_REQUEST),
            ("s2", "ada", body(&listed.revision, &["a.txt"]), StatusCode::BAD_REQUEST),
            ("s2", "ada", body(&listed.revision, &[first, first]), StatusCode::BAD_REQUEST),
            ("s2", "ada", body(&listed.revision, &[]), StatusCode::BAD_REQUEST),
            ("old", "ada", body(&listed.revision, &[first]), StatusCode::GONE),
        ] {
            assert_eq!(approve_as(&es, id, actor, &data, request, &queued).await.unwrap_err(), status);
        }

        decline_selection(&es, "s2", "ada", Utc::now()).await.unwrap();
        let refused = approve_as(&es, "s2", "ada", &data, body(&listed.revision, &[first]), &queued).await;
        assert_eq!(refused.unwrap_err(), StatusCode::CONFLICT);
        assert!(queued.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refused_run_leaves_the_selection_open() {
        let (es, _) = store().await;
        let data = archive();
        let listed = selection(&es, &data, "s3", Utc::now() + Duration::hours(1)).await;
        let dir = std::env::temp_dir().join(format!("apiary-archive-{}-s3", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let read = |_| async { Ok((data.clone(), self::listed(&data))) };
        let queue = |_, _, _| async { Err("the account is at its run limit".to_string()) };
        let request = body(&listed.revision, &[&listed.members[0].id]);
        let refused = approve_selection(&es, "s3", "ada", request, Utc::now(), &dir, read, queue).await.unwrap_err();
        assert_eq!(refused.0, StatusCode::CONFLICT);
        let (record, ..) = fetch(&es, "s3", "ada").await.unwrap();
        assert_eq!((record.state.as_str(), record.chosen.len()), ("awaiting", 0));
    }

    /// The decision of 2026-12-27 for uploads holds for members too.
    #[tokio::test]
    async fn no_member_is_stored_without_its_receipt() {
        let (es, docs) = store().await;
        let data = archive();
        let listed = selection(&es, &data, "s4", Utc::now() + Duration::hours(1)).await;
        let dir = std::env::temp_dir().join(format!("apiary-archive-{}-s4", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let queued = Arc::new(Mutex::new(Vec::new()));
        let first = listed.members[0].id.as_str();
        let receipts = || -> Vec<Value> {
            docs.lock().unwrap().iter().filter(|(path, _)| path.contains(crate::payload_upload::UPLOADS_INDEX)).map(|(_, (doc, _))| doc.clone()).collect()
        };
        let files = || std::fs::read_dir(&dir).unwrap().count();

        // The receipts' index takes nothing: no file, no run, and the selection stays open.
        *REFUSED.lock().unwrap() = Some(docs.clone());
        let refused = approve_as(&es, "s4", "ada", &data, body(&listed.revision, &[first]), &queued).await;
        *REFUSED.lock().unwrap() = None;
        assert_eq!(refused.unwrap_err(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!((files(), receipts().len(), queued.lock().unwrap().len()), (0, 0, 0));
        assert_eq!(fetch(&es, "s4", "ada").await.unwrap().0.state, "awaiting");

        approve_as(&es, "s4", "ada", &data, body(&listed.revision, &[first]), &queued).await.unwrap();
        let written = receipts();
        assert_eq!((files(), written.len()), (1, 1));
        assert_eq!((&written[0]["state"], &written[0]["sha256"], &written[0]["selection_id"]), (&json!("stored"), &json!(listed.members[0].sha256), &json!("s4")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_listing_is_kept_for_reading_and_only_so_many() {
        let data = archive();
        let parent = parent_of(&data);
        keep(parent.clone(), 7, listed(&data));
        assert_eq!(kept(&parent, 7).unwrap().revision, listed(&data).revision);
        assert!(kept(&parent, 8).is_none(), "another size limit lists differently");
        for n in 0..KEPT_MOST {
            keep(format!("other-{n}"), 7, listed(&data));
        }
        assert!(kept(&parent, 7).is_none());
        assert!(KEPT.lock().unwrap().len() <= KEPT_MOST);
    }
}
