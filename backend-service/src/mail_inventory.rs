//! Which attachments of a captured mail the payload inventory holds
//! (APIARY#4716).
//!
//! A join of digests, made when the mail is read: nothing is fetched, run,
//! stored or back-filled, so removing a mail or a payload removes its part of
//! the answer with it. Every occurrence keeps its own row: where the part sits
//! in the message is what names it, never its file name.
//!
//! Reading the mail and reading the inventory are two rights; both are an
//! administrator's today (`mail::get`). No payload route says anything about
//! mail. The count over all stored mail (`summary`) is made the same way, when
//! it is asked for.

use std::collections::{HashMap, HashSet};

use axum::{extract::State, http::StatusCode, Json};
use base64::Engine;
use mail_parser::{MessageParser, MessagePart, MessageRef};
use md5::Md5;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::AppState;

const INVENTORY_INDEX: &str = "dashboard-payload-inventory-v1";
const MAIL_INDEX: &str = "mailoney-mail-v1";
/// Stored mails one count reads, the newest first: their number and their size
/// together. The mails beyond it are counted as not read.
const MAX_MAILS: usize = 1000;
const MAX_MAIL_BYTES: u64 = 32 << 20;
/// Mails fetched at a time.
const MAIL_PAGE: usize = 50;
/// More parts than a mail a person would send has; the rest are counted.
const MAX_OCCURRENCES: usize = 500;

#[derive(Serialize, Debug)]
pub struct Occurrence {
    /// Where the part sits, as IMAP numbers parts: `2`, `3.1.2`.
    pub part: String,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: usize,
    pub sha256: String,
    /// `stored`, `cut_copy`, `record_only`, `absent`, `message_cut`, `empty`
    /// or `unavailable`.
    pub inventory: &'static str,
    pub inventory_label: &'static str,
    /// The inventory's id of the payload, when it has a record of it.
    pub payload: Option<String>,
    /// An attached message that was not opened: what it holds is not listed.
    pub unopened: bool,
}

#[derive(Serialize, Debug)]
pub struct Occurrences {
    pub rows: Vec<Occurrence>,
    /// Parts beyond the list's limit.
    pub left_out: usize,
    pub distinct: usize,
    /// Rows the inventory holds whole, and every other row.
    pub stored: usize,
    pub unresolved: usize,
    /// The sensor cut the message, so a part of it may be incomplete.
    pub message_cut: bool,
}

/// One part, before the inventory is asked.
struct Part {
    part: String,
    filename: String,
    content_type: String,
    size_bytes: usize,
    sha256: String,
    md5: String,
    unopened: bool,
}

/// What the inventory's record says of a payload.
#[derive(Clone, Copy)]
struct Record {
    cut: bool,
    held: bool,
}

/// Where a part sits inside its own message.
fn path(part: MessagePart<'_>) -> String {
    let mut numbers: Vec<usize> = Vec::new();
    let mut at = part;
    while let Some(parent) = at.parent().filter(MessagePart::is_multipart) {
        numbers.push(parent.children().position(|child| child.id() == at.id()).map_or(0, |i| i + 1));
        at = parent;
    }
    // A message that is one part only: that part is its section 1.
    if numbers.is_empty() {
        numbers.push(1);
    }
    numbers.iter().rev().map(usize::to_string).collect::<Vec<_>>().join(".")
}

/// The attachments of a message and of the messages attached to it, which the
/// parser bounds in depth and number. `above` is where the message sits.
fn collect(message: &MessageRef<'_>, above: &str, found: &mut Vec<Part>, left_out: &mut usize) {
    for part in message.attachments() {
        let nested = part.nested();
        let place = if above.is_empty() { path(part) } else { format!("{above}.{}", path(part)) };
        if found.len() < MAX_OCCURRENCES {
            let bytes = part.decoded();
            let content_type = part.content_type().map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{sub}", ct.ctype()),
                None => ct.ctype().to_string(),
            });
            let content_type = content_type.unwrap_or_default();
            found.push(Part {
                part: place.clone(),
                filename: part.attachment_name().unwrap_or("").to_string(),
                unopened: nested.is_none() && content_type.to_ascii_lowercase().starts_with("message/"),
                content_type,
                size_bytes: bytes.len(),
                sha256: crate::mail::hex(&Sha256::digest(&bytes)),
                md5: crate::mail::hex(&Md5::digest(&bytes)),
            });
        } else {
            *left_out += 1;
        }
        if let Some(nested) = nested {
            collect(&nested, &place, found, left_out);
        }
    }
}

fn parts(raw: &[u8]) -> (Vec<Part>, usize) {
    let (mut found, mut left_out) = (Vec::new(), 0);
    if let Some(message) = MessageParser::default().parse(raw) {
        collect(&message.root(), "", &mut found, &mut left_out);
    }
    (found, left_out)
}

/// The records of `ids`, or `None` when the inventory could not be read.
async fn records(state: &AppState, ids: HashSet<&str>) -> Option<HashMap<String, Record>> {
    if ids.is_empty() {
        return Some(HashMap::new());
    }
    let body = json!({"size": ids.len(), "_source": ["Truncated", "Copies"], "query": {"ids": {"values": ids}}});
    let answer = match state.es.search_index(&[INVENTORY_INDEX], body).await {
        Ok(answer) => answer,
        Err(error) => {
            tracing::warn!(%error, "mail attachments: the payload inventory could not be read");
            return None;
        }
    };
    let hits = answer["hits"]["hits"].as_array()?;
    Some(
        hits.iter()
            .filter_map(|hit| {
                let source = &hit["_source"];
                // `Copies` 0: the file is gone and only its record is left.
                let record = Record { cut: source["Truncated"] == Value::Bool(true), held: source["Copies"].as_u64() != Some(0) };
                Some((hit["_id"].as_str()?.to_string(), record))
            })
            .collect(),
    )
}

/// Every state of a row with its label, in the order a count lists them.
const STATES: [(&str, &str); 7] = [
    ("stored", "Held in the payload inventory"),
    ("cut_copy", "Held, but the stored copy is cut short"),
    ("record_only", "Recorded, but the file is no longer held"),
    ("absent", "Not in the payload inventory"),
    ("message_cut", "Not known: the message was cut short"),
    ("empty", "Nothing in this part"),
    ("unavailable", "The inventory could not be read"),
];
/// The states that answer whether the inventory knows a file.
const COMPARED: [&str; 4] = ["stored", "cut_copy", "record_only", "absent"];

fn labelled(state: &str) -> (&'static str, &'static str) {
    *STATES.iter().find(|(name, _)| *name == state).expect("a listed state")
}

/// What one part's row says, and the id of its record.
fn answer(part: &Part, records: Option<&HashMap<String, Record>>, message_cut: bool) -> (&'static str, &'static str, Option<String>) {
    if part.size_bytes == 0 {
        let (state, label) = labelled("empty");
        return (state, label, None);
    }
    let Some(records) = records else {
        let (state, label) = labelled("unavailable");
        return (state, label, None);
    };
    // The inventory keys a file by its SHA-256, a few older ones by MD5.
    let found = [&part.sha256, &part.md5].into_iter().find_map(|id| records.get(id).map(|record| (id, record)));
    let (state, label) = labelled(match found.map(|(_, record)| record) {
        Some(Record { held: false, .. }) => "record_only",
        Some(Record { cut: true, .. }) => "cut_copy",
        Some(_) => "stored",
        None if message_cut => "message_cut",
        None => "absent",
    });
    (state, label, found.map(|(id, _)| id.clone()))
}

fn occurrences(found: Vec<Part>, left_out: usize, records: Option<&HashMap<String, Record>>, message_cut: bool) -> Occurrences {
    let distinct = found.iter().map(|part| part.sha256.as_str()).collect::<HashSet<_>>().len();
    let rows: Vec<Occurrence> = found
        .into_iter()
        .map(|part| {
            let (inventory, inventory_label, payload) = answer(&part, records, message_cut);
            Occurrence {
                part: part.part,
                filename: part.filename,
                content_type: part.content_type,
                size_bytes: part.size_bytes,
                sha256: part.sha256,
                inventory,
                inventory_label,
                payload,
                unopened: part.unopened,
            }
        })
        .collect();
    let stored = rows.iter().filter(|row| row.inventory == "stored").count();
    Occurrences { unresolved: rows.len() - stored, rows, left_out, distinct, stored, message_cut }
}

fn ids(found: &[Part]) -> HashSet<&str> {
    found.iter().filter(|part| part.size_bytes > 0).flat_map(|part| [part.sha256.as_str(), part.md5.as_str()]).collect()
}

/// The attachments of one stored mail against the inventory.
pub(crate) async fn join(state: &AppState, raw: &[u8], message_cut: bool) -> Occurrences {
    let (found, left_out) = parts(raw);
    let records = records(state, ids(&found)).await;
    occurrences(found, left_out, records.as_ref(), message_cut)
}

/// The attachments of a page of mails, each mail with whether it was cut.
struct Counted {
    mails_with: usize,
    left_out: usize,
    states: HashMap<&'static str, usize>,
    contents: HashSet<String>,
}

fn add(counted: &mut Counted, found: Occurrences) {
    counted.mails_with += usize::from(!found.rows.is_empty());
    counted.left_out += found.left_out;
    for row in found.rows {
        *counted.states.entry(row.inventory).or_default() += 1;
        if row.size_bytes > 0 {
            counted.contents.insert(row.sha256);
        }
    }
}

fn refused(error: impl std::fmt::Display) -> (StatusCode, Json<Value>) {
    tracing::error!("mail attachments: {error:#}");
    (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "the stored mail could not be read"})))
}

/// The stored mails to read, newest first, and how many there are.
async fn newest(state: &AppState) -> anyhow::Result<(Vec<String>, u64, Value, Value)> {
    let query = json!({"size": MAX_MAILS, "track_total_hits": true, "_source": ["size_bytes", "imported_at"],
        "sort": [{"imported_at": {"order": "desc"}}], "query": {"match_all": {}}});
    let answer = state.es.search_index(&[MAIL_INDEX], query).await?;
    anyhow::ensure!(answer["_shards"]["failed"].as_u64().unwrap_or(0) == 0, "a part of the mail index did not answer");
    let hits = answer["hits"]["hits"].as_array().cloned().unwrap_or_default();
    let mut bytes = 0;
    let read: Vec<&Value> = hits
        .iter()
        .take_while(|hit| {
            bytes += hit["_source"]["size_bytes"].as_u64().unwrap_or(0);
            bytes <= MAX_MAIL_BYTES
        })
        .collect();
    let at = |hit: Option<&&Value>| hit.map_or(Value::Null, |hit| hit["_source"]["imported_at"].clone());
    let ids = read.iter().filter_map(|hit| hit["_id"].as_str().map(str::to_string)).collect();
    Ok((ids, answer["hits"]["total"]["value"].as_u64().unwrap_or(0), at(read.last()), at(read.first())))
}

/// The bodies the sensor cut, by their path.
async fn cut_bodies(state: &AppState) -> anyhow::Result<HashSet<String>> {
    let query = json!({"size": MAX_MAILS, "_source": ["honeypot.body_path"], "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": [{"term": {"honeypot.event": "mail-body"}}, {"term": {"honeypot.truncated": true}}]}}});
    let answer = state.es.search(query).await?;
    let hits = answer["hits"]["hits"].as_array().into_iter().flatten();
    Ok(hits.filter_map(|hit| hit["_source"]["honeypot"]["body_path"].as_str().map(str::to_string)).collect())
}

#[utoipa::path(
    get,
    path = "/api/v1/mail-attachments",
    summary = "How many attachments of all stored mail the payload inventory holds (APIARY#4716). Administrators. Counted when it is asked for, nothing is stored.",
    responses(
        (status = 200, description = "`{mails, read, unreadable, with_attachments, attachments, left_out, distinct, states: [{state, label, count}], compared, stored, stored_percent, from, to}`. `compared` leaves out parts that cannot answer: empty ones, those of a cut message, and all when the inventory could not be read. `stored_percent` is null when nothing was compared. `read` below `mails`: only the newest were read.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "The stored mail could not be read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn summary(State(state): State<AppState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (mails, total, from, to) = newest(&state).await.map_err(refused)?;
    let cut = if mails.is_empty() { HashSet::new() } else { cut_bodies(&state).await.map_err(refused)? };
    let mut counted = Counted { mails_with: 0, left_out: 0, states: HashMap::new(), contents: HashSet::new() };
    let (mut read, mut unreadable) = (0, 0);
    for page in mails.chunks(MAIL_PAGE) {
        let query = json!({"size": page.len(), "_source": ["body_path", "eml_base64"], "query": {"ids": {"values": page}}});
        let answer = state.es.search_index(&[MAIL_INDEX], query).await.map_err(refused)?;
        let mut found = Vec::new();
        for hit in answer["hits"]["hits"].as_array().into_iter().flatten() {
            let mail = &hit["_source"];
            read += 1;
            // A mail of no bytes is read: it has no attachment.
            match mail["eml_base64"].as_str().and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok()) {
                Some(raw) => found.push((parts(&raw), cut.contains(mail["body_path"].as_str().unwrap_or("")))),
                _ => unreadable += 1,
            }
        }
        let wanted = found.iter().flat_map(|((list, _), _)| ids(list)).collect();
        let records = records(&state, wanted).await;
        for ((list, left_out), message_cut) in found {
            add(&mut counted, occurrences(list, left_out, records.as_ref(), message_cut));
        }
    }
    let count = |state: &str| counted.states.get(state).copied().unwrap_or(0);
    let states: Vec<Value> = STATES
        .iter()
        .filter(|(state, _)| count(state) > 0)
        .map(|(state, label)| json!({"state": state, "label": label, "count": count(state)}))
        .collect();
    let compared: usize = COMPARED.iter().map(|state| count(state)).sum();
    Ok(Json(json!({
        "mails": total,
        "read": read,
        "unreadable": unreadable,
        "with_attachments": counted.mails_with,
        "attachments": counted.states.values().sum::<usize>(),
        "left_out": counted.left_out,
        "distinct": counted.contents.len(),
        "states": states,
        "compared": compared,
        "stored": count("stored"),
        "stored_percent": (compared > 0).then(|| (count("stored") * 100 + compared / 2) / compared),
        "from": from,
        "to": to,
    })))
}

#[cfg(test)]
#[path = "mail_inventory_tests.rs"]
mod tests;
