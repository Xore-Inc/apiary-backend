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
//! mail.

use std::collections::{HashMap, HashSet};

use mail_parser::{MessageParser, MessagePart, MessageRef};
use md5::Md5;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::AppState;

const INVENTORY_INDEX: &str = "dashboard-payload-inventory-v1";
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

/// What one part's row says, and the id of its record.
fn answer(part: &Part, records: Option<&HashMap<String, Record>>, message_cut: bool) -> (&'static str, &'static str, Option<String>) {
    if part.size_bytes == 0 {
        return ("empty", "Nothing in this part", None);
    }
    let Some(records) = records else {
        return ("unavailable", "The inventory could not be read", None);
    };
    // The inventory keys a file by its SHA-256, a few older ones by MD5.
    let found = [&part.sha256, &part.md5].into_iter().find_map(|id| records.get(id).map(|record| (id, record)));
    let (state, label) = match found.map(|(_, record)| record) {
        Some(Record { held: false, .. }) => ("record_only", "Recorded, but the file is no longer held"),
        Some(Record { cut: true, .. }) => ("cut_copy", "Held, but the stored copy is cut short"),
        Some(_) => ("stored", "Held in the payload inventory"),
        None if message_cut => ("message_cut", "Not known: the message was cut short"),
        None => ("absent", "Not in the payload inventory"),
    };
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

/// The attachments of one stored mail against the inventory.
pub(crate) async fn join(state: &AppState, raw: &[u8], message_cut: bool) -> Occurrences {
    let (found, left_out) = parts(raw);
    let ids = found.iter().filter(|part| part.size_bytes > 0).flat_map(|part| [part.sha256.as_str(), part.md5.as_str()]).collect();
    let records = records(state, ids).await;
    occurrences(found, left_out, records.as_ref(), message_cut)
}

#[cfg(test)]
#[path = "mail_inventory_tests.rs"]
mod tests;
