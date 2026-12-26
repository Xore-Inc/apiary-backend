//! APIARY#3478: how many shell sessions only read the system, per hour.
//!
//! A class needs the whole session, so it cannot be stamped on an event at
//! ingest. The rollup loop judges the sessions that ran a command and ended in
//! an hour, with the one rule of [`crate::session_class`], and writes one
//! document per class beside the technique counts. Readers add them up; an
//! hour that was never counted is said to be missing, not zero.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{json, Value};

use super::{bucket_key, clean_exclusions, docs_since, hour_floor, ATTACK_INDEX};
use crate::session_class::{
    Evidence, MORE_THAN_READING, NOT_JUDGED, RECONNAISSANCE_ONLY, SHELL_SENSOR,
};
use crate::AppState;

pub(crate) const KIND: &str = "session_class";
const COMMANDS: &[&str] = &["cowrie.command.input", "cowrie.command.failed", "cowrie.command.success"];
const OTHERS: &[&str] = &[
    "cowrie.session.closed",
    "cowrie.session.file_download",
    "cowrie.session.file_download.failed",
    "cowrie.session.file_upload",
    "cowrie.direct-tcpip.request",
    "cowrie.direct-tcpip.data",
];
/// Sessions with a command in the two hours looked at; live data has a few
/// hundred.
const SESSION_CAP: u64 = 10_000;
const PAGE: u64 = 5_000;
/// Past this the hour's sessions are not judged.
const PAGES: usize = 40;

fn rfc3339(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn records(events: &[&str], from: DateTime<Utc>, to: DateTime<Utc>) -> Value {
    json!({"bool": {
        "filter": [
            {"term": {"event.sensor": SHELL_SENSOR}},
            {"terms": {"honeypot.eventid": events}},
            {"range": {"@timestamp": {"gte": rfc3339(from), "lt": rfc3339(to)}}}
        ],
        "must_not": clean_exclusions()
    }})
}

/// The sessions that ran a command around the hour. A session ends minutes
/// after its last command, so one hour before is enough.
fn sessions_body(hour: DateTime<Utc>) -> Value {
    json!({
        "size": 0,
        "track_total_hits": false,
        "query": records(COMMANDS, hour - Duration::hours(1), hour + Duration::hours(1)),
        "aggs": {"sessions": {"terms": {"field": "honeypot.session", "size": SESSION_CAP}}}
    })
}

/// Every record of those sessions that says what they did, one bucket per
/// session, event and command line.
fn records_body(hour: DateTime<Utc>, sessions: &[String], after: Option<&Value>) -> Value {
    let events: Vec<&str> = COMMANDS.iter().chain(OTHERS).copied().collect();
    let mut query = records(&events, hour - Duration::hours(24), hour + Duration::hours(1));
    if let Some(filter) = query["bool"]["filter"].as_array_mut() {
        filter.push(json!({"terms": {"honeypot.session": sessions}}));
    }
    let mut composite = json!({"size": PAGE, "sources": [
        {"session": {"terms": {"field": "honeypot.session"}}},
        {"event": {"terms": {"field": "honeypot.eventid"}}},
        {"input": {"terms": {"field": "honeypot.input", "missing_bucket": true}}}
    ]});
    if let Some(after) = after {
        composite["after"] = after.clone();
    }
    json!({
        "size": 0,
        "track_total_hits": false,
        "query": query,
        "aggs": {"records": {"composite": composite, "aggs": {
            "at": {"max": {"field": "@timestamp"}},
            "techniques": {"terms": {"field": "honeypot.canonical_attck_techniques", "size": 10}}
        }}}
    })
}

#[derive(Default)]
struct Session {
    evidence: Evidence,
    /// When it ended, in epoch milliseconds.
    closed: Option<i64>,
    techniques: HashMap<String, u64>,
}

fn take(sessions: &mut HashMap<String, Session>, bucket: &Value) {
    let key = &bucket["key"];
    let (Some(id), Some(event)) = (key["session"].as_str(), key["event"].as_str()) else {
        return;
    };
    // A command too long to be a key arrives without its line: what it did
    // is not known, so it does not count as reading.
    let input = match key["input"].as_str() {
        Some(line) => line,
        None if COMMANDS.contains(&event) => "?",
        None => "",
    };
    let session = sessions.entry(id.to_string()).or_default();
    session.evidence.add(&json!({
        "event": {"sensor": SHELL_SENSOR},
        "honeypot": {"eventid": event, "input": input}
    }));
    if event == "cowrie.session.closed" {
        session.closed = bucket["at"]["value"].as_f64().map(|at| at as i64);
    }
    for technique in bucket["techniques"]["buckets"].as_array().into_iter().flatten() {
        if let Some(id) = technique["key"].as_str() {
            *session.techniques.entry(id.to_string()).or_insert(0) += technique["doc_count"].as_u64().unwrap_or(0);
        }
    }
}

/// One document per class for the hour, zeros included, so that a rewrite
/// replaces what stood there and a counted hour can be told from a missing one.
fn documents(hour: DateTime<Utc>, sessions: &HashMap<String, Session>, complete: bool, updated: &str) -> Vec<(String, Value)> {
    let (from, to) = (hour.timestamp_millis(), (hour + Duration::hours(1)).timestamp_millis());
    let mut counts: BTreeMap<&str, u64> = [RECONNAISSANCE_ONLY, MORE_THAN_READING, NOT_JUDGED].into_iter().map(|class| (class, 0)).collect();
    let mut techniques: BTreeMap<&str, u64> = BTreeMap::new();
    for session in sessions.values() {
        if !session.closed.is_some_and(|at| at >= from && at < to) {
            continue;
        }
        let Some(class) = session.evidence.class(false, complete) else {
            continue;
        };
        *counts.entry(class.class).or_insert(0) += 1;
        if class.class == RECONNAISSANCE_ONLY {
            for (technique, count) in &session.techniques {
                *techniques.entry(technique).or_insert(0) += count;
            }
        }
    }
    let key = bucket_key(hour);
    counts
        .into_iter()
        .map(|(class, count)| {
            let mut doc = json!({"kind": KIND, "bucket": key, "sensor": SHELL_SENSOR, "class": class,
                                 "sessions": count, "updated": updated});
            if class == RECONNAISSANCE_ONLY {
                doc["techniques"] = techniques.iter().map(|(t, c)| json!({"technique": t, "count": c})).collect();
            }
            (format!("class|{SHELL_SENSOR}|{class}|{key}"), doc)
        })
        .collect()
}

pub(super) async fn write_bucket(state: &AppState, hour: DateTime<Utc>) -> anyhow::Result<()> {
    let listed = state.es.complete_aggregation(sessions_body(hour)).await?;
    let ids: Vec<String> = listed["aggregations"]["sessions"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| bucket["key"].as_str().map(str::to_string))
        .collect();
    let mut complete = listed["aggregations"]["sessions"]["sum_other_doc_count"].as_u64().unwrap_or(0) == 0;

    let mut sessions: HashMap<String, Session> = HashMap::new();
    if !ids.is_empty() {
        let mut after: Option<Value> = None;
        for page in 0.. {
            if page == PAGES {
                complete = false;
                break;
            }
            let answer = state.es.complete_aggregation(records_body(hour, &ids, after.as_ref())).await?;
            let records = &answer["aggregations"]["records"];
            let buckets = records["buckets"].as_array().map(Vec::as_slice).unwrap_or_default();
            for bucket in buckets {
                take(&mut sessions, bucket);
            }
            after = records.get("after_key").cloned();
            if buckets.is_empty() || after.is_none() {
                break;
            }
        }
    }

    let documents = documents(hour, &sessions, complete, &rfc3339(Utc::now()));
    let failed = state
        .es
        .bulk_index(documents.iter().map(|(id, doc)| (ATTACK_INDEX, id.as_str(), doc)).collect())
        .await?;
    if !failed.is_empty() {
        anyhow::bail!("session class bucket {}: {} ops failed", bucket_key(hour), failed.len());
    }
    Ok(())
}

/// What the counted hours of a window hold.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Totals {
    pub counted_hours: usize,
    /// Sessions per class.
    pub sessions: BTreeMap<String, u64>,
    /// Records of reconnaissance-only sessions, per ATT&CK technique.
    pub lower_confidence: HashMap<String, u64>,
}

fn totals(docs: &[Value]) -> Totals {
    let mut totals = Totals::default();
    let mut hours = std::collections::HashSet::new();
    for doc in docs.iter().filter(|doc| doc["kind"] == KIND) {
        let (Some(bucket), Some(class)) = (doc["bucket"].as_str(), doc["class"].as_str()) else {
            continue;
        };
        hours.insert(bucket);
        *totals.sessions.entry(class.to_string()).or_insert(0) += doc["sessions"].as_u64().unwrap_or(0);
        for row in doc["techniques"].as_array().into_iter().flatten() {
            if let Some(technique) = row["technique"].as_str() {
                *totals.lower_confidence.entry(technique.to_string()).or_insert(0) += row["count"].as_u64().unwrap_or(0);
            }
        }
    }
    totals.counted_hours = hours.len();
    totals
}

pub(crate) async fn window_totals(state: &AppState, hours: usize) -> anyhow::Result<Totals> {
    let since = bucket_key(hour_floor(Utc::now()) - Duration::hours(hours as i64 - 1));
    let only = json!({"term": {"kind.keyword": KIND}});
    // Three documents an hour.
    let docs = docs_since(state, ATTACK_INDEX, &since, Some(only), hours * 3 + 3).await?;
    Ok(totals(&docs))
}

#[derive(Serialize)]
pub struct ClassRow {
    pub class: &'static str,
    pub label: &'static str,
    /// What the class means, to show beside the count.
    pub reason: &'static str,
    pub sessions: u64,
    /// Of all sessions that ran a command, in words.
    pub share: String,
}

#[derive(Serialize)]
pub struct SessionClasses {
    /// The hours asked for, and how many of them were counted.
    pub window_hours: usize,
    pub counted_hours: usize,
    /// What the numbers cover.
    pub note: String,
    /// Ended sessions that ran a command.
    pub sessions: u64,
    pub rows: Vec<ClassRow>,
}

fn share(part: u64, all: u64) -> String {
    match (part, all) {
        (_, 0) => "-".into(),
        (0, _) => "0%".into(),
        _ if part * 1000 < all => "under 0.1%".into(),
        _ => format!("{:.1}%", part as f64 * 100.0 / all as f64),
    }
}

fn answer(totals: &Totals, window_hours: usize) -> SessionClasses {
    let all: u64 = totals.sessions.values().sum();
    let rows = [
        (RECONNAISSANCE_ONLY, "Reconnaissance only", "Ran commands, and every one only read information. No file came or went."),
        (MORE_THAN_READING, "More than reconnaissance", "Transferred a file, forwarded a connection, or ran a command that is not on the list of commands that only read."),
        (NOT_JUDGED, "Not judged", "The hour held more records than were read."),
    ]
    .into_iter()
    .map(|(class, label, reason)| {
        let sessions = totals.sessions.get(class).copied().unwrap_or(0);
        ClassRow { class, label, reason, sessions, share: share(sessions, all) }
    })
    .collect();
    let counted = totals.counted_hours.min(window_hours);
    let mut note = "Shell (SSH and Telnet) sessions that ran a command and ended. Other decoys are not classed.".to_string();
    if counted < window_hours {
        note.push_str(&format!(" Counted for {counted} of the {window_hours} hours asked."));
    }
    SessionClasses { window_hours, counted_hours: counted, note, sessions: all, rows }
}

/// The counts for a page; `None` when they cannot be read, so that the page
/// says nothing rather than zero.
pub(crate) async fn summary(state: &AppState, hours: usize) -> Option<SessionClasses> {
    window_totals(state, hours).await.ok().map(|totals| answer(&totals, hours))
}

#[cfg(test)]
#[path = "session_classes_tests.rs"]
mod tests;
