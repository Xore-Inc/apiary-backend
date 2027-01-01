//! #4670: what became of every file the proxy sensor's Zeek saw in the last
//! 24 hours, so a file that is not in the payload inventory is explained.
//!
//! The record of an observation is Zeek's files.log row: the sensor's own
//! decision (`disposition`, set at the branch that made it), Zeek's cutoff,
//! missing-byte and timeout fields, and the SHA-256 of the content. Nothing is
//! stored per observation: the answer is worked out from the rows and the
//! content-addressed stores, so a late admission only moves an observation out
//! of `pending` or `unresolved` and never removes a gap or a cutoff.
//!
//! Only the proxy sensor extracts files, so only its rows are read, and they
//! are matched by content, never by file ID. A cut-off or gapped extraction is
//! counted as such whatever is stored under its partial bytes' hash.

use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashSet;

use crate::AppState;

pub(crate) const FILE_ROWS: &[&str] = &["zeek-proxy-v1-files-*"];
const STORED: &[&str] = &["extracted-files-v1-*"];
const INVENTORY: &[&str] = &["dashboard-payload-inventory-v1"];
/// Distinct contents looked up per answer; observations beyond are `uncounted`.
const HASHES: usize = 10_000;
/// How long the importer and the five-minute inventory scan may take before a
/// content in neither store is unexplained.
const DEADLINE_MINUTES: i64 = 30;

/// Every observation is in exactly one of the counts after `observed`.
#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct FileDispositions {
    /// Files the sensor's Zeek logged in the last 24 hours.
    pub observed: u64,
    /// Our own service traffic, deliberately not extracted.
    pub skipped_own_service: u64,
    /// Zeek refused to attach the extractor.
    pub extraction_refused: u64,
    pub no_file_id: u64,
    /// The row carries no decision (written before the sensor recorded one).
    pub not_recorded: u64,
    /// Extraction stopped at the size limit; the whole content is not stored.
    pub cut_off: u64,
    /// Zeek missed bytes of the stream.
    pub gap: u64,
    pub gap_and_cut_off: u64,
    /// The stream ended without finishing.
    pub timed_out: u64,
    /// No bytes to store.
    pub empty: u64,
    /// Complete and in the payload inventory.
    pub admitted: u64,
    /// Complete and in the stored extractions but not in the inventory, which
    /// leaves text out.
    pub stored_only: u64,
    /// Complete, not stored yet, younger than the deadline.
    pub pending: u64,
    /// Complete and in neither store after the deadline: unexplained.
    pub unresolved: u64,
    pub uncounted: u64,
}

fn term(field: &str, value: &str) -> Value {
    json!({"term": {field: value}})
}

/// A field Zeek writes as a number that is there and is not zero.
fn above_zero(field: &str) -> Value {
    json!({"bool": {"filter": {"exists": {"field": field}}, "must_not": term(field, "0")}})
}

/// What makes an extraction less than the whole file.
struct Flaws {
    cut: Value,
    gap: Value,
    timed_out: Value,
    empty: Value,
}

fn flaws() -> Flaws {
    Flaws {
        cut: term("zeek.extracted_cutoff", "true"),
        gap: json!({"bool": {"should": [above_zero("zeek.missing_bytes"), above_zero("zeek.overflow_bytes")], "minimum_should_match": 1}}),
        timed_out: term("zeek.timedout", "true"),
        empty: term("zeek.seen_bytes", "0"),
    }
}

/// The rows whose file was extracted whole: the `complete` branch of [`body`].
pub(crate) fn whole() -> Value {
    let Flaws { cut, gap, timed_out, empty } = flaws();
    json!({"bool": {"filter": term("zeek.disposition", "extraction_requested"), "must_not": [cut, gap, timed_out, empty]}})
}

fn body(overdue_before: &str) -> Value {
    let Flaws { cut, gap, timed_out, empty } = flaws();
    json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
        "aggs": {
            "decision": {"terms": {"field": "zeek.disposition", "size": 10}},
            "requested": {"filter": term("zeek.disposition", "extraction_requested"), "aggs": {
                "cut": {"filter": cut, "aggs": {"gap": {"filter": gap}}},
                "gap": {"filter": gap},
                "whole": {"filter": {"bool": {"must_not": [cut, gap]}}, "aggs": {
                    "timed_out": {"filter": timed_out},
                    "empty": {"filter": {"bool": {"filter": empty, "must_not": timed_out}}},
                    "complete": {"filter": {"bool": {"must_not": [timed_out, empty]}}, "aggs": {
                        "unhashed": {"filter": {"bool": {"must_not": {"exists": {"field": "zeek.sha256"}}}},
                            "aggs": {"overdue": {"filter": {"range": {"@timestamp": {"lt": overdue_before}}}}}},
                        "hashes": {"terms": {"field": "zeek.sha256", "size": HASHES},
                            "aggs": {"first": {"min": {"field": "@timestamp"}}}}
                    }}
                }}
            }}
        }
    })
}

/// One distinct content: its hash, its observations and the first of them.
struct Content {
    hash: String,
    observations: u64,
    first_millis: i64,
}

fn count(value: &Value) -> u64 {
    value["doc_count"].as_u64().unwrap_or(0)
}

fn contents_of(result: &Value) -> Vec<Content> {
    result["aggregations"]["requested"]["whole"]["complete"]["hashes"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| {
            Some(Content {
                hash: bucket["key"].as_str()?.to_string(),
                observations: count(bucket),
                first_millis: bucket["first"]["value"].as_f64().unwrap_or(0.0) as i64,
            })
        })
        .collect()
}

fn tally(result: &Value, inventoried: &HashSet<String>, stored: &HashSet<String>, overdue_before_millis: i64) -> FileDispositions {
    let aggs = &result["aggregations"];
    let requested = &aggs["requested"];
    let whole = &requested["whole"];
    let complete = &whole["complete"];
    let decision = |name: &str| {
        aggs["decision"]["buckets"]
            .as_array()
            .and_then(|buckets| buckets.iter().find(|b| b["key"].as_str() == Some(name)))
            .map(count)
            .unwrap_or(0)
    };
    let observed = result["hits"]["total"]["value"].as_u64().unwrap_or(0);
    let decided: u64 = aggs["decision"]["buckets"].as_array().into_iter().flatten().map(count).sum();
    let both = count(&requested["cut"]["gap"]);
    let unhashed = count(&complete["unhashed"]);
    let overdue_unhashed = count(&complete["unhashed"]["overdue"]);
    let mut out = FileDispositions {
        observed,
        skipped_own_service: decision("skipped_own_service"),
        extraction_refused: decision("extraction_refused"),
        no_file_id: decision("no_file_id"),
        not_recorded: observed.saturating_sub(decided),
        cut_off: count(&requested["cut"]).saturating_sub(both),
        gap: count(&requested["gap"]).saturating_sub(both),
        gap_and_cut_off: both,
        timed_out: count(&whole["timed_out"]),
        empty: count(&whole["empty"]),
        pending: unhashed.saturating_sub(overdue_unhashed),
        unresolved: overdue_unhashed,
        uncounted: complete["hashes"]["sum_other_doc_count"].as_u64().unwrap_or(0),
        ..Default::default()
    };
    for content in contents_of(result) {
        let n = content.observations;
        if inventoried.contains(&content.hash) {
            out.admitted += n;
        } else if stored.contains(&content.hash) {
            out.stored_only += n;
        } else if content.first_millis < overdue_before_millis {
            out.unresolved += n;
        } else {
            out.pending += n;
        }
    }
    out
}

// Both lookups fail as a whole: an unanswered store must not read as files
// that were never kept.

/// Which of `hashes` the inventory holds (by document id).
async fn in_inventory(state: &AppState, hashes: &[String]) -> anyhow::Result<HashSet<String>> {
    let mut found = HashSet::new();
    for chunk in hashes.chunks(1000) {
        let body = json!({"size": chunk.len(), "_source": false, "query": {"ids": {"values": chunk}}});
        let response = state.es.search_index(INVENTORY, body).await?;
        let hits = response["hits"]["hits"].as_array().into_iter().flatten();
        found.extend(hits.filter_map(|hit| hit["_id"].as_str().map(str::to_string)));
    }
    Ok(found)
}

/// Which of `hashes` the importer stored.
async fn in_store(state: &AppState, hashes: &[String]) -> anyhow::Result<HashSet<String>> {
    let mut found = HashSet::new();
    for chunk in hashes.chunks(1000) {
        let body = json!({
            "size": 0,
            "query": {"terms": {"file.hash.sha256": chunk}},
            "aggs": {"h": {"terms": {"field": "file.hash.sha256", "size": chunk.len()}}}
        });
        let response = state.es.search_index(STORED, body).await?;
        let buckets = response["aggregations"]["h"]["buckets"].as_array().into_iter().flatten();
        found.extend(buckets.filter_map(|bucket| bucket["key"].as_str().map(str::to_string)));
    }
    Ok(found)
}

async fn read_at(state: &AppState, now: chrono::DateTime<chrono::Utc>) -> anyhow::Result<FileDispositions> {
    let deadline = now - chrono::Duration::minutes(DEADLINE_MINUTES);
    let result = state.es.search_index(FILE_ROWS, body(&deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))).await?;
    let hashes: Vec<String> = contents_of(&result).into_iter().map(|c| c.hash).collect();
    let inventoried = in_inventory(state, &hashes).await?;
    let rest: Vec<String> = hashes.into_iter().filter(|hash| !inventoried.contains(hash)).collect();
    let stored = in_store(state, &rest).await?;
    Ok(tally(&result, &inventoried, &stored, deadline.timestamp_millis()))
}

/// One outcome that happened, in words, for the page to list as it is.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub outcome: &'static str,
    pub label: &'static str,
    pub files: u64,
}

/// Where the file importer puts what it still holds (APIARY#5477).
const STATUS: (&str, &str) = ("dashboard-extracted-files-status-v1", "importer");
/// The importer writes each minute; older than this it says nothing about now.
const STALE_MINUTES: i64 = 10;

/// The importer's saved list of files it has read about and not stored yet.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ImporterState {
    /// When the importer said this.
    pub as_of: String,
    /// `as_of` is so old that the importer may not be running.
    pub stale: bool,
    pub waiting: u64,
    /// The list's limit; when it is reached no further log lines are read.
    pub waiting_max: u64,
    pub oldest_since: Option<String>,
    pub reading_paused: bool,
    /// Since the importer's state began: documents the store refused for good,
    /// and files given up because they stayed missing or unreadable.
    pub refused: u64,
    pub gone: u64,
    /// Sensor logs their retention removed before they were read to the end.
    pub unread_logs_removed: u64,
}

/// The status document, field by field: its error text stays with the log.
fn importer_state(doc: &Value, now: chrono::DateTime<chrono::Utc>) -> Option<ImporterState> {
    let as_of = doc["@timestamp"].as_str()?;
    let number = |field: &str| doc[field].as_u64().unwrap_or_default();
    let stale = chrono::DateTime::parse_from_rfc3339(as_of)
        .map_or(true, |at| now.signed_duration_since(at) > chrono::Duration::minutes(STALE_MINUTES));
    Some(ImporterState {
        as_of: as_of.to_string(),
        stale,
        waiting: number("waiting"),
        waiting_max: number("waiting_max"),
        oldest_since: doc["oldest_since"].as_str().map(str::to_string),
        reading_paused: doc["reading_paused"] == true,
        refused: number("refused"),
        gone: number("gone"),
        unread_logs_removed: number("unread_logs_removed"),
    })
}

/// The answer: how many files were seen, and the outcomes that are not zero.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DispositionReport {
    pub observed: u64,
    pub outcomes: Vec<Outcome>,
    /// Null until the importer has reported, or when that could not be read.
    pub importer: Option<ImporterState>,
}

impl FileDispositions {
    fn report(&self) -> DispositionReport {
        let outcomes = [
            ("admitted", "In the inventory", self.admitted),
            ("stored_only", "Stored, but not in the payload inventory", self.stored_only),
            ("pending", "Waiting to be stored", self.pending),
            ("unresolved", "Unexplained: complete, overdue and not stored", self.unresolved),
            ("skipped_own_service", "Not extracted: our own service traffic", self.skipped_own_service),
            ("cut_off", "Cut off at the size limit", self.cut_off),
            ("gap", "Bytes missed in the stream", self.gap),
            ("gap_and_cut_off", "Bytes missed and cut off", self.gap_and_cut_off),
            ("timed_out", "Stream ended unfinished", self.timed_out),
            ("empty", "No bytes", self.empty),
            ("extraction_refused", "Extraction refused", self.extraction_refused),
            ("no_file_id", "No file ID", self.no_file_id),
            ("not_recorded", "No decision recorded", self.not_recorded),
            ("uncounted", "Beyond the lookup limit", self.uncounted),
        ];
        DispositionReport {
            observed: self.observed,
            outcomes: outcomes
                .into_iter()
                .filter(|(_, _, files)| *files > 0)
                .map(|(outcome, label, files)| Outcome { outcome, label, files })
                .collect(),
            importer: None,
        }
    }
}

/// The last 24 hours, or nothing when a read failed.
pub async fn read(state: &AppState) -> Option<DispositionReport> {
    let now = chrono::Utc::now();
    match read_at(state, now).await {
        Ok(dispositions) => {
            let status = state.es.get_doc(STATUS.0, STATUS.1).await.unwrap_or_else(|error| {
                tracing::warn!(%error, "file-dispositions: importer status unread");
                None
            });
            Some(DispositionReport { importer: status.and_then(|doc| importer_state(&doc, now)), ..dispositions.report() })
        }
        Err(error) => {
            tracing::warn!(%error, "file-dispositions: read failed");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bucket(hash: &str, n: u64, first: i64) -> Value {
        json!({"key": hash, "doc_count": n, "first": {"value": first as f64}})
    }

    /// 20 observations: two sightings of one admitted content, a text file, a
    /// fresh and an overdue one, a gap with a cutoff that no admission erases,
    /// and records without a decision.
    fn answer() -> Value {
        json!({
            "hits": {"total": {"value": 20}},
            "aggregations": {
                "decision": {"buckets": [{"key": "skipped_own_service", "doc_count": 6}, {"key": "extraction_requested", "doc_count": 12}]},
                "requested": {
                    "doc_count": 12,
                    "cut": {"doc_count": 3, "gap": {"doc_count": 1}},
                    "gap": {"doc_count": 2},
                    "whole": {
                        "doc_count": 8,
                        "timed_out": {"doc_count": 1},
                        "empty": {"doc_count": 0},
                        "complete": {
                            "doc_count": 7,
                            "unhashed": {"doc_count": 2, "overdue": {"doc_count": 1}},
                            "hashes": {"sum_other_doc_count": 0, "buckets": [
                                bucket("aa", 2, 10), bucket("bb", 1, 10), bucket("cc", 1, 900), bucket("dd", 1, 10)
                            ]}
                        }
                    }
                }
            }
        })
    }

    fn set(hashes: &[&str]) -> HashSet<String> {
        hashes.iter().map(|h| h.to_string()).collect()
    }

    #[test]
    fn every_observation_is_counted_once() {
        let got = tally(&answer(), &set(&["aa"]), &set(&["bb"]), 500);
        let want = FileDispositions {
            observed: 20,
            skipped_own_service: 6,
            not_recorded: 2,
            cut_off: 2,
            gap: 1,
            gap_and_cut_off: 1,
            timed_out: 1,
            admitted: 2,
            stored_only: 1,
            pending: 2,
            unresolved: 2,
            ..Default::default()
        };
        assert_eq!(got, want);
        let parts = got.skipped_own_service + got.not_recorded + got.cut_off + got.gap + got.gap_and_cut_off
            + got.timed_out + got.admitted + got.stored_only + got.pending + got.unresolved;
        assert_eq!(parts, got.observed);
        let report = got.report();
        assert_eq!(report.outcomes.iter().map(|o| o.files).sum::<u64>(), report.observed);
        assert!(report.outcomes.iter().all(|o| o.files > 0 && !o.label.is_empty()));
    }

    #[test]
    fn a_late_admission_moves_only_the_waiting_and_the_unexplained() {
        let before = tally(&answer(), &set(&[]), &set(&[]), 500);
        let after = tally(&answer(), &set(&["aa", "bb", "cc", "dd"]), &set(&[]), 500);
        assert_eq!((before.unresolved, after.unresolved), (4 + 1, 1));
        assert_eq!((before.pending, after.pending), (1 + 1, 1));
        assert_eq!((before.cut_off, before.gap, before.gap_and_cut_off), (after.cut_off, after.gap, after.gap_and_cut_off));
        assert_eq!(after, tally(&answer(), &set(&["aa", "bb", "cc", "dd"]), &set(&[]), 500));
    }

    /// APIARY#5477: what the importer says is waiting, as the page shows it.
    #[test]
    fn the_importers_list_is_reported_with_how_old_the_report_is() {
        let now = chrono::DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z").unwrap().to_utc();
        let doc = |at: &str| json!({"@timestamp": at, "waiting": 5000, "waiting_max": 5000, "oldest_since": "2027-01-01T09:00:00Z",
            "reading_paused": true, "refused": 2, "gone": 1, "unread_logs_removed": 3, "last_error": "<urlopen error https://elasticsearch:9200>"});
        let fresh = importer_state(&doc("2027-01-01T11:59:00Z"), now).unwrap();
        assert_eq!((fresh.waiting, fresh.waiting_max, fresh.refused, fresh.gone), (5000, 5000, 2, 1));
        assert_eq!((fresh.oldest_since.as_deref(), fresh.reading_paused, fresh.stale), (Some("2027-01-01T09:00:00Z"), true, false));
        assert_eq!(fresh.unread_logs_removed, 3);
        assert!(importer_state(&doc("2027-01-01T11:00:00Z"), now).unwrap().stale, "an old report says nothing about now");
        assert!(!serde_json::to_string(&fresh).unwrap().contains("elasticsearch"), "the error text stays in the log");
        assert!(importer_state(&json!({}), now).is_none());
    }
}
