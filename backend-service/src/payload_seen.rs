//! Seen, not captured (#4126 follow-up). Sensors log downloads that never
//! produced a payload on disk: cowrie's `file_download.failed` events carry the
//! URL the attacker tried and nothing else. Each failed URL is recorded as one
//! document in `dashboard-payload-seen-v1`, keyed by the SHA-256 of the URL, so
//! the inventory keeps its content-hash keys. The URL is written down and never
//! fetched.
//!
//! The same module answers the per-sensor source-health question for the last
//! 24 hours: how many downloads a sensor reported, how many of those payloads
//! are in the inventory, how many are truncated, and how many are missing.

use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::AppState;

pub const SEEN_INDEX: &str = "dashboard-payload-seen-v1";
const INVENTORY_INDEX: &str = "dashboard-payload-inventory-v1";
const COWRIE_EVENT_INDICES: &[&str] = &["honeypot-v2-*"];
const DIONAEA_INDICES: &[&str] = &["dionaea-incidents-v1-*"];
const ZEEK_INDICES: &[&str] = &["extracted-files-v1-*"];
/// Zeek extractions that are payloads: scripts, archives and executables.
/// Text (html, json, xml, fonts, images) is not a payload by design.
const ZEEK_PAYLOAD_MIMES: &[&str] = &[
    "text/x-php",
    "application/zip",
    "application/x-executable",
    "application/x-msdownload",
    "application/x-sh",
    "text/x-shellscript",
];
const URL_LIMIT: u64 = 2000;
const HASH_LIMIT: u64 = 5000;

/// The seen-not-captured document id: SHA-256 of the URL, so a URL keeps one
/// document across scans and the URL itself is never used as a key.
pub fn seen_id(url: &str) -> String {
    Sha256::digest(url.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// One document per failed-download URL, overwritten each cycle with the
/// current first/last seen and count. Returns the number of write failures.
pub async fn refresh_seen(state: &AppState) -> u32 {
    let body = json!({
        "size": 0,
        "track_total_hits": false,
        "query": {"term": {"honeypot.eventid": "cowrie.session.file_download.failed"}},
        "aggs": {"url": {
            "terms": {"field": "honeypot.url", "size": URL_LIMIT},
            "aggs": {
                "sensor": {"terms": {"field": "event.sensor", "size": 3}},
                "first": {"min": {"field": "@timestamp"}},
                "last": {"max": {"field": "@timestamp"}}
            }
        }}
    });
    let response = match state.es.search_index(COWRIE_EVENT_INDICES, body).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%error, "payload-seen: failed-download query failed");
            return 1;
        }
    };
    let mut failures = 0u32;
    for bucket in response["aggregations"]["url"]["buckets"].as_array().into_iter().flatten() {
        let Some(url) = bucket["key"].as_str() else { continue };
        let sensor = bucket["sensor"]["buckets"][0]["key"].as_str().unwrap_or("cowrie");
        let doc = json!({
            "URL": url,
            "Sensor": sensor,
            "FirstSeen": bucket["first"]["value_as_string"],
            "LastSeen": bucket["last"]["value_as_string"],
            "Count": bucket["doc_count"],
            "State": "seen-not-captured",
        });
        if let Err(error) = state.es.index_doc(SEEN_INDEX, &seen_id(url), doc).await {
            tracing::warn!(%error, "payload-seen: index_doc failed");
            failures += 1;
        }
    }
    failures
}

/// One sensor's last 24 hours of payload capture.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct PayloadCaptureHealth {
    pub sensor: String,
    /// Distinct payloads the sensor reported in the last 24 hours.
    pub seen_24h: u64,
    /// Of those, how many are in the inventory (by content hash, or by MD5 for Dionaea).
    pub captured_24h: u64,
    /// Inventory entries from this sensor in the last 24 hours that are truncated.
    pub truncated_24h: u64,
    /// Seen-but-not-captured: distinct payload hashes missing from the inventory,
    /// plus the failed-download URLs seen in the last 24 hours (never fetched).
    pub seen_not_captured: u64,
    /// "gap" when seen_not_captured > 0, "ok" otherwise, "idle" when nothing was seen.
    pub state: String,
    /// For the alert, not for the page: which downloads are missing, by the
    /// file's checksum, or `url:` and the id of a download that failed.
    #[serde(skip)]
    pub missing: Vec<String>,
}

fn state_of(seen: u64, missing: u64) -> &'static str {
    if missing > 0 {
        "gap"
    } else if seen == 0 {
        "idle"
    } else {
        "ok"
    }
}

/// A file that was seen this recently may still be on its way into the
/// inventory: it is looked for every few minutes.
const ARRIVES_WITHIN: chrono::Duration = chrono::Duration::minutes(30);

/// What one sensor's events named in the last 24 hours.
#[derive(Default)]
struct Seen {
    hashes: Vec<String>,
    /// Those named for the first time within [`ARRIVES_WITHIN`].
    recent: HashSet<String>,
}

/// Distinct values of `field` over `indices` in the last 24 hours, with an
/// optional extra filter. Values come back as strings.
async fn distinct_last_day(state: &AppState, indices: &[&str], field: &str, extra: Value) -> Read<Seen> {
    let mut filter = vec![json!({"range": {"@timestamp": {"gte": "now-24h"}}})];
    if let Some(clause) = extra.as_object() {
        if !clause.is_empty() {
            filter.push(extra.clone());
        }
    }
    let body = json!({
        "size": 0,
        "query": {"bool": {"filter": filter}},
        "aggs": {"v": {"terms": {"field": field, "size": HASH_LIMIT}, "aggs": {"first": {"min": {"field": "@timestamp"}}}}}
    });
    let (response, whole) = search(state, indices, body, field).await;
    let since = (chrono::Utc::now() - ARRIVES_WITHIN).timestamp_millis() as f64;
    let mut seen = Seen::default();
    for bucket in response["aggregations"]["v"]["buckets"].as_array().into_iter().flatten() {
        let Some(hash) = bucket["key"].as_str() else { continue };
        if bucket["first"]["value"].as_f64().is_some_and(|first| first > since) {
            seen.recent.insert(hash.to_string());
        }
        seen.hashes.push(hash.to_string());
    }
    (seen, whole)
}

/// What was read, and whether that is all of it.
type Read<T> = (T, bool);

/// A search's answer; nothing when it failed.
async fn search(state: &AppState, indices: &[&str], body: Value, what: &str) -> Read<Value> {
    match state.es.search_index(indices, body).await {
        Ok(response) => {
            let whole = crate::es::shards_failed(&response) == 0 && response["timed_out"] != json!(true);
            (response, whole)
        }
        Err(error) => {
            tracing::warn!(%error, what, "payload-seen: a search failed");
            (Value::Null, false)
        }
    }
}

/// The subset of `hashes` that the inventory holds (by document id).
async fn inventory_has_ids(state: &AppState, hashes: &[String]) -> Read<HashSet<String>> {
    let (mut found, mut all) = (HashSet::new(), true);
    for chunk in hashes.chunks(1000) {
        let body = json!({"size": chunk.len(), "_source": false, "query": {"ids": {"values": chunk}}});
        let (response, whole) = search(state, &[INVENTORY_INDEX], body, "inventory ids").await;
        all &= whole;
        found.extend(response["hits"]["hits"].as_array().into_iter().flatten().filter_map(|hit| hit["_id"].as_str().map(String::from)));
    }
    (found, all)
}

/// The subset of `md5s` present in the inventory's `md5` alias field (a text
/// field with a keyword subfield, so the match is on `md5.keyword`).
async fn inventory_has_md5(state: &AppState, md5s: &[String]) -> Read<HashSet<String>> {
    let (mut found, mut all) = (HashSet::new(), true);
    for chunk in md5s.chunks(1000) {
        let body = json!({
            "size": 0,
            "query": {"terms": {"md5.keyword": chunk}},
            "aggs": {"m": {"terms": {"field": "md5.keyword", "size": chunk.len()}}}
        });
        let (response, whole) = search(state, &[INVENTORY_INDEX], body, "inventory md5").await;
        all &= whole;
        found.extend(response["aggregations"]["m"]["buckets"].as_array().into_iter().flatten().filter_map(|bucket| bucket["key"].as_str().map(String::from)));
    }
    (found, all)
}

/// Inventory documents from one sensor, modified in the last 24 hours:
/// (captured, truncated).
async fn captured_last_day(state: &AppState, sensor: &str) -> (u64, u64) {
    let body = json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"bool": {"filter": [
            {"term": {"Sources": sensor}},
            {"range": {"MtimeUTC": {"gte": "now-24h"}}}
        ]}},
        "aggs": {"truncated": {"filter": {"term": {"Truncated": true}}}}
    });
    match state.es.search_index(&[INVENTORY_INDEX], body).await {
        Ok(response) => (
            response["hits"]["total"]["value"].as_u64().unwrap_or(0),
            response["aggregations"]["truncated"]["doc_count"].as_u64().unwrap_or(0),
        ),
        Err(_) => (0, 0),
    }
}

/// Failed-download URLs whose last sighting is inside the last 24 hours: how
/// many, and their ids ([`seen_id`]).
async fn failed_urls_last_day(state: &AppState, sensor: &str) -> Read<(u64, Vec<String>)> {
    let body = json!({
        "size": URL_LIMIT,
        "_source": false,
        "track_total_hits": true,
        "query": {"bool": {"filter": [
            {"term": {"Sensor": sensor}},
            {"range": {"LastSeen": {"gte": "now-24h"}}}
        ]}}
    });
    let (response, whole) = search(state, &[SEEN_INDEX], body, "failed downloads").await;
    let ids = response["hits"]["hits"].as_array().into_iter().flatten().filter_map(|hit| hit["_id"].as_str().map(String::from)).collect();
    ((response["hits"]["total"]["value"].as_u64().unwrap_or(0), ids), whole)
}

/// One sensor's row, and what the alert has to know beside it.
pub struct Captured {
    pub health: PayloadCaptureHealth,
    /// Of `health.missing`, the files that may still arrive.
    pub recent: Vec<String>,
    /// Every search was answered. Without that, files look missing that are
    /// not, and their names say nothing about a resolved alert.
    pub whole: bool,
}

async fn row(state: &AppState, sensor: &str, seen: Read<Seen>, found: Read<HashSet<String>>, failed: Read<(u64, Vec<String>)>) -> Captured {
    let whole = seen.1 && found.1 && failed.1;
    let (seen, found, (failed, urls)) = (seen.0, found.0, failed.0);
    let (captured, truncated) = captured_last_day(state, sensor).await;
    let mut missing: Vec<String> = seen.hashes.iter().filter(|hash| !found.contains(*hash)).cloned().collect();
    let gap = missing.len() as u64 + failed;
    let recent = missing.iter().filter(|hash| seen.recent.contains(*hash)).cloned().collect();
    missing.extend(urls.iter().map(|id| format!("{}{id}", crate::alert_known::UNNAMED)));
    let health = PayloadCaptureHealth {
        sensor: sensor.into(),
        seen_24h: seen.hashes.len() as u64,
        captured_24h: captured,
        truncated_24h: truncated,
        seen_not_captured: gap,
        state: state_of(seen.hashes.len() as u64 + failed, gap).into(),
        missing,
    };
    Captured { health, recent, whole }
}

/// Per-sensor capture health for the source-health page: cowrie, dionaea and zeek.
pub async fn capture_health(state: &AppState) -> Vec<PayloadCaptureHealth> {
    capture_rows(state).await.into_iter().map(|row| row.health).collect()
}

pub async fn capture_rows(state: &AppState) -> Vec<Captured> {
    let none_failed = || ((0, Vec::new()), true);
    // cowrie: download hashes reported in the last day, checked against the inventory.
    let cowrie = distinct_last_day(
        state,
        COWRIE_EVENT_INDICES,
        "honeypot.shasum",
        json!({"term": {"honeypot.eventid": "cowrie.session.file_download"}}),
    )
    .await;
    let cowrie_found = inventory_has_ids(state, &cowrie.0.hashes).await;
    let cowrie_failed = failed_urls_last_day(state, "cowrie").await;

    // dionaea: MD5 names from incident events, matched on the inventory's md5 alias.
    let dionaea = distinct_last_day(
        state,
        DIONAEA_INDICES,
        "canonical_shasum.keyword",
        json!({"exists": {"field": "canonical_shasum.keyword"}}),
    )
    .await;
    let dionaea_found = inventory_has_md5(state, &dionaea.0.hashes).await;

    // zeek: extracted payload-type files (not text) in the last day.
    let zeek = distinct_last_day(
        state,
        ZEEK_INDICES,
        "file.hash.sha256",
        json!({"terms": {"file.mime_type": ZEEK_PAYLOAD_MIMES}}),
    )
    .await;
    let zeek_found = inventory_has_ids(state, &zeek.0.hashes).await;

    vec![
        row(state, "cowrie", cowrie, cowrie_found, cowrie_failed).await,
        row(state, "dionaea", dionaea, dionaea_found, none_failed()).await,
        row(state, "zeek-proxy-extract", zeek, zeek_found, none_failed()).await,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seen_id_is_the_sha256_of_the_url_and_hides_it() {
        let url = "http://192.0.2.10:8080/i";
        let id = seen_id(url);
        assert_eq!(id.len(), 64);
        assert!(!id.contains("192.0.2"));
        assert_eq!(id, seen_id(url));
    }

    /// apiary-backend#283: the alert gets every missing download by name, and
    /// which of them may still arrive.
    #[tokio::test]
    async fn the_alert_knows_which_downloads_are_missing_and_whether_that_is_certain() {
        let minutes = |n: i64| (chrono::Utc::now() - chrono::Duration::minutes(n)).to_rfc3339();
        let download = |at: String, sha: &str| json!({"@timestamp": at, "event": {"sensor": "cowrie"}, "honeypot": {"eventid": "cowrie.session.file_download", "shasum": sha}});
        const HELD: &str = "1111111111111111111111111111111111111111111111111111111111111111";
        let (lost, coming) = ("2".repeat(64), "3".repeat(64));
        let docs = vec![
            ("honeypot-v2-a", "e1", download(minutes(300), HELD)),
            ("honeypot-v2-a", "e2", download(minutes(300), &lost)),
            ("honeypot-v2-a", "e3", download(minutes(2), &lost)),
            ("honeypot-v2-a", "e4", download(minutes(2), &coming)),
            (INVENTORY_INDEX, HELD, json!({"Sources": ["cowrie"]})),
            (SEEN_INDEX, "4444", json!({"Sensor": "cowrie", "LastSeen": minutes(60), "URL": "http://192.0.2.10/i"})),
        ];
        let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
        let rows = capture_rows(&state).await;
        let cowrie = &rows[0];
        let mut missing = cowrie.health.missing.clone();
        missing.sort();
        assert_eq!((missing, cowrie.health.seen_not_captured), (vec![lost, coming.clone(), "url:4444".to_string()], 3));
        assert_eq!((cowrie.recent.clone(), rows.iter().all(|row| row.whole)), (vec![coming], true));

        // Nothing answers: the page still has its rows, the alert no basis.
        let state = crate::caller_limits_router_tests::state("http://127.0.0.1:1");
        let rows = capture_rows(&state).await;
        assert!(rows.len() == 3 && rows.iter().all(|row| !row.whole));
    }

    #[test]
    fn gap_is_any_missing_payload() {
        assert_eq!(state_of(5, 1), "gap");
        assert_eq!(state_of(5, 0), "ok");
        assert_eq!(state_of(0, 0), "idle");
    }
}
