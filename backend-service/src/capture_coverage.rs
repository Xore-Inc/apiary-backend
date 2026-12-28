//! `GET /api/v1/source-health/capture-coverage` (APIARY#4701): how many
//! complete files each sensor brought in that no other sensor brought in.
//!
//! Nothing is stored for this. A request reads the reports of its window (or
//! takes what one read less than two minutes ago) and works the sets out exactly, so a late second sighting takes the first
//! sensor's exclusivity away, a replay changes nothing, and a file seen on two
//! days is one file. Daily numbers are never added up.
//!
//! A report is not a file. It counts only when the payload inventory holds the
//! whole file as a capture. Sensors name files differently (SHA-256 or MD5), so
//! every name is resolved through the inventory first: two names are compared
//! only as SHA-256. What does not count is counted beside it, with the reason.
//!
//! The sensors are the names in the data. A store below says where reports are
//! found and which of them are whole, never which sensor wrote them.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::TimeDisplay;
use crate::payload_paths::is_valid_hash;
use crate::trust::VerifiedActor;
use crate::AppState;

const INVENTORY: &[&str] = &["dashboard-payload-inventory-v1"];
/// The windows offered. Thirty days is also how long the reports are kept.
const WINDOWS: &[i64] = &[1, 7, 30];
/// Pairs of file name and sensor per search, and in one answer. A walk that
/// reaches the ceiling says so: its exclusive counts could be too high.
const PAGE: usize = 5_000;
const CEILING: usize = 200_000;
/// Exclusive files listed per sensor, newest first.
const LISTED: usize = 10;
const SENSORS: usize = 500;

/// Where sensors report files.
struct Store {
    indices: &'static [&'static str],
    /// The field with the file's checksum.
    name: &'static str,
    /// The records of a sensor that could have reported a file.
    able: Value,
    /// Of the records with a checksum, those the sensor calls whole.
    whole: Value,
    /// A checksum field that is not read, to name the sensors that use only it.
    unread: Option<&'static str>,
}

fn stores() -> [Store; 2] {
    [
        Store {
            indices: &["honeypot-v2-*"],
            name: "honeypot.canonical_shasum",
            able: json!({"bool": {"must_not": crate::es::internal_probe_exclusion()}}),
            whole: json!({"match_all": {}}),
            unread: Some("honeypot.shasum"),
        },
        Store {
            indices: crate::file_disposition::FILE_ROWS,
            name: "zeek.sha256",
            able: json!({"exists": {"field": "zeek.disposition"}}),
            whole: crate::file_disposition::whole(),
            unread: None,
        },
    ]
}

/// One sensor's reports of one name.
#[derive(Clone, Debug, PartialEq)]
struct Report {
    sensor: String,
    count: u64,
    last: String,
}

type Reports = HashMap<String, Vec<Report>>;

#[derive(Default)]
struct Walk {
    reports: Reports,
    pairs: usize,
    /// Reports whose record names no sensor.
    unattributed: u64,
    ended: bool,
}

fn window(from: DateTime<Utc>, to: DateTime<Utc>) -> Value {
    json!({"range": {"@timestamp": {"gte": iso(from), "lt": iso(to)}}})
}

fn iso(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Reads every pair of name and sensor in the window, page by page.
async fn walk(state: &AppState, store: &Store, window: &Value, page: usize, ceiling: usize) -> anyhow::Result<Walk> {
    let mut out = Walk::default();
    let mut after = Value::Null;
    loop {
        let mut pairs = json!({"size": page, "sources": [
            {"name": {"terms": {"field": store.name}}},
            {"sensor": {"terms": {"field": "event.sensor"}}},
        ]});
        if !after.is_null() {
            pairs["after"] = after;
        }
        let answer = state
            .es
            .search_complete(store.indices, json!({
                "size": 0,
                "track_total_hits": false,
                "query": {"bool": {"filter": [window, {"exists": {"field": store.name}}, store.able, store.whole]}},
                "aggs": {
                    "pairs": {"composite": pairs, "aggs": {"last": {"max": {"field": "@timestamp"}}}},
                    "nameless": {"filter": {"bool": {"must_not": {"exists": {"field": "event.sensor"}}}}}
                }
            }))
            .await?;
        let found = &answer["aggregations"]["pairs"];
        out.unattributed = answer["aggregations"]["nameless"]["doc_count"].as_u64().unwrap_or(0);
        let buckets = found["buckets"].as_array().map(Vec::as_slice).unwrap_or_default();
        for bucket in buckets {
            let (Some(name), Some(sensor)) = (bucket["key"]["name"].as_str(), bucket["key"]["sensor"].as_str()) else { continue };
            out.reports.entry(name.to_ascii_lowercase()).or_default().push(Report {
                sensor: sensor.to_string(),
                count: bucket["doc_count"].as_u64().unwrap_or(0),
                last: bucket["last"]["value_as_string"].as_str().unwrap_or_default().to_string(),
            });
        }
        out.pairs += buckets.len();
        after = found["after_key"].clone();
        if buckets.len() < page || after.is_null() {
            out.ended = true;
            return Ok(out);
        }
        if out.pairs >= ceiling {
            return Ok(out);
        }
    }
}

/// The sensors that reported a file in the longest window, and those that
/// report one only in a field nothing here reads.
async fn reporters(state: &AppState, store: &Store, to: DateTime<Utc>) -> anyhow::Result<(Vec<String>, Vec<String>)> {
    let longest = window(to - Duration::days(*WINDOWS.last().unwrap()), to);
    let mut named = vec![json!({"exists": {"field": store.name}})];
    let by_sensor = json!({"sensors": {"terms": {"field": "event.sensor", "size": SENSORS}}});
    let mut aggs = json!({"read": {"filter": {"exists": {"field": store.name}}, "aggs": by_sensor}});
    if let Some(field) = store.unread {
        named.push(json!({"exists": {"field": field}}));
        aggs["unread"] = json!({"filter": {"exists": {"field": field}}, "aggs": by_sensor});
    }
    let answer = state
        .es
        .search_complete(store.indices, json!({
            "size": 0,
            "track_total_hits": false,
            "query": {"bool": {"filter": [longest, store.able, {"bool": {"should": named, "minimum_should_match": 1}}]}},
            "aggs": aggs
        }))
        .await?;
    let names = |part: &str| -> Vec<String> {
        let buckets = answer["aggregations"][part]["sensors"]["buckets"].as_array().into_iter().flatten();
        buckets.filter_map(|bucket| bucket["key"].as_str().map(String::from)).collect()
    };
    let read = names("read");
    let unread = names("unread").into_iter().filter(|name| !read.contains(name)).collect();
    Ok((read, unread))
}

/// When a sensor was observed in the window: the hours with a record, and the
/// first and last record.
#[derive(Clone, Debug, Default, PartialEq)]
struct Observed {
    hours: u64,
    first: Option<String>,
    last: Option<String>,
}

async fn observed(state: &AppState, store: &Store, window: &Value, sensors: &[String]) -> anyhow::Result<HashMap<String, Observed>> {
    if sensors.is_empty() {
        return Ok(HashMap::new());
    }
    let answer = state
        .es
        .search_complete(store.indices, json!({
            "size": 0,
            "track_total_hits": false,
            "query": {"bool": {"filter": [window, store.able, {"terms": {"event.sensor": sensors}}]}},
            "aggs": {"sensors": {"terms": {"field": "event.sensor", "size": sensors.len()}, "aggs": {
                "hours": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h", "min_doc_count": 1}},
                "first": {"min": {"field": "@timestamp"}},
                "last": {"max": {"field": "@timestamp"}}
            }}}
        }))
        .await?;
    let buckets = answer["aggregations"]["sensors"]["buckets"].as_array().into_iter().flatten();
    Ok(buckets
        .filter_map(|bucket| {
            let at = |end: &str| bucket[end]["value_as_string"].as_str().map(String::from);
            let hours = bucket["hours"]["buckets"].as_array().map_or(0, |hours| hours.len() as u64);
            Some((bucket["key"].as_str()?.to_string(), Observed { hours, first: at("first"), last: at("last") }))
        })
        .collect())
}

/// Why a reported file does not count. In the order they are listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LeftOut {
    CutOff,
    Unresolved,
    NotStored,
    NotCaptured,
}

impl LeftOut {
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Self::CutOff => ("cut_off", "Cut off: the stored file is not whole"),
            Self::Unresolved => ("unresolved", "Known only by another checksum than SHA-256, so it can't be compared"),
            Self::NotStored => ("not_stored", "Reported, but not in the payload inventory"),
            Self::NotCaptured => ("not_captured", "In the inventory only as an upload or a sandbox download"),
        }
    }
}

/// What a reported name stands for.
#[derive(Clone, Debug, PartialEq)]
enum Identity {
    File { sha256: String, kind: String, sources: Vec<String> },
    LeftOut { reason: LeftOut, file: String },
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|item| item.as_str().map(String::from)).collect()
}

/// One inventory record's verdict; its id is the file's SHA-256.
fn verdict(sha256: &str, record: &Value) -> Identity {
    let left_out = |reason| Identity::LeftOut { reason, file: sha256.to_string() };
    let sources = strings(&record["Sources"]);
    if crate::payload_inventory::origin_of(&sources) != "capture" {
        return left_out(LeftOut::NotCaptured);
    }
    if record["Truncated"] == true {
        return left_out(LeftOut::CutOff);
    }
    Identity::File { sha256: sha256.to_string(), kind: record["Kind"].as_str().unwrap_or_default().to_string(), sources }
}

/// The records a query finds, or an error when they do not all fit.
async fn records(state: &AppState, query: Value, size: usize) -> anyhow::Result<Vec<Value>> {
    let body = json!({"size": size, "track_total_hits": true, "_source": ["Kind", "Truncated", "Sources", "md5"], "query": query});
    let mut answer = state.es.search_complete(INVENTORY, body).await?;
    let hits = match answer["hits"]["hits"].take() {
        Value::Array(hits) => hits,
        _ => anyhow::bail!("the payload inventory gave no list"),
    };
    anyhow::ensure!(answer["hits"]["total"]["value"].as_u64() == Some(hits.len() as u64), "the payload inventory answered in part");
    Ok(hits)
}

/// Looks every name up in the inventory. A failed lookup fails the answer: it
/// must not read as files that were never kept.
async fn identities<'a>(state: &AppState, names: impl Iterator<Item = &'a String>) -> anyhow::Result<HashMap<String, Identity>> {
    const CHUNK: usize = 1_000;
    let mut out = HashMap::new();
    let (mut sha256, mut md5) = (Vec::new(), Vec::new());
    for name in names {
        match name.len() {
            64 if is_valid_hash(name) => sha256.push(name.clone()),
            32 if is_valid_hash(name) => md5.push(name.clone()),
            _ => {
                out.insert(name.clone(), Identity::LeftOut { reason: LeftOut::Unresolved, file: name.clone() });
            }
        }
    }
    for chunk in sha256.chunks(CHUNK) {
        for hit in records(state, json!({"ids": {"values": chunk}}), CHUNK).await? {
            if let Some(id) = hit["_id"].as_str() {
                out.insert(id.to_string(), verdict(id, &hit["_source"]));
            }
        }
    }
    for chunk in md5.chunks(CHUNK) {
        let mut found: HashMap<String, BTreeMap<String, Value>> = HashMap::new();
        for mut hit in records(state, json!({"terms": {"md5.keyword": chunk}}), CHUNK * 5).await? {
            let (Some(id), Some(name)) = (hit["_id"].as_str().map(String::from), hit["_source"]["md5"].as_str().map(str::to_ascii_lowercase)) else { continue };
            found.entry(name).or_default().insert(id, hit["_source"].take());
        }
        for (name, records) in found {
            // A record under the MD5 itself has no SHA-256. Two files with one
            // MD5 are two files, and the report does not say which it was.
            let mut whole = records.iter().filter(|(id, _)| id.len() == 64);
            let identity = match (whole.next(), whole.next()) {
                (Some((id, record)), None) => verdict(id, record),
                _ => Identity::LeftOut { reason: LeftOut::Unresolved, file: name.clone() },
            };
            out.insert(name, identity);
        }
    }
    for name in sha256.into_iter().chain(md5) {
        out.entry(name.clone()).or_insert(Identity::LeftOut { reason: LeftOut::NotStored, file: name });
    }
    Ok(out)
}

/// One whole file and what each sensor said about it.
struct File {
    kind: String,
    /// The inventory's own names for where the file was stored.
    sources: Vec<String>,
    sensors: BTreeMap<String, (u64, String)>,
}

fn reasons(left_out: &BTreeMap<LeftOut, BTreeSet<&str>>) -> Value {
    json!(left_out.iter().map(|(reason, files)| {
        let (code, label) = reason.words();
        json!({"reason": code, "label": label, "files": files.len()})
    }).collect::<Vec<_>>())
}

struct Input {
    days: i64,
    to: DateTime<Utc>,
    reports: Vec<Reports>,
    identities: HashMap<String, Identity>,
    /// Every sensor that reports files, with its time in the window.
    sensors: BTreeMap<String, Observed>,
    unread: BTreeSet<String>,
    unattributed: u64,
    ended: bool,
}

fn state_of(complete: usize, left_out: bool, observed: &Observed) -> (&'static str, &'static str) {
    match (observed.hours, complete) {
        (0, 0) => ("not_observed", "No record of this sensor in this period: nothing can be said about it"),
        (_, 0) if left_out => ("none_counted", "Reported files, but none of them counts"),
        (_, 0) => ("none", "Was observed and reported no file"),
        _ => ("counted", "Brought in complete files"),
    }
}

/// How much of the window a sensor was observed in, in words.
fn observed_text(observed: &Observed, hours: u64, time: &TimeDisplay) -> String {
    let (Some(first), Some(last)) = (&observed.first, &observed.last) else { return "Not observed in this period".into() };
    if observed.hours >= hours {
        return "Observed in every hour".into();
    }
    format!("Observed in {} of {hours} hours, from {} to {}", observed.hours, time.absolute(first), time.absolute(last))
}

fn answer(input: &Input, time: &TimeDisplay) -> Value {
    let mut files: BTreeMap<&str, File> = BTreeMap::new();
    let mut left_out: BTreeMap<LeftOut, BTreeSet<&str>> = BTreeMap::new();
    let mut left_out_by: BTreeMap<&str, BTreeMap<LeftOut, BTreeSet<&str>>> = BTreeMap::new();
    for (name, reports) in input.reports.iter().flatten() {
        for report in reports {
            match &input.identities[name] {
                Identity::File { sha256, kind, sources } => {
                    let file = files.entry(sha256).or_insert_with(|| File { kind: kind.clone(), sources: sources.clone(), sensors: BTreeMap::new() });
                    let (count, last) = file.sensors.entry(report.sensor.clone()).or_default();
                    *count += report.count;
                    if *last < report.last {
                        last.clone_from(&report.last);
                    }
                }
                Identity::LeftOut { reason, file } => {
                    left_out.entry(*reason).or_default().insert(file);
                    left_out_by.entry(&report.sensor).or_default().entry(*reason).or_default().insert(file);
                }
            }
        }
    }
    let hours = input.days as u64 * 24;
    let none = BTreeMap::new();
    let mut rows: Vec<(usize, usize, Value)> = input
        .sensors
        .iter()
        .map(|(sensor, observed)| {
            let mine: Vec<(&&str, &File)> = files.iter().filter(|(_, file)| file.sensors.contains_key(sensor)).collect();
            let mut alone: Vec<_> = mine.iter().filter(|(_, file)| file.sensors.len() == 1).collect();
            let mut overlaps: BTreeMap<&String, usize> = BTreeMap::new();
            for other in mine.iter().flat_map(|(_, file)| file.sensors.keys()).filter(|other| *other != sensor) {
                *overlaps.entry(other).or_default() += 1;
            }
            let mut overlaps: Vec<_> = overlaps.into_iter().collect();
            overlaps.sort_by_key(|(name, shared)| (std::cmp::Reverse(*shared), *name));
            let exclusive = alone.len();
            alone.sort_by_key(|(sha256, file)| (std::cmp::Reverse(&file.sensors[sensor].1), **sha256));
            let left_out = left_out_by.get(sensor.as_str()).unwrap_or(&none);
            let (state, state_text) = state_of(mine.len(), !left_out.is_empty(), observed);
            // A window cuts its first and last hour, so it can touch one more.
            let seen_hours = observed.hours.min(hours);
            let last_file = mine.iter().map(|(_, file)| &file.sensors[sensor].1).max();
            let row = json!({
                "sensor": sensor,
                "state": state,
                "state_text": state_text,
                "complete": mine.len(),
                "exclusive": exclusive,
                "shared": mine.len() - exclusive,
                "reports": mine.iter().map(|(_, file)| file.sensors[sensor].0).sum::<u64>(),
                "last_file_at": last_file,
                "last_file_text": last_file.map_or(String::new(), |at| format!("The newest was reported on {}.", time.absolute(at))),
                "left_out": reasons(left_out),
                // The inventory names a store, not always the sensor: linked only where its records carry this name.
                "inventory_href": mine.iter().any(|(_, file)| file.sources.contains(sensor))
                    .then(|| format!("/payloads?source={}&range=all", crate::services_control::urlencode(sensor))),
                "observed": {"hours": seen_hours, "of_hours": hours, "whole_window": seen_hours == hours, "first_at": observed.first, "last_at": observed.last, "text": observed_text(observed, hours, time)},
                "overlaps": overlaps.iter().map(|(name, shared)| json!({"sensor": name, "files": shared})).collect::<Vec<_>>(),
                "exclusive_files": alone.iter().take(LISTED).map(|(sha256, file)| json!({
                    "sha256": sha256, "kind": file.kind, "last_seen_at": file.sensors[sensor].1, "last_seen_text": time.absolute(&file.sensors[sensor].1),
                })).collect::<Vec<_>>(),
            });
            (exclusive, mine.len(), row)
        })
        .collect();
    // Most of its own first; equal ones stay in the order of their names.
    rows.sort_by_key(|(exclusive, complete, _)| std::cmp::Reverse((*exclusive, *complete)));
    let exclusive_by_sensor: Vec<Value> = rows
        .iter()
        .filter(|(exclusive, _, _)| *exclusive > 0)
        .map(|(exclusive, _, row)| json!({"id": row["sensor"], "label": row["sensor"], "count": exclusive}))
        .collect();
    let shared = files.values().filter(|file| file.sensors.len() > 1).count();
    let out: usize = left_out.values().map(BTreeSet::len).sum();
    json!({
        "window": {"days": input.days, "from": iso(input.to - Duration::days(input.days)), "to": iso(input.to), "hours": hours, "text": format!("The {} up to {}", if input.days == 1 { "24 hours".into() } else { format!("{} days", input.days) }, time.absolute(&iso(input.to)))},
        "complete_answer": input.ended,
        "note": if input.ended { "" } else { "There are more reports in this period than one answer reads. The counts are too low, and a file shown as exclusive may have been seen by another sensor." },
        "explanation": "A file counts once, by its SHA-256, when the payload inventory holds all of it as a capture. Exclusive means that no other sensor reported it in this period; before or after, one may have. The sensors' complete files add up to more than the fleet's whenever files are shared.",
        "fleet": {"complete": files.len(), "exclusive": files.len() - shared, "shared": shared, "reported": files.len() + out, "left_out": reasons(&left_out)},
        "exclusive_by_sensor": exclusive_by_sensor,
        "sensors": rows.into_iter().map(|(_, _, row)| row).collect::<Vec<_>>(),
        "not_covered": input.unread.iter().map(|sensor| json!({"sensor": sensor, "label": "Reports checksums in a field this count does not read"})).collect::<Vec<_>>(),
        "unattributed_reports": input.unattributed,
        "unattributed_text": match input.unattributed {
            0 => String::new(),
            1 => "1 report names no sensor and counts for none.".into(),
            n => format!("{n} reports name no sensor and count for none."),
        },
    })
}

async fn gather(state: &AppState, days: i64, to: DateTime<Utc>, page: usize, ceiling: usize) -> anyhow::Result<Input> {
    let window = window(to - Duration::days(days), to);
    let mut input = Input {
        days,
        to,
        reports: Vec::new(),
        identities: HashMap::new(),
        sensors: BTreeMap::new(),
        unread: BTreeSet::new(),
        unattributed: 0,
        ended: true,
    };
    for store in &stores() {
        let (walk, (read, unread)) = tokio::try_join!(walk(state, store, &window, page, ceiling), reporters(state, store, to))?;
        let seen = observed(state, store, &window, &read).await?;
        for sensor in read {
            let time = seen.get(&sensor).cloned().unwrap_or_default();
            let kept = input.sensors.entry(sensor).or_default();
            // A sensor in two stores: the one that saw more of the window.
            if time.hours >= kept.hours {
                *kept = time;
            }
        }
        input.unread.extend(unread);
        input.unattributed += walk.unattributed;
        input.ended &= walk.ended;
        input.reports.push(walk.reports);
    }
    input.unread.retain(|sensor| !input.sensors.contains_key(sensor));
    let names: HashSet<&String> = input.reports.iter().flat_map(HashMap::keys).collect();
    input.identities = identities(state, names.into_iter()).await?;
    Ok(input)
}

/// How long one count answers every request for its period: a count over 30 days
/// reads much of the store, and files come in slower than that.
const FRESH: std::time::Duration = std::time::Duration::from_secs(120);

type Kept = Arc<tokio::sync::Mutex<Option<(Instant, Arc<Input>)>>>;

/// One slot a store and period.
static KEPT: LazyLock<Mutex<HashMap<(String, i64), Kept>>> = LazyLock::new(Mutex::default);

/// The count of a period, at most [`FRESH`] old. Requests that come together
/// wait for one read; a failed one is not kept.
async fn shared_count(state: &AppState, days: i64) -> anyhow::Result<Arc<Input>> {
    let slot = KEPT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry((state.es.cluster().to_string(), days)).or_default().clone();
    let mut slot = slot.lock().await;
    if let Some((at, input)) = slot.as_ref().filter(|(at, _)| at.elapsed() < FRESH) {
        tracing::debug!(days, age = at.elapsed().as_secs(), "capture coverage answered from the kept count");
        return Ok(input.clone());
    }
    let input = Arc::new(gather(state, days, Utc::now(), PAGE, CEILING).await?);
    *slot = Some((Instant::now(), input.clone()));
    Ok(input)
}

#[derive(Deserialize, Default, Debug)]
pub struct CoverageQuery {
    #[serde(default)]
    pub days: Option<i64>,
    /// The IANA zone the browser reports, for the "browser" time-zone preference.
    #[serde(default)]
    pub tz: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/source-health/capture-coverage",
    summary = "How many complete files each sensor captured that no other sensor did, over 1, 7 or 30 days (APIARY#4701).",
    description = "Worked out from the reports of the window, at most two minutes before the answer; files are compared by SHA-256 over the whole window. `fleet` counts each file once, so it is not the sum of the sensors. A reported file that does not count is in `left_out` with its reason. `state` of a sensor tells a measured zero (`none`) from a sensor without records in the window (`not_observed`). `complete_answer` is false when a period held more than one answer reads.",
    params(
        ("days" = inline(Option<i64>), Query, description = "1, 7 (default) or 30."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "`{window: {days, from, to, hours, text}, complete_answer, note, explanation, fleet: {complete, exclusive, shared, reported, left_out: [{reason, label, files}]}, exclusive_by_sensor: [{id, label, count}], sensors: [{sensor, state, state_text, complete, exclusive, shared, reports, last_file_at, last_file_text, left_out, inventory_href, observed: {hours, of_hours, whole_window, first_at, last_at, text}, overlaps: [{sensor, files}], exclusive_files: [{sha256, kind, last_seen_at, last_seen_text}]}], not_covered: [{sensor, label}], unattributed_reports, unattributed_text}`. Sensors with the most exclusive files first; at most 10 `exclusive_files` each, newest first.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "The reports or the payload inventory could not be read in full; no number is given.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn coverage(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Query(query): Query<CoverageQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let days = query.days.unwrap_or(7);
    if !WINDOWS.contains(&days) {
        return Err((StatusCode::BAD_REQUEST, "days is 1, 7 or 30".into()));
    }
    let subject = verified.as_ref().map(|Extension(actor)| actor.subject.as_str());
    let time = crate::preferences::time_display(&state, subject, query.tz.as_deref()).await;
    shared_count(&state, days).await.map(|input| Json(answer(&input, &time))).map_err(|error| {
        tracing::error!(%error, "capture coverage read failed");
        (StatusCode::BAD_GATEWAY, "the captures could not be counted".into())
    })
}

#[cfg(test)]
#[path = "capture_coverage_tests.rs"]
mod tests;
