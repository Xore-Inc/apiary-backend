//! One document per source address (APIARY#5013), kept by the
//! `dashboard-rollups` worker loop instead of a list of the whole population
//! written anew in every cycle.
//!
//! A cycle reads the ten-day window once for its edges (events, first and last
//! of each address), compares them with the stored rows, and counts only the
//! addresses anew that differ. An address without an event left goes.
//!
//! Why the edges of all addresses, and not only the newest events (measured on
//! the live store for APIARY#4665): most events carry no time of their
//! arrival, `zeek_proxy_attribution` gives stored events their address up to
//! half an hour later, and an address also changes when its oldest event
//! leaves the window. All three move a count or an edge. One search over the
//! edges costs about 3 s where the full count took 100 s.
//!
//! Each changed address is counted over the whole window, never added up from
//! parts: a session can span two days, and distinct counts cannot be summed.
//!
//! The list has a ceiling, because anybody can make up source addresses: it
//! keeps the busiest [`MAX_SOURCES`] and the summary says how many were
//! `found`. A walk over more than its time ends the cycle.
//!
//! One state for every reader: the index has one shard and never refreshes by
//! itself. The cycle writes the rows, then the summary with the window's end
//! and the country totals, and makes all of it visible with one refresh. A
//! cycle that fails before that leaves the last state in place; the next one
//! compares with what is visible and writes the same changes again.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::aggregates::{self, SourceRow};
use crate::AppState;

/// A change of the mapping needs a new index name.
pub(crate) const INDEX: &str = "dashboard-sources-v1";
/// The one document that is not a source, also its `kind`.
pub(crate) const SUMMARY: &str = "summary";
pub(crate) const SOURCE: &str = "source";

/// The addresses the list holds, the busiest of the window.
pub(crate) const MAX_SOURCES: usize = 100_000;
/// Addresses per search for the edges. Elasticsearch answers at most 65,536
/// buckets, and each search reads the whole window whatever its size.
const EDGES_PER_SEARCH: usize = 60_000;
/// Addresses counted per search, each with up to 30 sensors.
const COUNTED_PER_SEARCH: usize = 1000;
/// No address and no provider name is longer.
const LONGEST_TEXT: usize = 256;
const STORED_PER_PAGE: u64 = 10_000;
/// How long one cycle counts. What is left (a first fill, a long pause of the
/// worker) follows in the next one; until then the summary is not `complete`.
const COUNT_BUDGET: Duration = Duration::from_secs(240);
/// How long one cycle walks over the addresses. At about 3 s a search this
/// covers some 6 million; past it the last state stays.
const WALK_BUDGET: Duration = Duration::from_secs(300);

/// What one cycle may take.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) keep: usize,
    pub(crate) walk: Duration,
    pub(crate) count: Duration,
}

pub(crate) const LIMITS: Limits = Limits { keep: MAX_SOURCES, walk: WALK_BUDGET, count: COUNT_BUDGET };

/// The index as the worker creates it. `address` and `org_search` answer a
/// part of a name, `ip` the order of addresses.
fn index_body() -> Value {
    json!({
        "settings": {
            "index.number_of_shards": 1,
            "index.number_of_replicas": 0,
            "index.refresh_interval": "-1",
            // The list is paged to its end; the default stops at 10,000.
            "index.max_result_window": MAX_SOURCES
        },
        "mappings": {"dynamic": "strict", "properties": {
            "kind": {"type": "keyword"},
            "definition": {"type": "keyword"},
            "ip": {"type": "ip"},
            "address": {"type": "wildcard"},
            "country": {"type": "keyword"},
            "org": {"type": "keyword", "index": false, "doc_values": false},
            "org_search": {"type": "wildcard"},
            "events": {"type": "long"},
            "logins": {"type": "long"},
            "sessions": {"type": "long"},
            "sensors": {"type": "keyword"},
            "first": {"type": "date"},
            "last": {"type": "date"},
            "as_of": {"type": "date"},
            "complete": {"type": "boolean"},
            "sources": {"type": "long"},
            "found": {"type": "long"},
            "countries": {"type": "object", "enabled": false}
        }}
    })
}

/// What of an address changes with every change of its events in the window.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Edges {
    events: u64,
    first: i64,
    last: i64,
}

/// The count of `ips` over the window that ends at `cutoff`.
fn count_body(ips: &[String], cutoff: DateTime<Utc>) -> Value {
    let mut body = aggregates::sources_body_for(ips.len() as u64, Some(ips));
    body["aggs"].as_object_mut().unwrap().remove("unique");
    crate::sources_list::freeze(&mut body, cutoff);
    body
}

/// Names the way rows are counted. Rows counted another way are counted anew.
fn definition() -> String {
    let body = count_body(&["192.0.2.1".into()], DateTime::UNIX_EPOCH);
    Sha256::digest(body.to_string().as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn millis(text: &Value) -> Option<i64> {
    Some(DateTime::parse_from_rfc3339(text.as_str()?).ok()?.timestamp_millis())
}

/// Leaves the `keep` addresses with the most events; equal ones in the order
/// of their text, so that the same addresses stay in every cycle.
fn busiest(edges: &mut HashMap<String, Edges>, keep: usize) {
    if edges.len() <= keep {
        return;
    }
    let mut all: Vec<_> = edges.drain().collect();
    all.select_nth_unstable_by(keep, |(a, x), (b, y)| y.events.cmp(&x.events).then_with(|| a.cmp(b)));
    all.truncate(keep);
    edges.extend(all);
}

/// What the window holds.
struct Window {
    countries: Value,
    /// The busiest addresses, and how many there are in all.
    edges: HashMap<String, Edges>,
    found: usize,
}

/// Country totals and the edges of the window's addresses. Never holds more
/// than twice the ceiling and one answer.
async fn window(state: &AppState, cutoff: DateTime<Utc>, limits: Limits) -> anyhow::Result<Window> {
    let clock = Instant::now();
    let mut body = aggregates::sources_body(1);
    crate::sources_list::freeze(&mut body, cutoff);
    let aggs = body["aggs"].as_object_mut().unwrap();
    aggs.remove("unique");
    aggs.remove("ips");
    let totals = state.es.complete_aggregation(body.clone()).await?;
    whole(&totals)?;
    anyhow::ensure!(crate::sources_list::country_totals(&totals["aggregations"]["source_events"]).is_some(), "partial country totals");

    body["aggs"] = json!({"ips": {
        "composite": {"size": EDGES_PER_SEARCH, "sources": [{"ip": {"terms": {"field": "source.ip"}}}]},
        "aggs": {"first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}
    }});
    let mut edges = HashMap::new();
    let mut found = 0;
    loop {
        let answer = state.es.complete_aggregation(body.clone()).await?;
        whole(&answer)?;
        let ips = &answer["aggregations"]["ips"];
        let buckets = ips["buckets"].as_array().ok_or_else(|| anyhow::anyhow!("missing source buckets"))?;
        found += buckets.len();
        for bucket in buckets {
            let ip = bucket["key"]["ip"].as_str().ok_or_else(|| anyhow::anyhow!("missing source address"))?;
            let time = |edge: &str| millis(&bucket[edge]["value_as_string"]).ok_or_else(|| anyhow::anyhow!("source without {edge}"));
            let events = bucket["doc_count"].as_u64().unwrap_or_default();
            edges.insert(ip.to_owned(), Edges { events, first: time("first")?, last: time("last")? });
        }
        let last = buckets.len() < EDGES_PER_SEARCH;
        if last || edges.len() > limits.keep.saturating_mul(2) {
            busiest(&mut edges, limits.keep);
        }
        if last {
            return Ok(Window { countries: totals["aggregations"]["source_events"].clone(), edges, found });
        }
        anyhow::ensure!(clock.elapsed() < limits.walk, "source walk stopped after {found} addresses and {} s", clock.elapsed().as_secs());
        let after = &mut body["aggs"]["ips"]["composite"]["after"];
        anyhow::ensure!(ips["after_key"].is_object() && *after != ips["after_key"], "the walk over the sources does not move on");
        *after = ips["after_key"].clone();
    }
}

fn whole(answer: &Value) -> anyhow::Result<()> {
    anyhow::ensure!(
        answer["timed_out"] == false && answer["_shards"]["failed"] == 0 && answer["terminated_early"] != true,
        "partial source aggregation"
    );
    Ok(())
}

/// The rows as readers see them now. A row counted another way has no edges.
async fn stored(state: &AppState, definition: &str) -> anyhow::Result<HashMap<String, Option<Edges>>> {
    let mut rows = HashMap::new();
    let body = |after: Option<&Value>| {
        let mut body = json!({
            "query": {"term": {"kind": SOURCE}},
            "_source": ["ip", "events", "first", "last", "definition"],
            "sort": [{"_shard_doc": "asc"}],
            "track_total_hits": false
        });
        if let Some(after) = after {
            body["search_after"] = after.clone();
        }
        body
    };
    state.es.search_paginated_pages(INDEX, body, STORED_PER_PAGE, u32::MAX, |hits| {
        for hit in hits {
            let row = &hit["_source"];
            let ip = row["ip"].as_str().ok_or_else(|| anyhow::anyhow!("stored source without an address"))?;
            let edges = (|| Some(Edges { events: row["events"].as_u64()?, first: millis(&row["first"])?, last: millis(&row["last"])? }))();
            rows.insert(ip.to_owned(), edges.filter(|_| row["definition"] == definition));
        }
        Ok(())
    }).await?;
    Ok(rows)
}

async fn count(state: &AppState, ips: &[String], cutoff: DateTime<Utc>) -> anyhow::Result<Vec<SourceRow>> {
    let answer = state.es.complete_aggregation(count_body(ips, cutoff)).await?;
    whole(&answer)?;
    let found = &answer["aggregations"]["ips"];
    anyhow::ensure!(
        found["sum_other_doc_count"] == 0 && found["doc_count_error_upper_bound"] == 0,
        "inexact source count"
    );
    let buckets = found["buckets"].as_array().ok_or_else(|| anyhow::anyhow!("missing source buckets"))?;
    Ok(buckets.iter().map(aggregates::source_row).collect())
}

fn document(row: &SourceRow, definition: &str) -> Value {
    let org = row.org.as_deref().unwrap_or_default();
    json!({
        "kind": SOURCE, "definition": definition,
        "ip": row.ip, "address": row.ip, "country": row.country,
        "org": org, "org_search": org.to_lowercase(),
        "events": row.events, "logins": row.logins, "sessions": row.sessions,
        "sensors": row.sensors, "first": row.first, "last": row.last
    })
}

async fn write(state: &AppState, documents: &[(String, Value)]) -> anyhow::Result<()> {
    let operations = documents.iter().map(|(id, document)| (INDEX, id.as_str(), document)).collect();
    let failed = state.es.bulk_index(operations).await?;
    anyhow::ensure!(failed.is_empty(), "{} of {} source rows not written", failed.len(), documents.len());
    Ok(())
}

/// One cycle: brings the rows to the window that ends at `cutoff`.
pub(crate) async fn refresh(state: &AppState, cutoff: DateTime<Utc>) -> anyhow::Result<()> {
    refresh_within(state, cutoff, LIMITS).await
}

pub(crate) async fn refresh_within(state: &AppState, cutoff: DateTime<Utc>, limits: Limits) -> anyhow::Result<()> {
    let clock = Instant::now();
    state.es.create_index(INDEX, &index_body()).await?;
    let definition = definition();
    let before = stored(state, &definition).await?;
    let Window { countries, edges, found } = window(state, cutoff, limits).await?;
    let compared_ms = clock.elapsed().as_millis() as u64;

    let mut changed: Vec<String> =
        edges.iter().filter(|(ip, now)| before.get(*ip) != Some(&Some(**now))).map(|(ip, _)| ip.clone()).collect();
    changed.sort_unstable();
    // Under more change than one cycle counts, a fixed start would leave the same
    // addresses out every time: each cycle begins at another one.
    if !changed.is_empty() {
        let start = cutoff.timestamp_millis().rem_euclid(changed.len() as i64);
        changed.rotate_left(start as usize);
    }
    let gone: Vec<&str> = before.keys().filter(|ip| !edges.contains_key(*ip)).map(String::as_str).collect();

    let counting = Instant::now();
    let mut counted = 0;
    for ips in changed.chunks(COUNTED_PER_SEARCH) {
        if counted > 0 && counting.elapsed() >= limits.count {
            break;
        }
        let rows = count(state, ips, cutoff).await?;
        let documents: Vec<_> = rows.iter().map(|row| (row.ip.clone(), document(row, &definition))).collect();
        write(state, &documents).await?;
        counted += ips.len();
    }
    for ids in gone.chunks(COUNTED_PER_SEARCH) {
        let failed = state.es.bulk_delete(INDEX, ids).await?;
        anyhow::ensure!(failed == 0, "{failed} of {} empty sources not removed", ids.len());
    }

    // Of the addresses the list holds. Whether these are all, `found` says.
    let complete = counted == changed.len();
    let summary = json!({
        "kind": SUMMARY, "definition": definition,
        "as_of": cutoff.to_rfc3339_opts(SecondsFormat::Millis, true),
        "complete": complete, "sources": edges.len(), "found": found, "countries": countries
    });
    write(state, &[(SUMMARY.to_string(), summary)]).await?;
    state.es.refresh(INDEX).await?;
    tracing::info!(
        sources = edges.len(), found, changed = changed.len(), counted, removed = gone.len(), complete,
        compared_ms, elapsed_ms = clock.elapsed().as_millis() as u64, "source rows written"
    );
    Ok(())
}

/// What a reader asks of the rows.
#[derive(Default)]
pub(crate) struct Wanted<'a> {
    /// Part of an address or provider, or a country code; lower case.
    pub(crate) text: &'a str,
    /// Only these addresses.
    pub(crate) only: Option<&'a [String]>,
    /// Not these addresses and networks.
    pub(crate) without: &'a [String],
    pub(crate) from: usize,
    pub(crate) size: usize,
}

/// The rows a reader asked for, with the state they belong to.
pub(crate) struct Rows {
    pub(crate) rows: Vec<SourceRow>,
    /// How many rows match, on all pages.
    pub(crate) matched: u64,
    /// All rows, matching or not, and their sums.
    pub(crate) unique: u64,
    pub(crate) sessions: u64,
    pub(crate) logins: u64,
    pub(crate) summary: Summary,
}

#[derive(Deserialize)]
pub(crate) struct Summary {
    /// The end of the ten-day window.
    pub(crate) as_of: DateTime<Utc>,
    /// Whether every source the list holds has its row.
    pub(crate) complete: bool,
    /// The sources the list holds, the busiest up to [`MAX_SOURCES`].
    pub(crate) sources: u64,
    /// The sources of the window.
    pub(crate) found: u64,
    pub(crate) countries: Value,
}

/// The text inside an address or a provider's name, or as a country code.
/// A viewer is shown all three in full in every row, so a part of them gives
/// nothing away that the list does not say itself. A row a viewer may not see
/// has to be left out by the query ([`Wanted::without`]), not after it.
fn text_clause(text: &str) -> Value {
    if text.chars().count() > LONGEST_TEXT {
        return json!({"match_none": {}});
    }
    let mut part = String::from("*");
    for c in text.chars() {
        if matches!(c, '*' | '?' | '\\') {
            part.push('\\');
        }
        part.push(c);
    }
    part.push('*');
    let holds = |field: &str| crate::viewer_search::decides_nothing(json!({"wildcard": {field: {"value": part}}}));
    json!({"bool": {"minimum_should_match": 1, "should": [
        holds("address"), holds("org_search"), {"term": {"country": text.to_uppercase()}}
    ]}})
}

/// Rows, totals and summary come from one search, so they are one state.
fn read_body(wanted: &Wanted) -> Value {
    let mut filter = vec![json!({"term": {"kind": SOURCE}})];
    if !wanted.text.is_empty() {
        filter.push(text_clause(wanted.text));
    }
    if let Some(only) = wanted.only {
        filter.push(json!({"terms": {"ip": only}}));
    }
    json!({
        "from": wanted.from, "size": wanted.size, "track_total_hits": true,
        "query": {"bool": {"filter": filter, "must_not": [{"terms": {"ip": wanted.without}}]}},
        "sort": [{"events": "desc"}, {"ip": "asc"}],
        "aggs": {"all": {"global": {}, "aggs": {
            "rows": {"filter": {"term": {"kind": SOURCE}}, "aggs": {
                "sessions": {"sum": {"field": "sessions"}}, "logins": {"sum": {"field": "logins"}}
            }},
            "summary": {"filter": {"term": {"kind": SUMMARY}}, "aggs": {"newest": {"top_hits": {"size": 1}}}}
        }}}
    })
}

/// The rows as of the last cycle; `None` before the first one.
pub(crate) async fn read(state: &AppState, wanted: &Wanted<'_>) -> anyhow::Result<Option<Rows>> {
    let mut answer = state.es.search_index(&[INDEX], read_body(wanted)).await?;
    whole(&answer)?;
    let all = &mut answer["aggregations"]["all"];
    let Some(summary) = all.pointer_mut("/summary/newest/hits/hits/0/_source").map(Value::take) else { return Ok(None) };
    let sum = |name: &str| all["rows"][name]["value"].as_f64().unwrap_or_default() as u64;
    let (unique, sessions, logins) = (all["rows"]["doc_count"].as_u64().unwrap_or_default(), sum("sessions"), sum("logins"));
    let Value::Array(hits) = answer["hits"]["hits"].take() else { anyhow::bail!("missing source rows") };
    let rows = hits.into_iter().map(|mut hit| serde_json::from_value(hit["_source"].take())).collect::<Result<_, _>>()?;
    let matched = answer["hits"]["total"]["value"].as_u64().unwrap_or_default();
    Ok(Some(Rows { rows, matched, unique, sessions, logins, summary: serde_json::from_value(summary)? }))
}
