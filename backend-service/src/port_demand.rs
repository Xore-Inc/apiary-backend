//! APIARY#4661: which ports get asked for while nothing answers on them.
//!
//! Passive: the edge Zeek's connection records, nothing is opened or probed.
//! Whether a port answers is read from the same records, day by day, so no
//! route list has to be kept in step: a day on which anyone got an answer on a
//! port is left out for that port.
//!
//! A worker stores one document per completed day; the administrator read ranks
//! the last fourteen of them. A day nobody watched is unknown, never zero.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::Context;
use axum::{extract::State, http::StatusCode, Json};
use chrono::{DateTime, Duration, NaiveDate, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::AppState;

const INDEX: &str = "dashboard-port-demand-v1";
const CONN_INDEX: &str = "zeek-v1-conn-*";
/// Zeek's loss estimate for the same days (APIARY#4654).
const CAPTURE_STATS_INDEX: &str = "capture-stats-v1-*";
const WINDOW_DAYS: i64 = 14;
/// Ports kept per day and transport, by distinct sources. Scanners give every
/// port a floor, so a short list would cut off ports with real interest.
const PORTS_PER_DAY: usize = 1000;
const RANKED: usize = 50;
/// Days one worker cycle may compute.
const DAYS_PER_CYCLE: usize = 3;
/// Zeek's states for an attempt that nobody answered.
const UNANSWERED: [&str; 4] = ["S0", "REJ", "RSTOS0", "SH"];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DayPort {
    pub transport: String,
    pub port: u16,
    pub sources: u64,
    pub attempts: u64,
    /// Somebody got an answer on this port that day.
    pub answered: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DayDemand {
    pub day: NaiveDate,
    pub computed_at: String,
    /// Hours of the day with any inbound connection record.
    pub covered_hours: u64,
    pub capture_measured_seconds: u64,
    pub capture_gaps: u64,
    pub capture_acks: u64,
    pub ports: Vec<DayPort>,
}

#[derive(Serialize, Debug)]
pub struct DayCoverage {
    pub day: NaiveDate,
    /// covered / partial / blind / not_computed
    pub state: String,
    pub covered_hours: u64,
    /// Share of TCP data Zeek estimates it missed; null when not measured.
    pub capture_loss: Option<f64>,
    pub capture_measured_hours: u64,
}

#[derive(Serialize, Debug)]
pub struct PortDemandRow {
    pub transport: String,
    pub port: u16,
    /// Distinct sources of each day, added up: one origin counts once a day
    /// however often it asks.
    pub source_days: u64,
    pub attempts: u64,
    pub peak_sources: u64,
    /// Days in the ranking.
    pub days_asked: u64,
    /// Days left out because the port answered somebody.
    pub days_answered: u64,
    pub covered_hours: u64,
    pub sources_per_covered_hour: f64,
}

#[derive(Serialize, Debug)]
pub struct PortDemand {
    pub window_days: i64,
    /// Newest first.
    pub days: Vec<DayCoverage>,
    pub ports: Vec<PortDemandRow>,
}

fn id(day: NaiveDate) -> String {
    day.format("%Y-%m-%d").to_string()
}

/// The newest day that ended long enough ago for its records to be in.
fn last_complete_day(now: DateTime<Utc>) -> NaiveDate {
    (now - Duration::hours(1)).date_naive() - Duration::days(1)
}

fn inbound(day: NaiveDate, ours: &[String]) -> (Vec<Value>, Vec<Value>) {
    let start = day.and_time(chrono::NaiveTime::MIN).and_utc();
    let rfc3339 = |t: DateTime<Utc>| t.to_rfc3339_opts(SecondsFormat::Secs, true);
    (
        vec![
            json!({"range": {"@timestamp": {"gte": rfc3339(start), "lt": rfc3339(start + Duration::days(1))}}}),
            json!({"terms": {"destination.ip": ours}}),
        ],
        // Our own hosts asking is not demand.
        vec![json!({"terms": {"source.ip": ours}})],
    )
}

fn ports_of(asked: &Value, answered: &Value, transport: &str) -> Vec<DayPort> {
    let buckets = |answer: &Value| answer["aggregations"]["ports"]["buckets"].as_array().cloned().unwrap_or_default();
    let answered: HashSet<u64> = buckets(answered).iter().filter_map(|bucket| bucket["key"].as_u64()).collect();
    buckets(asked)
        .iter()
        .filter_map(|bucket| {
            let port = bucket["key"].as_u64()?;
            Some(DayPort {
                transport: transport.to_string(),
                port: u16::try_from(port).ok()?,
                sources: bucket["sources"]["value"].as_u64().unwrap_or(0),
                attempts: bucket["doc_count"].as_u64().unwrap_or(0),
                answered: answered.contains(&port),
            })
        })
        .collect()
}

async fn compute(state: &AppState, day: NaiveDate, ours: &[String]) -> anyhow::Result<DayDemand> {
    let es = &state.es;
    let (filter, ourselves) = inbound(day, ours);
    let hours = es
        .search_complete(&[CONN_INDEX], json!({"size": 0,
            "query": {"bool": {"filter": filter, "must_not": ourselves}},
            "aggs": {"hours": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}}}}))
        .await
        .context("covered hours")?;
    let covered_hours = hours["aggregations"]["hours"]["buckets"]
        .as_array()
        .map_or(0, |buckets| buckets.iter().filter(|b| b["doc_count"].as_u64().unwrap_or(0) > 0).count() as u64);

    let mut ports = Vec::new();
    for transport in ["tcp", "udp"] {
        let mut scope = filter.clone();
        scope.push(json!({"term": {"network.transport": transport}}));
        let mut unanswered = scope.clone();
        unanswered.push(json!({"terms": {"zeek.conn_state": UNANSWERED}}));
        let asked = es
            .search_complete(&[CONN_INDEX], json!({"size": 0,
                "query": {"bool": {"filter": unanswered, "must_not": ourselves}},
                "aggs": {"ports": {"terms": {"field": "destination.port", "size": PORTS_PER_DAY, "order": {"sources": "desc"}},
                    "aggs": {"sources": {"cardinality": {"field": "source.ip", "precision_threshold": 100}}}}}}))
            .await
            .context("unanswered attempts")?;
        let candidates: Vec<&Value> = asked["aggregations"]["ports"]["buckets"].as_array().into_iter().flatten().map(|b| &b["key"]).collect();
        scope.push(json!({"terms": {"destination.port": candidates}}));
        // OTH is mid-stream noise: neither an attempt nor an answer.
        let mut states = UNANSWERED.to_vec();
        states.push("OTH");
        let mut not_an_answer = ourselves.clone();
        not_an_answer.push(json!({"terms": {"zeek.conn_state": states}}));
        let answered = es
            .search_complete(&[CONN_INDEX], json!({"size": 0,
                "query": {"bool": {"filter": scope, "must_not": not_an_answer}},
                "aggs": {"ports": {"terms": {"field": "destination.port", "size": PORTS_PER_DAY}}}}))
            .await
            .context("answered ports")?;
        ports.extend(ports_of(&asked, &answered, transport));
    }

    // Absent until the collector's records exist, which leaves the loss unknown.
    let capture = es
        .search_index(&[CAPTURE_STATS_INDEX], json!({"size": 500, "_source": ["zeek.ts", "zeek.ts_delta", "zeek.gaps", "zeek.acks"],
            "query": {"bool": {"filter": [{"term": {"logset": "zeek"}}, filter[0]]}}}))
        .await
        .context("capture records")?;
    let (capture_measured_seconds, capture_gaps, capture_acks) = capture_of(&capture);

    Ok(DayDemand {
        day,
        computed_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        covered_hours,
        capture_measured_seconds,
        capture_gaps,
        capture_acks,
        ports,
    })
}

fn capture_of(answer: &Value) -> (u64, u64, u64) {
    let mut records: BTreeMap<i64, (u64, u64, u64)> = BTreeMap::new();
    for hit in answer["hits"]["hits"].as_array().into_iter().flatten() {
        let zeek = &hit["_source"]["zeek"];
        if let (Some(at), Some(covered), Some(gaps), Some(acks)) =
            (zeek["ts"].as_f64(), zeek["ts_delta"].as_f64(), zeek["gaps"].as_u64(), zeek["acks"].as_u64())
        {
            // Keyed by time: a record read twice counts once.
            records.insert(at as i64, (covered as u64, gaps, acks));
        }
    }
    records.values().fold((0, 0, 0), |sum, r| (sum.0 + r.0, sum.1 + r.1, sum.2 + r.2))
}

/// Whether a stored day is worth computing again: records can arrive late, so
/// one of the newest two days that is not fully covered is not final yet.
fn unfinished(stored: &Value, back: i64) -> bool {
    back < 2 && stored["covered_hours"].as_u64().is_some_and(|hours| hours < 24)
}

/// One worker cycle: compute the days of the window that have no final
/// document yet.
pub(crate) async fn write_cycle(state: &AppState) {
    let ours = crate::dashboard::self_addresses();
    // Without our own public addresses nothing could be told from outbound
    // traffic, and every day would read as blind.
    if ours.is_empty() {
        return;
    }
    let newest = last_complete_day(Utc::now());
    let mut written = 0;
    for back in 0..WINDOW_DAYS {
        if written == DAYS_PER_CYCLE {
            break;
        }
        let day = newest - Duration::days(back);
        let result: anyhow::Result<bool> = async {
            if state.es.get_doc(INDEX, &id(day)).await?.is_some_and(|stored| !unfinished(&stored, back)) {
                return Ok(false);
            }
            let demand = compute(state, day, &ours).await?;
            state.es.index_doc(INDEX, &id(day), serde_json::to_value(demand)?).await?;
            Ok(true)
        }
        .await;
        match result {
            Ok(done) => written += usize::from(done),
            Err(error) => {
                tracing::warn!(day = %day, error = format!("{error:#}"), "port demand day not computed");
                break;
            }
        }
    }
}

fn coverage(day: NaiveDate, demand: Option<&DayDemand>) -> DayCoverage {
    let state = match demand.map(|d| d.covered_hours) {
        None => "not_computed",
        Some(0) => "blind",
        Some(24..) => "covered",
        Some(_) => "partial",
    };
    DayCoverage {
        day,
        state: state.to_string(),
        covered_hours: demand.map_or(0, |d| d.covered_hours),
        capture_loss: demand.filter(|d| d.capture_acks > 0).map(|d| d.capture_gaps as f64 / d.capture_acks as f64),
        capture_measured_hours: demand.map_or(0, |d| d.capture_measured_seconds / 3600),
    }
}

fn rank(days: &[DayDemand]) -> Vec<PortDemandRow> {
    let watched: Vec<&DayDemand> = days.iter().filter(|day| day.covered_hours > 0).collect();
    let all_hours: u64 = watched.iter().map(|day| day.covered_hours).sum();
    let mut rows: HashMap<(&str, u16), PortDemandRow> = HashMap::new();
    for day in &watched {
        for port in &day.ports {
            let row = rows.entry((port.transport.as_str(), port.port)).or_insert_with(|| PortDemandRow {
                transport: port.transport.clone(),
                port: port.port,
                source_days: 0,
                attempts: 0,
                peak_sources: 0,
                days_asked: 0,
                days_answered: 0,
                covered_hours: all_hours,
                sources_per_covered_hour: 0.0,
            });
            if port.answered {
                row.days_answered += 1;
                row.covered_hours = row.covered_hours.saturating_sub(day.covered_hours);
            } else {
                row.source_days += port.sources;
                row.attempts += port.attempts;
                row.peak_sources = row.peak_sources.max(port.sources);
                row.days_asked += 1;
            }
        }
    }
    let mut rows: Vec<PortDemandRow> = rows
        .into_values()
        .filter(|row| row.days_asked > 0 && row.covered_hours > 0)
        .map(|mut row| {
            row.sources_per_covered_hour = row.source_days as f64 / row.covered_hours as f64;
            row
        })
        .collect();
    rows.sort_by(|a, b| {
        b.sources_per_covered_hour
            .total_cmp(&a.sources_per_covered_hour)
            .then_with(|| (&a.transport, a.port).cmp(&(&b.transport, b.port)))
    });
    rows.truncate(RANKED);
    rows
}

#[utoipa::path(
    get,
    path = "/api/v1/port-demand",
    summary = "Ports asked for while nothing answers, ranked over the last 14 days (administrators).",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn port_demand(State(state): State<AppState>) -> Result<Json<PortDemand>, (StatusCode, String)> {
    let newest = last_complete_day(Utc::now());
    let mut days = Vec::new();
    let mut coverages = Vec::new();
    for back in 0..WINDOW_DAYS {
        let day = newest - Duration::days(back);
        let stored = state.es.get_doc(INDEX, &id(day)).await.map_err(|error| {
            tracing::warn!(%error, "port demand: a stored day is not readable");
            (StatusCode::BAD_GATEWAY, "the stored counts could not be read".to_string())
        })?;
        let demand = stored.and_then(|doc| serde_json::from_value::<DayDemand>(doc).ok());
        coverages.push(coverage(day, demand.as_ref()));
        days.extend(demand);
    }
    Ok(Json(PortDemand { window_days: WINDOW_DAYS, days: coverages, ports: rank(&days) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, day).unwrap()
    }

    fn port(port: u16, sources: u64, attempts: u64, answered: bool) -> DayPort {
        DayPort { transport: "tcp".to_string(), port, sources, attempts, answered }
    }

    fn day(number: u32, covered_hours: u64, ports: Vec<DayPort>) -> DayDemand {
        DayDemand {
            day: date(number),
            computed_at: String::new(),
            covered_hours,
            capture_measured_seconds: 0,
            capture_gaps: 0,
            capture_acks: 0,
            ports,
        }
    }

    #[test]
    fn one_noisy_origin_does_not_lead_the_ranking() {
        let ranked = rank(&[day(1, 24, vec![port(1111, 1, 10_000, false), port(2222, 30, 30, false)])]);
        assert_eq!(ranked.iter().map(|row| row.port).collect::<Vec<_>>(), [2222, 1111]);
    }

    #[test]
    fn answered_and_blind_days_do_not_count_and_are_told_apart() {
        let days = [
            // Never answered.
            day(1, 24, vec![port(1111, 4, 9, false), port(2222, 5, 5, true)]),
            // 1111 gets a service during this day: left out, not mixed in.
            day(2, 24, vec![port(1111, 4, 4, true), port(2222, 5, 5, true)]),
            // Nobody watched: its hours count for nothing.
            day(3, 0, Vec::new()),
            day(4, 12, vec![port(1111, 2, 2, false)]),
        ];
        let ranked = rank(&days);
        // 2222 answered on every day it was asked: not a port without an answer.
        assert_eq!(ranked.len(), 1);
        let row = &ranked[0];
        assert_eq!((row.port, row.source_days, row.days_asked, row.days_answered, row.covered_hours), (1111, 6, 2, 1, 36));
        assert_eq!(row.sources_per_covered_hour, 6.0 / 36.0);
        assert_eq!(coverage(date(3), Some(&days[2])).state, "blind");
        assert_eq!(coverage(date(4), Some(&days[3])).state, "partial");
        let missing = coverage(date(5), None);
        assert_eq!((missing.state.as_str(), missing.capture_loss), ("not_computed", None));
    }

    #[test]
    fn a_day_is_read_from_the_two_answers() {
        let asked = json!({"aggregations": {"ports": {"buckets": [
            {"key": 1111, "doc_count": 7, "sources": {"value": 3}},
            {"key": 2222, "doc_count": 2, "sources": {"value": 2}}
        ]}}});
        let answered = json!({"aggregations": {"ports": {"buckets": [{"key": 2222, "doc_count": 40}]}}});
        assert_eq!(ports_of(&asked, &answered, "tcp"), [port(1111, 3, 7, false), port(2222, 2, 2, true)]);
    }

    #[test]
    fn capture_records_are_summed_once_each() {
        let record = json!({"_source": {"zeek": {"ts": 100.5, "ts_delta": 900.0, "gaps": 2, "acks": 200}}});
        assert_eq!(capture_of(&json!({"hits": {"hits": [record, record]}})), (900, 2, 200));
    }

    #[test]
    fn only_a_recent_short_day_is_computed_again() {
        assert!(unfinished(&json!({"covered_hours": 20}), 1));
        assert!(!unfinished(&json!({"covered_hours": 24}), 0));
        assert!(!unfinished(&json!({"covered_hours": 0}), 2));
    }

    #[test]
    fn a_day_is_complete_an_hour_after_it_ends() {
        let at = |time: &str| last_complete_day(DateTime::parse_from_rfc3339(time).unwrap().with_timezone(&Utc));
        assert_eq!(at("2026-12-27T00:30:00Z"), date(25));
        assert_eq!(at("2026-12-27T01:00:00Z"), date(26));
    }

    #[test]
    fn our_own_addresses_are_the_target_and_never_the_asker() {
        let ours = vec!["192.0.2.1".to_string()];
        let (filter, ourselves) = inbound(date(1), &ours);
        assert_eq!(filter[1], json!({"terms": {"destination.ip": ["192.0.2.1"]}}));
        assert_eq!(ourselves, [json!({"terms": {"source.ip": ["192.0.2.1"]}})]);
    }
}
