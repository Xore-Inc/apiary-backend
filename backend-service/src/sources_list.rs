//! `GET /api/v1/sources/page` (apiary-dashboard#578): the Attack sources
//! page as the dashboard shows it, one page of rows at a time.
//!
//! The dashboard used to read the busiest 1000 sources whole through
//! `/api/v1/sources` (about 590 KB with the map's pins), filter them in the
//! browser on every keystroke, sum their sessions and logins there, rank the
//! map's pins into a by-country table and count them as countries, and format
//! every cell. This answers the same listing with every value written out for
//! the caller. Elasticsearch filters, sorts, totals and pages the worker's rows
//! (`source_rows.rs`); without them the busiest addresses are read live.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::aggregates::{self, SourceRow, SourcesPage};
use crate::contract;
use crate::dashboard::{self, DashboardQuery, MapPoint};
use crate::display::{self, TimeDisplay};
use crate::page_rollup;
use crate::source_rows::{self, Rows, Wanted};
use crate::trust::VerifiedActor;
use crate::AppState;

/// Rows per page unless the caller asks for another size.
pub const PAGE_SIZE: usize = 50;
/// The largest page a caller may ask for.
pub const MAX_PAGE_SIZE: usize = 200;
/// The countries the by-country table lists.
pub(crate) const COUNTRIES_SHOWN: usize = 8;

#[derive(Deserialize, Default, Debug)]
pub struct PageQuery {
    /// Narrows the list: part of an address, or a two-letter country code.
    #[serde(default)]
    pub q: Option<String>,
    /// 1-based page; past the last page answers the last.
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub size: Option<usize>,
    /// The IANA zone the browser reports, for the "browser" time-zone preference.
    #[serde(default)]
    pub tz: Option<String>,
    /// `rows`: the list alone, without the map and the country totals, which
    /// `/api/v1/sources/geography` answers (APIARY#4684).
    #[serde(default)]
    pub view: Option<String>,
}

/// A list the worker could not renew is still served up to this age, with the
/// age in the answer. After it the busiest addresses are read live.
const OLDEST_HOURS: i64 = 24;
/// Both under the 30 s after which the dashboard gives up on the backend.
const LIVE_BUDGET: Duration = Duration::from_secs(20);
const REQUEST_BUDGET: Duration = Duration::from_secs(25);
/// The page's name in the metrics.
const METRIC: &str = "sources";

/// Pins both ends of a source search's window, which ends at `cutoff`.
pub(crate) fn freeze(body: &mut Value, cutoff: DateTime<Utc>) {
    crate::es::absolute_time(body, cutoff);
    body["query"]["bool"]["filter"][0]["range"]["@timestamp"]["lte"] = json!(cutoff.to_rfc3339_opts(SecondsFormat::Millis, true));
}

/// Which sources of the window the list can show.
#[derive(Clone, Copy, PartialEq)]
enum Coverage {
    All,
    /// This many, the ones with the most events.
    Busiest(u64),
    /// The worker has not counted all of this many yet.
    Filling(u64),
}

/// One page of the sources that match, and what the whole list says.
pub(crate) struct Listing {
    pub(crate) rows: Vec<SourceRow>,
    /// How many sources match, on all pages.
    pub(crate) matched: u64,
    unique: u64,
    sessions: u64,
    logins: u64,
    coverage: Coverage,
    pub(crate) countries: Option<CountryTotals>,
    pub(crate) as_of: DateTime<Utc>,
}

impl Listing {
    /// Whether matching sources may be missing.
    pub(crate) fn truncated(&self) -> bool {
        self.coverage != Coverage::All
    }

    pub(crate) fn age_seconds(&self) -> i64 {
        (Utc::now() - self.as_of).num_seconds().max(0)
    }
}

/// The worker's rows if they are no older than `oldest`.
async fn stored(state: &AppState, wanted: &Wanted<'_>, oldest: chrono::Duration) -> Option<Rows> {
    let rows = source_rows::read(state, wanted).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "sources: rows unreadable");
        None
    });
    let age = rows.as_ref().map(|rows| Utc::now() - rows.summary.as_of);
    let rows = rows.filter(|_| age.is_some_and(|age| age <= oldest));
    state.observability.metrics.page_read(
        METRIC, age.map(|age| age.num_milliseconds()), age.is_some_and(|age| age > page_rollup::max_age()), rows.is_none(),
    );
    rows
}

/// The rows while the worker renews all of them every cycle.
pub(crate) async fn recent(state: &AppState, wanted: &Wanted<'_>) -> Option<Rows> {
    stored(state, wanted, page_rollup::max_age()).await.filter(|rows| rows.summary.complete)
}

/// What the page and its export list: the worker's rows with their age, or
/// without them the busiest addresses read live, marked as truncated.
pub(crate) async fn list(state: &AppState, wanted: &Wanted<'_>) -> Result<Listing, (StatusCode, String)> {
    if let Some(Rows { rows, matched, unique, sessions, logins, summary }) = stored(state, wanted, chrono::Duration::hours(OLDEST_HOURS)).await {
        let (coverage, unique) = match summary.complete {
            true if summary.found > summary.sources => (Coverage::Busiest(summary.sources), summary.found),
            true => (Coverage::All, unique),
            false => (Coverage::Filling(summary.sources), unique),
        };
        let countries = country_totals(&summary.countries);
        return Ok(Listing { rows, matched, unique, sessions, logins, coverage, countries, as_of: summary.as_of });
    }
    let failed = |error: String| {
        tracing::warn!(%error, "sources: search failed");
        (StatusCode::BAD_GATEWAY, "the attack sources could not be read".to_string())
    };
    let as_of = Utc::now();
    let mut body = aggregates::sources_body(aggregates::SOURCES_CAP);
    body["aggs"]["ips"]["aggs"]["org"] = json!({"terms": {"field": "source.as.organization_name", "size": 1}});
    let result = tokio::time::timeout(LIVE_BUDGET, state.es.search(body))
        .await
        .map_err(|_| failed(format!("no answer in {} s", LIVE_BUDGET.as_secs())))?
        .map_err(|error| failed(error.to_string()))?;
    if result["timed_out"] != false || result["_shards"]["failed"] != 0 || result["terminated_early"] == true {
        return Err(failed("partial source aggregation".into()));
    }
    let listed = aggregates::sources_page(&result, 0, aggregates::SOURCES_CAP);
    let (sessions, logins) = listed.rows.iter().fold((0, 0), |sum, row| (sum.0 + row.sessions, sum.1 + row.logins));
    let coverage = if listed.truncated { Coverage::Busiest(aggregates::SOURCES_CAP.min(listed.total_unique)) } else { Coverage::All };
    let countries = country_totals(&result["aggregations"]["source_events"]);
    let mut rows = listed.rows;
    rows.retain(|row| matches(row, wanted.text) && !dashboard::listed(wanted.without, &row.ip));
    let matched = rows.len() as u64;
    let rows = rows.into_iter().skip(wanted.from).take(wanted.size).collect();
    Ok(Listing { rows, matched, unique: listed.total_unique, sessions, logins, coverage, countries, as_of })
}

/// The addresses a list leaves out for this caller: our own, for a viewer.
pub(crate) fn hidden() -> Vec<String> {
    if crate::credential_view::accounts_only() { dashboard::self_networks() } else { Vec::new() }
}

/// The operator's text as the list compares it.
pub(crate) fn needle(q: Option<&str>) -> String {
    q.unwrap_or_default().trim().to_lowercase()
}

/// Ends a request of this page before its caller gives up on it, so that the
/// caller gets an answer and the log a line.
pub(crate) async fn in_time<T>(
    request: impl std::future::Future<Output = Result<T, (StatusCode, String)>>,
) -> Result<T, (StatusCode, String)> {
    tokio::time::timeout(REQUEST_BUDGET, request).await.unwrap_or_else(|_| {
        tracing::warn!(budget_s = REQUEST_BUDGET.as_secs(), "sources: request over budget");
        Err((StatusCode::BAD_GATEWAY, "the attack sources took too long to read".to_string()))
    })
}

/// Whether a listed source matches the operator's text: part of its address
/// or provider, or exactly its country code (what the page's filter did).
fn matches(row: &SourceRow, needle: &str) -> bool {
    needle.is_empty()
        || row.ip.contains(needle)
        || row.org.as_deref().is_some_and(|org| org.to_lowercase().contains(needle))
        || row.country.to_lowercase() == needle
}

/// One source as the list shows it: the raw values, and every cell written out.
fn row(source: &SourceRow, time: &TimeDisplay) -> Value {
    json!({
        "ip": source.ip,
        // An address is digits, dots, hex and colons; the colon is the one
        // character a path segment link encodes (as encodeURIComponent does).
        "href": format!("/sources/{}", source.ip.replace(':', "%3A")),
        "country": source.country,
        "org": source.org.clone().unwrap_or_default(),
        "events": source.events,
        "events_display": display::count(source.events),
        "logins": source.logins,
        "logins_display": display::count(source.logins),
        "sessions": source.sessions,
        "sessions_display": display::count(source.sessions),
        "sensors": source.sensors,
        "sensors_display": display::count(source.sensors.len() as u64),
        "first": source.first,
        "last": source.last,
        "last_display": time.absolute(&source.last),
        "rep": source.rep,
    })
}

pub(crate) struct CountryTotals {
    pub(crate) ranked: Vec<(String, u64)>,
    pub(crate) eligible: u64,
    pub(crate) unknown: u64,
}

/// A terms result is usable only when every eligible event is accounted
/// for exactly once. Never treat omitted buckets as unknown locations.
/// `events` is the `source_events` answer of a complete search.
pub(crate) fn country_totals(events: &Value) -> Option<CountryTotals> {
    let terms = &events["countries"];
    let buckets = terms["buckets"].as_array()?;
    if terms["sum_other_doc_count"] != 0 || terms["doc_count_error_upper_bound"] != 0 || buckets.len() > aggregates::COUNTRY_CAP {
        return None;
    }
    let eligible = events["doc_count"].as_u64()?;
    let mut remaining = eligible;
    let mut unknown = 0u64;
    let mut counts = BTreeMap::<String, u64>::new();
    for bucket in buckets {
        let code = bucket["key"].as_str()?.to_ascii_uppercase();
        let count = bucket["doc_count"].as_u64()?;
        remaining = remaining.checked_sub(count)?;
        if code.len() == 2 && code.bytes().all(|c| c.is_ascii_uppercase()) && code != "ZZ" {
            *counts.entry(code).or_default() += count;
        } else {
            unknown += count;
        }
    }
    let mut ranked: Vec<_> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    (remaining == 0).then_some(CountryTotals { ranked, eligible, unknown })
}

pub(crate) fn display_age(seconds: i64) -> String {
    if seconds < 2 * 3600 {
        format!("{} minutes", seconds / 60)
    } else {
        format!("{} hours", seconds / 3600)
    }
}

/// Everything but the page's rows, which need the reputation read first.
fn summary(listing: &Listing, map: Option<(&[MapPoint], u8)>, needle: &str, page: usize, size: usize) -> Value {
    let total = listing.matched as usize;
    let pages = total.div_ceil(size).max(1);
    let start = (page - 1) * size;
    let shown = listing.rows.len();
    let Listing { unique, sessions, logins, .. } = *listing;
    let totals = listing.countries.as_ref();
    let countries = totals.map(|t| t.ranked.as_slice()).unwrap_or_default();
    let mut notes = Vec::new();
    if let Some((_, map_hours)) = map {
        notes.push(match totals {
            Some(t) => format!("Countries cover 10 days. {} events had no known country.", display::count(t.unknown)),
            None => "Country totals for the last 10 days are unavailable because coverage is incomplete.".to_string(),
        });
        notes.push(format!("The map shows up to 500 locations over {map_hours} hours. Session numbers are estimates."));
    }
    match listing.coverage {
        Coverage::All => {}
        Coverage::Busiest(listed) => notes.push(format!(
            "The busiest {} of {} sources are listed. The filter, sessions and logins cover those sources.",
            display::count(listed),
            display::count(unique),
        )),
        Coverage::Filling(all) => notes.push(format!(
            "The list is being filled: {} of {} sources are in it. The filter, sessions and logins cover those sources.",
            display::count(unique.min(all)),
            display::count(all),
        )),
    }
    let age = listing.age_seconds();
    if age > page_rollup::MAX_AGE_SECS as i64 {
        notes.push(format!("The list is {} old and is not being refreshed.", display_age(age)));
    }
    let range_text = if shown == 0 {
        String::new()
    } else {
        format!("{}–{} of {}", display::count((start + 1) as u64), display::count((start + shown) as u64), display::count(total as u64))
    };
    let mut answer = json!({
        "page": page,
        "pages": pages,
        "size": size,
        "total": total,
        "offset": start,
        "range_text": range_text,
        "filters": {"q": needle},
        "stats": {
            "unique": unique,
            "unique_display": display::count(unique),
            "countries": totals.map(|t| t.ranked.len()),
            "countries_display": totals.map(|t| display::count(t.ranked.len() as u64)).unwrap_or_else(|| "Unavailable".into()),
            "sessions": sessions,
            "sessions_display": display::count(sessions),
            "sessions_estimated": true,
            "logins": logins,
            "logins_display": display::count(logins),
        },
        "listed_note": notes.join(" "),
        "truncated": listing.truncated(),
        "snapshot_age_seconds": age,
        "empty_text": if needle.is_empty() {
            "No source was seen in the last 10 days."
        } else {
            "No source matches. Clear the filter to see every source address."
        },
    });
    let Some((points, map_hours)) = map else { return answer };
    answer["by_country"] = countries.iter().take(COUNTRIES_SHOWN).map(|(country, events)| json!({
        "country": country,
        "events": events,
        "events_display": display::count(*events),
        "href": format!("/events?country={country}"),
    })).collect();
    answer["map_points"] = points.iter().take(500).map(|p| json!({
        "country": p.country,
        "lat": p.lat,
        "lon": p.lon,
        "events": p.events,
        "ips": p.ips,
    })).collect();
    answer["map_window_hours"] = json!(map_hours);
    answer["country_coverage"] = json!({
        "window_days": 10,
        "exclusions": ["internal_probe", "missing_source_ip"],
        "as_of": listing.as_of.to_rfc3339_opts(SecondsFormat::Millis, true),
        "complete": totals.is_some(),
        "eligible_events": totals.map(|t| t.eligible),
        "unknown_events": totals.map(|t| t.unknown),
        "other_known_events": totals.map(|t| t.ranked.iter().skip(COUNTRIES_SHOWN).map(|c| c.1).sum::<u64>()),
    });
    answer
}

#[utoipa::path(
    get,
    path = "/api/v1/sources/page",
    summary = "One page of the attack sources, filtered and totalled, with every value formatted for the caller (apiary-dashboard#578).",
    params(
        ("q" = inline(Option<String>), Query, description = "Part of an address or provider, or a two-letter country code."),
        ("page" = inline(Option<contract::PositiveCount>), Query, description = "1-based page; past the last page answers the last."),
        ("size" = inline(Option<contract::PositiveCount>), Query, description = "Rows per page, default 50, at most 200."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("view" = inline(Option<String>), Query, description = "`rows`: the list alone, without `by_country`, `map_points` and their coverage, which `/api/v1/sources/geography` answers (APIARY#4684). Without it, all of it."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn page(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    in_time(answer(state, verified, q)).await
}

async fn answer(
    state: AppState,
    verified: Option<Extension<VerifiedActor>>,
    q: PageQuery,
) -> Result<Json<Value>, (StatusCode, String)> {
    let rows_only = match q.view.as_deref() {
        None => false,
        Some("rows") => true,
        Some(_) => return Err((StatusCode::BAD_REQUEST, "view: only `rows` is known".into())),
    };
    let size = q.size.unwrap_or(PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    let needle = needle(q.q.as_deref());
    let page = q.page.unwrap_or(1).clamp(1, source_rows::MAX_SOURCES / size);
    let hidden = hidden();
    let read = |page: usize| {
        let (state, text, without) = (&state, needle.as_str(), hidden.as_slice());
        async move { list(state, &Wanted { text, without, from: (page - 1) * size, size, ..Default::default() }).await }
    };
    let points = async {
        if rows_only {
            return Ok(None);
        }
        dashboard::dashboard(State(state.clone()), Query(DashboardQuery { parts: Some("map_points".into()) })).await.map(|Json(map)| Some(map))
    };
    let (listing, points, time) =
        tokio::join!(read(page), points, crate::preferences::time_display(&state, subject, q.tz.as_deref()));
    let (mut listing, mut page) = (listing?, page);
    let map = points?;
    // Past the end: the last page there is.
    if listing.rows.is_empty() && page > 1 {
        page = (listing.matched as usize).div_ceil(size).max(1);
        listing = read(page).await?;
    }
    let pins = map.as_ref().map(|map| (map.map_points.as_slice(), map.map_window_hours));
    let mut answer = summary(&listing, pins, &needle, page, size);
    if let Some(map) = &map {
        answer["map_snapshot_age_seconds"] = json!(map.map_snapshot_age_seconds);
    }
    if let Some(age) = map.and_then(|map| map.map_snapshot_age_seconds) {
        answer["listed_note"] = json!(format!("{} Map snapshot age is {age} s.", answer["listed_note"].as_str().unwrap_or_default()));
    }
    // The reputation badges of this page's rows only: one read for all of them.
    let rated = aggregates::with_reputation(&state, SourcesPage { total_unique: 0, truncated: false, rows: listing.rows }).await;
    answer["rows"] = rated.rows.iter().map(|r| row(r, &time)).collect();
    Ok(Json(answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(ip: &str, country: &str, events: u64) -> SourceRow {
        SourceRow {
            ip: ip.into(),
            country: country.into(),
            events,
            logins: 3,
            sessions: 2,
            sensors: vec!["cowrie".into(), "dionaea".into()],
            first: "2026-12-01T00:00:00Z".into(),
            last: "2026-12-11T18:28:44Z".into(),
            org: None,
            rep: None,
        }
    }

    fn listing_of(rows: Vec<SourceRow>, matched: u64, events: &Value) -> Listing {
        Listing {
            rows, matched, unique: matched, sessions: 240, logins: 360,
            coverage: Coverage::All, countries: country_totals(events), as_of: Utc::now(),
        }
    }

    fn point(country: &str, events: u64) -> MapPoint {
        MapPoint { city: String::new(), country: country.into(), lat: 0.0, lon: 0.0, events, ips: 1, url: String::new() }
    }

    #[test]
    fn the_filter_matches_an_address_part_or_a_country_code() {
        let row = source("203.0.113.7", "NL", 1);
        assert!(matches(&row, ""));
        assert!(matches(&row, "113.7"));
        assert!(matches(&row, "nl"));
        assert!(!matches(&row, "n"));
        assert!(!matches(&row, "198.51"));
    }

    fn response(eligible: u64, buckets: Value) -> Value {
        json!({
            "doc_count": eligible,
            "countries": {"buckets": buckets, "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0}
        })
    }

    #[test]
    fn coverage_requires_exact_buckets() {
        let good = response(1, json!([{"key":"DE","doc_count":1}]));
        assert!(country_totals(&good).is_some());
        assert!(country_totals(&response(0, json!([]))).is_some());
        for (path, value) in [
            ("/doc_count", json!(2)),
            ("/countries/sum_other_doc_count", json!(1)),
            ("/countries/doc_count_error_upper_bound", json!(-1)),
            ("/countries/buckets/0/doc_count", json!(null)),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(country_totals(&bad).is_none(), "{path}");
        }
        let overflow = response(u64::MAX, json!([{"key":"DE","doc_count":u64::MAX},{"key":"US","doc_count":1}]));
        assert!(country_totals(&overflow).is_none());
    }

    #[test]
    fn country_counts_cover_all_events_before_ip_and_city_limits() {
        let body = aggregates::sources_body(1);
        assert_eq!(body["query"]["bool"]["filter"], json!([{"range":{"@timestamp":{"gte":"now-10d"}}}]));
        assert_eq!(body["query"]["bool"]["must_not"], json!([crate::es::internal_probe_exclusion()]));
        let population = &body["aggs"]["source_events"];
        assert_eq!(population["filter"], json!({"bool":{"filter":[{"exists":{"field":"source.ip"}}],"must_not":[crate::es::own_sources()]}}));
        assert_eq!(population["aggs"]["countries"]["terms"]["field"], "source.geo.country_iso_code");
        assert_eq!(population["aggs"]["countries"]["terms"]["missing"], "-");
        assert_eq!(population, &aggregates::sources_body(1000)["aggs"]["source_events"]);

        // (address, country, city, age in hours). Include repeated addresses,
        // country-only data, a day-two observation and missing locations.
        let mut events: Vec<_> = (0..501).map(|i| (i % 2, if i < 500 { "NL" } else { "JP" }, Some(i), 1)).collect();
        events.extend([(0, "DE", None, 1), (1, "NL", Some(0), 36), (1, "-", None, 3)]);
        let mut reference = BTreeMap::new();
        let mut points = Vec::new();
        for (_, code, city, hours) in &events {
            *reference.entry(*code).or_insert(0_u64) += 1;
            if city.is_some() && *hours <= 24 {
                points.push(point(code, 1));
            }
        }
        let buckets: Vec<_> = reference.iter().map(|(key,n)| json!({"key":key,"doc_count":n})).collect();
        let result = response(events.len() as u64, json!(buckets));
        let page = |n: u64| listing_of(vec![source(if n == 1 { "a" } else { "b" }, "NL", 252)], 2, &result);
        let map = Some((points.as_slice(), 24));
        let now = Utc::now();
        let mut start = page(1);
        start.as_of = now;
        let first = summary(&start, map, "", 1, 1);
        let mut rest = page(2);
        rest.as_of = now;
        let second = summary(&rest, map, "", 2, 1);
        assert_eq!(first["map_points"].as_array().unwrap().len(), 500);
        assert_eq!(first["map_window_hours"], 24);
        assert_eq!(first["stats"]["countries"], 3);
        assert_eq!(first["by_country"], second["by_country"]);
        assert_eq!(first["country_coverage"], second["country_coverage"]);
        let coverage = &first["country_coverage"];
        assert_eq!(coverage["eligible_events"], 504);
        assert_eq!(coverage["unknown_events"], 1);
        assert_eq!(first["by_country"][0]["events"], 501);
        assert_eq!(first["by_country"][1]["country"], "DE");
        assert_eq!(first["by_country"][2]["country"], "JP");
        let known: u64 = first["by_country"].as_array().unwrap().iter().map(|r| r["events"].as_u64().unwrap()).sum();
        assert_eq!(known + coverage["unknown_events"].as_u64().unwrap(), events.len() as u64);

        let bad = listing_of(vec![source("a", "NL", 252)], 2, &response(504, json!([])));
        let partial = summary(&bad, map, "", 1, 1);
        assert!(partial["stats"]["countries"].is_null());
        assert_eq!(partial["country_coverage"]["complete"], false);
        assert_eq!(partial["by_country"], json!([]));
    }

    #[test]
    fn the_summary_totals_the_listing_and_writes_it_out() {
        let points = [point("NL", 1)];
        let events = response(1_234_567, json!([{"key":"NL","doc_count":1_234_567}]));
        let mut now = listing_of((100..120).map(|i| source(&format!("203.0.113.{i}"), "NL", 1_000 + i)).collect(), 120, &events);
        now.unique = 48_213;
        now.coverage = Coverage::Filling(50_000);
        let show = |now: &Listing| summary(now, Some((points.as_slice(), 48)), "", 3, 50);
        let answer = show(&now);
        assert_eq!(answer["pages"], 3);
        assert_eq!(answer["range_text"], "101–120 of 120");
        assert_eq!(answer["offset"], 100);
        assert_eq!(answer["stats"]["unique_display"], "48,213");
        assert_eq!(answer["stats"]["sessions_display"], "240");
        assert_eq!(answer["stats"]["countries"], 1);
        assert_eq!(answer["by_country"][0]["events_display"], "1,234,567");
        assert_eq!(answer["by_country"][0]["href"], "/events?country=NL");
        let note = answer["listed_note"].as_str().unwrap();
        assert!(note.contains("The list is being filled: 48,213 of 50,000 sources are in it."), "{note}");
        assert!(note.contains("Session numbers are estimates."), "{note}");
        assert!(!note.contains(" old "), "{note}");
        assert_eq!(answer["truncated"], true);

        now.as_of -= chrono::Duration::minutes(95);
        let old = show(&now);
        let note = old["listed_note"].as_str().unwrap();
        assert!(note.contains("The list is 95 minutes old"), "{note}");
        assert!(old["snapshot_age_seconds"].as_i64().unwrap() >= 5700);
    }

    #[test]
    fn rows_carry_every_cell_written_out() {
        let r = row(&source("203.0.113.7", "NL", 12_345), &TimeDisplay::absolute_utc());
        assert_eq!(r["events_display"], "12,345");
        assert_eq!(r["sensors_display"], "2");
        assert_eq!(r["last_display"], "11 Dec, 18:28:44 UTC");
        assert_eq!(r["href"], "/sources/203.0.113.7");
        assert_eq!(row(&source("2001:db8::1", "", 1), &TimeDisplay::absolute_utc())["href"], "/sources/2001%3Adb8%3A%3A1");
    }
}
