//! `GET /api/v1/sources/geography` (APIARY#4684, apiary-dashboard#715 and
//! #717): where the attack sources are, apart from the list of sources.
//!
//! The list changes with every keystroke and page; the map and the country
//! totals do not. Read on their own, they are sent once and not again for
//! each page of rows. The two regions have different windows and different
//! sources, so each says its own window, how much of it can be shown and
//! whether it is current, and either is answered without the other.

use std::time::Duration;

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::dashboard::{self, DashboardQuery};
use crate::display::{self, TimeDisplay};
use crate::page_rollup;
use crate::rollups::geo::{self, Coverage};
use crate::services_control::urlencode;
use crate::source_rows;
use crate::sources_list::{self, display_age, Listing, COUNTRIES_SHOWN};
use crate::trust::VerifiedActor;
use crate::AppState;

/// One region's time, inside the request's: a slow map does not take the
/// country totals with it.
const REGION_BUDGET: Duration = Duration::from_secs(20);

#[derive(Deserialize, Default, Debug)]
pub struct GeographyQuery {
    /// The IANA zone the browser reports, for the "browser" time-zone preference.
    #[serde(default)]
    pub tz: Option<String>,
}

/// The pins to show, with the window they are from.
struct Map {
    points: Vec<Value>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    /// The snapshot's generation; None for a map read live.
    generation: Option<i64>,
    current: bool,
    coverage: Option<Coverage>,
}

fn point(country: &str, lat: f64, lon: f64, events: u64, ips: u64) -> Value {
    json!({"country": country, "lat": lat, "lon": lon, "events": events, "ips": ips})
}

fn stored(snapshot: geo::Snapshot) -> Map {
    Map {
        current: snapshot.is_current(),
        points: snapshot.rows.iter().map(|c| point(&c.country, c.lat, c.lon, c.events, c.unique_ips)).collect(),
        from: snapshot.window_start,
        to: snapshot.window_end,
        generation: Some(snapshot.generation),
        coverage: snapshot.coverage,
    }
}

/// The worker's map, without one the live search the overview falls back to,
/// and if that fails too the last map there was.
async fn map(state: &AppState) -> Option<Map> {
    let last = geo::last(&state.es).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "sources: map snapshot unusable");
        None
    });
    let last = match last {
        Some(snapshot) if snapshot.is_current() => return Some(stored(snapshot)),
        last => last,
    };
    let live = dashboard::dashboard(State(state.clone()), Query(DashboardQuery { parts: Some("map_points".into()) }));
    match tokio::time::timeout(REGION_BUDGET, live).await {
        Ok(Ok(Json(answer))) => {
            let to = Utc::now();
            Some(Map {
                points: answer.map_points.iter().map(|p| point(&p.country, p.lat, p.lon, p.events, p.ips)).collect(),
                from: to - chrono::Duration::hours(answer.map_window_hours.into()),
                to,
                generation: None,
                current: true,
                coverage: None,
            })
        }
        failed => {
            let reason = match failed {
                Ok(Err((status, _))) => status.to_string(),
                _ => "no answer in time".to_string(),
            };
            tracing::warn!(reason, "sources: the live map failed");
            last.map(stored)
        }
    }
}

/// The event explorer's `range` for a window: its own name for the last 24
/// hours, else the two instants.
fn event_range(from: DateTime<Utc>, to: DateTime<Utc>, current: bool) -> String {
    if current && to - from == chrono::Duration::hours(24) {
        return "24h".into();
    }
    let at = |time: DateTime<Utc>| time.to_rfc3339_opts(SecondsFormat::Secs, true);
    format!("{}..{}", at(from), at(to))
}

fn iso(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn map_answer(map: Option<Map>, time: &TimeDisplay) -> Value {
    let Some(Map { points, from, to, generation, current, coverage }) = map else {
        return json!({
            "state": "unavailable",
            "points": [],
            "coverage": null,
            "caption": "The map could not be read. The list of sources does not depend on it.",
            "coverage_text": "",
            "empty_text": "",
        });
    };
    let hours = (to - from).num_hours();
    let until = time.absolute(&iso(to));
    let caption = match (current, generation) {
        (true, Some(_)) => format!("Events of the last {hours} hours, up to {until}."),
        (true, None) => format!("Events of the last {hours} hours, counted just now because the prepared map is missing."),
        (false, _) => format!(
            "Events of the {hours} hours up to {until}. The map is {} old and is not being refreshed.",
            display_age((Utc::now() - to).num_seconds().max(0)),
        ),
    };
    let shown = points.len() as u64;
    let shown_events: u64 = points.iter().filter_map(|p| p["events"].as_u64()).sum();
    let counts = coverage.as_ref().map(|c| {
        json!({
            "eligible_events": c.eligible_events,
            "placed_events": c.placed_events,
            "country_only_events": c.country_events.saturating_sub(c.placed_events),
            "unknown_events": c.eligible_events.saturating_sub(c.country_events),
            "omitted_events": c.placed_events.saturating_sub(shown_events),
            "places": c.places,
            "omitted_places": c.places.saturating_sub(shown),
        })
    });
    let coverage_text = match &coverage {
        Some(c) => {
            let mut text = format!(
                "{} of {} events have a known city. {} are known by country only, {} have no known location.",
                display::count(c.placed_events),
                display::count(c.eligible_events),
                display::count(c.country_events.saturating_sub(c.placed_events)),
                display::count(c.eligible_events.saturating_sub(c.country_events)),
            );
            if c.places > shown {
                text.push_str(&format!(
                    " The map shows the busiest {} of about {} places and leaves out {} events.",
                    display::count(shown),
                    display::count(c.places),
                    display::count(c.placed_events.saturating_sub(shown_events)),
                ));
            }
            text
        }
        None => "How many events have no place on this map is not known.".to_string(),
    };
    json!({
        "state": if current { "current" } else { "stale" },
        "generation": generation,
        "window": {"from": iso(from), "to": iso(to), "hours": hours},
        "events_range": event_range(from, to, current),
        "points": points,
        "shown_places": shown,
        "shown_events": shown_events,
        "coverage": counts,
        "caption": caption,
        "coverage_text": coverage_text,
        "empty_text": if shown == 0 { "No event in this window came from a known city." } else { "" },
    })
}

/// The country totals beside the list of sources: every event of ten days with a
/// source address, whether or not its city is known.
fn countries_answer(listing: Option<&Listing>, time: &TimeDisplay) -> Value {
    let read = listing.and_then(|listing| Some((listing, listing.countries.as_ref()?)));
    let Some((listing, totals)) = read else {
        return json!({
            "state": "unavailable",
            "total": null,
            "total_display": "Unavailable",
            "rows": [],
            "coverage": null,
            "caption": if listing.is_some() {
                "Country totals are unavailable because not every event of the last 10 days was counted."
            } else {
                "Country totals could not be read."
            },
            "coverage_text": "",
            "empty_text": "",
        });
    };
    let to = listing.as_of;
    let from = to - chrono::Duration::days(10);
    let age = listing.age_seconds();
    let stale = age > page_rollup::MAX_AGE_SECS as i64;
    let until = time.absolute(&iso(to));
    let range = urlencode(&event_range(from, to, !stale));
    let shown = totals.ranked.len().min(COUNTRIES_SHOWN);
    let others = &totals.ranked[shown..];
    let other_events: u64 = others.iter().map(|c| c.1).sum();
    let mut coverage_text = format!(
        "{} of {} events have no known country.",
        display::count(totals.unknown),
        display::count(totals.eligible),
    );
    if !others.is_empty() {
        coverage_text.push_str(&format!(
            " {} more {} with {} events {} not listed.",
            display::count(others.len() as u64),
            if others.len() == 1 { "country" } else { "countries" },
            display::count(other_events),
            if others.len() == 1 { "is" } else { "are" },
        ));
    }
    json!({
        "state": if stale { "stale" } else { "current" },
        "window": {"from": iso(from), "to": iso(to), "hours": 240},
        "total": totals.ranked.len(),
        "total_display": display::count(totals.ranked.len() as u64),
        "rows": totals.ranked[..shown].iter().map(|(country, events)| json!({
            "country": country,
            "events": events,
            "events_display": display::count(*events),
            "href": format!("/events?country={country}&range={range}"),
        })).collect::<Vec<_>>(),
        "coverage": {
            "eligible_events": totals.eligible,
            "unknown_events": totals.unknown,
            "omitted_events": other_events,
            "omitted_countries": others.len(),
        },
        "caption": if stale {
            format!("Events of the 10 days up to {until}. The totals are {} old and are not being refreshed.", display_age(age))
        } else {
            format!("Events of the last 10 days, up to {until}.")
        },
        "coverage_text": coverage_text,
        "empty_text": if totals.ranked.is_empty() { "No event in this window had a known country." } else { "" },
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/sources/geography",
    summary = "Where the attack sources are: the map's pins and the country totals, each with its window, coverage and state (APIARY#4684, apiary-dashboard#717).",
    description = "`map` and `countries` are read apart. Each has a `state`: `current`, `stale` (the last one there was; `caption` says how old) or `unavailable`. A count that was not taken is null, never 0. Independent of the source list's filter and page.",
    params(
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "`{map: {state, generation, window: {from, to, hours}, events_range, points: [{country, lat, lon, events, ips}], shown_places, shown_events, coverage: {eligible_events, placed_events, country_only_events, unknown_events, omitted_events, places, omitted_places}, caption, coverage_text, empty_text}, countries: {state, window, total, total_display, rows: [{country, events, events_display, href}], coverage: {eligible_events, unknown_events, omitted_events, omitted_countries}, caption, coverage_text, empty_text}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Neither the map nor the country totals could be read.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn geography(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<GeographyQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let subject = verified.as_ref().map(|Extension(v)| v.subject.as_str());
    // No rows: only what stands beside them.
    let beside = source_rows::Wanted::default();
    let listing = async { tokio::time::timeout(REGION_BUDGET, sources_list::list(&state, &beside)).await.ok()?.ok() };
    let (map, listing, time) =
        tokio::join!(map(&state), listing, crate::preferences::time_display(&state, subject, q.tz.as_deref()));
    if map.is_none() && listing.is_none() {
        return Err((StatusCode::BAD_GATEWAY, "the map and the country totals could not be read".into()));
    }
    Ok(Json(json!({
        "map": map_answer(map, &time),
        "countries": countries_answer(listing.as_ref(), &time),
    })))
}
