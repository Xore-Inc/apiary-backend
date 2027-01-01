//! `GET /api/v1/context`: what this installation already knows about the
//! addresses, domains and checksums on a page, in one call (APIARY#4725).
//!
//! Local evidence only. Our own sightings, the reader's runs, the alerts and
//! the stored answers of the reputation sources are read side by side; nothing
//! is looked up outside, whoever asks. Each part stands for itself: one that
//! could not be read says so and leaves the others as they are.
//!
//! Runs are counted inside the reader's own scope, and the answer says which
//! scope that was, so it never hints at a run the reader may not see. Nothing
//! is kept between two requests.

use std::collections::BTreeMap;

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::dns_name::{classify, Name};
use crate::finding::page;
use crate::services_control::urlencode;
use crate::reputation::{rank, Assessor, Kind, MAX_VALUES};
use crate::trust::{Role, VerifiedActor};
use crate::workbench_es::{runs_filter, Archived, RunScope, RUNS_INDEX};
use crate::AppState;

const ALERT_INDEX: &str = "dashboard-alert-state-v1";
/// Entries one request may carry, repeated ones included.
const MAX_ENTRIES: usize = 1000;
/// Sensors named per value.
const SENSORS: usize = 5;
const KINDS: [Kind; 3] = [Kind::Ip, Kind::Domain, Kind::Sha256];

fn name_of(kind: Kind) -> &'static str {
    match kind {
        Kind::Ip => "ip",
        Kind::Domain => "domain",
        _ => "sha256",
    }
}

/// One distinct value of the request, in the order it was first asked for.
#[derive(Debug, PartialEq)]
struct Asked {
    /// The spellings it came in.
    inputs: Vec<String>,
    /// The value as it is stored, or why it is not answered.
    value: Result<(Kind, String), &'static str>,
}

/// `kind:value`, or a bare value whose kind is read from its form.
fn typed(entry: &str) -> Result<(Kind, String), &'static str> {
    let ip = |text: &str| text.parse::<std::net::IpAddr>().map(|ip| (Kind::Ip, ip.to_string())).ok();
    let sha256 = |text: &str| (text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())).then(|| (Kind::Sha256, text.to_ascii_lowercase()));
    let domain = |text: &str| match classify(text) {
        Name::Host(key) => Some((Kind::Domain, key)),
        _ => None,
    };
    if let Some(value) = ip(entry) {
        return Ok(value);
    }
    match entry.split_once(':') {
        Some(("ip", text)) => ip(text).ok_or("Not an IP address."),
        Some(("sha256", text)) => sha256(text).ok_or("Not a SHA-256."),
        Some(("domain", text)) => domain(text).ok_or("Not a domain name."),
        Some(_) => Err("This kind of value is not answered here."),
        None => sha256(entry).or_else(|| domain(entry)).ok_or("Neither an address, a domain name nor a SHA-256."),
    }
}

fn asked(raw: &str) -> Result<Vec<Asked>, String> {
    let entries: Vec<&str> = raw.split(',').map(str::trim).filter(|entry| !entry.is_empty()).collect();
    if entries.len() > MAX_ENTRIES {
        return Err(format!("at most {MAX_ENTRIES} entries"));
    }
    let mut out: Vec<Asked> = Vec::new();
    let mut answered = 0;
    for entry in entries {
        let input: String = entry.chars().take(300).collect();
        let value = typed(entry);
        // An entry that is not answered is the same as another only as written.
        let same = out.iter_mut().find(|row| match (&row.value, &value) {
            (Ok(known), Ok(value)) => known == value,
            _ => row.inputs.contains(&input),
        });
        if let Some(row) = same {
            if !row.inputs.contains(&input) {
                row.inputs.push(input);
            }
            continue;
        }
        answered += usize::from(value.is_ok());
        let value = if value.is_ok() && answered > MAX_VALUES { Err("Only the first 100 values are answered at a time.") } else { value };
        out.push(Asked { inputs: vec![input], value });
    }
    Ok(out)
}

/// One part of a row. `state` is `found`, `none`, `unavailable` or `not_applicable`.
fn part(state: &str, label: impl Into<String>, count: u64, last_at: &str, href: &str) -> Value {
    json!({"state": state, "label": label.into(), "count": count, "last_at": last_at, "href": href})
}

fn unavailable() -> Value {
    part("unavailable", "Could not be read", 0, "", "")
}

fn times(count: u64, one: &str, many: &str) -> String {
    if count == 1 { format!("1 {one}") } else { format!("{count} {many}") }
}

/// The newest time of a bucket, as it is stored.
fn last(bucket: &Value, field: &str) -> String {
    let at = bucket[field]["value"].as_f64().and_then(|ms| chrono::DateTime::from_timestamp_millis(ms as i64));
    at.map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)).unwrap_or_default()
}

/// A bucket per value, or `None` when the store did not answer in full.
type Buckets = Option<BTreeMap<String, Value>>;

fn by_key(answer: anyhow::Result<Value>, what: &str) -> Buckets {
    let answer = answer.map_err(|error| tracing::warn!(%error, "context: {what} unreadable")).ok()?;
    let buckets = &answer["aggregations"]["value"]["buckets"];
    Some(match buckets {
        Value::Object(named) => named.clone().into_iter().collect(),
        list => list.as_array()?.iter().filter_map(|bucket| Some((bucket["key"].as_str()?.to_string(), bucket.clone()))).collect(),
    })
}

/// Our own events about the values of one kind.
async fn sightings(state: &AppState, kind: Kind, values: &[String]) -> Buckets {
    let (field, clause) = crate::entity_details::own_events_of(kind, values)?;
    let body = json!({
        "size": 0,
        "query": crate::entity_details::own_events_scope(clause),
        "aggs": {"value": {
            "terms": {"field": field, "size": values.len(), "include": values},
            "aggs": {
                "first": {"min": {"field": "@timestamp"}},
                "last": {"max": {"field": "@timestamp"}},
                "sensors": {"terms": {"field": "event.sensor", "size": SENSORS}}
            }
        }}
    });
    by_key(state.es.complete_aggregation(body).await, "own events")
}

/// The alerts that name each value. An alert names no domain of its own.
async fn alerts(state: &AppState, kind: Kind, values: &[String]) -> Buckets {
    let about = |value: &String| match kind {
        Kind::Ip => json!({"term": {"Refs.sources": value}}),
        _ => crate::trail::file_alerts(std::slice::from_ref(value)),
    };
    if kind == Kind::Domain {
        return Some(BTreeMap::new());
    }
    let filters: serde_json::Map<String, Value> = values.iter().map(|value| (value.clone(), about(value))).collect();
    let body = json!({"size": 0, "aggs": {"value": {"filters": {"filters": filters}, "aggs": {"last": {"max": {"field": "LastSeen"}}}}}});
    by_key(state.es.search_complete(&[ALERT_INDEX], body).await, "alerts")
}

/// The runs in `scope` that had each file as their sample.
async fn runs(state: &AppState, scope: Option<RunScope<'_>>, values: &[String]) -> Buckets {
    let scope = scope?;
    if values.is_empty() {
        return Some(BTreeMap::new());
    }
    let mut filter = runs_filter(scope, "", None, Archived::default());
    filter.push(json!({"terms": {"payload_sha256": values}}));
    let body = json!({"size": 0, "query": {"bool": {"filter": filter}}, "aggs": {"value": {
        "terms": {"field": "payload_sha256", "size": values.len(), "include": values},
        "aggs": {"last": {"max": {"field": "created_at"}}}
    }}});
    by_key(state.es.search_complete(&[RUNS_INDEX], body).await, "runs")
}

/// What was read about the values of one kind.
struct Known {
    sightings: Buckets,
    alerts: Buckets,
    opinions: (serde_json::Map<String, Value>, bool),
}

fn sighting_part(known: &Known, kind: Kind, value: &str, clock: &crate::display::TimeDisplay) -> Value {
    let Some(buckets) = &known.sightings else { return unavailable() };
    let Some(bucket) = buckets.get(value).filter(|bucket| bucket["doc_count"].as_u64() > Some(0)) else {
        let none = if kind == Kind::Domain { "Not asked for at our DNS sensor" } else { "Not seen by our sensors" };
        return part("none", none, 0, "", "");
    };
    let (count, at) = (bucket["doc_count"].as_u64().unwrap_or(0), last(bucket, "last"));
    let href = match kind {
        Kind::Ip => page::source(value),
        Kind::Domain => format!("/ioc/domain/{}", urlencode(value)),
        _ => page::file(value),
    };
    let sensors: Vec<&str> = bucket["sensors"]["buckets"].as_array().into_iter().flatten().filter_map(|sensor| sensor["key"].as_str()).collect();
    let mut row = part("found", format!("{}, last {}", times(count, "event", "events"), clock.absolute(&at)), count, &at, &href);
    row["first_at"] = json!(last(bucket, "first"));
    row["sensors"] = json!(sensors);
    row
}

fn alert_part(known: &Known, kind: Kind, value: &str) -> Value {
    if kind == Kind::Domain {
        return part("not_applicable", "Alerts name no domains", 0, "", "");
    }
    let Some(buckets) = &known.alerts else { return unavailable() };
    match buckets.get(value).and_then(|bucket| bucket["doc_count"].as_u64()).unwrap_or(0) {
        0 => part("none", "No alert names it", 0, "", ""),
        count => {
            let href = if kind == Kind::Ip { page::source(value) } else { page::file(value) };
            part("found", times(count, "alert", "alerts"), count, &last(&buckets[value], "last"), &href)
        }
    }
}

fn run_part(runs: &Buckets, scope: Option<RunScope<'_>>, kind: Kind, value: &str) -> Value {
    if kind != Kind::Sha256 {
        return part("not_applicable", "Runs are found by their file", 0, "", "");
    }
    let Some(buckets) = runs else { return unavailable() };
    let own = scope != Some(RunScope::AllAccounts);
    match buckets.get(value).and_then(|bucket| bucket["doc_count"].as_u64()).unwrap_or(0) {
        0 => part("none", if own { "None of your runs" } else { "No run" }, 0, "", ""),
        count => {
            let label = if own { times(count, "run of yours", "runs of yours") } else { times(count, "run", "runs") };
            part("found", label, count, &last(&buckets[value], "last"), &format!("{}/runs", page::file(value)))
        }
    }
}

/// The sources' opinions, each with what it says: a clean one beside a warning stays visible.
fn opinion_part(known: &Known, value: &str, clock: &crate::display::TimeDisplay) -> Value {
    let (rows, whole) = &known.opinions;
    let row = rows.get(value).cloned().unwrap_or(Value::Null);
    let sources: Vec<Value> = row["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|source| rank(source["verdict"].as_str().unwrap_or("")) > 0)
        .map(|source| json!({"source": source["source"], "kind": source["kind"], "verdict": source["verdict"], "summary": source["summary"], "looked_up_at": source["looked_up_at"]}))
        .collect();
    let waiting = row["not_looked_up"].as_array().map_or(0, Vec::len);
    let level = row["level"].as_str().unwrap_or("unknown");
    let (state, mut label) = match (sources.len(), *whole) {
        (0, false) => ("unavailable", "Could not be read".to_string()),
        (0, true) if waiting > 0 => ("none", format!("No answer yet from {}", times(waiting as u64, "source", "sources"))),
        (0, true) => ("none", "No source has an opinion".to_string()),
        (count, _) => ("found", format!("{level}, {}", times(count as u64, "source", "sources"))),
    };
    if !sources.is_empty() && !whole {
        label += ", not all could be read";
    }
    let at = sources.iter().filter_map(|source| source["looked_up_at"].as_str()).max().unwrap_or("").to_string();
    if !at.is_empty() {
        label += &format!(", last asked {}", clock.absolute(&at));
    }
    let mut part = part(state, label, sources.len() as u64, &at, "");
    part["level"] = json!(level);
    part["outdated"] = json!(row["outdated"] == true);
    part["complete"] = json!(whole);
    part["sources"] = json!(sources);
    part["not_looked_up"] = json!(row["not_looked_up"].as_array().cloned().unwrap_or_default());
    part["relevance"] = row["relevance"].clone();
    part
}

/// The row's own summary of its parts.
fn outcome(parts: [&Value; 4], complete: bool) -> (&'static str, &'static str) {
    let any = |state: &str| parts.iter().any(|part| part["state"] == state);
    match (any("found"), any("unavailable") || !complete) {
        (true, false) => ("known", "Known here"),
        (true, true) => ("incomplete", "Known here, a part could not be read"),
        (false, true) => ("incomplete", "Not known: a part could not be read"),
        (false, false) => ("no_record", "No record here"),
    }
}

#[derive(Deserialize)]
pub struct ContextQuery {
    #[serde(default)]
    values: String,
    #[serde(default)]
    format: String,
    tz: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/context",
    summary = "What this installation already knows about several addresses, domains and checksums, in one call (APIARY#4725). Nothing is looked up outside.",
    params(
        ("values" = inline(String), Query, description = "Comma-separated `ip:…`, `domain:…` or `sha256:…`; a bare value is read by its form. The first 100 different values are answered."),
        ("format" = inline(Option<String>), Query, description = "`clue` answers in the shape of Clue's bulk enrichment (`{type: {value: {source: {error, items}}}}`) instead. Clue asks for a confidence: a count of ours is 1, a source's opinion 0.5, as the sources give none."),
        ("tz" = inline(Option<String>), Query, description = "The browser's time zone, for the times in the labels; a zone set in the preferences wins."),
    ),
    responses(
        (status = 200, description = "`{checked_at, runs_scope (own|all|none), rows: [{inputs, kind, value, outcome (known|no_record|incomplete|not_answered), outcome_label, sightings, alerts, runs, opinions}]}`, one row per different value in the order asked. Each part is `{state (found|none|unavailable|not_applicable), label, count, last_at, href}`; `sightings` also has `first_at` and `sensors`, `opinions` also `{level, outdated, complete, sources: [{source, kind, verdict, summary, looked_up_at}], not_looked_up, relevance}`. Sightings are our own observations, opinions the sources' assertions, relevance our interpretation of them. A row that is `not_answered` has no parts.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Too many entries, or no such format.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn context(State(state): State<AppState>, verified: Option<Extension<VerifiedActor>>, Query(query): Query<ContextQuery>) -> Result<Json<Value>, (StatusCode, String)> {
    if !["", "clue"].contains(&query.format.as_str()) {
        return Err((StatusCode::BAD_REQUEST, "format: only clue".into()));
    }
    let asked = asked(&query.values).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let reader = verified.as_ref().map(|Extension(actor)| actor);
    let scope = reader.map(|actor| if actor.role == Role::Admin { RunScope::AllAccounts } else { RunScope::Owner(&actor.username) });
    let of = |kind: Kind| -> Vec<String> { asked.iter().filter_map(|row| row.value.as_ref().ok()).filter(|(k, _)| *k == kind).map(|(_, value)| value.clone()).collect() };
    let assessor = Assessor::load(&state, reader.map(|actor| actor.subject.as_str()), query.tz.as_deref()).await;
    let read = KINDS.map(|kind| {
        let (values, state, assessor) = (of(kind), &state, &assessor);
        async move {
            if values.is_empty() {
                return Known { sightings: None, alerts: None, opinions: Default::default() };
            }
            let (sightings, alerts, opinions) = futures::join!(sightings(state, kind, &values), alerts(state, kind, &values), assessor.rows(state, kind, &values));
            Known { sightings, alerts, opinions }
        }
    });
    let files = of(Kind::Sha256);
    let (known, runs) = futures::join!(futures::future::join_all(read), runs(&state, scope, &files));
    let rows: Vec<Value> = asked
        .iter()
        .map(|row| {
            let (kind, value) = match &row.value {
                Ok(value) => value,
                Err(reason) => return json!({"inputs": row.inputs, "kind": "", "value": "", "outcome": "not_answered", "outcome_label": reason}),
            };
            let known = &known[KINDS.iter().position(|k| k == kind).expect("a kind that is read")];
            let sightings = sighting_part(known, *kind, value, &assessor.clock);
            let alerts = alert_part(known, *kind, value);
            let runs = run_part(&runs, scope, *kind, value);
            let opinions = opinion_part(known, value, &assessor.clock);
            let (outcome, outcome_label) = outcome([&sightings, &alerts, &runs, &opinions], known.opinions.1);
            json!({"inputs": row.inputs, "kind": name_of(*kind), "value": value, "outcome": outcome, "outcome_label": outcome_label,
                "sightings": sightings, "alerts": alerts, "runs": runs, "opinions": opinions})
        })
        .collect();
    if query.format == "clue" {
        return Ok(Json(clue(&rows)));
    }
    let runs_scope = match scope {
        Some(RunScope::AllAccounts) => "all",
        Some(RunScope::Owner(_)) => "own",
        None => "none",
    };
    Ok(Json(json!({"checked_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true), "runs_scope": runs_scope, "rows": rows})))
}

/// The rows as Clue's bulk enrichment answers: by type, value and source. A
/// source that could not be read has an error, one without a record no items.
fn clue(rows: &[Value]) -> Value {
    let annotation = |analytic: &str, kind: &str, value: Value, confidence: f64, summary: &Value, at: &Value| {
        let mut out = json!({"analytic": analytic, "type": kind, "value": value, "confidence": confidence, "summary": summary});
        if at.as_str().is_some_and(|at| !at.is_empty()) {
            out["timestamp"] = at.clone();
        }
        out
    };
    let mut out = json!({});
    for row in rows.iter().filter(|row| row["outcome"] != "not_answered") {
        let value = row["value"].as_str().unwrap_or("");
        let kind = match row["kind"].as_str() {
            Some("ip") if value.contains(':') => "ipv6",
            Some("ip") => "ipv4",
            Some(kind) => kind,
            None => continue,
        };
        let mut sources = json!({});
        for (name, field) in [("apiary-sightings", "sightings"), ("apiary-alerts", "alerts"), ("apiary-runs", "runs"), ("apiary-reputation", "opinions")] {
            let part = &row[field];
            if part["state"] == "not_applicable" {
                continue;
            }
            let annotations: Vec<Value> = match field {
                "opinions" => part["sources"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|source| {
                        let opinion = match source["verdict"].as_str() {
                            Some("malicious") => "malicious",
                            Some("suspicious") => "suspect",
                            Some("benign") => "benign",
                            _ => "obscure",
                        };
                        annotation(source["source"].as_str().unwrap_or(""), "opinion", json!(opinion), 0.5, &source["summary"], &source["looked_up_at"])
                    })
                    .collect(),
                _ => vec![annotation(name, "frequency", part["count"].clone(), 1.0, &part["label"], &part["last_at"])],
            };
            let items = if part["state"] == "found" { json!([{"count": part["count"], "annotations": annotations}]) } else { json!([]) };
            let error = if part["state"] == "unavailable" { part["label"].clone() } else { Value::Null };
            sources[name] = json!({"error": error, "items": items});
        }
        out[kind][value] = sources;
    }
    out
}

#[cfg(test)]
#[path = "context_batch_tests.rs"]
mod tests;
