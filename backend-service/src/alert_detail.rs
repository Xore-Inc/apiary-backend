//! `/api/v1/alerts/{key}`: one alert and everything it is about
//! (APIARY#5328). The references come from the alert ([`Finding`]), the events
//! are read as they are stored now, and every link names one page. The reader
//! has nothing to work out from the alert's text.

use std::collections::HashMap;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde_json::{json, Value};

use crate::alert_findings::{events_page, of_old_alert};
use crate::es::EVENT_INDICES;
use crate::events::row_from_hit;
use crate::finding::{page, Finding, Kind, Part};
use crate::AppState;

const ALERT_INDEX: &str = "dashboard-alert-state-v1";

type Failed = (StatusCode, String);

fn bad_gateway(error: anyhow::Error) -> Failed {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

#[utoipa::path(
    get,
    path = "/api/v1/alerts/{key}",
    summary = "One alert with the events, sensor, session, addresses and files behind it.",
    description = "`{key, kind, label, title, reason, severity, severity_from, first_seen, last_seen, checked, acknowledged, href, events: {count, count_of, rows, href}, sensors: [{name, href}], sessions: [{id, href}], sources: [{address, href}], networks: [{cidr, href}], files: [{sha256, md5, href}], records: [{store, id, href}], rules: [name], facts: [{label, value}], missing: [{what, why}]}`. `events.count` counts events and is null when nothing was counted; `checked` is how often the worker has seen the condition. A row of `events.rows` is a row of the events list with `index`, `href` and `stored`; a row that is no longer stored has only what the alert kept. `missing` says why a reference is empty. An `href` names one page and is empty when there is none.",
    params(("key" = inline(String), Path, description = "The alert's key, percent-encoded.")),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such alert.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn detail(State(state): State<AppState>, Path(key): Path<String>) -> Result<Json<Value>, Failed> {
    let record = state.es.get_doc(ALERT_INDEX, &key).await.map_err(bad_gateway)?;
    let Some(record) = record else { return Err((StatusCode::NOT_FOUND, "no such alert".into())) };
    let text = |name: &str| record[name].as_str().unwrap_or("");
    let finding = match Finding::from_stored(&record) {
        Some(finding) => Some(finding),
        None => of_old_alert(&state, &key, text("Message"), text("Link")).await,
    };
    let mut body = match finding {
        Some(finding) => {
            let stored = stored_events(&state, &finding).await;
            described(&finding, stored)
        }
        // A kind this program no longer raises.
        None => json!({
            "kind": "other", "label": "Alert", "title": text("Message"), "reason": "", "severity": "info",
            "severity_from": "This kind of alert is no longer raised", "href": "", "events": {"count": null, "count_of": "", "rows": [], "href": ""},
            "sensors": [], "sessions": [], "sources": [], "networks": [], "files": [], "records": [], "rules": [], "facts": [],
            "missing": [{"what": "events", "why": "This alert was written before alerts stored what they are about."}],
        }),
    };
    body["key"] = json!(key);
    body["first_seen"] = record["FirstSeen"].clone();
    body["last_seen"] = record["LastSeen"].clone();
    body["checked"] = json!(record["Count"].as_u64().unwrap_or(0));
    body["acknowledged"] = json!(record["Acknowledged"].as_bool().unwrap_or(false));
    Ok(Json(body))
}

/// The finding's events as they are stored now, by id. None when they could
/// not be read, which is not the same as gone.
pub async fn stored_events<K: Kind>(state: &AppState, finding: &Finding<K>) -> Option<HashMap<String, Value>> {
    let ids: Vec<&str> = finding.refs.events.iter().map(|event| event.id.as_str()).collect();
    if ids.is_empty() {
        return Some(HashMap::new());
    }
    let body = json!({"size": ids.len(), "timeout": "5s", "query": {"ids": {"values": ids}}});
    match state.es.search_index(EVENT_INDICES, body).await {
        Ok(answer) if crate::es::shards_failed(&answer) == 0 && answer["timed_out"] != json!(true) => {
            let hits = answer["hits"]["hits"].as_array().cloned().unwrap_or_default();
            Some(hits.into_iter().filter_map(|hit| Some((hit["_id"].as_str()?.to_string(), hit))).collect())
        }
        Ok(_) => None,
        Err(error) => {
            tracing::warn!(%error, "the events of an alert could not be read");
            None
        }
    }
}

pub fn described<K: Kind>(finding: &Finding<K>, stored: Option<HashMap<String, Value>>) -> Value {
    let refs = &finding.refs;
    let mut missing = refs.missing.clone();
    let mut say = |why: &str| missing.push(crate::finding::Missing { what: Part::Events.name().into(), why: why.into() });
    let rows: Vec<Value> = refs
        .events
        .iter()
        .map(|event| {
            let hit = stored.as_ref().and_then(|stored| stored.get(&event.id));
            let mut row = match hit {
                Some(hit) => json!(row_from_hit(hit)),
                None => json!({"id": event.id, "time": event.at, "sensor": event.sensor}),
            };
            row["index"] = json!(hit.and_then(|hit| hit["_index"].as_str()).unwrap_or(&event.index));
            row["stored"] = json!(hit.is_some());
            row["href"] = json!(if hit.is_some() { page::event(&event.id) } else { String::new() });
            row
        })
        .collect();
    let gone = rows.iter().filter(|row| row["stored"] == json!(false)).count();
    if stored.is_none() {
        say("The events could not be read just now. The rows show what was kept of them.");
    } else if gone > 0 {
        say(if gone == rows.len() { "These events are no longer stored. The rows show what was kept of them." } else { "Some of these events are no longer stored." });
    }
    json!({
        "kind": finding.kind.name(),
        "label": finding.kind.label(),
        "title": finding.title,
        "reason": finding.reason,
        "severity": finding.severity,
        "severity_from": finding.severity_from,
        "href": finding.link,
        "events": {"count": finding.event_count, "count_of": finding.event_count_of, "rows": rows, "href": all_events(finding)},
        "sensors": refs.sensors.iter().map(|name| json!({"name": name, "href": page::sensor(name)})).collect::<Vec<_>>(),
        "sessions": refs.sessions.iter().map(|id| json!({"id": id, "href": page::session(id)})).collect::<Vec<_>>(),
        "sources": refs.sources.iter().map(|ip| json!({"address": ip, "href": page::source(ip)})).collect::<Vec<_>>(),
        "networks": refs.networks.iter().map(|cidr| json!({"cidr": cidr, "href": page::network(cidr)})).collect::<Vec<_>>(),
        "files": refs.files.iter().map(|file| json!({"sha256": file.sha256, "md5": file.md5, "href": page::file(&file.sha256)})).collect::<Vec<_>>(),
        "records": refs.records.iter().map(|record| {
            // A run's page belongs to its file: the finding's own link.
            let href = page::record(&record.store, &record.id).unwrap_or_else(|| finding.link.clone());
            json!({"store": record.store, "id": record.id, "href": href})
        }).collect::<Vec<_>>(),
        "rules": refs.rules,
        "facts": refs.facts,
        "missing": missing,
    })
}

/// The page that shows every event behind the finding; empty when none does.
fn all_events<K: Kind>(finding: &Finding<K>) -> String {
    let (refs, filter) = (&finding.refs, &finding.refs.query);
    if !filter.session.is_empty() {
        page::session(&filter.session)
    } else if !filter.cidr.is_empty() {
        page::network(&filter.cidr)
    } else if let Some(file) = refs.files.first() {
        format!("{}/delivered-by", page::file(&file.sha256))
    } else {
        events_page(filter)
    }
}

#[cfg(test)]
#[path = "alert_detail_tests.rs"]
mod tests;
