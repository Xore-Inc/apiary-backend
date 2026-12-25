//! `refs-backfill`: gives the alerts from before APIARY#5328 the references
//! that can still be found, so that a session, address or file leads back to
//! them too.
//!
//! One walk, then the loop ends. It is in no stack by default, and without
//! `ALERT_REFS_WRITE=1` it only counts what it would do. A write is conditional
//! on the version that was read, and touches neither `Acknowledged`, `Count`,
//! `FirstSeen`, `LastSeen` nor `LastNotified`, nor the message that was sent.
//! `RefsVersion` is the bookmark: a second walk finds only what the first left.
//! It also takes the alerts whose events the worker never came to look up
//! (`LookedUpFor` is empty) and no longer sees.
//!
//! The way back: the only old value that is replaced is `Link`, and the walk
//! keeps it in `LinkBefore`. `WAY_BACK` as an `_update_by_query` of
//! `dashboard-alert-state-v1` puts it back and takes the references out again.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use serde_json::{json, Value};

use crate::alert_findings::{analysis_gone, from_key, llm_flagged, look_up, with_session_events};
use crate::audit::AuditEvent;
use crate::es::WriteError;
use crate::finding::{alert_mapping, AlertKind, Finding, Part};
use crate::AppState;

/// Undoes the walk for every alert it changed. The alerts of the worker's own
/// making have no `LinkBefore` and stay.
#[cfg(test)]
const WAY_BACK: &str = r#"{"query": {"exists": {"field": "LinkBefore"}}, "script": {"lang": "painless", "source": "ctx._source.Link = ctx._source.remove('LinkBefore'); for (f in params.fields) ctx._source.remove(f)", "params": {"fields": ["Kind", "Title", "Reason", "Severity", "SeverityFrom", "EventCount", "EventCountOf", "Refs", "RefsVersion", "LookedUpFor"]}}}"#;

const ALERT_INDEX: &str = "dashboard-alert-state-v1";
const BATCH: usize = 200;
/// The rest between two batches: the walk has time, the searches of the
/// dashboard don't.
const PAUSE: Duration = Duration::from_secs(2);

/// The worker sees an alert again on every pass while its condition lasts, and
/// looks it up itself then.
const LEFT: &str = "now-1h";

/// How many alerts of each kind came to which end.
type Counts = BTreeMap<&'static str, BTreeMap<&'static str, u64>>;

pub async fn refs_backfill(state: AppState) {
    let write = matches!(std::env::var("ALERT_REFS_WRITE").as_deref().map(str::trim), Ok("1" | "true"));
    let outcome = walk(&state, write, PAUSE).await;
    let (counts, result) = match &outcome {
        Ok(counts) => (json!(counts), "success"),
        Err((counts, error)) => {
            tracing::error!(%error, "refs-backfill stopped; the next start goes on from here");
            (json!(counts), "error")
        }
    };
    tracing::info!(write, %counts, "refs-backfill ended");
    if write {
        state.audit.log(AuditEvent {
            actor_subject: "worker:refs-backfill".into(),
            actor_username: "refs-backfill".into(),
            action: "alerts.references_added".into(),
            fields: vec![counts.to_string()],
            result: result.into(),
            ..Default::default()
        });
    }
}

/// The alerts without references or not looked up yet, newest first. Neither sort field ever
/// changes, so the walk passes each alert once.
fn page_body(after: Option<&Value>) -> Value {
    let mut body = json!({
        "size": BATCH,
        "query": {"bool": {"should": [{"bool": {"must_not": [{"exists": {"field": "RefsVersion"}}]}}, {"bool": {"filter": [{"term": {"LookedUpFor": ""}}, {"range": {"LastSeen": {"lt": LEFT}}}]}}], "minimum_should_match": 1}},
        "sort": [{"FirstSeen": {"order": "desc", "unmapped_type": "date"}}, {"Key": {"order": "asc", "unmapped_type": "keyword"}}],
    });
    if let Some(after) = after {
        body["search_after"] = after.clone();
    }
    body
}

async fn whole(state: &AppState, index: &str, body: Value) -> anyhow::Result<Value> {
    let answer = state.es.search_index(&[index], body).await?;
    anyhow::ensure!(crate::es::shards_failed(&answer) == 0, "{index} was only partly read");
    Ok(answer)
}

/// The analyses of one batch by id, the newest where there are several.
async fn analyses(state: &AppState, ids: &[&str]) -> anyhow::Result<HashMap<String, Value>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let body = json!({
        "size": ids.len(), "query": {"terms": {"analysis_id": ids}}, "collapse": {"field": "analysis_id"},
        "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
    });
    let mut answer = whole(state, "llm-analysis", body).await?;
    let hits = answer["hits"]["hits"].as_array_mut().map(std::mem::take).unwrap_or_default();
    Ok(hits.into_iter().filter_map(|mut hit| Some((hit["_source"]["analysis_id"].as_str()?.to_string(), hit["_source"].take()))).collect())
}

/// The time of the oldest stored event: what is older has lost its events.
async fn oldest_event(state: &AppState) -> anyhow::Result<Option<chrono::DateTime<chrono::Utc>>> {
    let answer = whole(state, "honeypot-v2-*", json!({"size": 0, "aggs": {"oldest": {"min": {"field": "@timestamp"}}}})).await?;
    Ok(answer["aggregations"]["oldest"]["value"].as_f64().and_then(|millis| chrono::DateTime::from_timestamp_millis(millis as i64)))
}

/// The walk. An error comes with what was done before it.
async fn walk(state: &AppState, write: bool, pause: Duration) -> Result<Counts, (Counts, anyhow::Error)> {
    let mut counts = Counts::new();
    match batches(state, write, pause, &mut counts).await {
        Ok(()) => Ok(counts),
        Err(error) => Err((counts, error)),
    }
}

async fn batches(state: &AppState, write: bool, pause: Duration, counts: &mut Counts) -> anyhow::Result<()> {
    if write {
        // Without these types the first alert would decide them.
        state.es.add_fields(ALERT_INDEX, &alert_mapping()).await?;
    }
    let oldest = oldest_event(state).await?;
    let mut after: Option<Value> = None;
    loop {
        let page = whole(state, ALERT_INDEX, page_body(after.as_ref())).await?;
        let hits = page["hits"]["hits"].as_array().cloned().unwrap_or_default();
        let Some(last) = hits.last() else { return Ok(()) };
        after = Some(last["sort"].clone());

        let alerts: Vec<_> = hits
            .iter()
            .filter_map(|hit| Some((hit["_id"].as_str()?, &hit["_source"])))
            .map(|(key, record)| (key, record, AlertKind::of_key(key)))
            .collect();
        let ids: Vec<&str> = alerts.iter().filter_map(|(_, _, kind)| kind.filter(|(kind, _)| *kind == AlertKind::LlmFlagged).map(|(_, id)| id)).collect();
        let analyses = analyses(state, &ids).await?;

        for (key, record, kind) in alerts {
            let mut count = |kind: &'static str, end: &'static str| *counts.entry(kind).or_default().entry(end).or_default() += 1;
            let Some((kind, subject)) = kind else {
                count("unknown", "left as it is");
                continue;
            };
            let name = kind.spec().name;
            let text = |field: &str| record[field].as_str().unwrap_or("");
            let (finding, end) = if let Some(finding) = Finding::from_stored(record) {
                (finding, TO_LOOK_UP)
            } else if kind == AlertKind::LlmFlagged {
                match analyses.get(subject) {
                    None => (analysis_gone(kind, subject, text("Message"), text("Link")), "analysis gone"),
                    Some(source) => of_analysis(source, oldest),
                }
            } else {
                // Its own time is close to that of the record behind it.
                let finding = from_key(kind, subject, text("Message"), text("Link")).made_by("alert", text("FirstSeen"));
                let end = if finding.has(Part::Files) { TO_LOOK_UP } else { "from its key" };
                (finding, end)
            };
            if !write {
                count(name, end);
                continue;
            }
            let finding = if end == TO_LOOK_UP {
                match look_up(state, finding).await {
                    Ok(mut finding) => {
                        // Nobody asks again after this.
                        finding.looked_up = true;
                        finding
                    }
                    Err(error) => {
                        // Not stored: the next walk tries it again.
                        tracing::warn!(%error, key, "the events of an old alert could not be read");
                        count(name, "not read, left for the next walk");
                        continue;
                    }
                }
            } else {
                finding
            };
            count(name, store(state, key, &finding).await?.unwrap_or(end));
        }
        tokio::time::sleep(pause).await;
    }
}

const TO_LOOK_UP: &str = "events looked up";

/// The finding of a stored analysis, and whether its events are worth a search.
fn of_analysis(source: &Value, oldest: Option<chrono::DateTime<chrono::Utc>>) -> (Finding, &'static str) {
    let finding = llm_flagged(source);
    let at = source["@timestamp"].as_str().and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok());
    let expired = at.is_some_and(|at| oldest.is_none_or(|oldest| at < oldest));
    if finding.has(Part::Sessions) && expired {
        return (with_session_events(finding, &Value::Null), "events expired");
    }
    (finding, TO_LOOK_UP)
}

/// Writes the references into the alert as it is now. Some(why) when another
/// writer was first: then the alert has its references, or gets them later.
async fn store(state: &AppState, key: &str, finding: &Finding) -> anyhow::Result<Option<&'static str>> {
    const CHANGED: &str = "changed meanwhile";
    let Some((mut record, seq_no, primary_term)) = state.es.get_doc_meta(ALERT_INDEX, key).await? else { return Ok(Some("gone meanwhile")) };
    let mut finding = finding.clone();
    match Finding::from_stored(&record) {
        Some(known) if record["LookedUpFor"] == "" => finding = finding.keeping(&known),
        Some(_) => return Ok(Some(CHANGED)),
        None => {
            record["LinkBefore"] = record["Link"].take();
            record["Link"] = json!(finding.link);
        }
    }
    if let (Some(record), Value::Object(fields)) = (record.as_object_mut(), finding.stored()) {
        record.extend(fields);
    }
    match state.es.index_doc_cas(ALERT_INDEX, key, record, seq_no, primary_term).await {
        Ok(()) => Ok(None),
        Err(WriteError::Conflict) => Ok(Some(CHANGED)),
        Err(WriteError::Other(error)) => Err(error),
    }
}

#[cfg(test)]
#[path = "alert_refs_tests.rs"]
mod tests;
