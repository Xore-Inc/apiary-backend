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
//! It gives way to everyone else: it rests between two batches
//! (`ALERT_REFS_PAUSE_SECONDS`) and ends by itself when Elasticsearch fails
//! several times in a row or its look-ups become much slower than they were at
//! the start ([`Pace`]). The worker goes on without it, and nothing starts it
//! again before the next start of the worker.
//!
//! The way back: the only old value that is replaced is `Link`, and the walk
//! keeps it in `LinkBefore`. `WAY_BACK` as an `_update_by_query` of
//! `dashboard-alert-state-v1` puts it back and takes the references out again.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::alert_findings::{analysis_gone, from_key, llm_flagged, look_up, with_session_events, LOOK_UP_LIMIT};
use crate::audit::AuditEvent;
use crate::es::WriteError;
use crate::finding::{alert_mapping, AlertKind, Finding, Part};
use crate::AppState;

/// Undoes the walk for every alert it changed. The alerts of the worker's own
/// making have no `LinkBefore` and stay.
#[cfg(test)]
const WAY_BACK: &str = r#"{"query": {"exists": {"field": "LinkBefore"}}, "script": {"lang": "painless", "source": "ctx._source.Link = ctx._source.remove('LinkBefore'); for (f in params.fields) ctx._source.remove(f)", "params": {"fields": ["Kind", "Title", "Reason", "Severity", "SeverityFrom", "EventCount", "EventCountOf", "Refs", "RefsVersion", "LookedUpFor", "Affected"]}}}"#;

const ALERT_INDEX: &str = "dashboard-alert-state-v1";
const BATCH: usize = 200;
/// A line in the log after so many batches: the walk can take hours.
const PROGRESS: u64 = 25;

/// How fast the walk goes, and when it ends by itself.
#[derive(Clone, Copy, Debug)]
struct Pace {
    /// The rest between two batches, and after a request that failed: the walk
    /// has time, the searches of the dashboard don't.
    pause: Duration,
    /// So many failures in a row end it. One alone doesn't.
    failures: u32,
    /// So do look-ups that take on average, over the `recent` last ones,
    /// `times` as long as the `first` ones did and at least `slow`.
    first: u32,
    recent: usize,
    times: u32,
    slow: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self { pause: Duration::from_secs(2), failures: 5, first: 300, recent: 100, times: 3, slow: Duration::from_millis(200) }
    }
}

struct Settings {
    write: bool,
    pace: Pace,
}

impl Settings {
    /// A pause that is no number of seconds is an error: the job must not run
    /// at another speed than the one that was asked for.
    fn read(setting: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let write = matches!(setting("ALERT_REFS_WRITE").as_deref().map(str::trim), Some("1" | "true"));
        let mut pace = Pace::default();
        if let Some(pause) = setting("ALERT_REFS_PAUSE_SECONDS").filter(|pause| !pause.trim().is_empty()) {
            let seconds = pause.trim().parse().map_err(|_| anyhow::anyhow!("ALERT_REFS_PAUSE_SECONDS is {pause:?}, not a whole number of seconds"))?;
            pace.pause = Duration::from_secs(seconds);
        }
        Ok(Self { write, pace })
    }
}

/// Watches the look-ups, which are nearly all of the walk's load.
struct Brake {
    pace: Pace,
    failed: u32,
    first: Duration,
    counted: u32,
    recent: VecDeque<Duration>,
}

impl Brake {
    fn new(pace: Pace) -> Self {
        Self { pace, failed: 0, first: Duration::ZERO, counted: 0, recent: VecDeque::new() }
    }

    /// A look-up that was answered. An error ends the walk.
    fn answered(&mut self, took: Duration) -> anyhow::Result<()> {
        self.failed = 0;
        if self.counted < self.pace.first {
            self.first += took;
            self.counted += 1;
            return Ok(());
        }
        self.recent.push_back(took);
        if self.recent.len() > self.pace.recent {
            self.recent.pop_front();
        }
        let (at_first, now) = (self.first / self.pace.first, self.average());
        let slow = self.recent.len() == self.pace.recent && now >= self.pace.slow && now >= at_first * self.pace.times;
        anyhow::ensure!(!slow, "the look-ups became too slow: {} ms on average, {} ms at the start", now.as_millis(), at_first.as_millis());
        Ok(())
    }

    /// A look-up that failed. An error ends the walk.
    fn failed(&mut self, error: &anyhow::Error) -> anyhow::Result<()> {
        self.failed += 1;
        anyhow::ensure!(self.failed < self.pace.failures, "{} look-ups in a row failed, the last one with: {error}", self.failed);
        Ok(())
    }

    /// Of the last look-ups, or of the first while there are no others.
    fn average(&self) -> Duration {
        match self.recent.len() as u32 {
            0 => self.first / self.counted.max(1),
            count => self.recent.iter().sum::<Duration>() / count,
        }
    }
}

/// A request the walk can't go on without: asked again after a rest, until it
/// has failed too often in a row.
async fn insist<T, F: Future<Output = anyhow::Result<T>>>(pace: &Pace, ask: impl Fn() -> F) -> anyhow::Result<T> {
    let mut failed = 0;
    loop {
        let error = match ask().await {
            Ok(answer) => return Ok(answer),
            Err(error) => error,
        };
        failed += 1;
        anyhow::ensure!(failed < pace.failures, "Elasticsearch failed {failed} times in a row, the last time with: {error}");
        tracing::warn!(%error, failed, "refs-backfill asks Elasticsearch again after a rest");
        tokio::time::sleep(pace.pause).await;
    }
}

/// The worker sees an alert again on every pass while its condition lasts, and
/// looks it up itself then.
const LEFT: &str = "now-1h";

/// How many alerts of each kind came to which end.
type Counts = BTreeMap<&'static str, BTreeMap<&'static str, u64>>;

pub async fn refs_backfill(state: AppState) {
    match Settings::read(|name| std::env::var(name).ok()) {
        Ok(settings) => run(&state, settings).await,
        Err(error) => tracing::error!(%error, "refs-backfill did not start"),
    }
}

/// One walk and its report. It returns however the walk ended, and nobody
/// calls it again: the worker's other loops go on.
async fn run(state: &AppState, Settings { write, pace }: Settings) {
    tracing::info!(write, pause_seconds = pace.pause.as_secs(), "refs-backfill started");
    let outcome = walk(state, write, pace).await;
    let (counts, result) = match &outcome {
        Ok(counts) => (json!(counts), "success"),
        Err((counts, error)) => {
            tracing::error!(%error, "refs-backfill ended early; the next start of the worker goes on from here");
            (json!(counts), "error")
        }
    };
    tracing::info!(write, result, %counts, "refs-backfill ended");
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
async fn walk(state: &AppState, write: bool, pace: Pace) -> Result<Counts, (Counts, anyhow::Error)> {
    let mut counts = Counts::new();
    match batches(state, write, pace, &mut counts).await {
        Ok(()) => Ok(counts),
        Err(error) => Err((counts, error)),
    }
}

async fn batches(state: &AppState, write: bool, pace: Pace, counts: &mut Counts) -> anyhow::Result<()> {
    if write {
        // Without these types the first alert would decide them.
        state.es.add_fields(ALERT_INDEX, &alert_mapping()).await?;
    }
    let oldest = insist(&pace, || oldest_event(state)).await?;
    let mut brake = Brake::new(pace);
    let mut after: Option<Value> = None;
    for batch in 1_u64.. {
        let page = insist(&pace, || whole(state, ALERT_INDEX, page_body(after.as_ref()))).await?;
        let hits = page["hits"]["hits"].as_array().cloned().unwrap_or_default();
        let Some(last) = hits.last() else { return Ok(()) };
        after = Some(last["sort"].clone());

        let alerts: Vec<_> = hits
            .iter()
            .filter_map(|hit| Some((hit["_id"].as_str()?, &hit["_source"])))
            .map(|(key, record)| (key, record, AlertKind::of_key(key)))
            .collect();
        let ids: Vec<&str> = alerts.iter().filter_map(|(_, _, kind)| kind.filter(|(kind, _)| *kind == AlertKind::LlmFlagged).map(|(_, id)| id)).collect();
        let analyses = insist(&pace, || analyses(state, &ids)).await?;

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
            // Ends the walk after this alert is stored.
            let mut too_slow = None;
            let finding = if end == TO_LOOK_UP {
                let started = Instant::now();
                let answer = tokio::time::timeout(LOOK_UP_LIMIT, look_up(state, finding)).await;
                match answer.unwrap_or_else(|_| Err(anyhow::anyhow!("no answer within {} s", LOOK_UP_LIMIT.as_secs()))) {
                    Ok(mut finding) => {
                        too_slow = brake.answered(started.elapsed()).err();
                        // Nobody asks again after this.
                        finding.looked_up = true;
                        finding
                    }
                    Err(error) => {
                        // Not stored: the next walk tries it again.
                        tracing::warn!(%error, key, "the events of an old alert could not be read");
                        count(name, "not read, left for the next walk");
                        brake.failed(&error)?;
                        tokio::time::sleep(pace.pause).await;
                        continue;
                    }
                }
            } else {
                finding
            };
            count(name, insist(&pace, || store(state, key, &finding)).await?.unwrap_or(end));
            if let Some(error) = too_slow {
                return Err(error);
            }
        }
        if batch % PROGRESS == 0 {
            tracing::info!(write, counts = %json!(counts), look_up_ms = brake.average().as_millis() as u64, "refs-backfill goes on");
        }
        tokio::time::sleep(pace.pause).await;
    }
    Ok(())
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
