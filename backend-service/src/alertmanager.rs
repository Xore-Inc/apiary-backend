//! APIARY#4477: health alerts as lifecycle events in Alertmanager.
//!
//! The one alert sent is the stall of an ingestion feed (#1750), because it is
//! the one whose recovery can be proven: every index of the feed answered and
//! none of them is stalled. A missing sample is `unknown`, never `resolved`.
//!
//! The notifier records each check ([`observe`]); a separate loop
//! ([`sender_loop`]) posts the recorded state, so neither a stopped receiver
//! nor the webhook holds the other back. A silence is Alertmanager's own and
//! stops the sending only. Off until an administrator switches it on, and
//! without `ALERTMANAGER_URL` there is nothing to switch.
//!
//! Labels are the alert's identity and carry no time, count or recipient.
//! Nothing that reaches Alertmanager names a sensor, an index, an address or
//! anything captured: a feed goes by its code.

use std::time::Duration;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::alert_windows::{self, Window};
use crate::audit::AuditEvent;
use crate::es::{Es, WriteError};
use crate::finding::{AlertKind, Kind};
use crate::trust::{ActorBinding, ActorField};
use crate::AppState;

const INDEX: &str = "dashboard-alertmanager-v1";
const SETTINGS_ID: &str = "settings";
/// The record of the sending itself, beside the webhook's (webhook_delivery).
const DELIVERY_ID: &str = "alertmanager";
/// The creator of the silence that stands for "sending is suppressed".
const MUTE_BY: &str = "apiary-backend";
const MUTE_HOURS: i64 = 48;
/// The creator of the silence that stands for one maintenance window.
const WINDOW_BY: &str = "apiary-backend-window";
/// The creator of the silence that stands for one feed's resolved alert.
const RESOLVED_BY: &str = "apiary-backend-resolved";
const ALERT_NAME: &str = "IngestStalled";
const SEND_EVERY: Duration = Duration::from_secs(60);
/// How long a firing alert stays open in Alertmanager without a refresh.
const FIRING_HOLD_HOURS: i64 = 24;
/// How long a recovery is repeated, so a receiver that was away still hears it.
const RESOLVED_REPEAT_HOURS: i64 = 24;
const MAX_RECIPIENTS: usize = 10;
const MAX_REASON_CHARS: usize = 200;
const MAX_SILENCE_HOURS: i64 = 7 * 24;
const CAS_ATTEMPTS: usize = 3;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// What one check of a feed established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Observed {
    Firing,
    Healthy,
    Unknown,
}

/// Healthy takes an answer from every index; one stall is enough to fire.
pub fn outcome(answered: usize, total: usize, stalled: usize) -> Observed {
    if stalled > 0 {
        Observed::Firing
    } else if total > 0 && answered == total {
        Observed::Healthy
    } else {
        Observed::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Never fired.
    Quiet,
    Firing,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Lifecycle {
    pub kind: String,
    /// The feed's name, shown to the operator only.
    pub feed: String,
    /// The name it goes by outside.
    pub code: String,
    pub status: Status,
    pub observed: Observed,
    pub started_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    /// The last check that could decide anything.
    pub evidence_at: Option<DateTime<Utc>>,
    pub checked_at: DateTime<Utc>,
    pub stalled: usize,
    pub total: usize,
}

/// The record after one check. Only `Healthy` ends a firing alert, and a new
/// stall after that is a new occurrence of the same alert.
pub fn advance(previous: Option<Lifecycle>, feed: &str, code: &str, observed: Observed, stalled: usize, total: usize, now: DateTime<Utc>) -> Lifecycle {
    let mut next = previous.unwrap_or_else(|| Lifecycle {
        kind: "lifecycle".to_string(),
        feed: feed.to_string(),
        code: code.to_string(),
        status: Status::Quiet,
        observed,
        started_at: None,
        resolved_at: None,
        evidence_at: None,
        checked_at: now,
        stalled: 0,
        total,
    });
    next.observed = observed;
    next.checked_at = now;
    next.total = total;
    if observed != Observed::Unknown {
        next.evidence_at = Some(now);
        next.stalled = stalled;
    }
    match (next.status, observed) {
        (Status::Quiet | Status::Resolved, Observed::Firing) => {
            next.status = Status::Firing;
            next.started_at = Some(now);
            next.resolved_at = None;
        }
        (Status::Firing, Observed::Healthy) => {
            next.status = Status::Resolved;
            next.resolved_at = Some(now);
        }
        _ => {}
    }
    next
}

fn document_id(code: &str) -> String {
    format!("{ALERT_NAME}:{code}")
}

/// Records one check of a feed. Best effort: a failed write costs one check.
pub async fn observe(es: &Es, feed: &str, code: &str, answered: usize, total: usize, stalled: usize) {
    let observed = outcome(answered, total, stalled);
    let id = document_id(code);
    for _ in 0..CAS_ATTEMPTS {
        let current = match es.get_doc_meta(INDEX, &id).await {
            Ok(current) => current,
            Err(error) => return tracing::warn!(%error, id, "alert lifecycle read failed; check not recorded"),
        };
        let previous = current.as_ref().and_then(|(doc, ..)| serde_json::from_value(doc.clone()).ok());
        let next = advance(previous, feed, code, observed, stalled, total, Utc::now());
        let doc = json!(next);
        let written = match current {
            Some((_, seq_no, primary_term)) => es.index_doc_cas(INDEX, &id, doc, seq_no, primary_term).await,
            None => es.index_doc_create(INDEX, &id, doc).await,
        };
        match written {
            Ok(()) => return,
            Err(WriteError::Conflict) => continue,
            Err(WriteError::Other(error)) => return tracing::warn!(%error, id, "alert lifecycle write failed"),
        }
    }
}

async fn lifecycles(es: &Es) -> anyhow::Result<Vec<Lifecycle>> {
    let result = es
        .search_index(&[INDEX], json!({"size": 100, "query": {"match_all": {}}}))
        .await?;
    let mut records: Vec<Lifecycle> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|hit| hit["_source"]["kind"] == "lifecycle")
        .filter_map(|hit| serde_json::from_value(hit["_source"].clone()).ok())
        .collect();
    records.sort_by(|a, b| a.code.cmp(&b.code));
    Ok(records)
}

/// An address, and whose account it came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recipient {
    pub address: String,
    pub subject: String,
}

impl Settings {
    fn addresses(&self) -> Vec<String> {
        self.recipients.iter().map(|r| r.address.clone()).collect()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub recipients: Vec<Recipient>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub updated_by: String,
}

async fn settings(es: &Es) -> anyhow::Result<(Settings, Option<(i64, i64)>)> {
    Ok(match es.get_doc_meta(INDEX, SETTINGS_ID).await? {
        Some((doc, seq_no, primary_term)) => (serde_json::from_value(doc)?, Some((seq_no, primary_term))),
        None => (Settings::default(), None),
    })
}

/// A plain address: nothing that could add a second recipient or a header.
fn is_address(text: &str) -> bool {
    let plain = |part: &str, extra: &str| {
        !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
    };
    text.len() <= 254
        && text
            .split_once('@')
            .is_some_and(|(local, domain)| plain(local, ".!#$%&'*+/=?^_`|~-") && plain(domain, ".-"))
}

fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Alertmanager's v2 form of a record, or `None` when there is nothing to say.
fn alert(record: &Lifecycle, recipients: &[String], now: DateTime<Utc>) -> Option<Value> {
    let started = record.started_at?;
    let ends = match record.status {
        Status::Quiet => return None,
        Status::Firing => now + chrono::Duration::hours(FIRING_HOLD_HOURS),
        Status::Resolved => {
            let resolved = record.resolved_at?;
            if now - resolved > chrono::Duration::hours(RESOLVED_REPEAT_HOURS) {
                return None;
            }
            resolved
        }
    };
    let code = &record.code;
    let description = match (record.status, record.observed) {
        (Status::Resolved, _) => format!("Ingestion feed {code} delivers again: every input answered and none is stalled."),
        (_, Observed::Unknown) => format!(
            "Ingestion feed {code} stalled, and the last check could not read all inputs. Recovery is not confirmed since {}.",
            record.evidence_at.map(stamp).unwrap_or_default()
        ),
        _ => format!("{} of {} inputs of ingestion feed {code} stopped delivering.", record.stalled, record.total),
    };
    let mut annotations = json!({
        "summary": format!("Ingestion feed {code}"),
        "description": description,
        "mail_to": recipients.join(", "),
    });
    // The mail says "recovered" only with this; an alert that merely expires
    // in Alertmanager never gets it.
    if record.status == Status::Resolved {
        annotations["recovery"] = json!("confirmed");
    }
    Some(json!({
        "labels": {"alertname": ALERT_NAME, "category": "ingestion", "feed": code},
        "annotations": annotations,
        "startsAt": stamp(started),
        "endsAt": stamp(ends),
    }))
}

fn service_url() -> Option<String> {
    match crate::webhook_url::from_env("ALERTMANAGER_URL") {
        Ok(url) => url.map(|url| url.trim_end_matches('/').to_string()),
        Err(error) => {
            tracing::error!(%error, "Alertmanager disabled: configuration refused");
            None
        }
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("reqwest client")
}

/// Why nothing of an alert goes out now. Decided when sending (and shown), never
/// when observing, so the record is complete whatever this says. A maintenance
/// window is Alertmanager's own silence ([`window_silences`]).
fn suppression(settings: &Settings) -> Option<&'static str> {
    if !settings.enabled {
        Some("Sending is switched off.")
    } else if settings.recipients.is_empty() {
        Some("Nobody receives the mail.")
    } else {
        None
    }
}

/// The ids of the silences this backend holds, and whether one of them still
/// lasts long enough.
async fn own_mutes(client: &reqwest::Client, url: &str, now: DateTime<Utc>) -> anyhow::Result<(Vec<String>, bool)> {
    let silences: Vec<Value> = client.get(format!("{url}/api/v2/silences")).send().await?.error_for_status()?.json().await?;
    let mine: Vec<&Value> = silences
        .iter()
        .filter(|s| s["createdBy"] == MUTE_BY && s["status"]["state"] != "expired")
        .collect();
    let lasting = mine.iter().any(|s| {
        s["endsAt"]
            .as_str()
            .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
            .is_some_and(|at| at.with_timezone(&Utc) - now > chrono::Duration::hours(MUTE_HOURS / 2))
    });
    let ids = mine.iter().filter_map(|s| s["id"].as_str().map(str::to_string)).collect();
    Ok((ids, lasting))
}

/// Alertmanager repeats what it already holds, and reports an alert that
/// expires. While sending is suppressed, a silence stops both.
async fn mute(client: &reqwest::Client, url: &str, now: DateTime<Utc>) -> anyhow::Result<()> {
    if own_mutes(client, url, now).await?.1 {
        return Ok(());
    }
    let held: Vec<Value> = client.get(format!("{url}/api/v2/alerts")).send().await?.error_for_status()?.json().await?;
    if held.is_empty() {
        return Ok(());
    }
    let silence = json!({
        "matchers": [{"name": "alertname", "value": ALERT_NAME, "isRegex": false, "isEqual": true}],
        "startsAt": stamp(now),
        "endsAt": stamp(now + chrono::Duration::hours(MUTE_HOURS)),
        "createdBy": MUTE_BY,
        "comment": "sending is suppressed",
    });
    client.post(format!("{url}/api/v2/silences")).json(&silence).send().await?.error_for_status()?;
    Ok(())
}

/// Whether a maintenance window is for the alerts sent from here. They name no
/// sensor and are never critical.
fn holds_feeds(window: &Window) -> bool {
    window.covers(AlertKind::IngestLag, &[], AlertKind::IngestLag.severity())
}

/// One silence in Alertmanager for each window still to come or running, and
/// none for a window that was cancelled (APIARY#4707). Each ends by itself
/// with its window. The admin's reason stays here.
async fn window_silences(client: &reqwest::Client, url: &str, windows: &[Window], now: DateTime<Utc>) -> anyhow::Result<()> {
    let silences: Vec<Value> = client.get(format!("{url}/api/v2/silences")).send().await?.error_for_status()?.json().await?;
    let mine: Vec<&Value> = silences.iter().filter(|s| s["createdBy"] == WINDOW_BY && s["status"]["state"] != "expired").collect();
    let wanted: Vec<&Window> = windows.iter().filter(|window| !window.over(now) && holds_feeds(window)).collect();
    for window in &wanted {
        if mine.iter().any(|silence| silence["comment"] == window.id.as_str()) {
            continue;
        }
        let silence = json!({
            "matchers": [{"name": "alertname", "value": ALERT_NAME, "isRegex": false, "isEqual": true}],
            "startsAt": stamp(window.starts_at.max(now)),
            "endsAt": stamp(window.ends_at),
            "createdBy": WINDOW_BY,
            "comment": window.id,
        });
        client.post(format!("{url}/api/v2/silences")).json(&silence).send().await?.error_for_status()?;
    }
    for silence in mine {
        if !wanted.iter().any(|window| silence["comment"] == window.id.as_str()) {
            if let Some(id) = silence["id"].as_str().and_then(silence_id) {
                client.delete(format!("{url}/api/v2/silence/{id}")).send().await?.error_for_status()?;
            }
        }
    }
    Ok(())
}

/// The codes of the feeds whose dashboard alert is resolved.
async fn resolved_codes(es: &Es, records: &[Lifecycle]) -> anyhow::Result<Vec<String>> {
    let mut resolved = Vec::new();
    for record in records {
        let key = crate::finding::Finding::new(AlertKind::IngestLag, &record.feed).key();
        if es.get_doc(crate::worker::ALERT_INDEX, &key).await?.is_some_and(|alert| crate::alert_review::silences(&alert)) {
            resolved.push(record.code.clone());
        }
    }
    Ok(resolved)
}

/// A silence in Alertmanager for each feed whose dashboard alert is resolved,
/// and none for one that is open again (APIARY#4709: resolved stays quiet).
async fn resolved_silences(es: &Es, client: &reqwest::Client, url: &str, now: DateTime<Utc>) -> anyhow::Result<()> {
    let wanted = resolved_codes(es, &lifecycles(es).await?).await?;
    let silences: Vec<Value> = client.get(format!("{url}/api/v2/silences")).send().await?.error_for_status()?.json().await?;
    let mine: Vec<&Value> = silences.iter().filter(|s| s["createdBy"] == RESOLVED_BY && s["status"]["state"] != "expired").collect();
    let lasts = |silence: &Value| {
        let ends = silence["endsAt"].as_str().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
        ends.is_some_and(|at| at.with_timezone(&Utc) - now > chrono::Duration::hours(MUTE_HOURS / 2))
    };
    for code in &wanted {
        if mine.iter().any(|s| s["comment"] == code.as_str() && lasts(s)) {
            continue;
        }
        let matcher = |name: &str, value: &str| json!({"name": name, "value": value, "isRegex": false, "isEqual": true});
        let silence = json!({
            "matchers": [matcher("alertname", ALERT_NAME), matcher("feed", code)],
            "startsAt": stamp(now),
            "endsAt": stamp(now + chrono::Duration::hours(MUTE_HOURS)),
            "createdBy": RESOLVED_BY,
            "comment": code,
        });
        client.post(format!("{url}/api/v2/silences")).json(&silence).send().await?.error_for_status()?;
    }
    for silence in mine {
        if !wanted.iter().any(|code| silence["comment"] == code.as_str()) {
            if let Some(id) = silence["id"].as_str().and_then(silence_id) {
                client.delete(format!("{url}/api/v2/silence/{id}")).send().await?.error_for_status()?;
            }
        }
    }
    Ok(())
}

/// Posts the recorded state once, unless sending is suppressed.
async fn send(es: &Es, client: &reqwest::Client, url: &str) -> anyhow::Result<()> {
    let (settings, _) = settings(es).await?;
    let now = Utc::now();
    // Before anything is posted, so a window's alerts are quiet from the start.
    // Windows that cannot be read or silenced do not stop the sending.
    match alert_windows::all(es).await {
        Ok(windows) => {
            if let Err(error) = window_silences(client, url, &windows, now).await {
                tracing::warn!(%error, "maintenance windows could not be applied in Alertmanager");
            }
        }
        Err(error) => tracing::warn!(%error, "maintenance windows could not be read"),
    }
    if let Err(error) = resolved_silences(es, client, url, now).await {
        tracing::warn!(%error, "resolved alerts could not be applied in Alertmanager");
    }
    if suppression(&settings).is_some() {
        return mute(client, url, now).await;
    }
    let alerts: Vec<Value> = lifecycles(es)
        .await?
        .iter()
        .filter_map(|record| alert(record, &settings.addresses(), now))
        .collect();
    if !alerts.is_empty() {
        let attempt = crate::webhook_delivery::deliver(client, &format!("{url}/api/v2/alerts"), &json!(alerts)).await;
        if !attempt.ok {
            tracing::warn!(error = %attempt.error.clone().unwrap_or_default(), "Alertmanager did not accept the alerts");
        }
        crate::webhook_delivery::record(es, DELIVERY_ID, &crate::webhook_delivery::origin_of(url), &attempt).await;
    }
    // After the post, so what goes out carries today's recipients.
    for id in own_mutes(client, url, now).await?.0 {
        client.delete(format!("{url}/api/v2/silence/{id}")).send().await?.error_for_status()?;
    }
    Ok(())
}

/// Runs beside the alert notifier; does nothing without `ALERTMANAGER_URL`.
pub async fn sender_loop(state: AppState) {
    let Some(url) = service_url() else { return };
    let client = client();
    let mut ticker = tokio::time::interval(SEND_EVERY);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if let Err(error) = send(&state.es, &client, &url).await {
            tracing::warn!(%error, "alert state could not be read for Alertmanager");
        }
    }
}

/// The sum of one counter's e-mail series in Alertmanager's metrics.
fn email_counter(metrics: &str, name: &str) -> u64 {
    metrics
        .lines()
        .filter(|line| {
            line.strip_prefix(name).is_some_and(|rest| rest.starts_with('{') && rest.contains("integration=\"email\""))
        })
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .sum::<f64>() as u64
}

async fn get_text(client: &reqwest::Client, url: String) -> Option<String> {
    let response = client.get(url).send().await.ok()?.error_for_status().ok()?;
    response.text().await.ok()
}

/// The words for an alert's state. `unknown` is never shown as recovered.
fn described(record: &Lifecycle) -> (&'static str, &'static str, String) {
    let stalled = format!("{} of {} inputs stopped delivering.", record.stalled, record.total);
    match (record.status, record.observed) {
        (Status::Firing, Observed::Unknown) => (
            "Firing, unconfirmed",
            "yellow",
            "It stalled, and the last check could not read every input.".to_string(),
        ),
        (Status::Firing, _) => ("Firing", "red", stalled),
        (_, Observed::Unknown) => ("Unknown", "gray", "Not every input could be read.".to_string()),
        (Status::Resolved, _) => ("Recovered", "green", "Every input answered and none is stalled.".to_string()),
        (Status::Quiet, _) => ("Healthy", "green", "Every input answered and none is stalled.".to_string()),
    }
}

fn summary_of(configured: bool, reachable: bool, mail_configured: bool, sent: u64, failed: u64) -> String {
    match (configured, reachable, mail_configured) {
        (false, ..) => "Alertmanager is not set up.".to_string(),
        (_, false, _) => "Alertmanager does not answer.".to_string(),
        (_, _, false) => "Alertmanager answers. No mailbox is set up yet, so no mail is sent.".to_string(),
        _ => format!("Alertmanager answers. Mails since it started: {sent} sent, {failed} failed."),
    }
}

/// The service's own answers: whether it is there, whether it has a mailbox
/// to send from, what became of its mails, and its open silences.
async fn service(url: Option<&str>) -> (Value, Vec<Value>) {
    let configured = url.is_some();
    let off = json!({"reachable": false, "mail_configured": false, "mail_sent": 0, "mail_failed": 0,
        "summary": summary_of(configured, false, false, 0, 0)});
    let Some(url) = url else { return (off, Vec::new()) };
    let client = client();
    let Some(status) = get_text(&client, format!("{url}/api/v2/status"))
        .await
        .and_then(|body| serde_json::from_str::<Value>(&body).ok())
    else {
        return (off, Vec::new());
    };
    let metrics = get_text(&client, format!("{url}/metrics")).await.unwrap_or_default();
    let failed = email_counter(&metrics, "alertmanager_notifications_failed_total");
    let sent = email_counter(&metrics, "alertmanager_notifications_total").saturating_sub(failed);
    let mail = status["config"]["original"].as_str().is_some_and(|config| config.contains("email_configs:"));
    let service = json!({
        "reachable": true,
        "mail_configured": mail,
        "mail_sent": sent,
        "mail_failed": failed,
        "summary": summary_of(true, true, mail, sent, failed),
    });
    let silences = get_text(&client, format!("{url}/api/v2/silences"))
        .await
        .and_then(|body| serde_json::from_str::<Vec<Value>>(&body).ok())
        .unwrap_or_default()
        .iter()
        .filter(|silence| silence["status"]["state"] != "expired")
        // The backend's own silences are explained on the feed's row.
        .filter(|silence| ![MUTE_BY, WINDOW_BY, RESOLVED_BY].iter().any(|own| silence["createdBy"] == *own))
        .map(|silence| {
            let feed = silence["matchers"]
                .as_array()
                .and_then(|matchers| matchers.iter().find(|m| m["name"] == "feed"))
                .map(|m| m["value"].clone())
                .unwrap_or(Value::Null);
            json!({
                "id": silence["id"],
                "feed": feed,
                "starts_at": silence["startsAt"],
                "ends_at": silence["endsAt"],
                "by": silence["createdBy"],
                "reason": silence["comment"],
            })
        })
        .collect();
    (service, silences)
}

#[utoipa::path(
    get,
    path = "/api/v1/alert-delivery",
    summary = "Alertmanager sending: settings, service state, alert lifecycles and silences.",
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn overview(State(state): State<AppState>, binding: ActorBinding) -> Result<Json<Value>, (StatusCode, String)> {
    let subject = binding.bind("actor_subject", ActorField::Subject, "")?;
    let (settings, _) = settings(&state.es).await.map_err(bad_gateway)?;
    let records = lifecycles(&state.es).await.map_err(bad_gateway)?;
    let url = service_url();
    let (service, mut silences) = service(url.as_deref()).await;
    for silence in &mut silences {
        let name = match silence["feed"].as_str() {
            Some(code) => records.iter().find(|r| r.code == code).map_or(code, |r| r.feed.as_str()).to_string(),
            None => "Every feed".to_string(),
        };
        silence["feed_name"] = json!(name);
    }
    let now = Utc::now();
    let resolved = resolved_codes(&state.es, &records).await.map_err(bad_gateway)?;
    let held = alert_windows::all(&state.es).await.unwrap_or_default().iter().any(|window| window.open_at(now) && holds_feeds(window));
    let alerts: Vec<Value> = records
        .iter()
        .map(|record| {
            let (label, tone, why) = described(record);
            let mut row = json!(record);
            row["label"] = json!(label);
            row["tone"] = json!(tone);
            row["why"] = json!(why);
            let quiet = resolved.contains(&record.code).then_some("Its alert is resolved: nothing is sent until there is new evidence.");
            row["suppressed"] = json!(suppression(&settings).or(held.then_some("A maintenance window holds it.")).or(quiet));
            row
        })
        .collect();
    let mine = !subject.is_empty() && settings.recipients.iter().any(|r| r.subject == subject);
    Ok(Json(json!({
        "enabled": settings.enabled,
        "recipients": settings.addresses(),
        "mine": mine,
        "service": service,
        "alerts": alerts,
        "silences": silences,
    })))
}

fn bad_gateway(error: anyhow::Error) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

#[derive(Debug, Deserialize)]
pub struct Actor {
    #[serde(default)]
    actor_subject: String,
    #[serde(default)]
    actor_username: String,
}

fn audit(state: &AppState, actor: &(String, String), action: &str, fields: Vec<String>, revision: u64, result: &str) {
    state.audit.log(AuditEvent {
        actor_subject: actor.0.clone(),
        actor_username: actor.1.clone(),
        action: action.to_string(),
        fields,
        revision: revision as i64,
        result: result.to_string(),
        ..Default::default()
    });
}

/// Applies one change to the settings, retried when another lands first.
async fn change_settings(
    state: &AppState,
    actor: &(String, String),
    action: &str,
    change: impl Fn(&mut Settings) -> Result<Vec<String>, (StatusCode, String)>,
) -> Result<(), (StatusCode, String)> {
    for _ in 0..CAS_ATTEMPTS {
        let (mut next, version) = settings(&state.es).await.map_err(bad_gateway)?;
        let fields = change(&mut next)?;
        if fields.is_empty() {
            return Ok(());
        }
        next.revision += 1;
        next.updated_at = stamp(Utc::now());
        next.updated_by = actor.1.clone();
        let doc = json!(next);
        let written = match version {
            Some((seq_no, primary_term)) => state.es.index_doc_cas(INDEX, SETTINGS_ID, doc, seq_no, primary_term).await,
            None => state.es.index_doc_create(INDEX, SETTINGS_ID, doc).await,
        };
        match written {
            Ok(()) => {
                audit(state, actor, action, fields, next.revision, "success");
                return Ok(());
            }
            Err(WriteError::Conflict) => continue,
            Err(WriteError::Other(error)) => return Err(bad_gateway(error)),
        }
    }
    audit(state, actor, action, vec![], 0, "conflict");
    Err((StatusCode::CONFLICT, "the settings changed; try again".to_string()))
}

#[derive(Debug, Deserialize)]
pub struct Sending {
    enabled: bool,
}

#[utoipa::path(
    put,
    path = "/api/v1/alert-delivery",
    summary = "Switch the Alertmanager sending on or off.",
    request_body(content = inline(serde_json::Value), description = "`{enabled}`."),
    responses(
        (status = 204, description = "Saved."),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 409, description = "The settings kept changing.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "The JSON does not have the expected fields; the extractor refused it before the handler ran.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn put_sending(
    State(state): State<AppState>,
    binding: ActorBinding,
    Query(actor): Query<Actor>,
    Json(sending): Json<Sending>,
) -> Result<StatusCode, (StatusCode, String)> {
    let actor = binding.bind_pair(&actor.actor_subject, &actor.actor_username)?;
    change_settings(&state, &actor, "alert-delivery.sending", |settings| {
        if settings.enabled == sending.enabled {
            return Ok(vec![]);
        }
        settings.enabled = sending.enabled;
        Ok(vec![format!("enabled={}", sending.enabled)])
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct RecipientChange {
    address: String,
    send: bool,
}

/// Adds the caller's own address, or removes one.
fn apply_recipient(settings: &mut Settings, subject: &str, address: &str, send: bool) -> Result<Vec<String>, (StatusCode, String)> {
    if !send {
        let before = settings.recipients.len();
        settings.recipients.retain(|r| r.address != address);
        let removed = settings.recipients.len() < before;
        return Ok(removed.then(|| "recipient removed".to_string()).into_iter().collect());
    }
    if !is_address(address) {
        return Err((StatusCode::BAD_REQUEST, "not a plain mail address".to_string()));
    }
    // One address per account: a changed one replaces the old.
    settings.recipients.retain(|r| r.address != address && r.subject != subject);
    if settings.recipients.len() >= MAX_RECIPIENTS {
        return Err((StatusCode::BAD_REQUEST, format!("at most {MAX_RECIPIENTS} recipients")));
    }
    settings.recipients.push(Recipient { address: address.to_string(), subject: subject.to_string() });
    Ok(vec!["recipient added".to_string()])
}

#[utoipa::path(
    put,
    path = "/api/v1/alert-delivery/recipient",
    summary = "Have the alert mail sent to the caller's own address, or stop it for an address.",
    request_body(content = inline(serde_json::Value), description = "`{address, send}`."),
    responses(
        (status = 204, description = "Saved."),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 409, description = "The settings kept changing.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "The JSON does not have the expected fields; the extractor refused it before the handler ran.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn put_recipient(
    State(state): State<AppState>,
    binding: ActorBinding,
    Query(actor): Query<Actor>,
    Json(change): Json<RecipientChange>,
) -> Result<StatusCode, (StatusCode, String)> {
    let actor = binding.bind_pair(&actor.actor_subject, &actor.actor_username)?;
    let address = change.address.trim();
    change_settings(&state, &actor, "alert-delivery.recipient", |settings| {
        apply_recipient(settings, &actor.0, address, change.send)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct NewSilence {
    /// A feed's code; without one, every feed.
    #[serde(default)]
    feed: Option<String>,
    hours: i64,
    reason: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/alert-delivery/silences",
    summary = "Stop the sending of the ingestion alerts for a while; they are still recorded.",
    request_body(content = inline(serde_json::Value), description = "`{feed?, hours, reason}`."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "The JSON does not have the expected fields; the extractor refused it before the handler ran.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn add_silence(
    State(state): State<AppState>,
    binding: ActorBinding,
    Query(actor): Query<Actor>,
    Json(silence): Json<NewSilence>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = binding.bind_pair(&actor.actor_subject, &actor.actor_username)?;
    let reason = silence.reason.trim();
    if reason.is_empty() || reason.chars().count() > MAX_REASON_CHARS || !(1..=MAX_SILENCE_HOURS).contains(&silence.hours) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("a silence needs a reason of at most {MAX_REASON_CHARS} characters and 1 to {MAX_SILENCE_HOURS} hours"),
        ));
    }
    let mut matchers = vec![json!({"name": "alertname", "value": ALERT_NAME, "isRegex": false, "isEqual": true})];
    if let Some(feed) = &silence.feed {
        if !lifecycles(&state.es).await.map_err(bad_gateway)?.iter().any(|record| &record.code == feed) {
            return Err((StatusCode::BAD_REQUEST, "unknown feed".to_string()));
        }
        matchers.push(json!({"name": "feed", "value": feed, "isRegex": false, "isEqual": true}));
    }
    let url = service_url().ok_or_else(|| (StatusCode::BAD_GATEWAY, "Alertmanager is not set up".to_string()))?;
    let now = Utc::now();
    let body = json!({
        "matchers": matchers,
        "startsAt": stamp(now),
        "endsAt": stamp(now + chrono::Duration::hours(silence.hours)),
        "createdBy": actor.1,
        "comment": reason,
    });
    let response = client().post(format!("{url}/api/v2/silences")).json(&body).send().await;
    let target = silence.feed.clone().unwrap_or_else(|| "all".to_string());
    let fields = vec![format!("feed={target}"), format!("hours={}", silence.hours)];
    let id = match response {
        Ok(response) if response.status().is_success() => {
            response.json::<Value>().await.map(|v| v["silenceID"].clone()).unwrap_or(Value::Null)
        }
        _ => {
            audit(&state, &actor, "alert-delivery.silence", fields, 0, "error");
            return Err((StatusCode::BAD_GATEWAY, "Alertmanager did not accept the silence".to_string()));
        }
    };
    audit(&state, &actor, "alert-delivery.silence", fields, 0, "success");
    Ok(Json(json!({"id": id})))
}

/// The id in its canonical form, rebuilt from the number it stands for, so
/// nothing of the request's text reaches the URL.
fn silence_id(id: &str) -> Option<String> {
    let hex: String = id.split('-').collect();
    if id.len() != 36 || hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let n = u128::from_str_radix(&hex, 16).ok()?;
    let h = format!("{n:032x}");
    Some(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

#[utoipa::path(
    delete,
    path = "/api/v1/alert-delivery/silences/{id}",
    summary = "End a silence early.",
    params(("id" = String, Path, description = "The silence's id.")),
    responses(
        (status = 204, description = "Ended."),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn end_silence(
    State(state): State<AppState>,
    binding: ActorBinding,
    Path(id): Path<String>,
    Query(actor): Query<Actor>,
) -> Result<StatusCode, (StatusCode, String)> {
    let actor = binding.bind_pair(&actor.actor_subject, &actor.actor_username)?;
    let id = silence_id(&id).ok_or((StatusCode::BAD_REQUEST, "not a silence id".to_string()))?;
    let url = service_url().ok_or_else(|| (StatusCode::BAD_GATEWAY, "Alertmanager is not set up".to_string()))?;
    let response = client().delete(format!("{url}/api/v2/silence/{id}")).send().await;
    let ended = response.is_ok_and(|response| response.status().is_success());
    let result = if ended { "success" } else { "error" };
    audit(&state, &actor, "alert-delivery.silence-end", vec![id], 0, result);
    if !ended {
        return Err((StatusCode::BAD_GATEWAY, "Alertmanager did not end the silence".to_string()));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(minute: u32) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(&format!("2026-01-01T00:{minute:02}:00Z")).unwrap().to_utc()
    }

    fn step(previous: Option<Lifecycle>, answered: usize, stalled: usize, minute: u32) -> Lifecycle {
        advance(previous, "sensor", "f1", outcome(answered, 2, stalled), stalled, 2, at(minute))
    }

    #[test]
    fn a_missing_sample_is_never_a_recovery() {
        assert_eq!(outcome(1, 2, 0), Observed::Unknown);
        assert_eq!(outcome(0, 2, 0), Observed::Unknown);
        assert_eq!(outcome(1, 2, 1), Observed::Firing);
        assert_eq!(outcome(2, 2, 0), Observed::Healthy);
        let firing = step(None, 2, 1, 0);
        let unknown = step(Some(firing), 1, 0, 1);
        assert_eq!((unknown.status, unknown.observed), (Status::Firing, Observed::Unknown));
        assert_eq!(unknown.evidence_at, Some(at(0)));
        let sent = alert(&unknown, &[], at(1)).unwrap();
        assert_eq!(sent["annotations"].get("recovery"), None);
        assert!(sent["annotations"]["description"].as_str().unwrap().contains("not confirmed"));
    }

    #[test]
    fn one_identity_fires_resolves_once_and_reopens_as_a_new_occurrence() {
        let firing = step(None, 2, 1, 0);
        let again = step(Some(firing.clone()), 2, 2, 1);
        assert_eq!(again.started_at, Some(at(0)));
        let resolved = step(Some(again.clone()), 2, 0, 2);
        let later = step(Some(resolved.clone()), 2, 0, 3);
        assert_eq!((later.status, later.resolved_at), (Status::Resolved, Some(at(2))));

        let labels = |record: &Lifecycle| alert(record, &[], at(3)).unwrap()["labels"].clone();
        assert_eq!(labels(&firing), labels(&again));
        assert_eq!(labels(&firing), labels(&later));
        // The end of a recovery does not move with a retry.
        assert_eq!(alert(&later, &[], at(3)).unwrap()["endsAt"], stamp(at(2)));
        assert_eq!(alert(&later, &[], at(9)).unwrap()["endsAt"], stamp(at(2)));
        assert_eq!(alert(&later, &[], at(3)).unwrap()["annotations"]["recovery"], "confirmed");

        let reopened = step(Some(later), 2, 1, 4);
        assert_eq!((reopened.status, reopened.started_at, reopened.resolved_at), (Status::Firing, Some(at(4)), None));
    }

    #[test]
    fn a_record_survives_the_round_trip_and_a_quiet_feed_sends_nothing() {
        let record = step(None, 2, 1, 0);
        assert_eq!(serde_json::from_value::<Lifecycle>(json!(record)).unwrap(), record);
        assert!(alert(&step(None, 2, 0, 0), &[], at(0)).is_none());
    }

    #[test]
    fn recipients_change_no_label_and_no_name_from_inside_leaves() {
        let record = step(None, 2, 1, 0);
        let one = alert(&record, &["a@example.test".into()], at(0)).unwrap();
        let two = alert(&record, &["b@example.test".into()], at(0)).unwrap();
        assert_eq!(one["labels"], two["labels"]);
        assert!(!one.to_string().contains("sensor"), "{one}");
    }

    #[test]
    fn only_a_plain_address_is_a_recipient() {
        assert!(is_address("ops.team+alerts@example.test"));
        for bad in ["", "a", "a@", "@b", "a@b@c", "a@b.test,c@d.test", "a@b.test\r\nBcc: x@y.test", "Name <a@b.test>", "{{x}}@b.test"] {
            assert!(!is_address(bad), "{bad:?}");
        }
    }

    #[test]
    fn an_account_has_one_address_and_anyone_listed_can_be_removed() {
        let mut settings = Settings::default();
        apply_recipient(&mut settings, "u1", "old@example.test", true).unwrap();
        apply_recipient(&mut settings, "u1", "new@example.test", true).unwrap();
        apply_recipient(&mut settings, "u2", "two@example.test", true).unwrap();
        assert_eq!(settings.addresses(), ["new@example.test", "two@example.test"]);
        assert!(apply_recipient(&mut settings, "u3", "a@b.test,c@d.test", true).is_err());
        assert!(apply_recipient(&mut settings, "u1", "nobody@example.test", false).unwrap().is_empty());
        apply_recipient(&mut settings, "u1", "two@example.test", false).unwrap();
        assert_eq!(settings.addresses(), ["new@example.test"]);
    }

    #[test]
    fn mail_outcomes_are_read_from_the_metrics() {
        let metrics = "alertmanager_notifications_total{integration=\"email\",receiver_name=\"a\"} 3\n\
                       alertmanager_notifications_total{integration=\"webhook\"} 9\n\
                       alertmanager_notifications_failed_total{integration=\"email\",reason=\"other\"} 1\n";
        assert_eq!(email_counter(metrics, "alertmanager_notifications_total"), 3);
        assert_eq!(email_counter(metrics, "alertmanager_notifications_failed_total"), 1);
    }

    /// An Alertmanager that keeps the silences it is given.
    async fn fake_alertmanager() -> (String, std::sync::Arc<std::sync::Mutex<Vec<Value>>>) {
        let held = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let seen = held.clone();
        let app = axum::Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri, body: String| {
            let held = seen.clone();
            async move {
                let mut held = held.lock().unwrap();
                match (method.as_str(), uri.path()) {
                    ("GET", "/api/v2/silences") => axum::Json(json!(*held)),
                    ("POST", "/api/v2/silences") => {
                        let mut silence: Value = serde_json::from_str(&body).unwrap();
                        silence["id"] = json!(format!("00000000-0000-0000-0000-{:012}", held.len()));
                        silence["status"] = json!({"state": "active"});
                        held.push(silence);
                        axum::Json(json!({}))
                    }
                    ("DELETE", path) => {
                        held.retain(|silence| !path.ends_with(silence["id"].as_str().unwrap()));
                        axum::Json(json!({}))
                    }
                    _ => axum::Json(json!([])),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, held)
    }

    /// APIARY#4709: resolving the dashboard's alert also quiets the mail.
    #[tokio::test]
    async fn a_feed_whose_alert_is_resolved_is_silenced_until_it_is_open_again() {
        let store = crate::alert_windows::tests::Store::start().await;
        let es = Es::connect(&store.url).unwrap();
        let (url, held) = fake_alertmanager().await;
        observe(&es, "sensor", "f1", 2, 2, 1).await;
        let key = crate::alert_findings::ingest_lag("sensor", &[], 2).key();
        let review = |state: &str| store.put(crate::worker::ALERT_INDEX, &key, json!({"Key": key, "Review": {"state": state}}));
        let mine = || held.lock().unwrap().iter().filter(|s| s["createdBy"] == "apiary-backend-resolved").cloned().collect::<Vec<_>>();

        review("resolved");
        send(&es, &client(), &url).await.unwrap();
        send(&es, &client(), &url).await.unwrap();
        let silences = mine();
        assert_eq!(silences.len(), 1, "one silence, not one a pass: {silences:?}");
        assert!(silences[0]["matchers"].to_string().contains("\"f1\""), "{silences:?}");
        // It is the backend's own: the page explains the feed, not a silence
        // somebody would have to end.
        assert!(service(Some(&url)).await.1.is_empty());
        assert_eq!(resolved_codes(&es, &lifecycles(&es).await.unwrap()).await.unwrap(), ["f1"]);

        review("unassigned");
        send(&es, &client(), &url).await.unwrap();
        assert!(mine().is_empty());
    }

    /// Against a real Elasticsearch and Alertmanager with a local mail sink:
    /// `E2E_ES_URL=... ALERTMANAGER_URL=... cargo test e2e -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "needs a local Elasticsearch and Alertmanager"]
    async fn e2e_against_a_real_alertmanager() {
        let es = Es::connect(&std::env::var("E2E_ES_URL").unwrap()).unwrap();
        let url = service_url().expect("ALERTMANAGER_URL");
        let client = client();
        // Longer than the 30 s Alertmanager waits before a group's first mail.
        let wait = || tokio::time::sleep(Duration::from_secs(40));
        // A change in a known group goes out after its 5 minute interval.
        let interval = || tokio::time::sleep(Duration::from_secs(300));
        let settings = json!({"enabled": true, "recipients": [{"address": "ops@example.test", "subject": "s"}], "revision": 1});
        es.index_doc(INDEX, SETTINGS_ID, settings).await.unwrap();

        observe(&es, "sensor", "feed-1", 2, 2, 1).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        send(&es, &client, &url).await.unwrap();
        wait().await;
        // A missing sample keeps it firing.
        observe(&es, "sensor", "feed-1", 1, 2, 0).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        send(&es, &client, &url).await.unwrap();
        wait().await;
        let (state, _) = service(Some(&url)).await;
        println!("after firing: {state}");
        assert_eq!((state["mail_configured"].clone(), state["mail_sent"].clone()), (json!(true), json!(1)));

        observe(&es, "sensor", "feed-1", 2, 2, 0).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        send(&es, &client, &url).await.unwrap();
        interval().await;
        send(&es, &client, &url).await.unwrap();
        wait().await;
        let (state, _) = service(Some(&url)).await;
        println!("after recovery: {state}");
        assert_eq!((state["mail_sent"].clone(), state["mail_failed"].clone()), (json!(2), json!(0)));

        // A silence stops the mail, not the record.
        let silence = json!({"matchers": [{"name": "alertname", "value": ALERT_NAME, "isRegex": false, "isEqual": true}],
            "startsAt": stamp(Utc::now()), "endsAt": stamp(Utc::now() + chrono::Duration::hours(1)),
            "createdBy": "tester", "comment": "maintenance"});
        assert!(client.post(format!("{url}/api/v2/silences")).json(&silence).send().await.unwrap().status().is_success());
        observe(&es, "portbridge", "feed-3", 1, 1, 1).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        send(&es, &client, &url).await.unwrap();
        wait().await;
        let (state, silences) = service(Some(&url)).await;
        assert_eq!(state["mail_sent"], json!(2));
        assert_eq!(silences.len(), 1, "{silences:?}");
        assert_eq!(silences[0]["by"], "tester");
        let records = lifecycles(&es).await.unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].status, Status::Firing);
        println!("silenced: {silences:?}");

        // Switched off: what Alertmanager holds is neither repeated nor reported.
        let id = silences[0]["id"].as_str().unwrap().to_string();
        client.delete(format!("{url}/api/v2/silence/{id}")).send().await.unwrap();
        let off = json!({"enabled": false, "recipients": [{"address": "ops@example.test", "subject": "s"}], "revision": 2});
        es.index_doc(INDEX, SETTINGS_ID, off).await.unwrap();
        send(&es, &client, &url).await.unwrap();
        let sent_before = service(Some(&url)).await.0["mail_sent"].clone();
        interval().await;
        let (state, silences) = service(Some(&url)).await;
        assert_eq!(state["mail_sent"], sent_before);
        assert!(silences.is_empty(), "the own silence is not listed");
        assert_eq!(own_mutes(&client, &url, Utc::now()).await.unwrap().0.len(), 1);
    }

    #[test]
    fn a_silence_id_cannot_leave_its_path() {
        let id = "0b6f7a1c-2d3e-4f50-9a1b-2c3d4e5f6a7b";
        assert_eq!(silence_id(id).as_deref(), Some(id));
        assert_eq!(silence_id("../../-/reload"), None);
        assert_eq!(silence_id("0b6f7a1c2d3e4f509a1b2c3d4e5f6a7b0000"), None);
    }
}
