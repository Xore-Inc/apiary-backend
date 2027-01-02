//! `GET /api/v1/dns/history` (APIARY#4734): what the runs the caller may open
//! recorded about DNS names, by name, type, data and origin, with when it was
//! first and last seen and in how many records.
//!
//! The runs are chosen before anything is read or counted, as for related runs,
//! so a run outside that scope changes no number. A record is counted once,
//! however many runs reach it. CAPE keeps one record per sample, whoever ran
//! it last: it is read for a run only if it is the one that run was finished
//! with, never one written after. Nothing is stored:
//! the history is read from the run records, which keeps their retention, and a
//! record written again changes no count. A viewer's names and data are
//! withheld before anything is compared or counted.
//!
//! Only sandbox records are read. Only a recorded answer of the real internet
//! links to an address or a name.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;

use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::{count, TimeDisplay};
use crate::dns_evidence::{cape_observations, sandbox_observations, Observation, Seen};
use crate::es::Es;
use crate::run_viewer::{error, text, Failure};
use crate::services_control::urlencode;
use crate::trust::VerifiedActor;
use crate::workbench_domain::{WorkbenchChild, WorkbenchRun, MAX_RUNS};
use crate::AppState;

const PAGE_SIZE: usize = 20;

const SANDBOX_FIELDS: &[&str] = &[
    "sandbox.network_summary.dns_queries",
    "sandbox.netgw.mode",
    "sandbox.network",
    "sandbox.network_mode",
    "sandbox.started_at",
    "sandbox.completed_at",
];
const CAPE_FIELDS: &[&str] = &[
    "cape.netgw.mode",
    "cape.network",
    "cape.network_mode",
    "cape.started_at",
    "cape.completed_at",
    "cape.report.network.dns",
    "cape.report.network.domains",
];

/// One stored record and the newest run that reaches it.
struct Read<'a> {
    run: &'a WorkbenchRun,
    observations: Vec<Observation>,
}

/// Whether the sample's CAPE record is the one this child was finished with:
/// written between its start and its end (to the second, as the run's own
/// reconciliation reads it). A record without these times is nobody's.
fn finished_with(child: &WorkbenchChild, record: &Value) -> bool {
    let time = |value: &str| DateTime::parse_from_rfc3339(value).ok();
    let slack = chrono::Duration::seconds(1);
    match (time(&child.created_at), time(text(record, "completed_at")), time(&child.updated_at)) {
        (Some(started), Some(written), Some(ended)) => written >= started - slack && written <= ended + slack,
        _ => false,
    }
}

/// The records of `runs` (newest first), and of no other run.
async fn read<'a>(es: &Es, runs: &'a [WorkbenchRun]) -> anyhow::Result<Vec<Read<'a>>> {
    let (mut sandbox, mut cape) = (BTreeMap::new(), BTreeMap::new());
    for run in runs {
        for child in &run.children {
            if child.analyzer_id == "cape" {
                // Kept by the sample's checksum: only a finished child of this
                // run stands for having produced it.
                if child.state == "completed" {
                    cape.entry(format!("cape:{}", run.payload_sha256.to_ascii_lowercase())).or_insert_with(Vec::new).push((run, child));
                }
            } else if !child.job.is_empty() && crate::payload_runs::SANDBOX_ANALYZERS.contains(&child.analyzer_id.as_str()) {
                sandbox.entry(format!("sandbox:{}", child.job)).or_insert(run);
            }
        }
    }
    let (sandboxes, capes) = tokio::try_join!(
        crate::run_related::fetch(es, "sandbox-analysis-v1", "_id", sandbox.keys().cloned().collect(), SANDBOX_FIELDS),
        crate::run_related::fetch(es, "cape-analysis-v1", "_id", cape.keys().cloned().collect(), CAPE_FIELDS),
    )?;
    let mut out = Vec::new();
    for hit in sandboxes {
        if let Some(run) = sandbox.get(text(&hit, "_id")) {
            out.push(Read { run, observations: sandbox_observations(&hit["_source"]["sandbox"]) });
        }
    }
    for hit in capes {
        let record = &hit["_source"]["cape"];
        let reached = cape.get(text(&hit, "_id")).and_then(|of| of.iter().find(|(_, child)| finished_with(child, record)));
        if let Some((run, _)) = reached {
            out.push(Read { run, observations: cape_observations(record) });
        }
    }
    Ok(out)
}

/// A recorded text as this request may read it: the same as the answer's own
/// rule, applied here because rows are compared and counted by it.
fn shown(raw: String, viewer: bool) -> String {
    if !viewer {
        return raw;
    }
    let text = crate::canary_values::blank_now(&raw).into_owned();
    let text = crate::typed_password::without(&text).unwrap_or(text);
    crate::own_addresses::Ours::configured().replaced(&text, crate::viewer_rule::OURS).unwrap_or(text)
}

/// What one name, address or text is compared by.
fn key(value: &str) -> String {
    match value.trim().parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => crate::dns_name::classify(value).key().unwrap_or_else(|| value.to_string()),
    }
}

/// Where the data of a row leads: a recorded real answer only, and never to an
/// address of ours or of an internal network.
fn link(rtype: &str, data: &str, seen: Seen) -> String {
    if seen != Seen::Resolved || crate::own_addresses::Ours::configured().replaced(data, "").is_some() {
        return String::new();
    }
    match rtype {
        "A" | "AAAA" => match data.parse::<IpAddr>() {
            Ok(ip) if crate::run_exports::public(ip) => format!("/sources/{}", ip.to_string().replace(':', "%3A")),
            _ => String::new(),
        },
        "CNAME" => match crate::dns_name::classify(data) {
            crate::dns_name::Name::Host(host) => format!("/ioc/domain/{}", urlencode(&host)),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

struct Row {
    name: String,
    data: String,
    first: Option<DateTime<Utc>>,
    last: Option<DateTime<Utc>>,
    records: u64,
    run_id: String,
    sha256: String,
}

/// `name`: only what was recorded about this one name.
fn answer(records: &[Read], name: &str, page: usize, viewer: bool, full: bool, time: &TimeDisplay) -> Value {
    let wanted = (!name.trim().is_empty()).then(|| key(name.trim()));
    let mut newest: Vec<&Read> = records.iter().collect();
    newest.sort_by(|a, b| b.run.created_at.cmp(&a.run.created_at).then_with(|| b.run.id.cmp(&a.run.id)));
    let mut rows: BTreeMap<(String, String, String, &str), (Seen, Row)> = BTreeMap::new();
    for record in newest {
        // One record counts once for a row, however often it says the same.
        let mut counted = HashSet::new();
        for one in &record.observations {
            let (recorded, data) = (shown(one.name.clone(), viewer), shown(one.data.clone(), viewer));
            let named = key(&recorded);
            if wanted.as_ref().is_some_and(|wanted| *wanted != named) {
                continue;
            }
            let at = DateTime::parse_from_rfc3339(&one.at).ok().map(|at| at.with_timezone(&Utc));
            let id = (named, one.rtype.to_ascii_uppercase(), key(&data), one.seen.origin().0);
            let first_here = counted.insert(id.clone());
            let row = &mut rows
                .entry(id)
                .or_insert_with(|| {
                    (one.seen, Row { name: recorded, data, first: at, last: at, records: 0, run_id: record.run.id.clone(), sha256: record.run.payload_sha256.clone() })
                })
                .1;
            row.records += u64::from(first_here);
            row.first = [row.first, at].into_iter().flatten().min();
            row.last = [row.last, at].into_iter().flatten().max();
        }
    }
    let mut rows: Vec<_> = rows.into_iter().collect();
    rows.sort_by(|a, b| b.1 .1.last.cmp(&a.1 .1.last).then_with(|| a.0.cmp(&b.0)));
    let total = rows.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = page.clamp(1, pages);
    let written = |at: Option<DateTime<Utc>>| at.map(|at| time.absolute(&at.to_rfc3339())).unwrap_or_default();
    let shown_rows: Vec<Value> = rows
        .iter()
        .skip((page - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .enumerate()
        .map(|(at, ((_, rtype, _, _), (seen, row)))| {
            json!({
                "id": format!("{page}-{at}"),
                "name": row.name,
                "type": rtype,
                "data": row.data,
                "data_href": link(rtype, &row.data, *seen),
                "origin": seen.origin().0,
                "origin_label": seen.origin().1,
                "first_seen": written(row.first),
                "last_seen": written(row.last),
                "records": row.records,
                "records_text": if row.records == 1 { "1 record".to_string() } else { format!("{} records", count(row.records)) },
                "run_href": format!("/payloads/{}/runs?run={}", row.sha256, row.run_id),
            })
        })
        .collect();
    let runs: BTreeSet<&str> = records.iter().map(|record| record.run.id.as_str()).collect();
    json!({
        "basis": format!(
            "From the sandbox records of the runs you may open{}. The network sensors' DNS records are not in it, nor is a CAPE record that a later analysis of the same sample has replaced. A question is no answer, and an answer from the simulated internet says nothing about the real one.",
            if full { format!(" (the newest {} runs)", count(MAX_RUNS as u64)) } else { String::new() }
        ),
        "runs_read": runs.len(),
        "rows": shown_rows,
        "pager": {"page": page, "pages": pages, "total": total, "size": PAGE_SIZE},
        "empty_text": if wanted.is_some() { "No run you may open recorded this name." } else { "No run you may open recorded a DNS name." },
    })
}

#[derive(Deserialize, Default, Debug)]
pub struct HistoryQuery {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub tz: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/dns/history",
    summary = "What the sandbox records of the runs the caller may open say about DNS names, by name, type, data and origin (APIARY#4734).",
    params(
        ("name" = inline(Option<String>), Query, description = "Only this name, compared by its comparison form (capitals, root dot, `xn--`)."),
        ("page" = inline(Option<usize>), Query, description = "1-based page; 20 rows each."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{basis, runs_read, rows: [{id, name, type, data, data_href, origin (query-only|negative|recorded|synthetic|unknown-origin), origin_label, first_seen, last_seen, records, records_text, run_href}], pager: {page, pages, total, size}, empty_text}`. Only runs the caller may open are read and counted; `data_href` is set for a recorded real answer only.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn history(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<Value>, Failure> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let scope = crate::workbench_api::run_list_scope(verified, &actor);
    let failed = |err: anyhow::Error| error(StatusCode::BAD_GATEWAY, err.to_string());
    let runs = crate::workbench_es::list_runs_in_scope(&state.es, scope, "", MAX_RUNS, None, crate::workbench_es::Archived::Include).await.map_err(failed)?;
    let records = read(&state.es, &runs).await.map_err(failed)?;
    let time = crate::preferences::time_display(&state, verified.map(|v| v.subject.as_str()), q.tz.as_deref()).await;
    let name = q.name.as_deref().unwrap_or("");
    Ok(Json(answer(&records, name, q.page.unwrap_or(1), crate::credential_view::accounts_only(), runs.len() == MAX_RUNS, &time)))
}

#[cfg(test)]
#[path = "dns_history_tests.rs"]
mod tests;
