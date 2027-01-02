//! One record per attempt of an analyzer in a run (APIARY#4697, APIARY#4708):
//! when it was queued, started and ended, what the host's readiness check said
//! when it was let in, and whether the host's clean-up afterwards was verified.
//!
//! The child of a run shows its current attempt only, and a retry starts it
//! over. The record of the attempt before stays in `WorkbenchRun::attempt_log`,
//! written in the same step as the retry.
//!
//! A clean-up counts as verified only by the host's own receipt for that job
//! (`<job>.cleanup` beside the result, written after the reset). A finished
//! analysis, a later attempt's receipt or a later readiness probe never
//! verifies it. The outcome is shown, it holds nothing back.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::analyzer_readiness::{self as readiness, ReadinessReport};
use crate::workbench_domain::{is_terminal_state, WorkbenchChild, WorkbenchRun};

/// The rules an attempt is let in by. Raise it when they change.
pub const ADMISSION_POLICY: &str = "admission-1";
/// How long after its end an attempt waits for the host's receipt.
const RECEIPT_WAIT: Duration = Duration::hours(1);
const MAX_REASON_CHARS: usize = 300;
const MAX_CHECKS: usize = 8;

pub const PASSED: &str = "passed";
pub const FAILED: &str = "failed";
pub const PENDING: &str = "pending";
pub const UNMEASURED: &str = "unmeasured";
pub const NOT_APPLICABLE: &str = "not_applicable";

/// What was known about the environment when the attempt was let in.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Admission {
    pub policy: String,
    /// Changes when the host's verified set-up for this route does. Opaque.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub environment: String,
    /// When the host checked; empty without a report.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub observed_at: String,
    /// "fresh", "stale", "missing" or "not_applicable".
    pub observation: String,
    /// Passed, failed, unmeasured or not applicable.
    pub isolation: String,
    /// "admitted" or "refused".
    pub decision: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Cleanup {
    /// Pending, passed, failed, unmeasured or not applicable.
    pub state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub checked_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Attempt {
    pub analyzer_id: String,
    pub number: i64,
    pub queued_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub started_at: String,
    /// "host": the host's own time. "observed": when this service first saw it,
    /// which is up to a polling interval late.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub started_source: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub finished_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub finished_source: String,
    /// APIARY#4708: when this service first saw the finished result, which is when
    /// its report could be opened. Only for a completed attempt. There is no
    /// "first evidence" time: no analyzer reports one.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub report_ready_at: String,
    /// The outcome; empty while the attempt is open.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub job: String,
    pub admission: Admission,
    pub cleanup: Cleanup,
}

/// The routes that start a guest, each of whose hosts writes a receipt.
fn guest_route(analyzer_id: &str) -> bool {
    matches!(analyzer_id, "linux-sandbox" | "windows-sandbox" | "browser-check" | "windows-ghosts" | "cape")
}

fn time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

/// The admission of one attempt, from the readiness report as it is now.
pub fn admission(child: &WorkbenchChild, report: Option<&ReadinessReport>, now: DateTime<Utc>, admitted: bool) -> Admission {
    let route = child.analyzer_id.as_str();
    let mut out = Admission {
        policy: ADMISSION_POLICY.into(),
        decision: if admitted { "admitted" } else { "refused" }.into(),
        ..Default::default()
    };
    if !guest_route(route) {
        out.observation = NOT_APPLICABLE.into();
        out.isolation = NOT_APPLICABLE.into();
        return out;
    }
    out.isolation = UNMEASURED.into();
    let Some(report) = report else {
        out.observation = "missing".into();
        return out;
    };
    out.observed_at = report.probed_at.clone();
    out.environment = environment_revision(child, report);
    if !readiness::is_fresh(report, now) {
        out.observation = "stale".into();
        return out;
    }
    out.observation = "fresh".into();
    // The Browser-only check runs on the Windows sandbox's bridge.
    let bridge_route = if route == "browser-check" { "windows-sandbox" } else { route };
    let mut bridges = report.isolation.values().filter(|b| b.route == bridge_route).peekable();
    if bridges.peek().is_some() {
        out.isolation = if bridges.all(|b| b.verified) { PASSED } else { FAILED }.into();
    }
    out
}

/// A hash over what the host verified for this route and these options. Not
/// over times or drop counters, which change on every probe.
fn environment_revision(child: &WorkbenchChild, report: &ReadinessReport) -> String {
    let route = if child.analyzer_id == "browser-check" { "windows-sandbox" } else { child.analyzer_id.as_str() };
    let options = child.run_options.clone().unwrap_or_default();
    let mut bridges: Vec<_> = report
        .isolation
        .iter()
        .filter(|(_, b)| b.route == route)
        .map(|(name, b)| json!([name, b.verified, b.failures]))
        .collect();
    bridges.sort_by_key(Value::to_string);
    let named = |list: &std::collections::HashMap<String, std::collections::HashMap<String, readiness::RouteProbe>>, key: &str| {
        list.get(route).and_then(|l| l.get(key)).map(|p| p.ready)
    };
    let image = report.image_inventory.get(route).and_then(|l| l.get(&options.guest_image)).map(|i| i.image_sha256.clone());
    let facts = json!([
        report.routes.get(route).map(|r| r.ready),
        bridges,
        named(&report.network_modes, &options.network_mode),
        named(&report.guest_images, &options.guest_image),
        image,
    ]);
    Sha256::digest(facts.to_string()).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Opens the record of a child's current attempt, when it is queued or retried.
pub fn open(run: &mut WorkbenchRun, index: usize, admission: Admission) {
    let child = &run.children[index];
    run.attempt_log.push(Attempt {
        analyzer_id: child.analyzer_id.clone(),
        number: child.attempts,
        queued_at: child.created_at.clone(),
        admission,
        ..Default::default()
    });
}

/// The child's current attempt never reached a host: nothing to clean up.
pub fn never_started(run: &mut WorkbenchRun, index: usize) {
    let child = &run.children[index];
    if let Some(attempt) = run.attempt_log.iter_mut().find(|a| a.analyzer_id == child.analyzer_id && a.number == child.attempts) {
        attempt.cleanup = Cleanup { state: NOT_APPLICABLE.into(), reason: "no guest was started".into(), ..Default::default() };
    }
}

/// Whether a host result belongs to attempt `number`, queued at `queued_at`
/// and followed by the next attempt at `until`. A result that names its attempt
/// is matched by that. One that does not is matched by when the host took the
/// request, and by its end only when it says nothing about that: a slow earlier
/// attempt that ends during the next one is not the next one's result.
pub fn is_result_of(result: &Value, number: i64, queued_at: &str, until: Option<&str>) -> bool {
    if let Some(named) = result["attempt"].as_i64().filter(|n| *n > 0) {
        return named == number;
    }
    let taken = ["requested_at", "completed_at"].iter().find_map(|field| time(result[*field].as_str().unwrap_or("")));
    let (Some(taken), Some(queued)) = (taken, time(queued_at)) else { return false };
    // Hosts write whole seconds.
    let slack = Duration::seconds(1);
    taken >= queued - slack && until.and_then(time).is_none_or(|until| taken < until - slack)
}

/// Brings the records up to date with the children, the hosts' results and the
/// receipts. True when a record changed.
///
/// `result_for(analyzer, attempt, queued_at, until)` finds an attempt's result,
/// `receipt(job)` reads the host's receipt for a job.
pub fn track(
    run: &mut WorkbenchRun,
    now: DateTime<Utc>,
    result_for: impl Fn(&str, i64, &str, Option<&str>) -> Option<Value>,
    receipt: impl Fn(&str) -> Option<Value>,
) -> bool {
    let before = run.attempt_log.clone();
    let stamp = now.to_rfc3339();
    for child in &run.children {
        let Some(attempt) = run
            .attempt_log
            .iter_mut()
            .find(|a| a.analyzer_id == child.analyzer_id && a.number == child.attempts && a.finished_at.is_empty())
        else {
            continue;
        };
        if attempt.started_at.is_empty() {
            if child.analyzer_id == "deterministic" {
                // Runs inside the request that queues it.
                attempt.started_at = attempt.queued_at.clone();
                attempt.started_source = "host".into();
            } else if !child.started_at.is_empty() {
                attempt.started_at = child.started_at.clone();
                attempt.started_source = "observed".into();
            } else if child.state == "running" {
                attempt.started_at = stamp.clone();
                attempt.started_source = "observed".into();
            }
        }
        if !is_terminal_state(&child.state) {
            continue;
        }
        attempt.state = child.state.clone();
        attempt.reason = child.reason.chars().take(MAX_REASON_CHARS).collect();
        attempt.job = child.job.clone();
        attempt.finished_at = stamp.clone();
        attempt.finished_source = "observed".into();
        if child.state == "completed" {
            attempt.report_ready_at = stamp.clone();
        }
        if !attempt.job.is_empty() {
            if let Some(result) = result_for(&attempt.analyzer_id, attempt.number, &attempt.queued_at, None) {
                take_host_times(attempt, &result, now);
            }
        }
        if attempt.cleanup.state.is_empty() {
            attempt.cleanup = cleanup_at_end(attempt);
        }
    }
    let next_queued: Vec<Option<String>> = run
        .attempt_log
        .iter()
        .map(|a| run.attempt_log.iter().find(|b| b.analyzer_id == a.analyzer_id && b.number == a.number + 1).map(|b| b.queued_at.clone()))
        .collect();
    let id = run.id.clone();
    // A CAPE result names no job: its receipt is named after the sample.
    let cape_receipt = run
        .children
        .iter()
        .find(|c| c.analyzer_id == "cape")
        .map(|c| if c.target_hash.is_empty() { &run.payload_sha256 } else { &c.target_hash })
        .filter(|sha| !sha.is_empty())
        .map(|sha| format!("cape-{sha}"));
    for (attempt, until) in run.attempt_log.iter_mut().zip(next_queued) {
        if attempt.cleanup.state != PENDING {
            continue;
        }
        // The host may end a run this service has given up on.
        if attempt.job.is_empty() {
            if let Some(result) = result_for(&attempt.analyzer_id, attempt.number, &attempt.queued_at, until.as_deref()) {
                attempt.job = result["job"].as_str().unwrap_or("").to_string();
            }
        }
        let job = match &cape_receipt {
            Some(job) if attempt.analyzer_id == "cape" => job.as_str(),
            _ => attempt.job.as_str(),
        };
        let read = Some(job).filter(|job| !job.is_empty()).and_then(&receipt);
        if let Some(cleanup) = read.and_then(|value| from_receipt(&value, job, &id, attempt.number, &attempt.queued_at)) {
            attempt.cleanup = cleanup;
        } else if time(&attempt.finished_at).is_none_or(|end| now > end + RECEIPT_WAIT) {
            attempt.cleanup = Cleanup {
                state: UNMEASURED.into(),
                reason: "the host reported no clean-up for this attempt".into(),
                ..Default::default()
            };
        }
    }
    run.cleanup_pending = run.attempt_log.iter().any(|a| a.cleanup.state == PENDING);
    run.attempt_log != before
}

/// The host's own times, where they fit into this attempt.
fn take_host_times(attempt: &mut Attempt, result: &Value, now: DateTime<Utc>) {
    let Some(queued) = time(&attempt.queued_at) else { return };
    let slack = Duration::seconds(1);
    let host = |field: &str| time(result[field].as_str().unwrap_or("")).filter(|at| *at >= queued - slack && *at <= now + slack);
    let (started, finished) = (host("started_at"), host("completed_at"));
    if let (Some(started), Some(finished)) = (started, finished) {
        if finished >= started {
            attempt.started_at = started.max(queued).to_rfc3339();
            attempt.started_source = "host".into();
            attempt.finished_at = finished.to_rfc3339();
            attempt.finished_source = "host".into();
        }
    }
}

fn cleanup_at_end(attempt: &Attempt) -> Cleanup {
    let (state, reason) = if !guest_route(&attempt.analyzer_id) {
        (NOT_APPLICABLE, "this analyzer starts no guest")
    } else if attempt.started_at.is_empty()
        && attempt.job.is_empty()
        && matches!(attempt.state.as_str(), "cancelled" | "skipped" | "timed_out")
    {
        // Given up while it was still waiting: the request was withdrawn.
        (NOT_APPLICABLE, "no guest was started")
    } else {
        (PENDING, "waiting for the host's clean-up check")
    };
    Cleanup { state: state.into(), reason: reason.into(), ..Default::default() }
}

/// The outcome a receipt proves, or None when it is not this attempt's.
fn from_receipt(value: &Value, job: &str, run_id: &str, number: i64, queued_at: &str) -> Option<Cleanup> {
    let other_run = value["run_id"].as_str().is_some_and(|id| !id.is_empty() && id != run_id);
    let other_attempt = value["attempt"].as_i64().is_some_and(|n| n > 0 && n != number);
    if value["version"].as_i64() != Some(1) || value["job"].as_str() != Some(job) || other_run || other_attempt {
        return None;
    }
    let checked_at = time(value["checked_at"].as_str()?)?;
    // A receipt that names no run is an earlier attempt's when it is older.
    if time(queued_at).is_some_and(|queued| checked_at < queued) {
        return None;
    }
    let checks = value["checks"].as_object().filter(|c| !c.is_empty() && c.len() <= MAX_CHECKS)?;
    let mut failed: Vec<&str> = Vec::new();
    for (name, passed) in checks {
        if name.len() > 40 || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return None;
        }
        if passed.as_bool() != Some(true) {
            failed.push(name);
        }
    }
    let (state, reason) = match failed.is_empty() {
        true => (PASSED, String::new()),
        false => (FAILED, format!("not confirmed: {}", failed.join(", ").replace('_', " "))),
    };
    Some(Cleanup { state: state.into(), checked_at: checked_at.to_rfc3339(), reason })
}

#[cfg(test)]
#[path = "run_attempts_tests.rs"]
mod tests;
