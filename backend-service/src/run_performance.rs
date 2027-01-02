//! Where the time of the workbench's attempts goes (APIARY#4708): waiting,
//! working and in all, per analyzer, from the record each attempt keeps
//! (`run_attempts`).
//!
//! The run store holds at most `MAX_RUNS` runs, so the attempts are read in one
//! scoped query and the percentiles are exact. An attempt counts where its time
//! is known: every figure says how many attempts it comes from, and what is
//! missing or cannot be right is counted beside it, never filled in.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

use crate::run_attempts::Attempt;
use crate::trust::VerifiedActor;
use crate::workbench_domain::{WorkbenchRun, MAX_RUNS};
use crate::AppState;

/// What the rows are split by, beside the analyzer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SplitBy {
    Nothing,
    Recipe,
    Kind,
    Size,
}

#[derive(Deserialize, Default, Debug)]
pub struct PerformanceQuery {
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub by: Option<String>,
}

/// The half-open window `[from, to)` an attempt is queued in.
struct Window {
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

impl Window {
    fn parse(q: &PerformanceQuery, now: DateTime<Utc>) -> Result<Self, String> {
        // The same checks and messages as every other window.
        crate::store_window::window_clause("queued_at", q.since.as_deref(), q.from.as_deref(), q.to.as_deref())?;
        let instant = |text: &Option<String>| text.as_deref().and_then(time);
        let (from, to) = (instant(&q.from), instant(&q.to));
        if from.is_some() || to.is_some() {
            return Ok(Self { from, to });
        }
        let since = q.since.as_deref().filter(|s| !s.is_empty() && *s != "all").and_then(|text| {
            let (digits, unit) = text.split_at(text.len() - 1);
            let seconds = match unit {
                "s" => 1,
                "m" => 60,
                "h" => 3600,
                "d" => 86_400,
                _ => 604_800,
            };
            now.checked_sub_signed(Duration::seconds(digits.parse::<i64>().ok()? * seconds))
        });
        Ok(Self { from: since, to: None })
    }

    fn holds(&self, at: DateTime<Utc>) -> bool {
        self.from.is_none_or(|from| at >= from) && self.to.is_none_or(|to| at < to)
    }
}

fn time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

/// One kind of duration over a group of attempts.
#[derive(Default)]
struct Spans {
    seconds: Vec<f64>,
    /// Of `seconds`: at least one end is when this service saw it.
    approximate: usize,
    missing: usize,
    /// The end lies before the start: clocks that disagree. Not in the figures.
    excluded: usize,
}

impl Spans {
    fn add(&mut self, start: &str, end: &str, approximate: bool) {
        match (time(start), time(end)) {
            (Some(start), Some(end)) if end >= start => {
                self.seconds.push((end - start).num_milliseconds() as f64 / 1000.0);
                self.approximate += usize::from(approximate);
            }
            (Some(_), Some(_)) => self.excluded += 1,
            _ => self.missing += 1,
        }
    }

    fn answer(mut self) -> Value {
        self.seconds.sort_by(f64::total_cmp);
        let at = |q: f64| percentile(&self.seconds, q);
        json!({
            "count": self.seconds.len(),
            "p50_seconds": at(0.50),
            "p95_seconds": at(0.95),
            "p50_text": at(0.50).map(span_text),
            "p95_text": at(0.95).map(span_text),
            "approximate": self.approximate,
            "missing": self.missing,
            "excluded": self.excluded,
        })
    }
}

/// The smallest value that `q` of the values do not exceed (nearest rank): a
/// duration that really occurred, also with few of them.
fn percentile(sorted: &[f64], q: f64) -> Option<f64> {
    let rank = (q * sorted.len() as f64).ceil() as usize;
    sorted.get(rank.max(1) - 1).copied()
}

fn span_text(seconds: f64) -> String {
    let whole = seconds.round() as i64;
    match whole {
        0 if seconds > 0.0 => "under 1 s".into(),
        0..=59 => format!("{whole} s"),
        60..=3599 => format!("{} min {} s", whole / 60, whole % 60),
        _ => format!("{} h {} min", whole / 3600, whole % 3600 / 60),
    }
}

#[derive(Default)]
struct Group {
    name: String,
    attempts: usize,
    retries: usize,
    open: usize,
    outcomes: BTreeMap<String, usize>,
    waiting: Spans,
    working: Spans,
    total: Spans,
    report: Spans,
}

/// The size bands of the split by sample size, smallest first, each with the
/// size it starts below.
const SIZE_BANDS: [(u64, &str); 4] = [
    (64 << 10, "under 64 KB"),
    (1 << 20, "64 KB to 1 MB"),
    (10 << 20, "1 MB to 10 MB"),
    (u64::MAX, "10 MB and more"),
];

/// A run's group within its analyzer: where it sorts, its label, and the id that
/// keeps two selections of one name apart.
fn split_value(run: &WorkbenchRun, by: SplitBy) -> (usize, String, String) {
    let name = match by {
        SplitBy::Nothing => String::new(),
        SplitBy::Kind => run.payload_kind.clone(),
        SplitBy::Recipe if run.recipe_name.is_empty() => "no saved selection".into(),
        SplitBy::Recipe => {
            return (0, format!("{} (revision {})", run.recipe_name, run.recipe_revision), run.recipe_id.clone());
        }
        SplitBy::Size if run.url.is_some() => return (SIZE_BANDS.len() + 1, "web address".into(), String::new()),
        SplitBy::Size => match run.payload_bytes {
            None => return (SIZE_BANDS.len(), "size not recorded".into(), String::new()),
            Some(bytes) => {
                let at = SIZE_BANDS.iter().position(|(below, _)| bytes < *below).unwrap_or(SIZE_BANDS.len() - 1);
                return (at, SIZE_BANDS[at].1.into(), String::new());
            }
        },
    };
    (0, name, String::new())
}

fn add_attempt(group: &mut Group, attempt: &Attempt) {
    group.attempts += 1;
    group.retries += usize::from(attempt.number > 1);
    let started_seen = attempt.started_source == "observed";
    let finished_seen = attempt.finished_source == "observed";
    if attempt.finished_at.is_empty() {
        // Still going: how long it has waited or worked is not its duration.
        group.open += 1;
        if !attempt.started_at.is_empty() {
            group.waiting.add(&attempt.queued_at, &attempt.started_at, started_seen);
        }
        return;
    }
    *group.outcomes.entry(attempt.state.clone()).or_default() += 1;
    if attempt.started_at.is_empty() && matches!(attempt.state.as_str(), "cancelled" | "timed_out") {
        // Given up while waiting: a measured wait, and no work to measure.
        group.waiting.add(&attempt.queued_at, &attempt.finished_at, finished_seen);
        return;
    }
    group.waiting.add(&attempt.queued_at, &attempt.started_at, started_seen);
    group.working.add(&attempt.started_at, &attempt.finished_at, started_seen || finished_seen);
    if attempt.state == "completed" {
        group.total.add(&attempt.queued_at, &attempt.finished_at, finished_seen);
        // Always as this service saw it.
        group.report.add(&attempt.queued_at, &attempt.report_ready_at, true);
    }
}

/// The answer over `runs`, which the caller has already scoped.
fn answer(runs: &[WorkbenchRun], window: &Window, by: SplitBy) -> Value {
    let mut groups: BTreeMap<(String, (usize, String, String)), Group> = BTreeMap::new();
    let mut first_result = Spans::default();
    let (mut attempts, mut without_record, mut counted_runs) = (0, 0, 0);
    for run in runs {
        let mut in_window = false;
        for attempt in &run.attempt_log {
            if !time(&attempt.queued_at).is_some_and(|at| window.holds(at)) {
                continue;
            }
            in_window = true;
            attempts += 1;
            let group = groups.entry((attempt.analyzer_id.clone(), split_value(run, by))).or_default();
            if let Some(child) = run.children.iter().find(|c| c.analyzer_id == attempt.analyzer_id) {
                group.name.clone_from(&child.display_name);
            }
            add_attempt(group, attempt);
        }
        counted_runs += usize::from(in_window);
        let run_in_window = time(&run.created_at).is_some_and(|at| window.holds(at));
        if run_in_window {
            // Attempts from before the record was kept.
            let made: i64 = run.children.iter().map(|c| c.attempts).sum();
            without_record += usize::try_from(made).unwrap_or(0).saturating_sub(run.attempt_log.len());
        }
        // From the run's start to the first result somebody can open, over all
        // its analyzers and attempts.
        if run_in_window && !run.attempt_log.is_empty() {
            let first = run
                .attempt_log
                .iter()
                .filter(|a| a.state == "completed")
                .filter_map(|a| Some((time(&a.finished_at)?, a)))
                .min_by_key(|(at, _)| *at);
            match first {
                Some((_, a)) => first_result.add(&run.created_at, &a.finished_at, a.finished_source == "observed"),
                None => first_result.missing += 1,
            }
        }
    }
    // Selections that share a label are numbered, the same in every analyzer's rows.
    let mut same_label: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, (_, label, id)) in groups.keys() {
        same_label.entry(label.clone()).or_default().insert(id.clone());
    }
    let rows: Vec<Value> = groups
        .into_iter()
        .map(|((analyzer_id, (_, label, id)), g)| {
            let ids = &same_label[&label];
            let split = match ids.iter().position(|other| *other == id) {
                Some(at) if ids.len() > 1 => format!("{label}, selection {} of {}", at + 1, ids.len()),
                _ => label,
            };
            json!({
                "analyzer_id": analyzer_id,
                "display_name": if g.name.is_empty() { analyzer_id.clone() } else { g.name },
                "split": split,
                "attempts": g.attempts,
                "retries": g.retries,
                "open": g.open,
                "outcomes": g.outcomes,
                "waiting": g.waiting.answer(),
                "working": g.working.answer(),
                "total": g.total.answer(),
                "report": g.report.answer(),
            })
        })
        .collect();
    json!({
        "runs": counted_runs,
        "attempts": attempts,
        "without_record": without_record,
        "rows": rows,
        "first_result": first_result.answer(),
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/analysis/performance",
    summary = "How long the workbench's attempts waited and worked, per analyzer: p50 and p95 with the number of attempts behind each, and what is missing (APIARY#4708).",
    params(
        ("since" = inline(Option<String>), Query, description = "Attempts queued in this window: `all`, or a duration such as `24h` or `7d`. from/to replace it."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339, inclusive."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339, exclusive."),
        ("by" = inline(Option<String>), Query, description = "Split each analyzer further: `recipe` (saved selection and its revision), `kind` (payload kind) or `size` (sample size band)."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards. The caller's own runs; a verified administrator's include every account's."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No valid service token (or, on the Workbench, no actor identity).", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn performance(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Query(q): Query<PerformanceQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let actor = crate::workbench_api::require_actor(&headers)
        .map_err(|(status, message)| (status, message.0["error"].as_str().unwrap_or("refused").to_string()))?;
    let scope = crate::workbench_api::run_list_scope(verified.as_ref().map(|Extension(v)| v), &actor);
    let window = Window::parse(&q, Utc::now()).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let by = match q.by.as_deref().unwrap_or("") {
        "" => SplitBy::Nothing,
        "recipe" => SplitBy::Recipe,
        "kind" => SplitBy::Kind,
        "size" => SplitBy::Size,
        _ => return Err((StatusCode::BAD_REQUEST, "by takes recipe, kind or size".into())),
    };
    // By the run's own scope, archived ones too. Not by the window: an attempt
    // is retried after its run was made.
    let runs = crate::workbench_es::list_runs_in_scope(&state.es, scope, "", MAX_RUNS, None, crate::workbench_es::Archived::Include)
        .await
        .map_err(|error| {
            tracing::error!(%error, "analysis performance: run store read failed");
            (StatusCode::BAD_GATEWAY, "store unavailable".to_string())
        })?;
    Ok(Json(answer(&runs, &window, by)))
}

#[cfg(test)]
#[path = "run_performance_tests.rs"]
mod tests;
