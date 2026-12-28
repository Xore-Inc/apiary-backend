//! Two runs of the same sample with different settings, submitted together
//! (APIARY#4674, apiary-dashboard#672): `/api/v1/workbench/comparisons`.
//!
//! The group only organises. Each side is an ordinary run: it passes the same
//! checks (`workbench_orchestrator::prepare`), counts toward the same limits
//! and is handed to its route by the same code (`dispatch`), so nothing starts
//! here that a single run could not start.
//!
//! - Both runs are stored before either starts. The group document is written
//!   first, create-only, under an id made of the account and the client's
//!   operation id, and holds both planned runs; an interrupted submit is
//!   finished from it, with the same two run ids.
//! - One run at a time: a route's request folder holds one request per sample,
//!   and results of the second run must not be mixed with the first's. The
//!   second is held until every analyzer of the first has ended, however it
//!   ended. A held run already counts toward the account's limits.
//! - A held run is started once: whoever moves its stage from `waiting` to
//!   `starting` hands it over. If that process dies in between, the run times
//!   out and can be retried; it never runs twice.
//!
//! [`group_loop`] finishes interrupted submits and starts held runs, under the
//! account that submitted the group. The end of the first run triggers it: the
//! host writes the result into a folder this service watches ([`watch`]), and a
//! cancel or a refresh that ends the run calls [`run_seen`]. A slow regular check
//! covers what was missed, such as a restart or a timeout. It has to run where
//! the request folders are writable (`WORKER_LOOPS` of the mounted service).

use std::collections::BTreeMap;

use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::audit::AuditEvent;
use crate::caller_limits::{self, Kind, Refusal};
use crate::es::{Es, WriteError};
use crate::host_fs::{host, HostFs, Root};
use crate::run_options::{self, RunOptions, RunPrivacy};
use crate::run_viewer::{error, Failure};
use crate::trust::VerifiedActor;
use crate::workbench_domain::{self as domain, RunComparison, WorkbenchChild, WorkbenchRun, WorkbenchSelection};
use crate::workbench_es::{self, RunScope, UpdateRunError, RUNS_INDEX};
use crate::workbench_orchestrator::{self as orchestrator, CreateRunError, CreateRunRequest, Prepared};
use crate::AppState;

pub const GROUPS_INDEX: &str = "dashboard-workbench-comparisons-v1";
const SCHEMA_VERSION: i64 = 1;
/// Exactly two for now.
const MEMBERS: [&str; 2] = ["a", "b"];
/// The routes whose results name their run, so two runs of one sample can be
/// told apart (`workbench_orchestrator::belongs_to_run`).
const ROUTES: &[&str] = &[run_options::LINUX_ROUTE, run_options::WINDOWS_ROUTE, run_options::BROWSER_ROUTE];
const MAX_NAME_CHARS: usize = 80;
/// The longest the second run waits for the first.
const LONGEST_HOLD: Duration = Duration::hours(24);
/// A start that took longer than this was interrupted.
const LONGEST_START: Duration = Duration::minutes(2);
/// The safety net under the triggers.
const CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);
/// Files that arrive together are looked at once.
const SETTLE: std::time::Duration = std::time::Duration::from_secs(1);
/// Groups whose runs have left the store are looked for once a day.
const TIDY_EVERY: u64 = 288;
/// Where a host reports the end of an analysis: results, and requests it
/// could not run (`.request.failed`, `.request.rejected`).
const WATCHED: &[Root] = &[
    Root::SandboxResults,
    Root::WindowsSandboxResults,
    Root::WindowsSandboxRequests,
    Root::GhidraResults,
    Root::GhidraRequests,
    Root::RevdeckResults,
    Root::RevdeckRequests,
];
static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct VariantBody {
    label: String,
    recipe_id: String,
    recipe_revision: i64,
    recipe_name: String,
    analyzers: Vec<WorkbenchSelection>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct GroupBody {
    /// Made by the client once per comparison: sending it again finds the same group.
    #[serde(skip_serializing)]
    operation_id: String,
    name: String,
    payload_sha256: String,
    target_url: String,
    url_mode: String,
    tools: Vec<crate::run_tools::ToolRef>,
    privacy: RunPrivacy,
    variants: Vec<VariantBody>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
struct Member {
    member: String,
    label: String,
    run_id: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
struct Group {
    schema_version: i64,
    id: String,
    owner: String,
    /// Digest of the submitted settings: the same operation id with other
    /// settings is a mistake, not a repeat.
    fingerprint: String,
    name: String,
    payload_sha256: String,
    created_at: String,
    /// `creating` until both runs are stored, then `created`.
    stage: String,
    members: Vec<Member>,
    differences: Vec<Value>,
    unchanged: Vec<Value>,
    #[serde(skip_serializing_if = "String::is_empty")]
    cancelled_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    cancelled_by: String,
    /// The two runs as they will be stored; dropped once they are.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    plan: Vec<WorkbenchRun>,
}

fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

fn group_id(owner: &str, operation: &str) -> String {
    format!("cmp_{}", digest(&format!("comparison\0{owner}\0{operation}")))
}

fn member_run_id(group: &str, member: &str) -> String {
    format!("run_{}", digest(&format!("{group}\0{member}")))
}

fn valid_group_id(id: &str) -> bool {
    id.strip_prefix("cmp_").is_some_and(|rest| rest.len() == 64 && rest.chars().all(|c| c.is_ascii_hexdigit()))
}

fn valid_operation(id: &str) -> bool {
    (16..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// A short name on one line.
fn line(text: &str, or: &str) -> Result<String, String> {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() > MAX_NAME_CHARS || text.chars().any(char::is_control) {
        return Err(format!("a name has at most {MAX_NAME_CHARS} characters"));
    }
    Ok(if text.is_empty() { or.to_string() } else { text })
}

fn log(actor: &str, action: &str, target: &str, result: &str) {
    tracing::info!(account = %actor, action, target, result, "workbench comparison");
}

fn audit(state: &AppState, verified: Option<&VerifiedActor>, actor: &str, action: &str, fields: Vec<String>, result: &str) {
    log(actor, action, &fields.join(" "), result);
    state.audit.log(AuditEvent {
        actor_subject: verified.map(|v| v.subject.clone()).unwrap_or_default(),
        actor_username: actor.into(),
        action: action.into(),
        fields,
        result: result.into(),
        ..Default::default()
    });
}

// ---------------------------------------------------------------- settings

/// One setting as people read it.
#[derive(Clone, Debug, PartialEq)]
struct Setting {
    label: String,
    value: String,
}

fn words(key: &str) -> String {
    // The unit stands beside the value (`value_text`).
    let key = key.strip_suffix("_seconds").or_else(|| key.strip_suffix("_ms")).unwrap_or(key);
    let text = key.replace(['_', '.'], " ");
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}

fn value_text(key: &str, value: &Value) -> String {
    match value {
        Value::Bool(on) => if *on { "on" } else { "off" }.into(),
        Value::Number(n) if key.ends_with("_seconds") => format!("{n} s"),
        Value::Number(n) if key.ends_with("_ms") => format!("{n} ms"),
        Value::String(text) if text.is_empty() => "not set".into(),
        Value::String(text) => text.clone(),
        Value::Array(items) if items.is_empty() => "none".into(),
        Value::Array(items) => items.iter().map(|item| value_text("", item)).collect::<Vec<_>>().join(", "),
        Value::Null => "not set".into(),
        other => other.to_string(),
    }
}

/// The label the run dialog shows for a choice, or the value itself.
fn choice_text(route: &str, key: &str, value: &Value) -> String {
    let id = value.as_str().unwrap_or("");
    run_options::route_spec(route)
        .and_then(|spec| {
            let choices = match key {
                "guest_image" => spec.guest_images,
                "network_mode" => spec.network_modes,
                "tor_exit_country" => spec.tor_countries,
                "browser" => spec.browsers,
                "start_location" => spec.start_locations,
                "interactivity" => spec.interactivity,
                "locale" => spec.locales,
                "software_set" => spec.software_sets,
                _ => return None,
            };
            choices.iter().find(|choice| choice.id == id).map(|choice| choice.label.to_string())
        })
        .unwrap_or_else(|| value_text(key, value))
}

/// Every setting of a variant by a stable key. The sandbox's settings share
/// one key whatever its route, so that two routes compare setting by setting.
fn settings_of(selections: &[WorkbenchSelection]) -> BTreeMap<String, Setting> {
    let mut out = BTreeMap::new();
    for selection in selections {
        let route = selection.analyzer_id.as_str();
        let sandbox = ROUTES.contains(&route);
        let (slot, who) = if sandbox { ("0sandbox", "Sandbox".to_string()) } else { (route, words(&route.replace('-', " "))) };
        let mut add = |key: &str, label: String, value: String| {
            out.insert(format!("{slot} {key}"), Setting { label, value });
        };
        let route_text = if sandbox { words(&route.replace('-', " ")) } else { "selected".into() };
        add("", who.clone(), route_text);
        for (key, value) in json!(selection.options).as_object().into_iter().flatten() {
            add(&format!("z{key}"), format!("{who}: {}", words(key).to_lowercase()), value_text(key, value));
        }
        if !sandbox {
            continue;
        }
        for (key, value) in json!(selection.run).as_object().into_iter().flatten() {
            if key != "automation" && key != "automation_profile" {
                add(key, words(key), choice_text(route, key, value));
            }
        }
        let automation = selection.run.automation.as_ref();
        add("automation", "Automation profile".into(), automation.map_or("none".into(), |spec| spec.name.clone()));
        if let Some(spec) = automation {
            for part in [json!(spec.actions), json!(spec.timing)] {
                for (key, value) in part.as_object().into_iter().flatten() {
                    add(&format!("automation {key}"), format!("Automation: {}", words(key).to_lowercase()), value_text(key, value));
                }
            }
        }
    }
    out
}

/// What the two variants set differently, and what they share.
fn compare_settings(a: &[WorkbenchSelection], b: &[WorkbenchSelection]) -> (Vec<Value>, Vec<Value>) {
    let (a, b) = (settings_of(a), settings_of(b));
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    let (mut differences, mut unchanged) = (Vec::new(), Vec::new());
    for key in keys {
        let (left, right) = (a.get(key), b.get(key));
        let label = left.or(right).map(|s| s.label.clone()).unwrap_or_default();
        let text = |side: Option<&Setting>| side.map_or("not selected".to_string(), |s| s.value.clone());
        if left == right {
            unchanged.push(json!({"setting": label, "value": text(left)}));
        } else {
            differences.push(json!({"setting": label, "a": text(left), "b": text(right)}));
        }
    }
    (differences, unchanged)
}

/// What a variant does to the sample, without names and host-side limits: two
/// variants with the same value would run the sample the same way twice.
fn what_runs(selections: &[WorkbenchSelection]) -> Value {
    selections
        .iter()
        .map(|selection| {
            let mut run = selection.run.clone();
            run.automation_profile.clear();
            if let Some(automation) = &mut run.automation {
                automation.id.clear();
                automation.name.clear();
            }
            json!([selection.analyzer_id, run])
        })
        .collect()
}

/// The sandboxes a comparison leaves out, and why.
const LEFT_OUT: &[(&str, &str)] = &[(run_options::CAPE_ROUTE, "CAPE"), (run_options::GHOSTS_ROUTE, "The Windows sandbox with internet access (GHOSTS)")];
const LEFT_OUT_REASON: &str = "does not name the run in its results, so two runs of one sample cannot be told apart";

fn left_out() -> Vec<Value> {
    LEFT_OUT.iter().map(|(id, name)| json!({"analyzer_id": id, "text": format!("{name} {LEFT_OUT_REASON}.")})).collect()
}

fn refuse_left_out(selections: &[WorkbenchSelection]) -> Result<(), String> {
    match LEFT_OUT.iter().find(|(id, _)| selections.iter().any(|selection| selection.analyzer_id == *id)) {
        Some((_, name)) => Err(format!("{name} {LEFT_OUT_REASON}; leave it out of the comparison")),
        None => Ok(()),
    }
}

/// Why a variant cannot be one side of a comparison, if it cannot.
fn refuse_routes(selections: &[WorkbenchSelection]) -> Result<(), String> {
    refuse_left_out(selections)?;
    match selections.iter().filter(|s| ROUTES.contains(&s.analyzer_id.as_str())).count() {
        1 => Ok(()),
        0 => Err("choose the sandbox to compare: Linux, Windows or the Browser-only check".into()),
        _ => Err("choose one sandbox per variant".into()),
    }
}

/// The longest a run keeps a guest busy: its duration and the time an analyst may add.
fn guest_seconds(selections: &[WorkbenchSelection]) -> u64 {
    let of = |run: &RunOptions| {
        let extra = if matches!(run.control_mode.as_str(), "manual" | "hybrid") { run.extend_max_seconds } else { 0 };
        u64::from(run.duration_seconds) + u64::from(extra)
    };
    selections.iter().filter(|s| ROUTES.contains(&s.analyzer_id.as_str())).map(|s| of(&s.run)).sum()
}

/// SHA-256 of the image a variant would start from now, or "" when unknown.
fn image_now(selections: &[WorkbenchSelection]) -> String {
    let report = crate::analyzer_readiness::load();
    selections
        .iter()
        .find(|s| ROUTES.contains(&s.analyzer_id.as_str()))
        .and_then(|s| {
            let default = run_options::route_spec(&s.analyzer_id)?.guest_images.first()?.id;
            let image = if s.run.guest_image.is_empty() { default } else { s.run.guest_image.as_str() };
            crate::analyzer_readiness::inventory_for(report.as_ref(), run_options::host_route(&s.analyzer_id), image, Utc::now())
        })
        .map(|inventory| inventory.image_sha256.clone())
        .unwrap_or_default()
}

// ------------------------------------------------------------------ checks

/// Both variants after the checks a single run passes.
struct Checked {
    labels: Vec<String>,
    /// Per variant what would run, or why it cannot.
    variants: Vec<Result<Prepared, String>>,
    /// Why the two cannot be compared although each could run.
    refusal: Option<String>,
}

async fn check(state: &AppState, body: &GroupBody, actor: &str) -> Result<Checked, Refusal> {
    let bad = |message: String| Refusal::from(error(StatusCode::BAD_REQUEST, message));
    if body.variants.len() != MEMBERS.len() {
        return Err(bad("a comparison has exactly two variants".into()));
    }
    if body.privacy.visibility.trim() == "link" || !body.privacy.share_links.is_empty() {
        return Err(bad("a comparison cannot be submitted with share links; add them on each run's report".into()));
    }
    let (mut labels, mut variants) = (Vec::new(), Vec::new());
    for (variant, fallback) in body.variants.iter().zip(["Variant A", "Variant B"]) {
        labels.push(line(&variant.label, fallback).map_err(bad)?);
        // Before the other checks, which would name a less helpful reason.
        if let Err(reason) = refuse_left_out(&variant.analyzers) {
            variants.push(Err(reason));
            continue;
        }
        let request = CreateRunRequest {
            payload_sha256: body.payload_sha256.clone(),
            target_url: body.target_url.clone(),
            url_mode: body.url_mode.clone(),
            tools: body.tools.clone(),
            owner: actor.to_string(),
            recipe_id: variant.recipe_id.clone(),
            recipe_revision: variant.recipe_revision,
            recipe_name: variant.recipe_name.clone(),
            analyzers: variant.analyzers.clone(),
            privacy: body.privacy.clone(),
            repeats: None,
        };
        variants.push(match orchestrator::prepare(state, request).await {
            Ok(prepared) => refuse_routes(&prepared.selections)
                .and_then(|()| orchestrator::refuse_unready(&domain::registry(&prepared.classification), &prepared.selections))
                .map(|()| prepared),
            Err(CreateRunError::Validation(message)) => Err(message),
            Err(CreateRunError::NotFound) => Err("the sample or the recipe is not stored".into()),
            Err(CreateRunError::Limited(limited)) => return Err(Refusal::Limited(limited)),
            Err(CreateRunError::Storage(err)) => return Err(error(StatusCode::BAD_GATEWAY, err.to_string()).into()),
        });
    }
    let refusal = match (&variants[0], &variants[1]) {
        (Ok(a), Ok(b)) if what_runs(&a.selections) == what_runs(&b.selections) => {
            Some("both variants would run the sample the same way; change a setting of one of them".to_string())
        }
        _ => None,
    };
    Ok(Checked { labels, variants, refusal })
}

fn refused(message: String) -> Refusal {
    error(StatusCode::BAD_REQUEST, message).into()
}

/// Room for both runs, or which limit stands in the way.
async fn admit_both(state: &AppState, actor: &str) -> Result<(), Refusal> {
    orchestrator::admit(state, actor, MEMBERS.len()).await.map_err(|failure| match failure {
        CreateRunError::Validation(message) => refused(format!("A comparison starts two runs and needs room for both: {message}")),
        CreateRunError::Storage(err) => error(StatusCode::BAD_GATEWAY, err.to_string()).into(),
        CreateRunError::NotFound => refused("not found".into()),
        CreateRunError::Limited(limited) => Refusal::Limited(limited),
    })
}

fn message_of(refusal: Refusal) -> Result<String, Refusal> {
    match refusal {
        Refusal::Answer(StatusCode::BAD_REQUEST, Json(body)) => Ok(body["error"].as_str().unwrap_or("refused").to_string()),
        other => Err(other),
    }
}

// ------------------------------------------------------------------ routes

#[utoipa::path(
    post,
    path = "/api/v1/workbench/comparisons/preview",
    summary = "What a comparison of two variants of one sample would run (APIARY#4674): their differences, the longest guest time, the limits, and why it cannot be submitted. Starts and stores nothing.",
    params(
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    request_body(content = inline(serde_json::Value), description = "The body of `POST /api/v1/workbench/comparisons`; `operation_id` is not needed."),
    responses(
        (status = 200, description = "`{ok, reasons, variants: [{member, label, ok, reason, sandbox, guest_seconds, image}], differences: [{setting, a, b}], unchanged: [{setting, value}], guest_seconds, guest_text, order_text, left_out: [{analyzer_id, text}], quota: {active, max, runs}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Not two variants, share links, or a name that is too long.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token or actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The `Content-Type` is not `application/json`.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body is not the expected shape.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn preview(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<GroupBody>) -> Result<Json<Value>, Refusal> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let checked = check(&state, &body, &actor).await?;
    let mut reasons: Vec<String> = checked.refusal.into_iter().collect();
    if let Err(refusal) = admit_both(&state, &actor).await {
        reasons.push(message_of(refusal)?);
    }
    let active = workbench_es::count_runs_for_owner(&state.es, &actor).await.map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    let (differences, unchanged) = match (&checked.variants[0], &checked.variants[1]) {
        (Ok(a), Ok(b)) => compare_settings(&a.selections, &b.selections),
        _ => Default::default(),
    };
    let mut guest = 0;
    let variants: Vec<Value> = MEMBERS
        .iter()
        .zip(&checked.labels)
        .zip(&checked.variants)
        .map(|((member, label), variant)| match variant {
            Ok(prepared) => {
                let seconds = guest_seconds(&prepared.selections);
                guest += seconds;
                let sandbox = prepared.selections.iter().find(|s| ROUTES.contains(&s.analyzer_id.as_str())).map(|s| s.analyzer_id.clone());
                json!({"member": member, "label": label, "ok": true, "reason": "", "sandbox": sandbox, "guest_seconds": seconds, "image": image_now(&prepared.selections)})
            }
            Err(reason) => {
                reasons.push(format!("{label}: {reason}"));
                json!({"member": member, "label": label, "ok": false, "reason": reason})
            }
        })
        .collect();
    Ok(Json(json!({
        "ok": reasons.is_empty(),
        "reasons": reasons,
        "variants": variants,
        "differences": differences,
        "unchanged": unchanged,
        "guest_seconds": guest,
        "guest_text": format!("At most {} in a guest for both runs together, without start-up and retries.", crate::display::duration_ms(guest as i64 * 1000)),
        "order_text": "The second run starts when the first has ended, whatever its result.",
        "left_out": left_out(),
        "quota": {"active": active, "max": domain::MAX_RUNS_PER_OWNER, "runs": MEMBERS.len()},
    })))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/comparisons",
    summary = "Run one sample twice with two different sets of settings (APIARY#4674). Counts as two runs. The second starts when the first has ended; each keeps its own state and result.",
    params(
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    request_body(content = inline(serde_json::Value), description = "`{operation_id, name, payload_sha256 | target_url + url_mode, tools, privacy, variants: [{label, analyzers | recipe_id + recipe_revision, recipe_name}, …]}`: exactly two variants, each as in `POST /api/v1/workbench/runs`. `operation_id` (16 to 64 letters, digits or `-`) is made once per comparison; sending it again answers the same comparison."),
    responses(
        (status = 200, description = "`{comparison, reused}`, the comparison as `GET /api/v1/workbench/comparisons/{id}` answers it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Nothing was started: a variant cannot run, both are the same, or there is no room for two runs. `error` says which.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token or actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "The operation id was already used for other settings.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The `Content-Type` is not `application/json`.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body is not the expected shape.", body = String, content_type = "text/plain"),
        (status = 429, description = "The account cannot start two more runs now; `Retry-After` says when to try again.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Json(body): Json<GroupBody>,
) -> Result<Json<Value>, Refusal> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let storage = |err: anyhow::Error| Refusal::from(error(StatusCode::BAD_GATEWAY, err.to_string()));
    if !valid_operation(&body.operation_id) {
        return Err(refused("operation_id has 16 to 64 letters, digits or dashes".into()));
    }
    let name = line(&body.name, "Comparison").map_err(refused)?;
    let id = group_id(&actor, &body.operation_id);
    let fingerprint = digest(&json!(body).to_string());
    if let Some(group) = read_group(&state.es, &id).await.map_err(storage)? {
        return answer_existing(&state, group, &fingerprint).await;
    }
    let slots = caller_limits::take_all(Kind::Run, &actor, MEMBERS.len()).map_err(Refusal::Limited)?;
    let admission = orchestrator::admission(&actor).await;
    let group = match plan(&state, &body, &actor, id, name, fingerprint.clone()).await {
        Ok(group) => group,
        Err(refusal) => {
            slots.into_iter().for_each(caller_limits::give_back);
            return Err(refusal);
        }
    };
    match state.es.index_doc_create(GROUPS_INDEX, &group.id, json!(group)).await {
        Ok(()) => {}
        Err(failure) => {
            slots.into_iter().for_each(caller_limits::give_back);
            return match failure {
                // The same submit, twice at once.
                WriteError::Conflict => match read_group(&state.es, &group.id).await.map_err(storage)? {
                    Some(group) => answer_existing(&state, group, &fingerprint).await,
                    None => Err(error(StatusCode::CONFLICT, "the comparison is being submitted; try again").into()),
                },
                WriteError::Other(err) => Err(storage(err)),
            };
        }
    }
    let mut fields = vec![group.id.clone()];
    fields.extend(group.members.iter().map(|m| m.run_id.clone()));
    audit(&state, verified.as_ref().map(|Extension(v)| v), &actor, "workbench_comparison.create", fields, "success");
    // From here on the group is durable: what fails now is finished by the loop.
    let completed = complete(&state, group.clone()).await;
    drop(admission);
    let group = match completed {
        Ok(done) => {
            if let Err(err) = start(&state, &done, &done.members[0].run_id).await {
                tracing::warn!(group = %done.id, error = %err, "comparison: the first run is started by the loop");
                nudge();
            }
            done
        }
        Err(err) => {
            tracing::warn!(group = %group.id, error = %err, "comparison: its runs are stored by the loop");
            nudge();
            group
        }
    };
    let view = view(&state, &group, RunScope::Owner(&actor)).await.map_err(storage)?;
    Ok(Json(json!({"comparison": view, "reused": false})))
}

async fn answer_existing(state: &AppState, group: Group, fingerprint: &str) -> Result<Json<Value>, Refusal> {
    if group.fingerprint != fingerprint {
        return Err(error(StatusCode::CONFLICT, "this operation_id was already used for a comparison with other settings").into());
    }
    let view = view(state, &group, RunScope::Owner(&group.owner)).await.map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    Ok(Json(json!({"comparison": view, "reused": true})))
}

/// Every check, and the group with both runs as they will be stored.
async fn plan(state: &AppState, body: &GroupBody, actor: &str, id: String, name: String, fingerprint: String) -> Result<Group, Refusal> {
    let checked = check(state, body, actor).await?;
    let mut prepared = Vec::new();
    for (label, variant) in checked.labels.iter().zip(checked.variants) {
        prepared.push(variant.map_err(|reason| refused(format!("Nothing was started. {label}: {reason}")))?);
    }
    if let Some(reason) = checked.refusal {
        return Err(refused(format!("Nothing was started: {reason}")));
    }
    admit_both(state, actor).await?;
    ensure_fields(&state.es).await.map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    let (differences, unchanged) = compare_settings(&prepared[0].selections, &prepared[1].selections);
    let now = Utc::now();
    let mut group = Group {
        schema_version: SCHEMA_VERSION,
        owner: actor.to_string(),
        fingerprint,
        name,
        payload_sha256: prepared[0].hash.clone(),
        created_at: now.to_rfc3339(),
        stage: "creating".into(),
        differences,
        unchanged,
        id,
        ..Default::default()
    };
    for ((member, label), prepared) in MEMBERS.into_iter().zip(checked.labels).zip(prepared) {
        let registry = domain::registry(&prepared.classification);
        let image_planned = image_now(&prepared.selections);
        let mut run = orchestrator::planned_run(prepared, member_run_id(&group.id, member), actor, &registry);
        let after = group.members.first().map(|first| first.run_id.clone()).unwrap_or_default();
        hold(&mut run, now, !after.is_empty());
        run.comparison = Some(RunComparison {
            id: group.id.clone(),
            member: member.into(),
            label: label.clone(),
            after,
            stage: "waiting".into(),
            stage_at: now.to_rfc3339(),
            image_planned,
            image_started: String::new(),
        });
        domain::update_run_state(&mut run);
        group.members.push(Member { member: member.into(), label, run_id: run.id.clone() });
        group.plan.push(run);
    }
    Ok(group)
}

/// A held child's only limit is the longest hold; its own begin when it starts.
fn hold(run: &mut WorkbenchRun, now: DateTime<Utc>, second: bool) {
    let until = (now + LONGEST_HOLD).to_rfc3339();
    for child in &mut run.children {
        child.deadline.clone_from(&until);
        child.queue_deadline.clone_from(&until);
        child.cancelable = true;
        child.reason = if second { "starts when the first run of the comparison has ended" } else { "about to start" }.into();
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/comparisons/{id}",
    summary = "A comparison with the state of each of its two runs (APIARY#4674).",
    params(
        ("id" = inline(String), Path, description = "Comparison id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards. The owner reads it, or a verified administrator."),
    ),
    responses(
        (status = 200, description = "`{comparison: {id, name, owner, payload_sha256, url, created_at, state, state_text, cancelled_at, cancelled_by, cancelable, members: [{member, label, run_id, state, state_text, reason, retryable, children, image}], differences, unchanged, image_note, compare: {ready, reason, run_id, analyzer_id, with, with_analyzer}}}`. `compare` holds the parameters of `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/compare`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token or actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such comparison in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn get(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, Failure> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let scope = crate::workbench_api::run_list_scope(verified.as_ref().map(|Extension(v)| v), &actor);
    let group = group_in_scope(&state, &id, scope).await?;
    let view = view(&state, &group, scope).await.map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?;
    Ok(Json(json!({"comparison": view})))
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/comparisons/{id}/cancel",
    summary = "Cancel what has not started of a comparison (APIARY#4674). A run that is being analysed goes on, as for a single run; one that has ended keeps its result.",
    params(
        ("id" = inline(String), Path, description = "Comparison id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards; only the owner cancels."),
    ),
    responses(
        (status = 200, description = "`{comparison, outcome: [{member, label, cancelled, text}]}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No valid service token or actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such comparison of this account.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, Failure> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let storage = |err: anyhow::Error| error(StatusCode::BAD_GATEWAY, err.to_string());
    let scope = RunScope::Owner(&actor);
    let mut group = group_in_scope(&state, &id, scope).await?;
    if group.stage == "creating" {
        group = complete(&state, group).await.map_err(storage)?;
    }
    // On record first: from now on the loop starts nothing of this group.
    if group.cancelled_at.is_empty() {
        group.cancelled_at = Utc::now().to_rfc3339();
        group.cancelled_by.clone_from(&actor);
        let fields = json!({"cancelled_at": group.cancelled_at, "cancelled_by": group.cancelled_by});
        state.es.update_doc(GROUPS_INDEX, &group.id, fields).await.map_err(storage)?;
    }
    let mut outcome = Vec::new();
    // The held run first, so that ending the other one cannot start it.
    for member in group.members.iter().rev() {
        let (cancelled, text) = cancel_member(&state, &member.run_id, &actor).await.map_err(storage)?;
        let result = if cancelled { "success" } else { "unchanged" };
        audit(&state, verified.as_ref().map(|Extension(v)| v), &actor, "workbench_comparison.cancel", vec![group.id.clone(), member.run_id.clone()], result);
        outcome.insert(0, json!({"member": member.member, "label": member.label, "cancelled": cancelled, "text": text}));
    }
    let view = view(&state, &group, scope).await.map_err(storage)?;
    Ok(Json(json!({"comparison": view, "outcome": outcome})))
}

/// Cancels what of one run has not been taken up, through the single run's own cancel.
async fn cancel_member(state: &AppState, run_id: &str, actor: &str) -> anyhow::Result<(bool, String)> {
    let mut held = false;
    let run = workbench_es::update_run(&state.es, run_id, actor, |run| {
        held = run.is_held() && orchestrator::cancel_held(run, |_| true);
        Ok(held)
    })
    .await;
    let run = match run {
        Ok(_) if held => return Ok((true, "cancelled before it started".into())),
        Ok(run) => run,
        Err(UpdateRunError::NotFound) => return Ok((false, "this run is no longer stored".into())),
        Err(UpdateRunError::Mutate(message)) => return Ok((false, message)),
        Err(UpdateRunError::Storage(err)) => return Err(err),
    };
    let open: Vec<&WorkbenchChild> = run.children.iter().filter(|c| !domain::is_terminal_state(&c.state)).collect();
    if open.is_empty() {
        return Ok((false, "had already ended".into()));
    }
    if run.is_starting() {
        return Ok((false, "goes on: it is being started; cancel again in a moment".into()));
    }
    let (mut cancelled, mut kept) = (0, Vec::new());
    for child in open {
        match orchestrator::child_action(state, run_id, &child.analyzer_id, "cancel", actor).await {
            Ok(_) => cancelled += 1,
            Err(UpdateRunError::Storage(err)) => return Err(err),
            Err(UpdateRunError::Mutate(_)) if child.state != "queued" => kept.push(format!("{} has already started", child.display_name)),
            Err(UpdateRunError::Mutate(message)) => kept.push(format!("{}: {message}", child.display_name)),
            Err(UpdateRunError::NotFound) => kept.push(format!("{}: no longer stored", child.display_name)),
        }
    }
    if kept.is_empty() {
        return Ok((true, "cancelled while it was waiting".into()));
    }
    Ok((cancelled > 0, format!("goes on: {}", kept.join("; "))))
}

// ------------------------------------------------------------------- store

async fn read_group(es: &Es, id: &str) -> anyhow::Result<Option<Group>> {
    if !valid_group_id(id) {
        return Ok(None);
    }
    let Some(doc) = es.get_doc(GROUPS_INDEX, id).await? else {
        return Ok(None);
    };
    let group: Group = serde_json::from_value(doc)?;
    Ok((group.id == id && group.members.len() == MEMBERS.len()).then_some(group))
}

async fn group_in_scope(state: &AppState, id: &str, scope: RunScope<'_>) -> Result<Group, Failure> {
    read_group(&state.es, id)
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .filter(|group| scope.includes(&group.owner))
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "comparison not found"))
}

/// The fields the loop searches, before the first document that has them.
async fn ensure_fields(es: &Es) -> anyhow::Result<()> {
    let keyword = json!({"type": "keyword"});
    let date = json!({"type": "date"});
    let group = json!({"dynamic": false, "properties": {
        "schema_version": {"type": "integer"}, "id": keyword, "owner": keyword, "payload_sha256": keyword,
        "created_at": date, "stage": keyword, "cancelled_at": date, "cancelled_by": keyword,
    }});
    es.add_fields(GROUPS_INDEX, &group).await?;
    let run = json!({"properties": {"comparison": {"dynamic": false, "properties": {
        "id": keyword, "member": keyword, "after": keyword, "stage": keyword, "stage_at": date,
    }}}});
    es.add_fields(RUNS_INDEX, &run).await
}

/// Stores the planned runs of a group. Safe to repeat: the ids are fixed and
/// a run that exists is left as it is.
async fn complete(state: &AppState, mut group: Group) -> anyhow::Result<Group> {
    for run in std::mem::take(&mut group.plan) {
        workbench_es::create_or_reuse_run(&state.es, run).await?;
    }
    state.es.update_doc(GROUPS_INDEX, &group.id, json!({"stage": "created", "plan": []})).await?;
    group.stage = "created".into();
    Ok(group)
}

// ------------------------------------------------------------------- start

/// What a held run is checked against once more at the moment it starts.
fn ready_to_start(run: &WorkbenchRun) -> Result<crate::payload_kind::PayloadClassification, String> {
    let classification = if run.url.is_some() {
        domain::url_classification()
    } else {
        let payload = crate::payload_paths::resolve_payload(&run.payload_sha256).map_err(|_| "the sample's file is no longer stored".to_string())?;
        crate::payload_paths::classify_captured(&payload).map_err(|_| "the sample's file is unreadable".to_string())?.0
    };
    orchestrator::refuse_unready(&domain::registry(&classification), &run.recipe_snapshot)?;
    // Checked on a copy: the run keeps the settings it was submitted with.
    orchestrator::check_live(&mut run.recipe_snapshot.clone(), run.url.is_some())?;
    if !run.tools.is_empty() {
        let dir = crate::upload_store::dir_from_env(crate::upload_store::TOOLS_DIR_ENV, crate::upload_store::DEFAULT_TOOLS_DIR);
        crate::run_tools::validate(&run.tools, &dir)?;
    }
    Ok(classification)
}

/// Starts a held run, once, if the run before it has ended. Returns whether
/// this call started it.
async fn start(state: &AppState, group: &Group, run_id: &str) -> anyhow::Result<bool> {
    if group.stage != "created" || !group.cancelled_at.is_empty() {
        return Ok(false);
    }
    let owner = RunScope::Owner(&group.owner);
    let Some(run) = workbench_es::view_run_in_scope(&state.es, run_id, owner).await?.filter(WorkbenchRun::is_held) else {
        return Ok(false);
    };
    let after = run.comparison.as_ref().map(|c| c.after.clone()).unwrap_or_default();
    if !after.is_empty() {
        // Looked up on the host now: the stored state may lag behind it.
        match orchestrator::get_run(state, &after, &group.owner).await {
            Ok(first) if !first.children.iter().all(|c| domain::is_terminal_state(&c.state)) => return Ok(false),
            // Ended without its host: a second request for the same target
            // would be refused until the first is taken back.
            Ok(first) if orchestrator::request_waits(&first) => return Ok(false),
            // A run that has left the store has ended too.
            Ok(_) | Err(UpdateRunError::NotFound) => {}
            Err(UpdateRunError::Mutate(message)) => anyhow::bail!(message),
            Err(UpdateRunError::Storage(err)) => return Err(err),
        }
    }
    // The account may have lost the role since it submitted this.
    let ready = match crate::preferences::last_role(state, &group.owner).await? {
        Some(role) if role != "admin" => Err("the account that asked for it is no longer an administrator".to_string()),
        _ => ready_to_start(&run),
    };
    let image = image_now(&run.recipe_snapshot);
    let mut mine = false;
    let taken = workbench_es::update_run(&state.es, run_id, &group.owner, |run| {
        mine = run.is_held();
        if !mine {
            return Ok(false);
        }
        let now = Utc::now();
        for child in run.children.iter_mut().filter(|c| !domain::is_terminal_state(&c.state)) {
            child.created_at = now.to_rfc3339();
            child.updated_at = now.to_rfc3339();
            child.deadline = (now + Duration::seconds(child.options.timeout_seconds)).to_rfc3339();
            child.queue_deadline = (now + Duration::seconds(child.options.max_queue_age_seconds)).to_rfc3339();
            child.cancelable = false;
            child.reason = "being handed to its route".into();
            if let Err(reason) = &ready {
                child.state = "failed".into();
                child.reason = format!("not started: {reason}");
                child.retryable = child.attempts <= child.options.retry_limit;
            }
        }
        if let Some(comparison) = &mut run.comparison {
            comparison.image_started.clone_from(&image);
        }
        run.set_comparison_stage(if ready.is_ok() { "starting" } else { "started" }, &now.to_rfc3339());
        run.updated_at = now.to_rfc3339();
        domain::update_run_state(run);
        Ok(true)
    })
    .await;
    let mut run = match taken {
        Ok(run) if mine => run,
        Ok(_) | Err(UpdateRunError::NotFound) => return Ok(false),
        Err(UpdateRunError::Mutate(message)) => anyhow::bail!(message),
        Err(UpdateRunError::Storage(err)) => return Err(err),
    };
    let fields = vec![group.id.clone(), run.id.clone()];
    let Ok(classification) = ready else {
        audit(state, None, &group.owner, "workbench_comparison.start_run", fields, "error");
        run_seen(&run);
        return Ok(false);
    };
    orchestrator::dispatch(state, &mut run, &classification, &domain::registry(&classification)).await;
    audit(state, None, &group.owner, "workbench_comparison.start_run", fields, "success");
    settle(state, run_id, &group.owner, |stored| {
        stored.children.clone_from(&run.children);
        stored.attempt_log.clone_from(&run.attempt_log);
        stored.cleanup_pending = run.cleanup_pending;
    })
    .await?;
    Ok(true)
}

/// Ends the `starting` stage: from here on the run is reconciled like any other.
async fn settle(state: &AppState, run_id: &str, owner: &str, change: impl Fn(&mut WorkbenchRun)) -> anyhow::Result<()> {
    let settled = workbench_es::update_run(&state.es, run_id, owner, |run| {
        if !run.is_starting() {
            return Ok(false);
        }
        change(run);
        let now = Utc::now().to_rfc3339();
        run.set_comparison_stage("started", &now);
        run.updated_at = now;
        domain::update_run_state(run);
        Ok(true)
    })
    .await;
    match settled {
        // One that no route took has ended already.
        Ok(run) => {
            run_seen(&run);
            Ok(())
        }
        Err(UpdateRunError::NotFound) => Ok(()),
        Err(UpdateRunError::Mutate(message)) => anyhow::bail!(message),
        Err(UpdateRunError::Storage(err)) => Err(err),
    }
}

// -------------------------------------------------------------------- loop

/// Finishes interrupted submits, starts held runs, and removes groups whose
/// runs have left the store.
pub async fn group_loop(state: AppState) {
    if let Err(err) = watch() {
        tracing::warn!(error = %err, "workbench-comparisons: result folders not watched; the regular check starts held runs");
    }
    let mut ticker = tokio::time::interval(CHECK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut checks = 0u64;
    loop {
        let tidy = tokio::select! {
            _ = ticker.tick() => {
                checks += 1;
                checks % TIDY_EVERY == 1
            }
            () = WAKE.notified() => {
                tokio::time::sleep(SETTLE).await;
                false
            }
        };
        crate::isolate::cycle("workbench-comparisons", cycle(&state, tidy)).await;
    }
}

/// Has the loop look at the held runs now. Calls before it does count as one.
fn nudge() {
    WAKE.notify_one();
}

/// A request has just read or changed this run: if it is the first of a
/// comparison and has ended, the second one's turn has come.
pub(crate) fn run_seen(run: &WorkbenchRun) {
    let first = run.comparison.as_ref().is_some_and(|comparison| comparison.after.is_empty());
    if first && run.children.iter().all(|child| domain::is_terminal_state(&child.state)) {
        nudge();
    }
}

/// Whether a file name reports the end of an analysis.
fn reports_an_end(name: &str) -> bool {
    name.ends_with(".json") || name.ends_with(".failed") || name.ends_with(".rejected")
}

/// Watches the folders the hosts report into, on a thread of its own.
fn watch() -> anyhow::Result<()> {
    use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};
    if !matches!(host(), HostFs::Local) {
        anyhow::bail!("the host's files are behind the gateway");
    }
    let inotify = Inotify::init(InitFlags::IN_CLOEXEC)?;
    for root in host().distinct_configured(WATCHED) {
        if let Err(err) = inotify.add_watch(root.local_dir().as_str(), AddWatchFlags::IN_CLOSE_WRITE | AddWatchFlags::IN_MOVED_TO) {
            tracing::warn!(folder = root.env(), error = %err, "workbench-comparisons: folder not watched");
        }
    }
    std::thread::Builder::new().name("result-watch".into()).spawn(move || loop {
        match inotify.read_events() {
            Ok(events) => {
                // No name: the kernel dropped events, so look.
                if events.iter().any(|event| event.name.as_ref().is_none_or(|name| reports_an_end(&name.to_string_lossy()))) {
                    nudge();
                }
            }
            Err(nix::errno::Errno::EINTR) => {}
            Err(err) => {
                tracing::warn!(error = %err, "workbench-comparisons: result folders no longer watched; the regular check starts held runs");
                return;
            }
        }
    })?;
    Ok(())
}

async fn cycle(state: &AppState, tidy: bool) {
    if let Err(err) = advance(state).await {
        tracing::warn!(error = %err, "workbench-comparisons: pass failed");
    }
    if tidy {
        if let Err(err) = remove_empty(state).await {
            tracing::warn!(error = %err, "workbench-comparisons: tidying failed");
        }
    }
}

fn ids(answer: &Value) -> Vec<String> {
    answer["hits"]["hits"].as_array().into_iter().flatten().filter_map(|hit| hit["_id"].as_str().map(str::to_string)).collect()
}

/// One pass of the loop.
pub async fn advance(state: &AppState) -> anyhow::Result<()> {
    if !state.es.indices_exist(&[GROUPS_INDEX]).await? {
        return Ok(());
    }
    let interrupted = json!({"size": domain::MAX_RUNS, "_source": false, "query": {"term": {"stage": "creating"}}});
    for id in ids(&state.es.search_index(&[GROUPS_INDEX], interrupted).await?) {
        let done = crate::isolate::item("workbench-comparisons", &id, async {
            match read_group(&state.es, &id).await? {
                Some(group) if group.stage == "creating" => complete(state, group).await.map(|_| ()),
                _ => Ok(()),
            }
        });
        if let Some(Err(err)) = done.await {
            tracing::warn!(group = %id, error = %err, "workbench-comparisons: its runs could not be stored");
        }
    }
    let open = json!({"size": domain::MAX_RUNS, "_source": false, "query": {"terms": {"comparison.stage": ["waiting", "starting"]}}});
    for id in ids(&state.es.search_index(&[RUNS_INDEX], open).await?) {
        if let Some(Err(err)) = crate::isolate::item("workbench-comparisons", &id, look_after(state, &id)).await {
            tracing::warn!(run = %id, error = %err, "workbench-comparisons: run not advanced");
        }
    }
    Ok(())
}

async fn look_after(state: &AppState, run_id: &str) -> anyhow::Result<()> {
    let Some(run) = workbench_es::view_run_in_scope(&state.es, run_id, RunScope::AllAccounts).await? else {
        return Ok(());
    };
    let Some(place) = run.comparison.clone() else {
        return Ok(());
    };
    if run.is_starting() {
        let since = DateTime::parse_from_rfc3339(&place.stage_at).map(|at| at.with_timezone(&Utc)).unwrap_or(DateTime::UNIX_EPOCH);
        if Utc::now() - since > LONGEST_START {
            // Whether its requests were written is not known, so they are not
            // written again; the run ends by its result or by its deadline.
            log(&run.owner, "workbench_comparison.start_run", run_id, "interrupted");
            settle(state, run_id, &run.owner, |_| ()).await?;
        }
        return Ok(());
    }
    if let Some(group) = read_group(&state.es, &place.id).await? {
        if group.owner == run.owner && start(state, &group, run_id).await? {
            return Ok(());
        }
    }
    // Still held: past its longest wait it ends.
    match workbench_es::update_run(&state.es, run_id, &run.owner, |run| {
        let (reconciled, changed) = if run.is_held() { orchestrator::reconcile_run(std::mem::take(run)) } else { return Ok(false) };
        *run = reconciled;
        Ok(changed)
    })
    .await
    {
        Err(UpdateRunError::Storage(err)) => Err(err),
        _ => Ok(()),
    }
}

async fn remove_empty(state: &AppState) -> anyhow::Result<()> {
    if !state.es.indices_exist(&[GROUPS_INDEX]).await? {
        return Ok(());
    }
    let old = json!({"size": 1000, "_source": false, "query": {"bool": {"filter": [{"term": {"stage": "created"}}, {"range": {"created_at": {"lt": "now-1d"}}}]}}});
    for id in ids(&state.es.search_index(&[GROUPS_INDEX], old).await?) {
        let Some(group) = read_group(&state.es, &id).await? else { continue };
        let mut stored = false;
        for member in &group.members {
            stored |= state.es.get_doc(RUNS_INDEX, &member.run_id).await?.is_some();
        }
        if !stored {
            state.es.delete_doc(GROUPS_INDEX, &id).await?;
            log(&group.owner, "workbench_comparison.remove", &id, "success");
        }
    }
    Ok(())
}

// -------------------------------------------------------------------- view

fn state_text(state: &str) -> &'static str {
    match state {
        "waiting" => "Waiting for the first run",
        "running" => "Running",
        "completed" => "Completed",
        "partial" => "Partly completed",
        "timed_out" => "Timed out",
        "failed" => "Failed",
        "cancelled" => "Cancelled",
        "missing" => "No longer stored",
        _ => "Unknown",
    }
}

fn member_view(member: &Member, run: Option<&WorkbenchRun>) -> Value {
    let Some(run) = run else {
        return json!({"member": member.member, "label": member.label, "run_id": member.run_id, "state": "missing", "state_text": state_text("missing"),
            "reason": "The run has left the store or is about to be created.", "retryable": false, "children": []});
    };
    let state = if run.is_held() { "waiting" } else { run.state.as_str() };
    let reason = run.children.iter().filter(|c| c.state != "completed" && !c.reason.is_empty()).map(|c| format!("{}: {}", c.display_name, c.reason)).collect::<Vec<_>>().join("; ");
    let children: Vec<Value> = run
        .children
        .iter()
        .map(|c| json!({"analyzer_id": c.analyzer_id, "display_name": c.display_name, "state": c.state, "reason": c.reason, "summary": c.summary, "retryable": c.retryable, "attempts": c.attempts}))
        .collect();
    let place = run.comparison.clone().unwrap_or_default();
    let changed = !place.image_planned.is_empty() && !place.image_started.is_empty() && place.image_planned != place.image_started;
    json!({"member": member.member, "label": member.label, "run_id": run.id, "state": state, "state_text": state_text(state), "reason": reason,
        "retryable": run.children.iter().any(|c| c.retryable), "children": children,
        "image": {"planned": place.image_planned, "started": place.image_started, "changed": changed}})
}

fn sandbox_child(run: &WorkbenchRun) -> Option<&WorkbenchChild> {
    run.children.iter().find(|c| ROUTES.contains(&c.analyzer_id.as_str()))
}

/// What to know about the guest images before reading the comparison.
fn image_note(runs: &[Option<WorkbenchRun>]) -> String {
    let started: Vec<(&WorkbenchRun, &RunComparison)> = runs.iter().flatten().filter_map(|run| Some((run, run.comparison.as_ref()?))).filter(|(_, c)| c.stage == "started").collect();
    if let Some((_, c)) = started.iter().find(|(_, c)| !c.image_planned.is_empty() && !c.image_started.is_empty() && c.image_planned != c.image_started) {
        return format!("The guest image was replaced between submitting and starting {}.", c.label);
    }
    let [(a, first), (b, second)] = started.as_slice() else { return String::new() };
    let image = |run: &WorkbenchRun| sandbox_child(run).map(|c| (run_options::host_route(&c.analyzer_id).to_string(), c.run_options.as_ref().map(|o| o.guest_image.clone()).unwrap_or_default()));
    if image(a) != image(b) {
        return String::new();
    }
    if first.image_started.is_empty() || second.image_started.is_empty() {
        return "The host did not report which build of the guest image was used, so a difference may also come from the image.".into();
    }
    if first.image_started != second.image_started {
        return "The two runs used different builds of the same guest image, so a difference may also come from the image.".into();
    }
    String::new()
}

fn compare_link(runs: &[Option<WorkbenchRun>]) -> Value {
    let [Some(a), Some(b)] = runs else {
        return json!({"ready": false, "reason": "A run is no longer stored."});
    };
    let (Some(x), Some(y)) = (sandbox_child(a), sandbox_child(b)) else {
        return json!({"ready": false, "reason": "A run has no sandbox result."});
    };
    let ready = x.state == "completed" && y.state == "completed";
    let ended = [x, y].iter().all(|c| domain::is_terminal_state(&c.state));
    let reason = match (ready, ended) {
        (true, _) => "",
        (false, true) => "One of the runs has no complete result to compare.",
        _ => "The results can be compared when both runs have completed.",
    };
    json!({"ready": ready, "reason": reason, "run_id": a.id, "analyzer_id": x.analyzer_id, "with": b.id, "with_analyzer": y.analyzer_id})
}

/// The group's state from those of its runs. Each keeps its own beside it.
fn overall(states: &[&str]) -> &'static str {
    let any = |wanted: &str| states.contains(&wanted);
    let all = |wanted: &str| states.iter().all(|state| *state == wanted);
    if any("running") || any("waiting") || any("unknown") {
        "running"
    } else if all("completed") {
        "completed"
    } else if any("completed") || any("partial") {
        "partial"
    } else if all("cancelled") {
        "cancelled"
    } else if all("missing") {
        "missing"
    } else {
        "failed"
    }
}

/// The group as a page shows it. Reads only: the runs are reconciled for the
/// answer, not stored.
async fn view(state: &AppState, group: &Group, scope: RunScope<'_>) -> anyhow::Result<Value> {
    let mut runs = Vec::new();
    for member in &group.members {
        let run = workbench_es::view_run_in_scope(&state.es, &member.run_id, scope).await?.filter(|run| run.owner == group.owner);
        runs.push(run.map(|run| orchestrator::reconcile_run(run).0));
    }
    let members: Vec<Value> = group.members.iter().zip(&runs).map(|(member, run)| member_view(member, run.as_ref())).collect();
    let states: Vec<&str> = members.iter().map(|m| m["state"].as_str().unwrap_or("")).collect();
    let whole = overall(&states);
    let cancelable = runs.iter().flatten().any(|run| run.is_held() || run.children.iter().any(|c| c.cancelable && c.state == "queued"));
    Ok(json!({
        "id": group.id,
        "name": group.name,
        "owner": group.owner,
        "payload_sha256": group.payload_sha256,
        "url": runs.iter().flatten().find_map(|run| run.url.as_ref()),
        "created_at": group.created_at,
        "state": whole,
        "state_text": state_text(whole),
        "cancelled_at": group.cancelled_at,
        "cancelled_by": group.cancelled_by,
        "cancelable": cancelable,
        "members": members,
        "differences": group.differences,
        "unchanged": group.unchanged,
        "image_note": image_note(&runs),
        "compare": compare_link(&runs),
    }))
}
