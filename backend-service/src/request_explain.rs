//! A local model's explanation of one request of a run (APIARY#4399).
//!
//! Administrators only: what goes in and what comes out is the captured
//! traffic. The backend reads the request and its answer itself from the run's
//! recorded feed (the caller only names the row), and queues one job on the
//! shared GPU queue, which analysis/ghidra/worker/gpu-queue-drain.py runs on
//! the local model with report_llm.py; nothing leaves the host. The text is
//! stored with the job, one per request and at most `PER_RUN` of them per run,
//! and goes when the run is purged.

use std::io::{BufRead, BufReader, Read};
use std::path::Path as FilePath;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::run_report_llm::{job_id, job_view, task, trim, view};
use crate::trust::{Role, VerifiedActor};
use crate::workbench_api::{require_actor, run_list_scope};
use crate::{workbench_es, AppState};

type Failure = (StatusCode, Json<Value>);

pub const JOB_TYPE: &str = "sandbox-request-explain";
const QUEUE_INDEX: &str = "gpu-job-queue";
/// The most requests of one run that may be explained.
pub const PER_RUN: u64 = 25;
/// The longest request id a feed gives.
const MAX_REQUEST_ID: usize = 200;
/// How far into a feed the request is looked for.
const MAX_FEED_BYTES: u64 = 256 << 20;

fn error(status: StatusCode, message: impl Into<String>) -> Failure {
    (status, Json(json!({"error": message.into()})))
}

fn bad_gateway(err: anyhow::Error) -> Failure {
    error(StatusCode::BAD_GATEWAY, err.to_string())
}

/// The job's key inside its run: the child and the request, whatever they hold.
fn key(analyzer_id: &str, request: &str) -> String {
    let digest = Sha256::digest(format!("{analyzer_id}\n{request}"));
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// A body's preview as the feed carries it (base64), as text.
fn body_text(preview: &Value) -> Value {
    let bytes = preview.as_str().and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok()).unwrap_or_default();
    Value::String(String::from_utf8_lossy(&bytes).into_owned())
}

/// The request `id` and its answer as the recorded feed has them: an `http`
/// row, and for plaintext traffic the `http_response` row that follows it.
fn exchange(feed: impl BufRead, id: &str) -> Option<Value> {
    let mut row: Option<Map<String, Value>> = None;
    for line in feed.split(b'\n').map_while(Result::ok) {
        let Ok(Value::Object(event)) = serde_json::from_slice::<Value>(&line) else { continue };
        if event.get("id").and_then(Value::as_str) != Some(id) {
            continue;
        }
        match event.get("k").and_then(Value::as_str) {
            Some("http") => row = Some(event),
            Some("http_response") => {
                if let Some(row) = row.as_mut() {
                    row.extend(event);
                }
            }
            _ => {}
        }
    }
    let row = Value::Object(row?);
    let mut out = Map::new();
    for name in ["method", "url", "req_headers", "req_body_size", "status", "reason", "resp_headers", "resp_body_size", "content_type", "error"] {
        if !row[name].is_null() {
            out.insert(name.into(), row[name].clone());
        }
    }
    out.insert("req_body_start".into(), body_text(&row["req_body_preview"]));
    out.insert("resp_body_start".into(), body_text(&row["resp_body_preview"]));
    Some(trim(&Value::Object(out), 0))
}

fn read_exchange(path: &FilePath, id: &str) -> std::io::Result<Option<Value>> {
    let file = crate::host_fs::local::open_plain(path)?;
    Ok(exchange(BufReader::new(file.take(MAX_FEED_BYTES)), id))
}

/// The run in the caller's scope; only a verified administrator gets this far.
async fn admin_run(
    state: &AppState,
    headers: &HeaderMap,
    verified: Option<&VerifiedActor>,
    id: &str,
) -> Result<(String, crate::workbench_domain::WorkbenchRun), Failure> {
    let actor = require_actor(headers)?;
    if !verified.is_some_and(|v| v.role == Role::Admin) {
        return Err(error(StatusCode::FORBIDDEN, "only an administrator may have a request explained"));
    }
    let run = workbench_es::view_run_in_scope(&state.es, id, run_list_scope(verified, &actor))
        .await
        .map_err(bad_gateway)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    Ok((actor, run))
}

/// How many requests of the run have a job.
async fn used(state: &AppState, run_id: &str) -> Result<u64, Failure> {
    let body = json!({"size": 0, "track_total_hits": true, "query": jobs_of(run_id)});
    let result = state.es.search_index(&[QUEUE_INDEX], body).await.map_err(bad_gateway)?;
    Ok(result["hits"]["total"]["value"].as_u64().unwrap_or(0))
}

/// The query for every explanation job of one run.
pub(crate) fn jobs_of(run_id: &str) -> Value {
    // The queue library maps `ref` as a plain keyword; an index that was made
    // by dynamic mapping has it as text with a `.keyword` field. A term query
    // on the field the index does not have matches nothing, without an error.
    json!({"bool": {"filter": [
        {"term": {"job_type.keyword": JOB_TYPE}},
        {"bool": {"should": [{"term": {"ref": run_id}}, {"term": {"ref.keyword": run_id}}], "minimum_should_match": 1}}
    ]}})
}

#[derive(Deserialize)]
pub struct RequestQuery {
    pub request: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/explanations/{analyzer_id}",
    summary = "The stored explanation of one request of a run, if one was asked for (administrators).",
    params(
        ("id" = String, Path, description = "Workbench run id."),
        ("analyzer_id" = String, Path, description = "The sandbox child."),
        ("request" = String, Query, description = "The request row's id in the run's feed."),
        ("x-actor-username" = String, Header),
    ),
    responses(
        (status = 200, description = "Success: `{job: the queue job with its `result` or null, used, limit}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: no usable request id.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Only an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn get(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<RequestQuery>,
) -> Result<Json<Value>, Failure> {
    let (_, run) = admin_run(&state, &headers, verified.as_ref().map(|Extension(v)| v), &id).await?;
    let job = job_view(&state, JOB_TYPE, &run.id, &key(&analyzer_id, &q.request))
        .await
        .map_err(|(status, message)| error(status, message))?;
    Ok(Json(json!({"job": job, "used": used(&state, &run.id).await?, "limit": PER_RUN})))
}

#[derive(Deserialize)]
pub struct ExplainBody {
    pub request: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/explanations/{analyzer_id}",
    summary = "Queue the local model's explanation of one request of a run (administrators).",
    params(
        ("id" = String, Path, description = "Workbench run id."),
        ("analyzer_id" = String, Path, description = "The sandbox child."),
        ("x-actor-username" = String, Header),
    ),
    request_body(content = inline(serde_json::Value), description = "`{request}`: the request row's id in the run's feed.", content_type = "application/json"),
    responses(
        (status = 200, description = "`{reused, job, used, limit}`; `reused` when one was already queued, running or done.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: no usable request id.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Only an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run, child, recorded feed or request.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "The body is not JSON.", body = String, content_type = "text/plain"),
        (status = 421, description = "This backend does not hold the runs' files.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 422, description = "The body has no `request`.", body = String, content_type = "text/plain"),
        (status = 429, description = "The run has its most explanations already.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 501, description = "This backend reaches host files through a gateway.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn request(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Json(body): Json<ExplainBody>,
) -> Result<Json<Value>, Failure> {
    let (actor, run) = admin_run(&state, &headers, verified.as_ref().map(|Extension(v)| v), &id).await?;
    let request = body.request;
    if request.is_empty() || request.len() > MAX_REQUEST_ID {
        return Err(error(StatusCode::BAD_REQUEST, "no such request"));
    }
    let key = key(&analyzer_id, &request);
    let doc_id = job_id(JOB_TYPE, &run.id, &key);
    let count = used(&state, &run.id).await?;
    let existing = state.es.get_doc(QUEUE_INDEX, &doc_id).await.map_err(bad_gateway)?;
    if let Some(existing) = &existing {
        if matches!(existing["status"].as_str(), Some("queued" | "running" | "completed")) {
            return Ok(Json(json!({"reused": true, "job": view(existing), "used": count, "limit": PER_RUN})));
        }
    } else if count >= PER_RUN {
        return Err(error(StatusCode::TOO_MANY_REQUESTS, format!("this run has {PER_RUN} explanations, the most it keeps")));
    }
    let (path, _) = crate::live_view::run_file(&run, &analyzer_id, "feed").await?;
    let wanted = request.clone();
    let exchange = tokio::task::spawn_blocking(move || read_exchange(&path, &wanted))
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, format!("the recorded feed could not be read: {err}")))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "the run's recorded feed has no such request"))?;
    let model = task("sigma").ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "no model is configured"))?;
    let doc = json!({
        "job_id": doc_id,
        "job_type": JOB_TYPE,
        "ref": run.id,
        "model": model.model,
        "estimated_vram_mib": model.vram_mib,
        "status": "queued",
        "requested_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "requested_by": actor,
        "started_at": null,
        "finished_at": null,
        "abort_requested": false,
        "error": null,
        "attempts": 0,
        "result": null,
        "payload": {"analyzer_id": analyzer_id, "request": request, "evidence": exchange},
    });
    state.es.index_doc(QUEUE_INDEX, &doc_id, doc.clone()).await.map_err(bad_gateway)?;
    tracing::info!(run = %run.id, job = %doc_id, actor = %actor, "request explanation queued");
    let count = count + u64::from(existing.is_none());
    Ok(Json(json!({"reused": false, "job": view(&doc), "used": count, "limit": PER_RUN})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_and_its_answer_are_read_from_the_feed_and_bounded() {
        let b64 = base64::engine::general_purpose::STANDARD.encode("user=a");
        let long = "h".repeat(9000);
        let feed = [
            json!({"k": "hello"}).to_string(),
            "not json".to_string(),
            json!({"k": "http", "id": "f#1", "method": "POST", "url": "http://x/login", "req_headers": [["X", long]], "req_body_preview": b64}).to_string(),
            json!({"k": "http", "id": "f#2", "method": "GET"}).to_string(),
            json!({"k": "http_response", "id": "f#1", "status": 302, "resp_body_preview": ""}).to_string(),
        ]
        .join("\n");
        let found = exchange(feed.as_bytes(), "f#1").expect("found");
        assert_eq!((found["method"].as_str(), found["status"].as_u64()), (Some("POST"), Some(302)));
        assert_eq!(found["req_body_start"], "user=a");
        assert!(found["req_headers"][0][1].as_str().unwrap().len() < 5000);
        assert!(exchange(feed.as_bytes(), "f#3").is_none());
    }

    #[test]
    fn a_job_is_one_per_child_and_request() {
        assert_eq!(key("cape", "a").len(), 16);
        assert_ne!(key("cape", "a"), key("windows-sandbox", "a"));
        assert_ne!(key("cape", "a"), key("cape", "b"));
    }

    #[test]
    fn a_runs_jobs_are_found_under_either_mapping_of_ref() {
        let query = jobs_of("run_1");
        let either = &query["bool"]["filter"][1]["bool"];
        assert_eq!(either["should"], serde_json::json!([{"term": {"ref": "run_1"}}, {"term": {"ref.keyword": "run_1"}}]));
        assert_eq!(either["minimum_should_match"], 1);
    }
}
