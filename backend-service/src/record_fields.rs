//! APIARY#4373: every stored field of a payload or analysis record, as rows the
//! dashboard only has to show. Each leaf of each stored document is one row,
//! under a plain label and its stored path, whether or not anything knows the
//! field; a field a new worker or add-on writes appears without a change here.
//! Nothing is cut: a long answer is paged.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::display::TimeDisplay;
use crate::trust::VerifiedActor;
use crate::AppState;

type Failure = (StatusCode, String);

const PAGE: usize = 100;
const MAX_PAGE: usize = 500;
/// A value longer than this, or with a line break, is shown as a block.
const BLOCK_AT: usize = 160;

#[derive(Deserialize)]
pub struct FieldsQuery {
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub size: Option<usize>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub tz: Option<String>,
}

/// One stored document of a record.
struct Source {
    title: &'static str,
    doc: Option<Value>,
}

#[utoipa::path(
    get,
    path = "/api/v1/record-fields/{kind}/{id}",
    summary = "Every stored field of one payload or analysis record, as display rows (#4373).",
    params(
        ("kind" = inline(String), Path, description = "payload, sandbox, ghidra, revdeck, cape, github-analysis, llm-analysis or ml-anomaly."),
        ("id" = inline(String), Path, description = "The payload hash, the sandbox job id or payload hash, or the document id."),
        ("offset" = inline(Option<usize>), Query, description = "First row of the page."),
        ("size" = inline(Option<usize>), Query, description = "Rows per page, default 100, at most 500."),
        ("q" = inline(Option<String>), Query, description = "Only rows whose path or value contains this, ignoring case."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "Success: `{sources: [{title, fields, note}], rows: [{id, source, label, path, value, state, block}], total, offset, size, next, prev, range_text, empty_text}`. `state` is `value`, `empty` or `redacted`; `next` and `prev` are offsets or null.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Unknown kind or unusable id.", body = String, content_type = "text/plain"),
        (status = 404, description = "No stored document for this record.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn fields(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((kind, id)): Path<(String, String)>,
    Query(q): Query<FieldsQuery>,
) -> Result<Json<Value>, Failure> {
    let subject = verified.as_ref().map(|Extension(v)| v.subject.clone());
    let sources = read(&state, headers, verified, &kind, id).await?;
    if sources.iter().all(|source| source.doc.is_none()) {
        return Err((StatusCode::NOT_FOUND, "no stored record".into()));
    }
    let time = crate::preferences::time_display(&state, subject.as_deref(), q.tz.as_deref()).await;
    Ok(Json(answer(&sources, &time, &q)))
}

async fn read(
    state: &AppState,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    kind: &str,
    id: String,
) -> Result<Vec<Source>, Failure> {
    let one = |title, doc| vec![Source { title, doc }];
    let failed = |error: anyhow::Error| {
        tracing::warn!(error = %error, "record fields: read failed");
        (StatusCode::BAD_GATEWAY, "the record could not be read".to_string())
    };
    Ok(match kind {
        "payload" => {
            let hash = checked_hash(&id)?;
            let (inventory, analysis, yara) = tokio::try_join!(
                hits(state, "dashboard-payload-inventory-v1", json!({"term": {"Hash": hash}}), 1),
                hits(state, "dashboard-static-analysis-v1", json!({"term": {"Fingerprint": hash}}), 1),
                hits(
                    state,
                    "yara-analysis-v1",
                    json!({"bool": {"minimum_should_match": 1, "should": [
                        {"term": {"file.hash.sha256": hash}},
                        {"term": {"file.hash.md5": hash}}
                    ]}}),
                    10
                ),
            )
            .map_err(failed)?;
            let mut out = vec![
                Source { title: "Payload inventory", doc: inventory.into_iter().next() },
                Source { title: "Static analysis", doc: analysis.into_iter().next() },
            ];
            out.push(Source { title: "YARA matches", doc: (!yara.is_empty()).then_some(Value::Array(yara)) });
            let runs = runs(state, &headers, verified.as_ref(), &hash).await.map_err(failed)?;
            out.push(Source { title: "Analysis runs", doc: (!runs.is_empty()).then_some(Value::Array(runs)) });
            out
        }
        // The page's own handler, so a run stays visible only to who may see it.
        "sandbox" => {
            let Json(doc) =
                crate::detail::sandbox_run(State(state.clone()), headers, verified, Path(id)).await?;
            one("Sandbox run", Some(doc))
        }
        "ghidra" => {
            let hash = checked_hash(&id)?;
            let found = hits(state, "ghidra-analysis-v1", json!({"term": {"file.hash.sha256": hash}}), 1)
                .await
                .map_err(failed)?;
            one("Ghidra analysis", found.into_iter().next())
        }
        "revdeck" | "cape" | "github-analysis" => {
            let hash = checked_hash(&id)?;
            let (title, index, key) = match kind {
                "revdeck" => ("RevDeck analysis", "revdeck-analysis-v1", "revdeck"),
                "cape" => ("CAPE analysis", "cape-analysis-v1", "cape"),
                _ => ("GitHub analysis", "github-analysis-v1", "github_analysis"),
            };
            let doc = state.es.get_doc(index, &format!("{key}:{hash}")).await.map_err(failed)?;
            one(title, doc)
        }
        "llm-analysis" | "ml-anomaly" => {
            let (title, store) = match kind {
                "llm-analysis" => ("LLM analysis", "llm-analysis"),
                _ => ("ML anomaly", "ml-anomalies"),
            };
            let (status, Json(doc)) =
                crate::entity_details::store_detail(State(state.clone()), Path((store.to_string(), id))).await?;
            one(title, (status == StatusCode::OK).then_some(doc))
        }
        _ => return Err((StatusCode::BAD_REQUEST, "unknown record kind".into())),
    })
}

/// The payload's analysis runs as stored, newest first, in the run list's own
/// scope: an administrator reads every account's runs, anyone else their own.
async fn runs(
    state: &AppState,
    headers: &HeaderMap,
    verified: Option<&Extension<VerifiedActor>>,
    hash: &str,
) -> anyhow::Result<Vec<Value>> {
    let Ok(actor) = crate::workbench_api::require_actor(headers) else {
        return Ok(Vec::new());
    };
    let scope = crate::workbench_api::run_list_scope(verified.map(|Extension(v)| v), &actor);
    let filter = crate::workbench_es::runs_filter(scope, hash, None, crate::workbench_es::Archived::Include);
    let body = json!({
        "size": crate::workbench_domain::MAX_RUNS,
        "sort": [{"created_at": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"bool": {"filter": filter}},
    });
    let result = state.es.search_index(&[crate::workbench_es::RUNS_INDEX], body).await?;
    Ok(sources_of(&result))
}

fn sources_of(result: &Value) -> Vec<Value> {
    result["hits"]["hits"]
        .as_array()
        .map(|hits| hits.iter().map(|hit| hit["_source"].clone()).collect())
        .unwrap_or_default()
}

async fn hits(state: &AppState, index: &str, query: Value, size: usize) -> anyhow::Result<Vec<Value>> {
    let result = state.es.search_index(&[index], json!({"size": size, "query": query})).await?;
    Ok(sources_of(&result))
}

fn checked_hash(id: &str) -> Result<String, Failure> {
    let hash = crate::payload_paths::canonical_key(id);
    if matches!(hash.len(), 32 | 64) && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(hash)
    } else {
        Err((StatusCode::BAD_REQUEST, "not a payload hash".into()))
    }
}

struct Row {
    source: &'static str,
    path: String,
    value: String,
    state: &'static str,
}

fn flatten(source: &'static str, path: &str, value: &Value, time: &TimeDisplay, out: &mut Vec<Row>) {
    let mut row = |value: String, state: &'static str| {
        out.push(Row { source, path: path.to_string(), value, state })
    };
    match value {
        Value::Null => row("no value (null)".into(), "empty"),
        Value::String(text) if text.is_empty() => row("empty text".into(), "empty"),
        Value::Object(map) if map.is_empty() => row("empty object".into(), "empty"),
        Value::Array(list) if list.is_empty() => row("empty list".into(), "empty"),
        Value::Object(map) => {
            for (key, inner) in map {
                let next = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                flatten(source, &next, inner, time, out);
            }
        }
        Value::Array(list) if list.iter().any(|item| item.is_object() || item.is_array()) => {
            for (index, inner) in list.iter().enumerate() {
                flatten(source, &format!("{path}[{index}]"), inner, time, out);
            }
        }
        Value::Array(list) => {
            let joined: Vec<String> = list.iter().map(|item| plain(path, item, time)).collect();
            row(joined.join("\n"), "value")
        }
        Value::String(text) if text.contains(crate::secrets_boundary::REDACT_MARKER) => {
            row(text.clone(), "redacted")
        }
        scalar => row(plain(path, scalar, time), "value"),
    }
}

/// One scalar as an operator reads it. The stored form stays in brackets
/// wherever the reading differs from it.
fn plain(path: &str, value: &Value, time: &TimeDisplay) -> String {
    let key = last_key(path).to_ascii_lowercase();
    match value {
        Value::Null => "no value (null)".into(),
        Value::Bool(flag) => if *flag { "yes" } else { "no" }.into(),
        Value::String(text) if is_timestamp(text) => format!("{} (stored {text})", time.absolute(text)),
        Value::String(text) => text.clone(),
        Value::Number(number) => match number.as_u64() {
            Some(n) if n >= 1000 && key.ends_with("_ms") => {
                format!("{} (stored {n})", crate::display::duration_ms(n as i64))
            }
            Some(n) if n >= 1024 && (key.ends_with("bytes") || key == "size") => {
                format!("{} (stored {n})", crate::display::bytes(n))
            }
            _ => number.to_string(),
        },
        other => other.to_string(),
    }
}

fn is_timestamp(text: &str) -> bool {
    text.len() >= 19
        && text.as_bytes().get(10) == Some(&b'T')
        && chrono::DateTime::parse_from_rfc3339(text).is_ok()
}

/// `a.b[2].created_at` -> `created_at`.
fn last_key(path: &str) -> &str {
    let tail = path.rsplit('.').next().unwrap_or(path);
    tail.split('[').next().unwrap_or(tail)
}

/// `created_at` -> `Created at`, `StaticRiskScore` -> `Static risk score`.
fn label(path: &str) -> String {
    let key = last_key(path);
    let mut words = String::new();
    let mut previous_lower = false;
    for ch in key.chars() {
        if matches!(ch, '_' | '-' | '@') {
            words.push(' ');
            previous_lower = false;
            continue;
        }
        if ch.is_uppercase() && previous_lower {
            words.push(' ');
        }
        previous_lower = ch.is_lowercase() || ch.is_ascii_digit();
        words.extend(ch.to_lowercase());
    }
    let words = words.trim();
    let mut chars = words.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => "Value".into(),
    }
}

fn answer(sources: &[Source], time: &TimeDisplay, q: &FieldsQuery) -> Value {
    let mut rows = Vec::new();
    let mut summaries = Vec::new();
    for source in sources {
        let before = rows.len();
        if let Some(doc) = &source.doc {
            flatten(source.title, "", doc, time, &mut rows);
        }
        summaries.push(json!({
            "title": source.title,
            "fields": rows.len() - before,
            "note": if source.doc.is_some() { "" } else { "Nothing is stored for this record." },
        }));
    }
    let needle = q.q.as_deref().unwrap_or("").trim().to_lowercase();
    if !needle.is_empty() {
        rows.retain(|row| {
            row.path.to_lowercase().contains(&needle) || row.value.to_lowercase().contains(&needle)
        });
    }
    let size = q.size.unwrap_or(PAGE).clamp(1, MAX_PAGE);
    let total = rows.len();
    let offset = q.offset.unwrap_or(0).min(total.saturating_sub(1) / size * size);
    let page: Vec<Value> = rows
        .iter()
        .enumerate()
        .skip(offset)
        .take(size)
        .map(|(index, row)| {
            json!({
                "id": index.to_string(),
                "source": row.source,
                "label": label(&row.path),
                "path": row.path,
                "value": row.value,
                "state": row.state,
                "block": row.value.len() > BLOCK_AT || row.value.contains('\n'),
            })
        })
        .collect();
    let end = offset + page.len();
    json!({
        "sources": summaries,
        "rows": page,
        "total": total,
        "offset": offset,
        "size": size,
        "next": (end < total).then_some(end),
        "prev": (offset > 0).then(|| offset.saturating_sub(size)),
        "range_text": if total == 0 { String::new() } else { format!("{}–{end} of {} fields", offset + 1, crate::display::count(total as u64)) },
        "empty_text": if needle.is_empty() { "The record has no fields." } else { "No field matches this text." },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(doc: Value, q: FieldsQuery) -> Value {
        let sources = [Source { title: "Test", doc: Some(doc) }, Source { title: "Absent", doc: None }];
        answer(&sources, &TimeDisplay::absolute_utc(), &q)
    }

    fn all() -> FieldsQuery {
        FieldsQuery { offset: None, size: Some(500), q: None, tz: None }
    }

    #[test]
    fn every_leaf_of_an_unknown_record_gets_a_row() {
        let doc = json!({
            "new_addon": {"nested": [{"a": 1}, {"a": [2, 3]}], "Some-Flag": false},
            "nothing": null, "blank": "", "none": [], "bare": {},
        });
        let out = rows(doc, all());
        let paths: Vec<&str> = out["rows"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
        for path in ["new_addon.nested[0].a", "new_addon.nested[1].a", "new_addon.Some-Flag", "nothing", "blank", "none", "bare"] {
            assert!(paths.contains(&path), "{path} has no row: {paths:?}");
        }
        assert_eq!(out["total"], 7);
        assert_eq!(out["sources"][0]["fields"], 7);
        assert_eq!(out["sources"][1]["note"], "Nothing is stored for this record.");
    }

    #[test]
    fn empty_and_redacted_values_are_told_apart() {
        let out = rows(json!({"a": "", "b": format!("user {}", crate::secrets_boundary::REDACT_MARKER)}), all());
        assert_eq!(out["rows"][0]["state"], "empty");
        assert_eq!(out["rows"][1]["state"], "redacted");
    }

    #[test]
    fn values_are_readable_and_keep_the_stored_form() {
        let out = rows(
            json!({"duration_ms": 65000, "size_bytes": 4096, "done": true, "StaticRiskScore": 3}),
            all(),
        );
        let row = |path: &str| out["rows"].as_array().unwrap().iter().find(|r| r["path"] == path).unwrap().clone();
        assert_eq!(row("duration_ms")["value"], "1 m 5 s (stored 65000)");
        assert_eq!(row("size_bytes")["value"], "4.0 KB (stored 4096)");
        assert_eq!(row("done")["value"], "yes");
        assert_eq!(row("StaticRiskScore")["label"], "Static risk score");
    }

    #[test]
    fn long_records_are_paged_and_searched_without_cutting() {
        let long = "x".repeat(10_000);
        let doc = json!({"list": (0..250).map(|n| json!({"n": n})).collect::<Vec<_>>(), "long": long});
        let first = rows(doc.clone(), FieldsQuery { offset: None, size: None, q: None, tz: None });
        assert_eq!((first["total"].clone(), first["next"].clone(), first["prev"].clone()), (json!(251), json!(100), Value::Null));
        let found = rows(doc.clone(), FieldsQuery { offset: None, size: None, q: Some("LONG".into()), tz: None });
        assert_eq!(found["rows"][0]["value"].as_str().unwrap().len(), 10_000);
        assert_eq!(found["rows"][0]["block"], true);
        let past = rows(doc, FieldsQuery { offset: Some(9_999), size: Some(100), q: None, tz: None });
        assert_eq!(past["offset"], 200);
    }
}
