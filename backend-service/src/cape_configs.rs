//! The configurations CAPE extracted from a sample, one record per extraction
//! (APIARY#4733). The summary's flat map (`detail::cape_config_map`) turns every
//! value into text, cuts it and keeps one value per `family.field`; this list
//! keeps every record in CAPE's order with its types, and says where the flat
//! map shows only one of several. Records are compared whole, before any cut.
//!
//! A viewer's copy has no password-named fields, as in the summary and the raw
//! report, and its canarytoken values are blanked. Both happen before anything
//! else, so neither a value nor "the same as record 2" tells them.

use std::collections::HashMap;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::AppState;

const PAGE_SIZE: usize = 20;
/// Bounds of what one record shows; the counts are always the whole record's.
const MAX_FIELDS: usize = 100;
const MAX_VALUE_CHARS: usize = 500;
const MAX_ARTIFACTS: usize = 20;

#[derive(Deserialize)]
pub struct ConfigsQuery {
    #[serde(default)]
    pub page: Option<usize>,
}

struct Record<'a> {
    family: &'a str,
    body: &'a Value,
    artifacts: Vec<&'a str>,
}

fn type_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "text",
        Value::Array(_) => "list",
        Value::Object(_) => "object",
    }
}

/// Every extraction in order. A key that starts with `_` is CAPE's bookkeeping:
/// it names the files the configurations beside it came from.
fn records(configs: &Value) -> Vec<Record<'_>> {
    let items: Vec<&Map<String, Value>> = match configs {
        Value::Array(items) => items.iter().filter_map(Value::as_object).collect(),
        Value::Object(map) => vec![map],
        _ => Vec::new(),
    };
    let mut found = Vec::new();
    for item in items {
        let mut artifacts: Vec<&str> = Vec::new();
        for (_, value) in item.iter().filter(|(key, _)| key.starts_with('_')) {
            let hashes = match value {
                Value::Array(files) => files.iter().filter_map(|file| file["sha256"].as_str()).collect(),
                other => other["sha256"].as_str().into_iter().collect::<Vec<_>>(),
            };
            for hash in hashes {
                if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && !artifacts.contains(&hash) {
                    artifacts.push(hash);
                }
            }
        }
        for (family, body) in item.iter().filter(|(key, _)| !key.starts_with('_')) {
            found.push(Record { family, body, artifacts: artifacts.clone() });
        }
    }
    found
}

/// A record's settings as (field, value); one without fields is its own value.
fn settings(body: &Value) -> Vec<(&str, &Value)> {
    match body {
        Value::Object(fields) => fields.iter().map(|(field, value)| (field.as_str(), value)).collect(),
        other => vec![("", other)],
    }
}

/// The key the flat map files a setting under.
fn flat_key(family: &str, field: &str, body: &Value) -> String {
    if body.is_object() { format!("{family}.{field}") } else { family.to_string() }
}

/// Text stands as it is, everything else as JSON; `type` tells 7 from "7".
fn shown(value: &Value) -> (String, bool) {
    let text = match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let text = crate::canary_values::blank_now(&text);
    let cut: String = text.chars().take(MAX_VALUE_CHARS).collect();
    let is_cut = cut.len() < text.len();
    (cut, is_cut)
}

fn answer(report: &Value, page: usize) -> Value {
    // A viewer's copy has no password fields, as in the summary and the raw report (#3976).
    let mut configs = report["CAPE"]["configs"].clone();
    if crate::credential_view::accounts_only() {
        crate::credential_view::strip_secrets(&mut configs);
    }
    let all = records(&configs);
    let mut flat: HashMap<String, usize> = HashMap::new();
    for record in &all {
        for (field, _) in settings(record.body) {
            *flat.entry(flat_key(record.family, field, record.body)).or_default() += 1;
        }
    }
    // serde_json keeps an object's keys sorted and a list in its own order, so
    // equal text is the same configuration, types included.
    let mut first: HashMap<(&str, String), usize> = HashMap::new();
    let same_as: Vec<Option<usize>> = all
        .iter()
        .enumerate()
        .map(|(at, record)| {
            let body = record.body.to_string();
            let earliest = *first.entry((record.family, crate::canary_values::blank_now(&body).into_owned())).or_insert(at + 1);
            (earliest != at + 1).then_some(earliest)
        })
        .collect();
    let distinct = first.len();
    let pages = all.len().div_ceil(PAGE_SIZE).max(1);
    let page = page.clamp(1, pages);
    let rows: Vec<Value> = all
        .iter()
        .enumerate()
        .skip((page - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .map(|(at, record)| {
            let settings = settings(record.body);
            let fields: Vec<Value> = settings
                .iter()
                .take(MAX_FIELDS)
                .map(|(field, value)| {
                    let (text, truncated) = shown(value);
                    let shared = flat.get(&flat_key(record.family, field, record.body)).is_some_and(|n| *n > 1);
                    json!({"field": shown(&json!(field)).0, "type": type_of(value), "value": text, "truncated": truncated, "shared_in_summary": shared})
                })
                .collect();
            json!({
                "number": at + 1,
                "family": shown(&json!(record.family)).0,
                "same_as": same_as[at],
                "artifacts": record.artifacts.iter().take(MAX_ARTIFACTS).collect::<Vec<_>>(),
                "artifacts_total": record.artifacts.len(),
                "fields": fields,
                "fields_total": settings.len(),
            })
        })
        .collect();
    json!({
        "total": all.len(),
        "distinct": distinct,
        "cape_version": report["info"]["version"],
        "page": page,
        "pages": pages,
        "records": rows,
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/cape/{sha}/configs",
    summary = "The configurations CAPE extracted from a sample, one record per extraction (APIARY#4733).",
    params(
        ("sha" = inline(crate::contract::AnalysisSha), Path, description = "Payload/analysis subject id, lower-case hex."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 20 records a page."),
    ),
    responses(
        (status = 200, description = "`{total, distinct, cape_version, page, pages, records: [{number, family, same_as, artifacts, artifacts_total, fields: [{field, type, value, truncated, shared_in_summary}], fields_total}]}` in CAPE's order. `same_as` is the number of the first record with exactly the same family, fields, types and list order, compared before any cut, or null. `shared_in_summary`: the summary's flat `configs` map has one place for this and another record's value. `artifacts` are the SHA-256 of the files CAPE names for the extraction.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No CAPE result for this sample.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn cape_configs(State(state): State<AppState>, Path(sha): Path<String>, Query(query): Query<ConfigsQuery>) -> Result<Json<Value>, (StatusCode, String)> {
    let sha = crate::payload_paths::canonical_key(&sha);
    let doc = state
        .es
        .get_doc("cape-analysis-v1", &format!("cape:{sha}"))
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "not found".to_string()))?;
    Ok(Json(answer(&doc["cape"]["report"], query.page.unwrap_or(1))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{testkit::Signer, AssertionMode, Rotating, Trust};
    use tower::ServiceExt;

    /// The signed route: a viewer's list has no password-named field, also not
    /// inside another value, and an administrator's is whole.
    #[tokio::test]
    async fn a_viewers_list_has_no_password_fields() {
        let sha = "a".repeat(64);
        // Made-up words.
        let configs = json!([{"Made": {"host": "h1.example", "smtp_password": "MADE-UP-1", "mail": {"Password": "MADE-UP-2", "port": 25}}}]);
        let id: &'static str = Box::leak(format!("cape:{sha}").into_boxed_str());
        let url = crate::test_store::serve(vec![("cape-analysis-v1", id, json!({"cape": {"report": {"CAPE": {"configs": configs}}}}))]).await;
        let signer = Signer::generate();
        let mut state = crate::caller_limits_router_tests::state(&url);
        state.trust = std::sync::Arc::new(Trust {
            bff: Some(Rotating::new("bff-token-for-limits".into())),
            mode: AssertionMode::Enforce,
            keys: Some(Rotating::new(signer.public())),
            dev: None,
            callers: Vec::new(),
            identity: crate::service_identity::Identity::default(),
        });
        let app = crate::router(state);
        let path = format!("/api/v1/cape/{sha}/configs");
        for (role, whole) in [("viewer", false), ("admin", true)] {
            let assertion = signer.mint_as("alice", role, "GET", &path, chrono::Utc::now().timestamp());
            let request = axum::http::Request::builder().uri(&path).header("x-service-token", "bff-token-for-limits").header("x-actor-assertion", assertion).body(axum::body::Body::empty()).unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{role}");
            let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
            let text = String::from_utf8_lossy(&body);
            assert!(text.contains("h1.example"), "{role}: {text}");
            for word in ["MADE-UP-1", "MADE-UP-2"] {
                assert_eq!(text.contains(word), whole, "{role} {word}: {text}");
            }
        }
    }

    fn of(configs: Value) -> Value {
        answer(&json!({"info": {"version": "2.5"}, "CAPE": {"configs": configs}}), 1)
    }
    fn same(answer: &Value) -> Vec<Option<u64>> {
        answer["records"].as_array().unwrap().iter().map(|record| record["same_as"].as_u64()).collect()
    }

    #[test]
    fn no_record_overwrites_another_and_types_count() {
        let out = of(json!([
            {"Fam": {"port": 7, "c2": ["a", "b"]}},
            {"Fam": {"port": "7", "c2": ["a", "b"]}},
            {"Fam": {"c2": ["a", "b"], "port": 7}},
            {"Fam": {"port": 7, "c2": ["b", "a"]}},
            {"Other": {"port": 7, "c2": ["a", "b"]}}
        ]));
        assert_eq!((&out["total"], &out["distinct"]), (&json!(5), &json!(4)));
        assert_eq!(same(&out), [None, None, Some(1), None, None]);
        let port = |n: usize| out["records"][n]["fields"].as_array().unwrap().iter().find(|f| f["field"] == "port").unwrap().clone();
        assert_eq!((&port(0)["value"], &port(0)["type"]), (&json!("7"), &json!("number")));
        assert_eq!((&port(1)["value"], &port(1)["type"]), (&json!("7"), &json!("text")));
        assert_eq!((&port(0)["shared_in_summary"], &port(4)["shared_in_summary"]), (&json!(true), &json!(false)));
    }

    #[test]
    fn values_that_differ_after_the_cut_are_not_the_same() {
        let long = |end: &str| json!({"Fam": {"key": format!("{}{end}", "k".repeat(MAX_VALUE_CHARS))}});
        let out = of(json!([long("1"), long("2")]));
        let field = |n: usize| &out["records"][n]["fields"][0];
        assert_eq!(field(0)["value"], field(1)["value"]);
        assert_eq!(field(0)["truncated"], true);
        assert_eq!(same(&out), [None, None]);
    }

    #[test]
    fn dots_in_a_name_are_told_apart_and_reported() {
        let out = of(json!([{"A.b": {"c": 1}}, {"A": {"b.c": 1}}, {"A": {"b": 1}}]));
        let row = |n: usize| (&out["records"][n]["family"], &out["records"][n]["fields"][0]["field"], &out["records"][n]["fields"][0]["shared_in_summary"]);
        assert_eq!(row(0), (&json!("A.b"), &json!("c"), &json!(true)));
        assert_eq!(row(1), (&json!("A"), &json!("b.c"), &json!(true)));
        assert_eq!(row(2).2, false);
    }

    #[test]
    fn bookkeeping_names_the_files_and_is_no_record() {
        let hash = "a".repeat(64);
        let out = of(json!([{"Fam": "x", "_associated_config_hashes": [{"sha256": hash, "md5": "b"}, {"sha256": "short"}], "_associated_analysis_hashes": {"sha256": hash}}]));
        assert_eq!(out["total"], 1);
        assert_eq!(out["records"][0]["artifacts"], json!([hash]));
        assert_eq!(out["records"][0]["fields"], json!([{"field": "", "type": "text", "value": "x", "truncated": false, "shared_in_summary": false}]));
        for none in [json!(null), json!([]), json!({})] {
            assert_eq!(of(none)["total"], 0);
        }
    }

    #[test]
    fn a_page_keeps_the_numbers_of_the_whole_list() {
        let many: Vec<Value> = (0..45).map(|n| json!({"Fam": {"n": n % 44}})).collect();
        let report = json!({"CAPE": {"configs": many}});
        let last = answer(&report, 9);
        assert_eq!((&last["page"], &last["pages"], last["records"].as_array().unwrap().len()), (&json!(3), &json!(3), 5));
        assert_eq!((&last["records"][4]["number"], &last["records"][4]["same_as"]), (&json!(45), &json!(1)));
        let wide: Map<String, Value> = (0..150).map(|n| (format!("f{n}"), json!(n))).collect();
        let out = of(json!([{"Fam": wide}]));
        assert_eq!((out["records"][0]["fields"].as_array().unwrap().len(), &out["records"][0]["fields_total"]), (MAX_FIELDS, &json!(150)));
    }
}
