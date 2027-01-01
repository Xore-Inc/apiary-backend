//! `GET /api/v1/payloads/{hash}/derivations` (APIARY#4663): which sandbox runs
//! produced exactly these bytes, and which files the runs on this sample
//! produced. One hop per call, never recursive.
//!
//! Read straight from the run documents, so a run that is deleted takes its
//! links with it. A link needs the SHA-256 of a whole file. CAPE's collected
//! files and a browser run's kept downloads are hashed on the host. A run's
//! written files (`files_written`, apiary-sandbox#52) carry a digest the guest
//! reported, which the sample can influence: every row says which it is, and
//! the two are never merged. A file name, a path, a URL's hash and a body a
//! run received over the network establish nothing.

use std::collections::BTreeMap;
use std::ops::Bound;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contract;
use crate::AppState;

/// Runs read per call; a hash named by more says so (`truncated`).
const MAX_RUNS: usize = 1000;
const PAGE: usize = 50;
/// CAPE's upload limit (`upload_max_size`, the default the sandbox keeps). A
/// file that ran into it is stored cut, a marker appended, so at or above this
/// size the digest is that of a part.
const CAPE_UPLOAD_LIMIT: u64 = 100_000_000;

#[derive(Deserialize)]
pub struct DerivationsQuery {
    #[serde(default)]
    direction: String,
    #[serde(default)]
    after: String,
}

/// One file a run produced, as its document records it.
struct Child {
    sha256: String,
    operation: &'static str,
    name: String,
    path: String,
    size: Option<u64>,
    pid: Option<u64>,
    /// The writing program, where the record names it and no process id.
    process: String,
    /// `host` or `guest`: who took the digest.
    reported_by: &'static str,
}

struct Run {
    kind: &'static str,
    run: String,
    run_id: String,
    /// The run document the links are read from.
    evidence: String,
    /// The version the analyzer recorded in it.
    revision: String,
    at: String,
    /// The sample's SHA-256; none for a run that opened a URL.
    parent: Option<String>,
    children: Vec<Child>,
}

fn sha256(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    (text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())).then(|| text.to_ascii_lowercase())
}

/// The first text of a field that is one text or a list of them.
fn first(value: &Value) -> String {
    value.as_str().or_else(|| value[0].as_str()).unwrap_or_default().to_string()
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn run_of(hit: &Value) -> Option<Run> {
    let source = &hit["_source"];
    let evidence = hit["_id"].as_str().unwrap_or_default().to_string();
    let at = source["@timestamp"].as_str().unwrap_or_default().to_string();
    if let Some(cape) = source.get("cape") {
        let sample = sha256(&cape["sha256"]);
        let collected = |list: &Value, operation: &'static str| -> Vec<Child> {
            items(list)
                .filter_map(|file| {
                    let size = file["size"].as_u64();
                    if size.is_some_and(|size| size >= CAPE_UPLOAD_LIMIT) {
                        return None;
                    }
                    Some(Child {
                        sha256: sha256(&file["sha256"])?,
                        operation,
                        name: first(&file["name"]),
                        path: first(&file["guest_paths"]),
                        size,
                        pid: file["pid"].as_u64().filter(|pid| *pid > 0),
                        process: String::new(),
                        reported_by: "host",
                    })
                })
                .collect()
        };
        let report = &cape["report"];
        let mut children = collected(&report["dropped"], "dropped");
        children.extend(collected(&report["CAPE"]["payloads"], "extracted"));
        return Some(Run {
            kind: "cape",
            run: sample.clone()?,
            // One result per sample, shared by every run of it: none to name.
            run_id: String::new(),
            evidence,
            revision: report["info"]["version"].as_str().unwrap_or_default().to_string(),
            at,
            parent: sample.filter(|_| report["target"]["category"] != "url"),
            children,
        });
    }
    let sandbox = source.get("sandbox")?;
    // Where the writer is known (Windows), only what the sample's own processes
    // wrote: the rest is the guest system's background work and our tooling.
    let written = items(&sandbox["files_written"])
        .filter(|file| file["op"] != "delete" && matches!(file["origin"].as_str(), None | Some("") | Some("sample")))
        .filter_map(|file| {
            Some(Child {
                sha256: sha256(&file["sha256"])?,
                operation: "written",
                name: String::new(),
                path: first(&file["path"]),
                size: file["size"].as_u64(),
                pid: None,
                process: first(&file["process"]),
                reported_by: "guest",
            })
        });
    let children = items(&sandbox["downloads"])
        .filter(|file| file["kept"] == true)
        .filter_map(|file| {
            Some(Child {
                sha256: sha256(&file["sha256"])?,
                operation: "downloaded",
                name: first(&file["name"]),
                path: String::new(),
                size: file["size"].as_u64(),
                pid: None,
                process: String::new(),
                reported_by: "host",
            })
        })
        .chain(written)
        .collect();
    Some(Run {
        kind: "sandbox",
        run: sandbox["job"].as_str()?.to_string(),
        run_id: crate::workbench_orchestrator::named_run_id(sandbox).unwrap_or_default().to_string(),
        evidence,
        revision: sandbox["version"].as_str().unwrap_or_default().to_string(),
        at,
        parent: sha256(&sandbox["sha256"]).filter(|_| sandbox["target"]["kind"] != "url"),
        children,
    })
}

/// What orders the rows, newest run first, and tells two observations apart.
type Key = (std::cmp::Reverse<String>, String, String, String, String, String, String, Option<u64>, String);

/// One row per observation; the same one twice (a repeated export) is one.
fn rows(runs: &[Run], hash: &str, children: bool) -> BTreeMap<Key, Value> {
    let mut rows = BTreeMap::new();
    for run in runs {
        let of_hash = run.parent.as_deref() == Some(hash);
        if children && !of_hash {
            continue;
        }
        for child in &run.children {
            // A sample is never its own parent.
            if !children && (child.sha256 != hash || of_hash) {
                continue;
            }
            let other = if children { Some(child.sha256.as_str()) } else { run.parent.as_deref() };
            let key = (
                std::cmp::Reverse(run.at.clone()),
                run.kind.to_string(),
                run.run.clone(),
                child.sha256.clone(),
                child.operation.to_string(),
                child.path.clone(),
                child.name.clone(),
                child.pid,
                child.process.clone(),
            );
            let mut row = json!({
                "sha256": other, "kind": run.kind, "run": run.run, "run_id": run.run_id, "at": run.at,
                "analyzer_version": run.revision, "evidence": run.evidence,
                "operation": child.operation, "name": child.name, "path": child.path,
                "size": child.size, "pid": child.pid,
                "process": child.process, "reported_by": child.reported_by,
            });
            if children {
                row["same_as_parent"] = json!(child.sha256 == hash);
            }
            rows.insert(key, row);
        }
    }
    rows
}

fn cursor(key: &Key) -> String {
    let parts = json!([key.0 .0, key.1, key.2, key.3, key.4, key.5, key.6, key.7, key.8]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(parts.to_string())
}

fn after(text: &str) -> Option<Key> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).ok()?;
    let (at, kind, run, sha, operation, path, name, pid, process) = serde_json::from_slice(&bytes).ok()?;
    Some((std::cmp::Reverse(at), kind, run, sha, operation, path, name, pid, process))
}

/// The run documents that can hold a link of `hash` in this direction.
fn query(hash: &str, children: bool) -> Value {
    let fields: &[&str] = if children {
        &["sandbox.sha256", "cape.sha256"]
    } else {
        &["sandbox.downloads.sha256", "sandbox.files_written.sha256", "cape.report.dropped.sha256", "cape.report.CAPE.payloads.sha256"]
    };
    let should: Vec<Value> = fields.iter().map(|field| json!({"term": {*field: hash}})).collect();
    let file = ["sha256", "name", "guest_paths", "size", "pid"];
    let mut source = vec![
        "@timestamp".to_string(),
        "sandbox.job".to_string(),
        "sandbox.run_id".to_string(),
        "sandbox.run_options.requested.run_id".to_string(),
        "sandbox.run_options.run_id".to_string(),
        "sandbox.version".to_string(),
        "sandbox.sha256".to_string(),
        "sandbox.target.kind".to_string(),
        "sandbox.downloads".to_string(),
        "cape.sha256".to_string(),
        "cape.report.info.version".to_string(),
        "cape.report.target.category".to_string(),
    ];
    // Named one by one: a collected file's record also holds its content.
    for list in ["cape.report.dropped", "cape.report.CAPE.payloads"] {
        source.extend(file.iter().map(|field| format!("{list}.{field}")));
    }
    source.extend(["sha256", "path", "op", "process", "origin", "size"].map(|field| format!("sandbox.files_written.{field}")));
    json!({
        "size": MAX_RUNS,
        "track_total_hits": true,
        "_source": source,
        "query": {"bool": {"should": should, "minimum_should_match": 1}},
        "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]
    })
}

/// Whether a recorded run produced exactly these bytes, for a payload that is
/// neither stored nor analysed: the links to it must lead to a page.
pub(crate) async fn produced_by_a_run(state: &AppState, hash: &str) -> anyhow::Result<bool> {
    if hash.len() != 64 {
        return Ok(false);
    }
    let result = state.es.search_index(&["sandbox-analysis-v1", "cape-analysis-v1"], query(hash, false)).await?;
    let runs: Vec<Run> = items(&result["hits"]["hits"]).filter_map(run_of).collect();
    Ok(!rows(&runs, hash, false).is_empty())
}

fn store_failed(error: impl std::fmt::Display) -> (StatusCode, String) {
    tracing::error!(error = %error, "derivation read failed");
    (StatusCode::BAD_GATEWAY, "run store unavailable".to_string())
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}/derivations",
    summary = "The runs that produced exactly this file, or the files the runs on this sample produced: one hop, content identity by SHA-256 only (APIARY#4663).",
    params(
        ("hash" = inline(contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
        ("direction" = inline(Option<String>), Query, description = "`parents` (default): the runs that produced this file. `children`: the files produced by the runs on this sample."),
        ("after" = inline(Option<String>), Query, description = "The `next` of the page before."),
    ),
    responses(
        (status = 200, description = "Success: `{sha256, direction, rows: [{sha256, kind, run, run_id, at, analyzer_version, evidence, operation, name, path, size, pid, process, reported_by, same_as_parent?}], next, truncated}`. `reported_by` is `host` or `guest`. `sha256` of a row is the other end of the link, null for a run that opened a URL.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: not a payload id, a direction, or a `next` of this route.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// Admin only (`trust::ADMIN_READ_ROUTES`), like a run's written files and
/// downloads.
pub async fn derivations(
    State(state): State<AppState>,
    Path(hash): Path<String>,
    Query(asked): Query<DerivationsQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let refused = |what: &str| (StatusCode::BAD_REQUEST, what.to_string());
    if !crate::payload_paths::is_valid_hash(&hash.to_ascii_lowercase()) {
        return Err(refused("not a payload id"));
    }
    let children = match asked.direction.as_str() {
        "" | "parents" => false,
        "children" => true,
        _ => return Err(refused("direction is parents or children")),
    };
    let from = match asked.after.as_str() {
        "" => Bound::Unbounded,
        text => Bound::Excluded(after(text).ok_or_else(|| refused("not a page cursor"))?),
    };
    let hash = crate::payload_paths::canonical_key(&hash.to_ascii_lowercase());
    let direction = if children { "children" } else { "parents" };
    // An MD5 capture without a SHA-256 copy has no content identity to match.
    if hash.len() != 64 {
        return Ok(Json(json!({"sha256": null, "direction": direction, "rows": [], "next": null, "truncated": false})));
    }
    let result = state
        .es
        .search_index(&["sandbox-analysis-v1", "cape-analysis-v1"], query(&hash, children))
        .await
        .map_err(store_failed)?;
    let hits = match result["hits"]["hits"].as_array() {
        Some(hits) if result["timed_out"] != true && result["_shards"]["failed"].as_u64().unwrap_or_default() == 0 => hits,
        _ => return Err(store_failed("partial answer")),
    };
    let truncated = result["hits"]["total"]["value"].as_u64().unwrap_or_default() > hits.len() as u64;
    let runs: Vec<Run> = hits.iter().filter_map(run_of).collect();
    let all = rows(&runs, &hash, children);
    let mut page = all.range((from, Bound::Unbounded));
    let shown: Vec<(&Key, &Value)> = page.by_ref().take(PAGE).collect();
    let next = page.next().and(shown.last()).map(|(key, _)| cursor(key));
    let rows: Vec<&Value> = shown.iter().map(|(_, row)| *row).collect();
    Ok(Json(json!({"sha256": hash, "direction": direction, "rows": rows, "next": next, "truncated": truncated})))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DROPPER_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DROPPER_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const CHILD: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const OTHER: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    /// Whether `value` holds `wanted` at the dotted path, through lists, as a
    /// flattened field matches a term.
    fn holds(value: &Value, path: &[&str], wanted: &str) -> bool {
        match (value.as_array(), path.split_first()) {
            (Some(list), _) => list.iter().any(|item| holds(item, path, wanted)),
            (None, Some((name, rest))) => holds(&value[*name], rest, wanted),
            (None, None) => value == wanted,
        }
    }

    /// An Elasticsearch holding `docs`, answering the term queries for real.
    async fn store(docs: Vec<Value>) -> crate::es::Es {
        let answer = move |body: String| async move {
            let body: Value = serde_json::from_str(&body).unwrap_or_default();
            let hits: Vec<Value> = docs
                .iter()
                .filter(|doc| {
                    items(&body["query"]["bool"]["should"]).any(|clause| {
                        let (field, wanted) = clause["term"].as_object().and_then(|term| term.iter().next()).unwrap();
                        holds(doc, &field.split('.').collect::<Vec<_>>(), wanted.as_str().unwrap())
                    })
                })
                .map(|doc| json!({"_id": format!("doc:{}", doc["@timestamp"].as_str().unwrap_or_default()), "_source": doc}))
                .collect();
            axum::Json(json!({"hits": {"total": {"value": hits.len()}, "hits": hits}, "_shards": {"failed": 0}}))
        };
        let app = axum::Router::new().route("/{index}/_search", axum::routing::post(answer));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        crate::es::Es::connect(&url).expect("client")
    }

    fn cape(sample: &str, at: &str, category: &str, dropped: Value) -> Value {
        json!({"@timestamp": at, "cape": {"sha256": sample, "report": {"info": {"version": "2.5"}, "target": {"category": category}, "dropped": dropped}}})
    }

    fn browser_run(job: &str, sample: &str, kind: &str, at: &str, downloads: Value) -> Value {
        json!({"@timestamp": at, "sandbox": {"job": job, "sha256": sample, "target": {"kind": kind}, "downloads": downloads}})
    }

    async fn read(es: &crate::es::Es, hash: &str, children: bool) -> Vec<Value> {
        let result = es.search_index(&["sandbox-analysis-v1", "cape-analysis-v1"], query(hash, children)).await.unwrap();
        let runs: Vec<Run> = items(&result["hits"]["hits"]).filter_map(run_of).collect();
        rows(&runs, hash, children).into_values().collect()
    }

    #[tokio::test]
    async fn two_parents_of_the_same_content_are_both_found_and_a_shared_name_is_not() {
        let es = store(vec![
            cape(DROPPER_A, "2026-12-01T00:00:00Z", "file", json!([{"sha256": CHILD, "name": ["a.dll"], "guest_paths": ["C:\\one\\a.dll"], "pid": 7}])),
            browser_run("windows-1", DROPPER_B, "file", "2026-12-02T00:00:00Z", json!([
                {"sha256": CHILD, "name": "b.bin", "size": 3, "kept": true},
                {"sha256": OTHER, "name": "a.dll", "size": 4, "kept": true}
            ])),
        ])
        .await;
        let parents = read(&es, CHILD, false).await;
        let found: Vec<(&str, &str)> = parents.iter().map(|row| (row["sha256"].as_str().unwrap(), row["operation"].as_str().unwrap())).collect();
        assert_eq!(found, [(DROPPER_B, "downloaded"), (DROPPER_A, "dropped")]);
        assert_eq!(parents[1]["path"], "C:\\one\\a.dll");
        assert_eq!(parents[1]["pid"], 7);
        assert_eq!((&parents[1]["analyzer_version"], &parents[1]["evidence"]), (&json!("2.5"), &json!("doc:2026-12-01T00:00:00Z")));
        assert_eq!(parents[1]["run_id"], "", "a shared result names no run");
        let same_name = read(&es, OTHER, false).await;
        assert_eq!(same_name.len(), 1);
        assert_eq!(same_name[0]["sha256"], DROPPER_B);
    }

    #[tokio::test]
    async fn self_copies_repeats_missing_digests_and_partial_files_make_no_parent() {
        let es = store(vec![cape(
            DROPPER_A,
            "2026-12-01T00:00:00Z",
            "file",
            json!([
                {"sha256": DROPPER_A, "name": ["copy.exe"]},
                {"sha256": CHILD, "name": ["x"]},
                {"sha256": CHILD, "name": ["x"]},
                {"name": ["no digest"]},
                {"sha256": "not-a-digest", "name": ["odd"]},
                {"sha256": OTHER, "name": ["cut"], "size": CAPE_UPLOAD_LIMIT}
            ]),
        ),
        browser_run("windows-2", DROPPER_B, "file", "2026-12-01T00:00:00Z", json!([{"sha256": OTHER, "name": "not kept", "kept": false}]))])
        .await;
        assert!(read(&es, DROPPER_A, false).await.is_empty(), "a sample is not its own parent");
        let children = read(&es, DROPPER_A, true).await;
        let found: Vec<(&str, &Value)> = children.iter().map(|row| (row["sha256"].as_str().unwrap(), &row["same_as_parent"])).collect();
        assert_eq!(found, [(DROPPER_A, &json!(true)), (CHILD, &json!(false))]);
        assert!(read(&es, OTHER, false).await.is_empty());
        assert!(read(&es, DROPPER_B, true).await.is_empty());
    }

    #[tokio::test]
    async fn the_hash_of_a_url_is_never_a_parent_file() {
        let es = store(vec![
            browser_run("windows-3", DROPPER_A, "url", "2026-12-01T00:00:00Z", json!([{"sha256": CHILD, "name": "s.exe", "kept": true}])),
            cape(DROPPER_B, "2026-12-01T00:00:00Z", "url", json!([{"sha256": CHILD}])),
        ])
        .await;
        let parents = read(&es, CHILD, false).await;
        assert_eq!(parents.len(), 2);
        assert!(parents.iter().all(|row| row["sha256"].is_null()), "{parents:?}");
        assert!(read(&es, DROPPER_A, true).await.is_empty());
    }

    /// A run whose runner took digests in the guest (apiary-sandbox#52), which
    /// also kept a download that was hashed on the host.
    fn guest_run(files: Value, downloads: Value) -> Value {
        json!({"@timestamp": "2027-01-01T00:00:00Z", "sandbox": {"job": "linux-1", "sha256": DROPPER_A, "target": {"kind": "file"}, "files_written": files, "downloads": downloads}})
    }

    #[tokio::test]
    async fn a_digest_the_guest_reports_links_and_says_so() {
        let es = store(vec![guest_run(
            json!([
                {"path": "/tmp/x", "op": "written", "process": "pkg", "size": 3, "sha256": CHILD, "digest_by": "guest"},
                {"path": "/tmp/big", "op": "written", "size": 60000000, "digest_missing": "too_large"}
            ]),
            json!([]),
        )])
        .await;
        let children = read(&es, DROPPER_A, true).await;
        assert_eq!(children.len(), 1, "{children:?}");
        let row = &children[0];
        assert_eq!((&row["sha256"], &row["operation"], &row["reported_by"]), (&json!(CHILD), &json!("written"), &json!("guest")));
        assert_eq!((&row["path"], &row["process"], &row["size"]), (&json!("/tmp/x"), &json!("pkg"), &json!(3)));
        assert_eq!(read(&es, CHILD, false).await[0]["sha256"], DROPPER_A);
    }

    #[tokio::test]
    async fn only_what_the_sample_wrote_links_where_the_writer_is_known() {
        let row = |sha: &str, op: &str, origin: &str| json!({"path": format!("C:\\{origin}-{op}"), "op": op, "origin": origin, "sha256": sha});
        let es = store(vec![guest_run(
            json!([
                row(CHILD, "create", "sample"),
                row(OTHER, "write", "system"),
                row(OTHER, "write", "baseline"),
                row(OTHER, "create", "tooling"),
                row(OTHER, "delete", "sample"),
            ]),
            json!([]),
        )])
        .await;
        let children = read(&es, DROPPER_A, true).await;
        assert_eq!(children.iter().map(|row| row["sha256"].as_str().unwrap()).collect::<Vec<_>>(), [CHILD]);
        assert!(read(&es, OTHER, false).await.is_empty());
    }

    #[tokio::test]
    async fn the_hosts_digest_and_the_guests_stay_two_records() {
        let es = store(vec![guest_run(
            json!([
                {"path": "/tmp/a", "op": "written", "sha256": CHILD},
                {"path": "/tmp/b", "op": "written", "sha256": OTHER}
            ]),
            json!([{"sha256": CHILD, "name": "a", "kept": true}, {"sha256": DROPPER_B, "name": "b", "kept": true}]),
        )])
        .await;
        let mut found: Vec<(String, String)> = read(&es, DROPPER_A, true)
            .await
            .iter()
            .map(|row| (row["sha256"].as_str().unwrap()[..1].to_string(), row["reported_by"].as_str().unwrap().to_string()))
            .collect();
        found.sort();
        let want = [("b", "host"), ("c", "guest"), ("c", "host"), ("d", "guest")].map(|(sha, by)| (sha.to_string(), by.to_string()));
        assert_eq!(found, want);
    }

    async fn get(state: &AppState, hash: &str, direction: &str, after: &str) -> Result<Value, StatusCode> {
        let asked = DerivationsQuery { direction: direction.into(), after: after.into() };
        derivations(State(state.clone()), Path(hash.into()), Query(asked)).await.map(|Json(body)| body).map_err(|(status, _)| status)
    }

    #[tokio::test]
    async fn pages_follow_each_other_without_gap_or_repeat() {
        let dropped: Vec<Value> = (0..PAGE * 2 + 1).map(|i| json!({"sha256": CHILD, "name": [format!("f{i:03}")], "guest_paths": [format!("p{i:03}")]})).collect();
        let es = store(vec![cape(DROPPER_A, "2026-12-01T00:00:00Z", "file", json!(dropped))]).await;
        let mut state = crate::caller_limits_router_tests::state("http://127.0.0.1:1");
        state.es = std::sync::Arc::new(es);
        let (mut seen, mut next, mut pages) = (Vec::new(), String::new(), 0);
        loop {
            let body = get(&state, DROPPER_A, "children", &next).await.expect("page");
            pages += 1;
            seen.extend(items(&body["rows"]).map(|row| row["name"].as_str().unwrap().to_string()));
            assert_eq!(body["truncated"], false);
            match body["next"].as_str() {
                Some(cursor) => next = cursor.to_string(),
                None => break,
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(seen, (0..PAGE * 2 + 1).map(|i| format!("f{i:03}")).collect::<Vec<_>>());
        assert_eq!(get(&state, DROPPER_A, "sideways", "").await, Err(StatusCode::BAD_REQUEST));
        assert_eq!(get(&state, DROPPER_A, "children", "not a cursor").await, Err(StatusCode::BAD_REQUEST));
        assert_eq!(get(&state, "../x", "", "").await, Err(StatusCode::BAD_REQUEST));
    }

    #[tokio::test]
    async fn a_store_that_fails_is_an_error_and_not_an_empty_answer() {
        let state = crate::caller_limits_router_tests::state("http://127.0.0.1:1");
        assert_eq!(get(&state, CHILD, "", "").await, Err(StatusCode::BAD_GATEWAY));
    }

    #[test]
    fn a_collected_file_is_asked_for_without_its_content() {
        let source = query(CHILD, false)["_source"].clone();
        assert!(items(&source).all(|field| !matches!(field.as_str().unwrap(), "cape" | "cape.report" | "cape.report.dropped") && !field.as_str().unwrap().ends_with(".data")));
    }
}
