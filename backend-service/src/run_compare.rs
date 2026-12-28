//! `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/compare` (APIARY#4653):
//! what two completed sandbox runs of one sample observed differently.
//!
//! Both runs are read the way the run viewer reads one (`run_viewer::load`), so
//! a counterpart the caller may not open answers like a run that isn't there.
//! Compared are the files the guest touched, the destinations it reached and
//! the IDS rules that matched, each as a multiset: times, process ids and
//! order don't count. A section one side didn't record is reported as
//! unavailable and compared in neither direction; an empty list is an
//! observation, a missing one is not. Nothing is inferred about why the runs
//! differ.

use std::collections::BTreeMap;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::display::count;
use crate::display_regions::Column;
use crate::run_viewer::{error, list, text, Failure};
use crate::run_viewer_network::{paged_region, Line, NetworkQuery};
use crate::trust::VerifiedActor;
use crate::workbench_domain::{WorkbenchChild, WorkbenchRun};
use crate::AppState;

/// Contributing records a row names per side.
const REFS: usize = 10;

#[derive(Deserialize, Default, Debug)]
pub struct CompareQuery {
    /// The other run; the same run with another analyzer compares two guests.
    #[serde(default)]
    pub with: String,
    #[serde(default)]
    pub with_analyzer: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page: Option<usize>,
}

/// One observed thing and the records (positions in their array) that say so.
struct Item {
    tab: &'static str,
    label: String,
    refs: Vec<usize>,
}

/// `None`: the run didn't record this section.
type Observed = Option<BTreeMap<String, Item>>;

fn add(items: &mut BTreeMap<String, Item>, key: String, tab: &'static str, label: String, at: usize) {
    items.entry(key).or_insert_with(|| Item { tab, label, refs: Vec::new() }).refs.push(at);
}

/// A record whose capture lists paths only.
fn paths_only(sandbox: &Value) -> bool {
    list(sandbox, "files_written").is_empty() && !list(sandbox, "changed_files").is_empty()
}

/// The files, by path, and by operation too unless one side lists paths only.
fn files(sandbox: &Value, with_operation: bool) -> Observed {
    let mut items = BTreeMap::new();
    if !list(sandbox, "files_written").is_empty() {
        for (at, entry) in list(sandbox, "files_written").iter().enumerate() {
            let path = text(entry, "path");
            let op = if with_operation { text(entry, "op") } else { "" };
            let label = if op.is_empty() { path.to_string() } else { format!("{op} {path}") };
            add(&mut items, format!("{op}\0{path}"), "files", label, at);
        }
        return Some(items);
    }
    if !sandbox["changed_files"].is_array() {
        return sandbox["files_written"].is_array().then_some(items);
    }
    for (at, line) in list(sandbox, "changed_files").iter().filter_map(Value::as_str).enumerate() {
        // "path\tsize\tmtime", "operation path" or a path.
        let path = match line.split_once('\t') {
            Some((path, _)) => path,
            None => match line.split_once(' ') {
                Some((op, path)) if !op.contains(['/', '\\']) => path,
                _ => line,
            },
        };
        if !path.trim().is_empty() {
            add(&mut items, format!("\0{path}"), "files", path.to_string(), at);
        }
    }
    Some(items)
}

fn destinations(sandbox: &Value) -> Observed {
    let summary = &sandbox["network_summary"];
    if !summary["connections"].is_array() && !summary["dns_queries"].is_array() {
        return None;
    }
    let mut items = BTreeMap::new();
    for (at, connection) in list(summary, "connections").iter().enumerate() {
        let (proto, to) = (text(connection, "proto").to_ascii_lowercase(), text(connection, "dst"));
        if !to.is_empty() {
            add(&mut items, format!("{proto} {to}"), "connections", format!("{proto} {to}"), at);
        }
    }
    for (at, name) in list(summary, "dns_queries").iter().enumerate() {
        if let Some(name) = name.as_str().filter(|name| !name.is_empty()) {
            let name = name.to_ascii_lowercase();
            add(&mut items, format!("dns {name}"), "dns", format!("name {name}"), at);
        }
    }
    Some(items)
}

fn rules(sandbox: &Value) -> Observed {
    if !sandbox["ids"]["alerts"].is_array() {
        return None;
    }
    let mut items = BTreeMap::new();
    for (at, alert) in list(&sandbox["ids"], "alerts").iter().enumerate() {
        let rule = &alert["alert"];
        let (id, revision, name) = (rule["signature_id"].as_u64().unwrap_or(0), rule["rev"].as_u64().unwrap_or(0), text(rule, "signature"));
        add(&mut items, format!("{id:010} {revision} {name}"), "threats", format!("{name} ({id}, revision {revision})"), at);
    }
    Some(items)
}

fn refs(item: Option<&Item>) -> String {
    let Some(item) = item else { return String::new() };
    let mut named: Vec<String> = item.refs.iter().take(REFS).map(|at| format!("#{}", at + 1)).collect();
    if item.refs.len() > REFS {
        named.push("…".into());
    }
    named.join(", ")
}

/// The differences of the two records, `this` being the run in the path.
fn compare(this: &Value, other: &Value, q: &NetworkQuery) -> Value {
    let with_operation = !paths_only(this) && !paths_only(other);
    let sections: [(&str, &str, Observed, Observed); 3] = [
        ("files", "Files", files(this, with_operation), files(other, with_operation)),
        ("destinations", "Destinations", destinations(this), destinations(other)),
        ("rules", "IDS rules", rules(this), rules(other)),
    ];
    let mut lines = Vec::new();
    let mut summary = Vec::new();
    for (id, label, ours, theirs) in sections {
        let (Some(ours), Some(theirs)) = (&ours, &theirs) else {
            let reason = match (&ours, &theirs) {
                (None, None) => "Neither run recorded this.",
                (None, _) => "This run did not record this.",
                _ => "The other run did not record this.",
            };
            summary.push(json!({"id": id, "label": label, "state": "unavailable", "reason": reason}));
            continue;
        };
        let mut keys: Vec<&String> = ours.keys().chain(theirs.keys()).collect();
        keys.sort();
        keys.dedup();
        let (mut added, mut removed, mut changed, mut unchanged) = (0u64, 0u64, 0u64, 0u64);
        for key in keys {
            let (a, b) = (ours.get(key), theirs.get(key));
            let (n, m) = (a.map_or(0, |i| i.refs.len()), b.map_or(0, |i| i.refs.len()));
            let change = match (n, m) {
                _ if n == m => {
                    unchanged += 1;
                    continue;
                }
                (0, _) => {
                    added += 1;
                    "Only in the other run"
                }
                (_, 0) => {
                    removed += 1;
                    "Only in this run"
                }
                _ => {
                    changed += 1;
                    "Different count"
                }
            };
            let item = a.or(b).expect("a key of one of the two");
            lines.push(Line {
                cells: vec![
                    ("section", label.to_string()),
                    ("change", change.to_string()),
                    ("item", item.label.clone()),
                    ("this_count", count(n as u64)),
                    ("other_count", count(m as u64)),
                    ("this_records", refs(a)),
                    ("other_records", refs(b)),
                    ("tab", item.tab.to_string()),
                ],
                important: false,
            });
        }
        summary.push(json!({"id": id, "label": label, "state": "compared", "reason": "", "added": added, "removed": removed, "changed": changed, "unchanged": unchanged}));
    }
    let n = lines.len();
    let columns = vec![
        Column::narrow("section", "Section"),
        Column::narrow("change", "Difference"),
        Column::code("item", "Observed"),
        Column::number("this_count", "This run"),
        Column::number("other_count", "Other run"),
        Column::text("this_records", "Records, this run"),
        Column::text("other_records", "Records, other run"),
    ];
    let region = paged_region(
        "compare",
        "compare",
        "Differences",
        "What the two runs observed differently. Times, process ids and order are not compared, and a section one run did not record is not compared at all.".into(),
        columns,
        lines,
        "No difference in what both runs recorded.",
        q,
        "",
    );
    json!({"count": n, "count_text": count(n as u64), "sections": summary, "region": region})
}

/// What a side was run with, and the revision of the record compared.
fn side(run: &WorkbenchRun, child: &WorkbenchChild, sandbox: &Value) -> Value {
    let revision: String = Sha256::digest(sandbox.to_string().as_bytes()).iter().take(8).map(|byte| format!("{byte:02x}")).collect();
    json!({
        "run_id": run.id,
        "analyzer_id": child.analyzer_id,
        "job": child.job,
        "revision": revision,
        "platform": text(sandbox, "platform"),
        "guest_image": text(sandbox, "guest_image"),
        "network": text(sandbox, "network"),
        "control_mode": text(sandbox, "control_mode"),
        "duration_seconds": sandbox["duration_seconds"],
        "started_at": text(sandbox, "started_at"),
    })
}

/// A record that can be compared: stored, and of a run that completed.
fn completed(record: Option<Value>) -> Result<Value, Failure> {
    record
        .filter(|sandbox| matches!(text(sandbox, "run_status"), "" | "completed"))
        .ok_or_else(|| error(StatusCode::CONFLICT, "both runs must have completed and stored their record"))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/compare",
    summary = "What two completed sandbox runs of the same sample observed differently (APIARY#4653): files, destinations and IDS rules, with a count per side, paged; a section one run did not record is unavailable, not a difference.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("with" = inline(String), Query, description = "The other run's id."),
        ("with_analyzer" = inline(Option<String>), Query, description = "The other run's sandbox analyzer; the same as this one when left out."),
        ("q" = inline(Option<String>), Query, description = "Keeps the rows that contain it in any cell (any case)."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 100 rows a page."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{this, other, count, count_text, sections: [{id, label, state, reason, added, removed, changed, unchanged}], region: {id, title, description, empty, tables: [{id, columns, rows, empty}], pager}}`. `this` and `other` name the run, job, guest and the revision of the record compared.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: no other run named, or the runs are of different samples.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "A run is not in the caller's scope, or has no sandbox analyzer of that id.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 409, description = "A run has not completed or has no stored record.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn comparison(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<CompareQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    if q.with.is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, "name the other run in `with`"));
    }
    let other_analyzer = q.with_analyzer.as_deref().unwrap_or(&analyzer_id);
    let (other_run, other_child, other_record) = crate::run_viewer::load(&state, &headers, verified, &q.with, other_analyzer).await?;
    if run.payload_sha256.is_empty() || run.payload_sha256 != other_run.payload_sha256 {
        return Err(error(StatusCode::BAD_REQUEST, "only two runs of the same sample can be compared"));
    }
    let (this, other) = (completed(record)?, completed(other_record)?);
    let mut answer = compare(&this, &other, &NetworkQuery { q: q.q, important: None, page: q.page });
    answer["this"] = side(&run, &child, &this);
    answer["other"] = side(&other_run, &other_child, &other);
    Ok(Json(answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Value {
        json!({
            "files_written": [
                {"at": "2026-01-01T00:00:01Z", "pid": 10, "op": "create", "path": "C:\\a.txt"},
                {"at": "2026-01-01T00:00:02Z", "pid": 10, "op": "write", "path": "C:\\a.txt"}
            ],
            "network_summary": {"connections": [{"proto": "TCP", "dst": "198.51.100.7:443", "packets": 4}], "dns_queries": ["a.example"]},
            "ids": {"alerts": [{"timestamp": "2026-01-01T00:00:03Z", "alert": {"signature_id": 1, "rev": 2, "signature": "Test rule"}}]}
        })
    }

    fn page(number: usize) -> NetworkQuery {
        NetworkQuery { q: None, important: None, page: Some(number) }
    }

    fn rows(answer: &Value) -> Vec<(String, String)> {
        let rows = answer["region"]["tables"][0]["rows"].as_array().unwrap();
        rows.iter().map(|r| (r["cells"]["change"].as_str().unwrap().to_string(), r["cells"]["item"].as_str().unwrap().to_string())).collect()
    }

    #[test]
    fn times_process_ids_and_order_are_no_difference() {
        let mut later = record();
        later["files_written"].as_array_mut().unwrap().reverse();
        later["files_written"][0]["pid"] = json!(999);
        later["files_written"][0]["at"] = json!("2027-01-01T00:00:00Z");
        let a = compare(&record(), &later, &page(1));
        assert_eq!(a["count"], 0, "{a}");
        assert!(a["sections"].as_array().unwrap().iter().all(|s| s["state"] == "compared"));
    }

    #[test]
    fn one_added_destination_and_one_unrecorded_section() {
        let mut other = record();
        other["network_summary"]["dns_queries"].as_array_mut().unwrap().push(json!("b.example"));
        other.as_object_mut().unwrap().remove("ids");
        let a = compare(&record(), &other, &page(1));
        assert_eq!(rows(&a), [("Only in the other run".to_string(), "name b.example".to_string())]);
        assert_eq!(a["sections"][1]["added"], 1);
        assert_eq!(a["sections"][2]["state"], "unavailable");
        assert_eq!(a["sections"][2]["reason"], "The other run did not record this.");
        let swapped = compare(&other, &record(), &page(1));
        assert_eq!(rows(&swapped), [("Only in this run".to_string(), "name b.example".to_string())]);
        assert_eq!(swapped["sections"][1]["removed"], 1);
        assert_eq!(swapped["sections"][2]["reason"], "This run did not record this.");
    }

    #[test]
    fn an_extra_occurrence_beyond_the_first_page_is_found_and_counted() {
        let paths: Vec<Value> = (0..150).map(|i| json!({"op": "create", "path": format!("C:\\f{i:03}")})).collect();
        let this = json!({"files_written": paths});
        let mut more = paths.clone();
        more.push(json!({"op": "create", "path": "C:\\f149"}));
        let a = compare(&this, &json!({"files_written": more}), &page(1));
        assert_eq!(a["sections"][0]["changed"], 1);
        assert_eq!(a["sections"][0]["unchanged"], 149);
        assert_eq!(a["region"]["tables"][0]["rows"][0]["cells"]["other_records"], "#150, #151");
        let none = compare(&this, &json!({"files_written": []}), &page(2));
        assert_eq!(none["count"], 150);
        assert_eq!(rows(&none).len(), 50);
        assert_eq!(rows(&none)[0].1, "create C:\\f100");
    }

    #[test]
    fn a_listing_without_operations_compares_paths() {
        let listing = json!({"changed_files": ["/tmp/a\t17\t1797081941"]});
        let named = json!({"files_written": [{"op": "create", "path": "/tmp/a"}]});
        let a = compare(&listing, &named, &page(1));
        assert_eq!(a["count"], 0, "{a}");
        assert_eq!(a["sections"][1]["reason"], "Neither run recorded this.");
    }

    #[test]
    fn only_a_completed_stored_record_is_compared() {
        assert!(completed(Some(record())).is_ok());
        for record in [None, Some(json!({"run_status": "failed"}))] {
            assert_eq!(completed(record).unwrap_err().0, StatusCode::CONFLICT);
        }
    }
}
