//! `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/pages` and
//! `.../behaviours` (apiary-dashboard#612, step 5): the run viewer's Browser
//! data and Actions tabs.
//!
//! Browser data: the pages a URL run's browser opened, from the run's
//! web-page analysis (`<job>.webpages.jsonl`, sandbox/windows/orchestrate/
//! webpage.py): title, URL (text only, never a link), when it was first seen
//! from payload start, the verdict, the page's counts, its first server-made
//! screenshot and the link into the full web-page analysis. The domain's
//! registration facts come from the backend's RDAP cache only (no lookup is
//! started here); until the enrichment has them they read "Not yet
//! enriched".
//!
//! Actions: the behaviours detected during the run with their priority. A URL
//! run has the web-page analysis's detections; a file run's per-process
//! detections are not captured yet (dash#612 capture need 6), which the
//! answer says.

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};

use crate::display::count;
use crate::display_regions::{Column, Fact, Pager};
use crate::run_records::encode;
use crate::run_viewer::{error, list, offset_text, payload_start, text, Failure};
use crate::run_viewer_network::{paged_region, Line, NetworkQuery};
use crate::run_viewer_records::epoch_iso;
use crate::trust::VerifiedActor;
use crate::AppState;

/// Pages a page of the Browser data tab shows.
const PAGE_SIZE: usize = 20;
/// Largest web-page analysis file read (bodies live in a separate file).
const WEBPAGES_CAP: u64 = 32 * 1024 * 1024;
const NOT_ENRICHED: &str = "Not yet enriched";

#[derive(serde::Deserialize, Default)]
pub struct PagesQuery {
    q: Option<String>,
    important: Option<bool>,
    unresolved: Option<bool>,
    page: Option<usize>,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/pages",
    summary = "The run viewer's Browser data tab (apiary-dashboard#612, step 5): the pages a URL run opened, each with title, URL (text), first seen from payload start, verdict, counts, the domain's registration facts from the RDAP cache (\"Not yet enriched\" until known), its first screenshot and the link into the web-page analysis; filtered and paged.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("q" = inline(Option<String>), Query, description = "Keeps the pages whose title, URL or domain contains it (any case)."),
        ("important" = inline(Option<bool>), Query, description = "`true`: only suspicious or malicious pages and pages with recorded detections."),
        ("unresolved" = inline(Option<bool>), Query, description = "`true`: only pages with missing or unsupported assessments. Combines with text and importance filters."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 20 pages a page."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{count, count_text, empty, source, pages: [{id, title, url, first_seen, verdict: {label, tone}, important, facts, detections_text, screenshot: {href, alt} | null, screenshots_text, analysis_href, origin: {state, reason, text, relation, confidence, parent: {id, kind, title, url, listed, analysis_href} | null, via: [{url, status}], via_omitted}, led_to: {pages, frames, text} | null}], pager}`. `origin` is how the page was reached (APIARY#4713): `linked` only with proof in the capture, else `unknown` with the reason; `parent.listed` is false when the filter hides that page. A neutral tone means assessment unavailable. Only `no-threats` has success tone.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read, or the web-page analysis file could not be read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn pages(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<PagesQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let webpages = read_webpages(&child).await?;
    let empty = Value::Null;
    let sandbox = record.as_ref().unwrap_or(&empty);
    let mut registration = Vec::new();
    for page in webpages.as_ref().map(|w| list(w, "pages")).unwrap_or(&[]) {
        let host = text(&page["url_parts"], "fqdn");
        let host = if host.is_empty() { text(&page["url_parts"], "domain") } else { host };
        registration.push(crate::domain_intel::known(host).await);
    }
    Ok(Json(pages_answer(&run.id, &analyzer_id, sandbox, webpages.as_ref(), &registration, &q, &child.job)))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/behaviours",
    summary = "The run viewer's Actions tab (apiary-dashboard#612, step 5): the behaviours detected during the run with their priority (high, medium, low), group, detail and where they were seen, written out as a display region, filtered and paged. A file run's per-process detections are not captured yet, which the answer says.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("q" = inline(Option<String>), Query, description = "Keeps the rows that contain it in any cell (any case)."),
        ("important" = inline(Option<bool>), Query, description = "`true`: only high and medium priority."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 100 rows a page."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{count, count_text, region: {id, title, description, empty, tables: [{id, columns, rows, empty}], pager}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read, or the web-page analysis file could not be read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn behaviours(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<NetworkQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let webpages = read_webpages(&child).await?;
    let empty = Value::Null;
    Ok(Json(behaviours_answer(record.as_ref().unwrap_or(&empty), webpages.as_ref(), &q)))
}

#[derive(serde::Deserialize, Default)]
pub struct NavigationQuery {
    order: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/navigation",
    summary = "The steps between the pages of a URL run (APIARY#4713, apiary-dashboard#735): every document request and visit of the run's navigation record, either nested under what it came from (`order=tree`, the default) or in order of time (`order=time`).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("order" = inline(Option<String>), Query, description = "`tree` or `time`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{state, text, count_text, omitted_text, tree: [step], unlinked: [step], rows: [step]}`. `state` is `not-kept` with its `text` for a run that did not record the steps. A step is `{key, from, kind, kind_label, title, url, at_text, how, analysis_href, request_href, children: [step]}`; `rows` are the steps in order of time, without `children`. `unlinked` are the steps whose origin the record does not prove, each with what followed from it. Addresses are text, never to be opened.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read, or the web-page analysis file could not be read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn navigation(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<NavigationQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let webpages = read_webpages(&child).await?;
    let empty = Value::Null;
    let sandbox = record.as_ref().unwrap_or(&empty);
    let order = q.order.as_deref().unwrap_or_default();
    Ok(Json(navigation_answer(&run.id, &analyzer_id, sandbox, webpages.as_ref(), order, &child.job)))
}

/// Most levels the tree nests; what is deeper goes on beside its parent, which
/// each step still names. JSON readers stop at about a hundred levels.
const MAX_NESTED: usize = 24;

/// This answer's own limits: the report is a file, whoever wrote it. The first
/// two are the writer's (`webpage.py`), so an ordinary report is not cut.
const MAX_STEPS: usize = 300;
const MAX_ADDRESS: usize = 4096;
const MAX_TITLE: usize = 1024;
/// Bytes of all steps together.
const MAX_STEPS_BYTES: usize = 4 * 1024 * 1024;

fn navigation_answer(run_id: &str, analyzer: &str, sandbox: &Value, webpages: Option<&Value>, order: &str, job: &str) -> Value {
    let empty = Value::Null;
    let webpages_or = webpages.unwrap_or(&empty);
    let recorded = webpages_or["navigation"]["entries"].is_array();
    let all = list(&webpages_or["navigation"], "entries");
    let entries = &all[..all.len().min(MAX_STEPS)];
    let shortened = std::cell::Cell::new(false);
    let clip = |value: &str, most: usize| match value.char_indices().nth(most) {
        Some((end, _)) => {
            shortened.set(true);
            format!("{}\u{2026}", &value[..end])
        }
        None => value.to_string(),
    };
    let pages = list(webpages_or, "pages");
    let text_of_state = if job.is_empty() {
        "This analyzer has not started a sandbox job yet."
    } else if webpages.is_none() {
        "This run kept no web-page analysis: only URL runs open pages in the browser, and the analysis is written when the run ends."
    } else if !recorded {
        "This run did not record how its pages lead to each other."
    } else if entries.is_empty() {
        "The browser opened no page."
    } else {
        ""
    };
    let t0 = payload_start(sandbox);
    let run = encode(run_id);
    let page_of = |id: &str| pages.iter().find(|page| !id.is_empty() && text(page, "id") == id);
    let index: std::collections::HashMap<&str, usize> = all.iter().enumerate().map(|(n, entry)| (text(entry, "id"), n)).collect();
    let from: Vec<Option<usize>> = entries.iter().map(|entry| index.get(text(entry, "from")).copied()).collect();
    let name = |entry: &Value| {
        let title = page_of(text(entry, "page")).map(|page| text(page, "title")).unwrap_or("");
        if title.is_empty() { clip(text(entry, "url"), MAX_ADDRESS) } else { clip(title, MAX_TITLE) }
    };
    // A step among the first `shown`: one it came from beyond them is not named.
    let node = |n: usize, shown: usize| {
        let entry = &entries[n];
        let parent = from[n].filter(|parent| *parent < shown);
        let status = entry["status"].as_u64().unwrap_or(0);
        let kind = clip(text(entry, "kind"), 64);
        let kind_label = match (kind.as_str(), status) {
            ("redirect", _) => format!("Redirect ({status})"),
            ("frame", 0 | 200) => "Frame".to_string(),
            (_, 0 | 200) => "Page".to_string(),
            ("frame", _) => format!("Frame, answered {status}"),
            _ => format!("Page, answered {status}"),
        };
        let how = match parent {
            Some(parent) => step_text(text(entry, "relation"), text(entry, "confidence"), &name(&entries[parent])),
            None if from[n].is_some() => "The step it came from is not shown here.".to_string(),
            None if text(entry, "reason") == "browser-started" => "The browser itself started it, not a page.".to_string(),
            None if text(entry, "reason_text").is_empty() => "Origin not known.".to_string(),
            None => format!("Origin not known: {}.", clip(text(entry, "reason_text"), MAX_TITLE)),
        };
        let page = text(entry, "page");
        let analysis = page_of(page).map(|_| format!("/analysis/web/{run}/{}", encode(page)));
        // The request is shown on the page whose list holds it.
        let request = entry["request"].as_u64().and_then(|flow| {
            let holds = |page: &&Value| list(page, "requests").iter().any(|i| i.as_u64() == Some(flow));
            let page = pages.iter().find(holds)?;
            let analyzer = if analyzer == "linux-sandbox" { "&analyzer=linux-sandbox" } else { "" };
            Some(format!("/analysis/web/{run}/{}?tab=http&request={flow}{analyzer}", encode(text(page, "id"))))
        });
        json!({
            "key": clip(text(entry, "id"), 64),
            "from": parent.map(|parent| clip(text(&entries[parent], "id"), 64)),
            "kind": kind,
            "kind_label": kind_label,
            "title": clip(page_of(page).map(|page| text(page, "title")).unwrap_or(""), MAX_TITLE),
            "url": clip(text(entry, "url"), MAX_ADDRESS),
            "at_text": entry["at"].as_f64().map(|s| offset_text(t0, &epoch_iso(s))).unwrap_or_default(),
            "how": how,
            "analysis_href": analysis,
            "request_href": request,
        })
    };
    let mut bytes = 0;
    let shown = (0..entries.len())
        .take_while(|n| {
            bytes += node(*n, entries.len()).to_string().len();
            bytes <= MAX_STEPS_BYTES
        })
        .count();
    // Only what is shown counts.
    shortened.set(false);
    let entries = &entries[..shown];
    let node = |n: usize| node(n, shown);
    let omitted = webpages_or["navigation"]["omitted"].as_u64().unwrap_or(0);
    let mut left_out = Vec::new();
    if omitted > 0 {
        left_out.push(format!("{} more steps were beyond what the run keeps.", count(omitted)));
    }
    if shown < all.len() {
        left_out.push(format!("{} more steps are not shown here: the answer is limited in size.", count((all.len() - shown) as u64)));
    }
    let mut answer = json!({
        "state": if recorded { "recorded" } else { "not-kept" },
        "text": text_of_state,
        "count_text": format!("{} {}", count(entries.len() as u64), if entries.len() == 1 { "step" } else { "steps" }),
        "omitted_text": "",
        "tree": [],
        "unlinked": [],
        "rows": [],
    });
    // Said last: what was shortened is known only once the steps are written.
    let mut said = |mut answer: Value| {
        if shortened.get() {
            left_out.push("Long addresses or titles are shortened.".to_string());
        }
        answer["omitted_text"] = json!(left_out.join(" "));
        answer
    };
    if order == "time" {
        let mut by_time: Vec<usize> = (0..entries.len()).collect();
        by_time.sort_by(|a, b| entries[*a]["at"].as_f64().unwrap_or(0.0).total_cmp(&entries[*b]["at"].as_f64().unwrap_or(0.0)));
        answer["rows"] = by_time.into_iter().map(node).collect();
        return said(answer);
    }
    let mut children = vec![Vec::new(); entries.len()];
    for (n, parent) in from.iter().take(shown).enumerate() {
        if let Some(parent) = parent.filter(|parent| *parent < shown) {
            children[parent].push(n);
        }
    }
    let mut listed = vec![false; entries.len()];
    let (mut tree, mut unlinked) = (Vec::new(), Vec::new());
    let roots = (0..entries.len()).filter(|n| from[*n].filter(|parent| *parent < shown).is_none());
    // After the roots, whatever no root leads to: records that go in a circle.
    for start in roots.chain(0..entries.len()) {
        if listed[start] {
            continue;
        }
        let proven = from[start].is_none() && (start == 0 || text(&entries[start], "reason") == "browser-started");
        let found = nested(start, &children, &mut listed, &node);
        if proven { &mut tree } else { &mut unlinked }.push((start, found));
    }
    unlinked.sort_by_key(|(start, _)| *start);
    let found = |list: Vec<(usize, Value)>| list.into_iter().map(|(_, found)| found).collect::<Value>();
    answer["tree"] = found(tree);
    answer["unlinked"] = found(unlinked);
    said(answer)
}

/// A step with what followed from it. `listed` keeps each step to one place,
/// so a record that goes in a circle ends.
fn nested(start: usize, children: &[Vec<usize>], listed: &mut [bool], node: &dyn Fn(usize) -> Value) -> Value {
    fn go(n: usize, depth: usize, children: &[Vec<usize>], listed: &mut [bool], node: &dyn Fn(usize) -> Value) -> Value {
        let mut found = node(n);
        let mut below = Vec::new();
        let mut waiting: std::collections::VecDeque<usize> = children[n].iter().copied().collect();
        while let Some(child) = waiting.pop_front() {
            if std::mem::replace(&mut listed[child], true) {
                continue;
            }
            if depth + 2 < MAX_NESTED {
                below.push(go(child, depth + 1, children, listed, node));
            } else {
                below.push({
                    let mut flat = node(child);
                    flat["children"] = json!([]);
                    flat
                });
                waiting.extend(children[child].iter().copied());
            }
        }
        found["children"] = json!(below);
        found
    }
    listed[start] = true;
    go(start, 0, children, listed, node)
}

pub(crate) async fn read_webpages(child: &crate::workbench_domain::WorkbenchChild) -> Result<Option<Value>, Failure> {
    let bytes = crate::live_view::read_artifact(child, "webpages", WEBPAGES_CAP)
        .await
        .map_err(|err| error(axum::http::StatusCode::BAD_GATEWAY, err))?;
    let Some(bytes) = bytes else { return Ok(None) };
    Ok(parse_webpages(bytes).await)
}

/// The report's JSON, parsed off the request's thread: it may be megabytes.
async fn parse_webpages(bytes: Vec<u8>) -> Option<Value> {
    let parse = move || {
        // One JSON document; older runs wrote one object per line, the last complete.
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .or_else(|| String::from_utf8_lossy(&bytes).lines().rev().find_map(|line| serde_json::from_str(line).ok()))
    };
    tokio::task::spawn_blocking(parse).await.ok().flatten()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Assessment {
    Malicious,
    Suspicious,
    NoThreats,
    Unresolved,
}

impl Assessment {
    fn from_page(page: &Value) -> Self {
        match text(page, "verdict") {
            "malicious" => Self::Malicious,
            "suspicious" => Self::Suspicious,
            "no-threats" => Self::NoThreats,
            _ => Self::Unresolved,
        }
    }

    fn display(self) -> (&'static str, &'static str) {
        match self {
            Self::Malicious => ("Malicious activity", "danger"),
            Self::Suspicious => ("Suspicious activity", "warning"),
            Self::NoThreats => ("No threats detected", "success"),
            Self::Unresolved => ("Assessment unavailable", "neutral"),
        }
    }

    fn important(self, page: &Value) -> bool {
        matches!(self, Self::Suspicious | Self::Malicious) || !list(page, "detections").is_empty()
    }
}

fn number(value: &Value) -> String {
    value.as_u64().map(count).unwrap_or_default()
}

fn age_text(days: i64) -> String {
    match days {
        d if d < 1 => "Less than a day".into(),
        d if d < 60 => format!("{d} days"),
        d if d < 730 => format!("{} months", (d as f64 / 30.4).round() as i64),
        d => format!("{} years", d * 100 / 36525),
    }
}

fn registration_facts(known: Option<&Value>) -> Vec<Fact> {
    let fact = |label: &str, value: String| Fact { label: label.into(), value, code: false };
    let Some(r) = known else {
        return vec![fact("Domain age", NOT_ENRICHED.into()), fact("Registrar", NOT_ENRICHED.into()), fact("Registrant", NOT_ENRICHED.into())];
    };
    let or_dash = |v: &str| if v.is_empty() { "—".to_string() } else { v.to_string() };
    vec![
        fact("Domain age", r["age_days"].as_i64().map(age_text).unwrap_or_else(|| "—".into())),
        fact("Created", or_dash(&text(r, "created").chars().take(10).collect::<String>())),
        fact("Registrar", or_dash(text(r, "registrar"))),
        fact("Registrant", or_dash(text(r, "registrant"))),
    ]
}

/// Most redirects written out on the way to a page.
const MAX_VIA: usize = 12;

/// How one step left what it came from.
fn step_text(relation: &str, confidence: &str, from: &str) -> String {
    let step = match relation {
        "redirect" => "Redirected from",
        "new-tab" => "Opened in a new tab from",
        "frame" => "Shown in a frame of",
        _ => "Opened from",
    };
    let sure = if confidence == "likely" { " (likely: the browser named only the site)" } else { "" };
    format!("{step} {from}{sure}")
}

/// How a page was reached and what it led to, from the run's navigation graph
/// (webpage.py, APIARY#4713). Read over all pages, before any filter: `listed`
/// says whether the page it came from is among those the filter keeps, which is
/// another thing than not knowing it. Nothing is concluded here.
fn page_origin(webpages: &Value, page_id: &str, listed: &dyn Fn(&str) -> bool, analysis: &dyn Fn(&str) -> String) -> Value {
    let unknown = |reason: &str, text: &str| json!({"state": "unknown", "reason": reason, "text": text, "relation": "", "confidence": "", "parent": null, "via": [], "via_omitted": 0});
    if !webpages["navigation"]["entries"].is_array() {
        return unknown("not-kept", "This run did not record how its pages lead to each other.");
    }
    let entries = list(&webpages["navigation"], "entries");
    let by_id = |id: &str| entries.iter().find(|entry| text(entry, "id") == id);
    let Some(own) = entries.iter().find(|entry| text(entry, "page") == page_id) else {
        return unknown("not-kept", "This page is not in the run's navigation record.");
    };
    // Back over the redirects, to the page or frame that started them. An
    // entry comes from an earlier one; the bound holds for a record that does not.
    let mut via = Vec::new();
    let mut at = own;
    let mut parent = None;
    for _ in 0..entries.len() {
        let Some(source) = by_id(text(at, "from")) else { break };
        if text(source, "kind") != "redirect" {
            parent = Some(source);
            break;
        }
        via.push(json!({"url": text(source, "url"), "status": source["status"]}));
        at = source;
    }
    via.reverse();
    let via_omitted = via.len().saturating_sub(MAX_VIA);
    via.truncate(MAX_VIA);
    let Some(parent) = parent else {
        let mut answer = unknown(text(at, "reason"), text(at, "reason_text"));
        answer["via"] = json!(via);
        answer["via_omitted"] = json!(via_omitted);
        return answer;
    };
    // The step that left the parent: how it was made, and how sure that is.
    let relation = text(at, "relation");
    let confidence = text(at, "confidence");
    let id = text(parent, "page");
    let title = list(webpages, "pages").iter().find(|page| !id.is_empty() && text(page, "id") == id).map(|page| text(page, "title")).unwrap_or("");
    json!({
        "state": "linked",
        "reason": "",
        "text": step_text(relation, confidence, if title.is_empty() { text(parent, "url") } else { title }),
        "relation": relation,
        "confidence": confidence,
        "parent": {
            "id": id,
            "kind": text(parent, "kind"),
            "title": title,
            "url": text(parent, "url"),
            "listed": !id.is_empty() && listed(id),
            "analysis_href": if id.is_empty() { Value::Null } else { json!(analysis(id)) },
        },
        "via": via,
        "via_omitted": via_omitted,
    })
}

/// What a page led to, counted over all its visits' entries: pages and tabs it
/// opened, redirects on the way not counted, and frames in it.
fn page_children(webpages: &Value, page_id: &str) -> Value {
    let entries = list(&webpages["navigation"], "entries");
    let Some(own) = entries.iter().find(|entry| text(entry, "page") == page_id) else { return Value::Null };
    let from = |entry: &Value| {
        let mut at = entry;
        for _ in 0..entries.len() {
            let source = entries.iter().find(|other| text(other, "id") == text(at, "from"))?;
            if text(source, "kind") != "redirect" {
                return Some(text(source, "id").to_string());
            }
            at = source;
        }
        None
    };
    let of = |kind: &str| entries.iter().filter(|entry| text(entry, "kind") == kind && from(entry).as_deref() == Some(text(own, "id"))).count();
    let (pages, frames) = (of("page"), of("frame"));
    json!({"pages": pages, "frames": frames, "text": format!("Pages opened from here: {}. Frames: {}.", count(pages as u64), count(frames as u64))})
}

fn pages_answer(
    run_id: &str,
    analyzer: &str,
    sandbox: &Value,
    webpages: Option<&Value>,
    registration: &[Option<Value>],
    q: &PagesQuery,
    job: &str,
) -> Value {
    let all = webpages.map(|w| list(w, "pages")).unwrap_or(&[]);
    let empty = if job.is_empty() {
        "This analyzer has not started a sandbox job yet."
    } else if webpages.is_none() {
        "This run kept no web-page analysis: only URL runs open pages in the browser, and the analysis is written when the run ends."
    } else {
        "The browser opened no page."
    };
    let needle = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_lowercase);
    let only_important = q.important.unwrap_or(false);
    let unresolved = q.unresolved.unwrap_or(false);
    let kept: Vec<_> = all
        .iter()
        .enumerate()
        .map(|(index, page)| (index, page, Assessment::from_page(page)))
        .filter(|(_, page, verdict)| !only_important || verdict.important(page))
        .filter(|(_, _, verdict)| !unresolved || *verdict == Assessment::Unresolved)
        .filter(|(_, page, _)| {
            needle.as_ref().is_none_or(|n| {
                [text(page, "title"), text(page, "url"), text(&page["url_parts"], "fqdn")].iter().any(|v| v.to_lowercase().contains(n))
            })
        })
        .collect();
    let total = kept.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page_no = q.page.unwrap_or(1).clamp(1, pages);
    let t0 = payload_start(sandbox);
    let run = encode(run_id);
    let analyzer_enc = encode(analyzer);
    let listed = |id: &str| kept.iter().any(|(_, page, _)| text(page, "id") == id);
    let analysis = |id: &str| format!("/analysis/web/{run}/{}", encode(id));
    let shown: Vec<Value> = kept
        .iter()
        .skip((page_no - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .map(|(index, page, verdict)| {
            let (label, tone) = verdict.display();
            let stats = &page["stats"];
            let first_seen = page["first_seen"].as_f64().map(|s| offset_text(t0, &epoch_iso(s))).unwrap_or_default();
            let server = [text(page, "server_ip"), text(page, "server_country")].iter().filter(|v| !v.is_empty()).copied().collect::<Vec<_>>().join(" · ");
            let mut facts = vec![
                Fact { label: "First seen".into(), value: first_seen.clone(), code: false },
                Fact { label: "HTTP status".into(), value: page["status"].as_u64().map(|s| s.to_string()).unwrap_or_default(), code: false },
                Fact { label: "Server".into(), value: server, code: true },
                Fact { label: "Requests".into(), value: number(&stats["requests"]), code: false },
                Fact { label: "Domains".into(), value: number(&stats["unique_domains"]), code: false },
                Fact { label: "Scripts".into(), value: number(&stats["scripts"]), code: false },
                Fact { label: "Forms".into(), value: number(&stats["forms"]), code: false },
                Fact { label: "Downloads".into(), value: count(list(page, "downloads").len() as u64), code: false },
            ];
            facts.extend(registration_facts(registration.get(*index).and_then(Option::as_ref)));
            facts.retain(|fact| !fact.value.is_empty());
            let shots = list(page, "screenshots");
            let screenshot = shots.first().map(|shot| {
                let n = shot["index"].as_u64().unwrap_or(0);
                json!({
                    "href": format!("/api/run-artifact/{run}/{analyzer_enc}/shot-{n:02}"),
                    "alt": format!("The page's first screenshot, {}", text(shot, "at")),
                })
            });
            let detections = list(page, "detections").len();
            let id = text(page, "id");
            json!({
                "id": id,
                "title": if text(page, "title").is_empty() { "(no title)" } else { text(page, "title") },
                "url": text(page, "url"),
                "first_seen": first_seen,
                "verdict": {"label": label, "tone": tone},
                "important": verdict.important(page),
                "facts": facts,
                "detections_text": match detections { 0 => "No detections".to_string(), 1 => "1 detection".to_string(), n => format!("{} detections", count(n as u64)) },
                "screenshot": screenshot,
                "screenshots_text": match shots.len() { 0 => "No screenshot".to_string(), 1 => "1 screenshot".to_string(), n => format!("{} screenshots", count(n as u64)) },
                "analysis_href": analysis(id),
                "origin": page_origin(webpages.unwrap_or(&Value::Null), id, &listed, &analysis),
                "led_to": page_children(webpages.unwrap_or(&Value::Null), id),
            })
        })
        .collect();
    let first = (page_no - 1) * PAGE_SIZE + 1;
    let range_text = if total == 0 { String::new() } else { format!("{first}–{} of {} pages", first + shown.len() - 1, count(total as u64)) };
    let filtering = needle.is_some() || only_important || unresolved;
    json!({
        "count": all.len(),
        "count_text": count(all.len() as u64),
        "empty": if filtering && !all.is_empty() { "No page matches the filter." } else { empty },
        "source": "The run's web-page analysis (the browser's pages, the gateway's flows and the DOM snapshots); domain registration from the backend's RDAP cache.",
        "pages": shown,
        "pager": Pager { param: "page", page: page_no, pages, size: PAGE_SIZE, total, range_text },
    })
}

fn priority(severity: &str) -> (u8, &'static str) {
    match severity {
        "high" => (0, "High"),
        "medium" => (1, "Medium"),
        "low" => (2, "Low"),
        _ => (3, "Info"),
    }
}

/// The Actions tab's rows, highest priority first: the web-page analysis's
/// detections, the behaviours of the payload's processes (from their own
/// records, `run_viewer_process_detail`) and the ATT&CK techniques the run
/// named. The shell's Actions count is their number (`behaviour_count`).
fn behaviour_lines(sandbox: &Value, webpages: Option<&Value>) -> Vec<Line> {
    let mut found: Vec<(u8, Line)> = Vec::new();
    for page in webpages.map(|w| list(w, "pages")).unwrap_or(&[]) {
        let seen = if text(page, "title").is_empty() { text(&page["url_parts"], "fqdn") } else { text(page, "title") };
        for d in list(page, "detections") {
            let (rank, label) = priority(text(d, "severity"));
            found.push((
                rank,
                Line {
                    cells: vec![
                        ("priority", label.to_string()),
                        ("behaviour", text(d, "name").to_string()),
                        ("group", text(d, "group").to_string()),
                        ("detail", text(d, "detail").to_string()),
                        ("seen", seen.to_string()),
                    ],
                    important: rank <= 1,
                },
            ));
        }
    }
    for (severity, b, seen) in crate::run_viewer_process_detail::run_behaviours(sandbox) {
        let (rank, label) = severity.priority();
        let group = match b.technique {
            Some((id, _)) => format!("{} · {id}", b.category),
            None => b.category.to_string(),
        };
        let detail = match b.events.first() {
            Some(event) if event.source == "process" => event.value.clone(),
            _ => if b.events.len() == 1 { "1 event".to_string() } else { format!("{} events", count(b.events.len() as u64)) },
        };
        found.push((rank, Line { cells: vec![("priority", label.to_string()), ("behaviour", b.title), ("group", group), ("detail", detail), ("seen", seen)], important: rank <= 1 }));
    }
    for id in crate::run_viewer::techniques(sandbox) {
        found.push((
            3,
            Line {
                cells: vec![
                    ("priority", "Info".into()),
                    ("behaviour", format!("ATT&CK {id}")),
                    ("group", "ATT&CK technique".into()),
                    ("detail", "Named by the run's analysis.".into()),
                    ("seen", "Run".into()),
                ],
                important: false,
            },
        ));
    }
    found.sort_by_key(|(rank, _)| *rank);
    found.into_iter().map(|(_, line)| line).collect()
}

/// How many rows the Actions tab lists, for the shell's tab count.
pub(crate) fn behaviour_count(sandbox: &Value, webpages: Option<&Value>) -> usize {
    behaviour_lines(sandbox, webpages).len()
}

fn behaviours_answer(sandbox: &Value, webpages: Option<&Value>, q: &NetworkQuery) -> Value {
    let lines = behaviour_lines(sandbox, webpages);
    let n = lines.len();
    let has_pages = webpages.is_some();
    let empty = if has_pages {
        "The web-page analysis detected no behaviour on the pages."
    } else {
        "No behaviour found: the payload's processes match no rule of the backend's, and the capture records no per-process detections yet (dash#612 capture need 6)."
    };
    let description = if has_pages {
        "The behaviours the web-page analysis detected on the pages the browser opened, highest priority first."
    } else {
        "The behaviours of the payload's processes, from their own records (how they were started, the files and registry values their images changed), and the ATT&CK techniques the run named, highest priority first."
    };
    let columns = vec![
        Column::narrow("priority", "Priority"),
        Column::text("behaviour", "Behaviour"),
        Column::text("group", "Group"),
        Column::text("detail", "Detail"),
        Column::text("seen", "Seen on"),
    ];
    let notice = if sandbox.is_null() && !has_pages { "The sandbox has not stored this job's record yet: it is written when the job ends." } else { "" };
    let region = paged_region("behaviours", "behaviours", "Actions", description.into(), columns, lines, empty, q, notice);
    json!({"count": n, "count_text": count(n as u64), "region": region})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(text: Option<&str>, important: Option<bool>) -> NetworkQuery {
        NetworkQuery { q: text.map(str::to_string), important, page: None }
    }

    fn webpages() -> Value {
        json!({
            "job": "w-1",
            "pages": [
                {
                    "id": "1", "url": "https://login.example.test/a?token=x", "title": "Sign in",
                    "first_seen": 1796508152.5, "verdict": "suspicious", "status": 200,
                    "server_ip": "198.51.100.7", "server_country": "US",
                    "url_parts": {"fqdn": "login.example.test", "domain": "example.test"},
                    "stats": {"requests": 34, "unique_domains": 7, "scripts": 12, "forms": 1},
                    "detections": [
                        {"group": "Credentials", "name": "Password field on the page", "severity": "low", "detail": "a password input"},
                        {"group": "Phishing", "name": "Brand impersonation", "severity": "high", "detail": "logo match"}
                    ],
                    "screenshots": [{"index": 3, "at": "2026-12-05T22:00:41Z"}],
                    "downloads": []
                },
                {"id": "2", "url": "https://cdn.example.test/", "title": "", "verdict": "no-threats", "url_parts": {"fqdn": "cdn.example.test"}, "stats": {}, "detections": [], "screenshots": []}
            ]
        })
    }

    fn sandbox() -> Value {
        json!({"started_at": "2026-12-05T22:02:00Z", "process_tree": [{"pid": 1, "origin": "sample", "started_at": "2026-12-05T22:02:30.000Z"}]})
    }

    /// APIARY#4713: A, its redirect to B, B in a new tab of its own, and a frame in B.
    fn linked() -> Value {
        let entry = |id: &str, kind: &str, page: &str, from: Value, relation: &str| json!({"id": id, "kind": kind, "url": format!("https://example.test/{id}"), "page": page, "status": if kind == "redirect" { 302 } else { 200 },
            "from": from, "relation": relation, "confidence": if from.is_null() { "" } else { "confirmed" }, "reason": if from.is_null() { "browser-started" } else { "" }, "reason_text": if from.is_null() { "the browser itself started it, not a page" } else { "" }});
        json!({
            "pages": [
                {"id": "1", "url": "https://example.test/n1", "title": "Start", "verdict": "no-threats"},
                {"id": "2", "url": "https://example.test/n3", "title": "Second", "verdict": "suspicious"},
                {"id": "3", "url": "https://example.test/n5", "title": "", "verdict": "suspicious"}
            ],
            "navigation": {"omitted": 0, "entries": [
                entry("n1", "page", "1", Value::Null, ""),
                entry("n2", "redirect", "", json!("n1"), "new-tab"),
                entry("n3", "page", "2", json!("n2"), "redirect"),
                entry("n4", "frame", "", json!("n3"), "frame"),
                entry("n5", "page", "3", json!("n4"), "link")
            ]}
        })
    }
    fn answer(webpages: &Value, important: bool) -> Vec<Value> {
        let q = PagesQuery { q: None, important: Some(important), unresolved: None, page: None };
        pages_answer("run_a", "windows-sandbox", &sandbox(), Some(webpages), &[], &q, "w-1")["pages"].as_array().unwrap().clone()
    }

    fn nav(entries: Vec<Value>) -> Value {
        json!({"pages": [{"id": "1", "title": "Start", "requests": [0, 1]}, {"id": "2", "title": "Second", "requests": [2]}],
               "navigation": {"omitted": 0, "entries": entries}})
    }

    fn step(n: u64, kind: &str, page: &str, from: &str, relation: &str, reason: &str) -> Value {
        json!({"id": format!("n{n}"), "kind": kind, "url": "https://example.test/same", "at": 1796508000.0 + n as f64, "page": page,
               "status": if kind == "redirect" { 302 } else { 200 }, "request": n - 1,
               "from": if from.is_empty() { Value::Null } else { json!(from) }, "relation": relation,
               "confidence": if from.is_empty() { "" } else { "confirmed" }, "reason": reason,
               "reason_text": if reason.is_empty() { "" } else { "no request was recorded for it" }})
    }

    fn navigation(webpages: &Value, order: &str) -> Value {
        navigation_answer("run_a", "windows-sandbox", &sandbox(), Some(webpages), order, "w-1")
    }

    fn keys(nodes: &Value) -> Vec<&str> {
        nodes.as_array().into_iter().flatten().map(|node| node["key"].as_str().unwrap()).collect()
    }

    /// APIARY#4713, apiary-dashboard#735: two tabs taking turns, one address
    /// visited again and again, a frame, and a visit nothing was requested for.
    #[test]
    fn the_steps_are_listed_under_what_they_came_from_and_the_rest_apart() {
        let graph = nav(vec![
            step(1, "page", "1", "", "", "browser-started"),
            step(2, "page", "2", "n1", "new-tab", ""),
            step(3, "frame", "", "n1", "frame", ""),
            step(4, "page", "", "n2", "link", ""),
            step(5, "page", "", "", "", "no-request"),
            step(6, "page", "", "n5", "link", ""),
        ]);
        let answer = navigation(&graph, "tree");
        assert_eq!((&answer["state"], &answer["count_text"]), (&json!("recorded"), &json!("6 steps")));
        assert_eq!((keys(&answer["tree"]), keys(&answer["unlinked"])), (vec!["n1"], vec!["n5"]));
        let start = &answer["tree"][0];
        assert_eq!(keys(&start["children"]), ["n2", "n3"]);
        assert_eq!(keys(&start["children"][0]["children"]), ["n4"]);
        assert_eq!(keys(&answer["unlinked"][0]["children"]), ["n6"]);
        assert_eq!(start["how"], "The browser itself started it, not a page.");
        assert_eq!(answer["unlinked"][0]["how"], "Origin not known: no request was recorded for it.");
        assert_eq!(start["children"][0]["how"], "Opened in a new tab from Start");
        assert_eq!(start["children"][1]["how"], "Shown in a frame of Start");
        assert_eq!(start["children"][0]["children"][0]["how"], "Opened from Second");
        assert_eq!((&start["kind_label"], &start["title"], &start["at_text"]), (&json!("Page"), &json!("Start"), &start["at_text"]));
        // The request is opened on the page that lists it, and only there.
        assert_eq!(start["request_href"], "/analysis/web/run_a/1?tab=http&request=0");
        assert_eq!(start["children"][1]["request_href"], "/analysis/web/run_a/2?tab=http&request=2");
        assert_eq!(start["children"][0]["children"][0]["request_href"], Value::Null);

        let rows = navigation(&graph, "time");
        assert_eq!(keys(&rows["rows"]), ["n1", "n2", "n3", "n4", "n5", "n6"]);
        assert_eq!((&rows["rows"][3]["from"], rows["rows"][3].get("children")), (&json!("n2"), None));
    }

    /// apiary-backend#284: the answer has limits of its own, whatever the file
    /// holds, and says what they left out.
    #[test]
    fn a_report_beyond_the_limits_is_cut_and_the_answer_says_so() {
        let mut entries = vec![step(1, "page", "1", "", "", "browser-started")];
        entries.extend((2..=302).map(|n| step(n, "page", "", "n1", "link", "")));
        let answer = navigation(&nav(entries), "time");
        assert_eq!(answer["rows"].as_array().unwrap().len(), 300);
        assert_eq!(answer["count_text"], "300 steps");
        assert_eq!(answer["omitted_text"], "2 more steps are not shown here: the answer is limited in size.");

        let mut long = step(1, "page", "", "", "", "browser-started");
        long["url"] = json!(format!("https://example.test/{}", "\u{e9}".repeat(5000)));
        let answer = navigation(&nav(vec![long, step(2, "page", "", "n1", "link", "")]), "tree");
        assert_eq!(answer["tree"][0]["url"].as_str().unwrap().chars().count(), 4097);
        assert!(answer["tree"][0]["children"][0]["how"].as_str().unwrap().chars().count() < 4200);
        assert_eq!(answer["omitted_text"], "Long addresses or titles are shortened.");

        // Within every limit of one step, but too much together.
        let big = |n: u64| {
            let mut s = step(n, "page", "", "", "", "no-request");
            s["url"] = json!("\u{10000}".repeat(4096));
            s
        };
        let answer = navigation(&nav((1..=300).map(big).collect()), "time");
        assert!(serde_json::to_string(&answer).unwrap().len() < 4 * 1024 * 1024 + 4096);
        assert!(answer["omitted_text"].as_str().unwrap().contains("are not shown here"));
    }

    /// apiary-backend#284: on one thread, another task gets its turn while a
    /// large report is parsed.
    #[tokio::test]
    async fn a_report_is_parsed_off_the_requests_thread() {
        let other_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = other_ran.clone();
        tokio::spawn(async move { flag.store(true, std::sync::atomic::Ordering::SeqCst) });
        let report = format!("{{\"pages\": [{}0]}}", "0,".repeat(2_000_000));
        assert!(super::parse_webpages(report.into_bytes()).await.is_some());
        assert!(other_ran.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn a_step_whose_origin_was_cut_off_says_so() {
        let mut entries: Vec<Value> = (1..=299).map(|n| step(n, "page", "", "", "", "browser-started")).collect();
        // Its origin comes after it in the file, beyond the limit.
        entries.push(step(300, "page", "", "n301", "link", ""));
        entries.push(step(301, "page", "", "", "", "browser-started"));
        for order in ["tree", "time"] {
            let answer = navigation(&nav(entries.clone()), order);
            let all = if order == "tree" { &answer["unlinked"] } else { &answer["rows"] };
            let cut = all.as_array().unwrap().iter().find(|s| s["key"] == "n300").unwrap();
            assert_eq!((&cut["from"], &cut["how"]), (&Value::Null, &json!("The step it came from is not shown here.")));
        }
    }

    #[test]
    fn a_redirect_a_cached_answer_a_circle_and_a_long_chain_are_all_listed_once() {
        let mut cached = step(3, "page", "", "n2", "redirect", "");
        cached["status"] = json!(304);
        let mut entries = vec![step(1, "page", "1", "", "", "browser-started"), step(2, "redirect", "", "n1", "link", ""), cached];
        // A record that goes in a circle, and one whose parent is not there.
        entries.extend([step(4, "page", "", "n5", "link", ""), step(5, "page", "", "n4", "link", ""), step(6, "page", "", "n99", "link", "")]);
        let answer = navigation(&nav(entries), "tree");
        let redirect = &answer["tree"][0]["children"][0];
        assert_eq!((&redirect["kind_label"], &redirect["children"][0]["kind_label"]), (&json!("Redirect (302)"), &json!("Page, answered 304")));
        assert_eq!(redirect["children"][0]["how"], "Redirected from https://example.test/same");
        assert_eq!(keys(&answer["unlinked"]), ["n4", "n6"]);
        assert_eq!(keys(&answer["unlinked"][0]["children"]), ["n5"]);

        // A chain longer than the answer nests goes on side by side.
        let mut chain = vec![step(1, "page", "1", "", "", "browser-started")];
        chain.extend((2..=40).map(|n| step(n, "page", "", &format!("n{}", n - 1), "link", "")));
        let answer = navigation(&nav(chain), "tree");
        let mut at = &answer["tree"][0];
        let mut deep = 1;
        while keys(&at["children"]).len() == 1 {
            at = &at["children"][0];
            deep += 1;
        }
        assert_eq!((deep, keys(&at["children"]).len()), (MAX_NESTED - 1, 40 - (MAX_NESTED - 1)));
    }

    #[test]
    fn a_run_without_the_record_says_so() {
        let answer = navigation(&webpages(), "tree");
        assert_eq!((&answer["state"], keys(&answer["tree"])), (&json!("not-kept"), vec![]));
        assert_eq!(answer["text"], "This run did not record how its pages lead to each other.");
    }

    #[test]
    fn a_page_names_the_page_before_its_redirects_and_what_it_led_to() {
        let pages = answer(&linked(), false);
        assert_eq!((&pages[0]["origin"]["state"], &pages[0]["origin"]["reason"]), (&json!("unknown"), &json!("browser-started")));
        let second = &pages[1]["origin"];
        assert_eq!((&second["relation"], &second["text"]), (&json!("new-tab"), &json!("Opened in a new tab from Start")));
        assert_eq!(second["via"], json!([{"url": "https://example.test/n2", "status": 302}]));
        assert_eq!((&second["parent"]["id"], &second["parent"]["listed"]), (&json!("1"), &json!(true)));
        assert_eq!(second["parent"]["analysis_href"], pages[0]["analysis_href"]);
        // The parent is a frame: it has no page of its own to open.
        assert_eq!((&pages[2]["origin"]["parent"]["kind"], &pages[2]["origin"]["parent"]["analysis_href"]), (&json!("frame"), &Value::Null));
        let counts = |n: usize| (pages[n]["led_to"]["pages"].as_u64().unwrap(), pages[n]["led_to"]["frames"].as_u64().unwrap());
        assert_eq!((counts(0), counts(1), counts(2)), ((1, 0), (0, 1), (0, 0)));
    }

    #[test]
    fn a_parent_the_filter_hides_is_still_known() {
        let pages = answer(&linked(), true);
        assert_eq!(pages.len(), 2);
        assert_eq!((&pages[0]["origin"]["state"], &pages[0]["origin"]["parent"]["listed"]), (&json!("linked"), &json!(false)));
        // One beyond the capture's limit is not known, and says so.
        let mut cut = linked();
        cut["navigation"]["entries"][2]["from"] = Value::Null;
        cut["navigation"]["entries"][2]["reason"] = json!("limit");
        assert_eq!((&answer(&cut, true)[0]["origin"]["state"], &answer(&cut, true)[0]["origin"]["reason"]), (&json!("unknown"), &json!("limit")));
    }

    #[test]
    fn an_old_record_and_one_that_points_at_itself_are_answered() {
        let old = answer(&webpages(), false);
        assert_eq!((&old[0]["origin"]["reason"], &old[0]["led_to"]), (&json!("not-kept"), &Value::Null));
        let mut round = linked();
        round["navigation"]["entries"][1]["from"] = json!("n2");
        let pages = answer(&round, false);
        assert_eq!(pages[1]["origin"]["state"], "unknown");
        assert_eq!(pages[1]["origin"]["via"].as_array().unwrap().len(), 5.min(MAX_VIA));
    }

    #[test]
    fn only_explicit_negative_assessments_are_green_and_detections_stay_visible() {
        let cases = [
            (json!({}), "neutral"),
            (json!({"verdict": null}), "neutral"),
            (json!({"verdict": ""}), "neutral"),
            (json!({"verdict": "unavailable"}), "neutral"),
            (json!({"verdict": "future"}), "neutral"),
            (json!({"verdict": "no-threats"}), "success"),
            (json!({"verdict": "suspicious"}), "warning"),
            (json!({"verdict": "malicious"}), "danger"),
        ];
        let mut pages = Vec::new();
        for (page, _) in &cases {
            pages.push(page.clone());
            let mut detected = page.clone();
            detected["detections"] = json!([{"severity":"low"}]);
            pages.push(detected);
        }
        let doc = json!({"pages": pages});
        let answer = |q: PagesQuery| pages_answer("r", "browser-check", &sandbox(), Some(&doc), &[], &q, "job");
        let all = answer(PagesQuery::default());
        for (i, page) in list(&all, "pages").iter().enumerate() {
            let tone = cases[i / 2].1;
            let detected = i % 2 == 1;
            assert_eq!(page["verdict"]["tone"], tone);
            assert_eq!(page["verdict"]["label"] == "No threats detected", tone == "success");
            assert_eq!(page["important"], detected || matches!(tone, "warning" | "danger"));
            assert_eq!(page["detections_text"], if detected { "1 detection" } else { "No detections" });
        }
        let unresolved = answer(PagesQuery { unresolved: Some(true), ..Default::default() });
        assert_eq!(unresolved["count"], 16);
        assert_eq!(unresolved["pager"]["total"], 10);
        assert!(list(&unresolved, "pages").iter().all(|p| p["verdict"]["label"] == "Assessment unavailable"));
        let both = answer(PagesQuery { unresolved: Some(true), important: Some(true), ..Default::default() });
        assert_eq!(both["pager"]["total"], 5);
        assert!(list(&both, "pages").iter().all(|p| p["detections_text"] == "1 detection"));
    }

    #[test]
    fn pages_carry_verdict_counts_screenshot_and_the_not_yet_enriched_domain() {
        let a = pages_answer("run 1", "windows-sandbox", &sandbox(), Some(&webpages()), &[None, None], &PagesQuery::default(), "w-1");
        assert_eq!(a["count"], 2);
        let p = &a["pages"][0];
        assert_eq!(p["verdict"]["tone"], "warning");
        assert_eq!(p["url"], "https://login.example.test/a?token=x");
        assert_eq!(p["first_seen"], "+2,500 ms");
        assert_eq!(p["screenshot"]["href"], "/api/run-artifact/run%201/windows-sandbox/shot-03");
        assert_eq!(p["analysis_href"], "/analysis/web/run%201/1");
        assert_eq!(p["detections_text"], "2 detections");
        let facts: Vec<(&str, &str)> = p["facts"].as_array().unwrap().iter().map(|f| (f["label"].as_str().unwrap(), f["value"].as_str().unwrap())).collect();
        assert!(facts.contains(&("Requests", "34")));
        assert!(facts.contains(&("Domain age", "Not yet enriched")));
        assert_eq!(a["pages"][1]["title"], "(no title)");
        assert_eq!(a["pages"][1]["screenshot"], Value::Null);
        let important = pages_answer("run 1", "windows-sandbox", &sandbox(), Some(&webpages()), &[None, None], &PagesQuery { important: Some(true), ..Default::default() }, "w-1");
        assert_eq!(important["pager"]["total"], 1);
        let found = pages_answer("run 1", "windows-sandbox", &sandbox(), Some(&webpages()), &[None, None], &PagesQuery { q: Some("CDN".into()), ..Default::default() }, "w-1");
        assert_eq!(found["pages"][0]["id"], "2");
    }

    #[test]
    fn known_registration_facts_replace_the_placeholder() {
        let known = json!({"age_days": 12, "created": "2026-11-23T10:00:00Z", "registrar": "Example Registrar", "registrant": ""});
        let a = pages_answer("r", "windows-sandbox", &sandbox(), Some(&webpages()), &[Some(known), None], &PagesQuery::default(), "w-1");
        let facts = a["pages"][0]["facts"].as_array().unwrap();
        let get = |label: &str| facts.iter().find(|f| f["label"] == label).map(|f| f["value"].as_str().unwrap().to_string());
        assert_eq!(get("Domain age").as_deref(), Some("12 days"));
        assert_eq!(get("Created").as_deref(), Some("2026-11-23"));
        assert_eq!(get("Registrant").as_deref(), Some("—"));
    }

    #[test]
    fn a_file_run_has_no_pages_and_says_why() {
        let a = pages_answer("r", "windows-sandbox", &sandbox(), None, &[], &PagesQuery::default(), "w-1");
        assert_eq!(a["count"], 0);
        assert!(a["empty"].as_str().unwrap().starts_with("This run kept no web-page analysis"));
        let b = behaviours_answer(&sandbox(), None, &q(None, None));
        assert_eq!(b["count"], 0);
        let mut named = sandbox();
        named["techniques"] = json!(["T1059.001"]);
        let t = behaviours_answer(&named, None, &q(None, None));
        assert_eq!(t["region"]["tables"][0]["rows"][0]["cells"]["behaviour"], "ATT&CK T1059.001");
        assert!(b["region"]["tables"][0]["empty"].as_str().unwrap().contains("capture need 6"));
    }

    #[test]
    fn behaviours_come_highest_priority_first() {
        let a = behaviours_answer(&sandbox(), Some(&webpages()), &q(None, None));
        let rows = a["region"]["tables"][0]["rows"].as_array().unwrap();
        assert_eq!(rows[0]["cells"]["priority"], "High");
        assert_eq!(rows[1]["cells"]["priority"], "Low");
        assert_eq!(rows[0]["cells"]["seen"], "Sign in");
        let important = behaviours_answer(&sandbox(), Some(&webpages()), &q(None, Some(true)));
        assert_eq!(important["region"]["pager"]["total"], 1);
    }
}
