//! APIARY#4728: requests of one shape, grouped across changing paths and sensors.
//!
//! Read at query time from what the web sensors already record (method and
//! path). Nothing new is captured and no summary is stored. The key of a group
//! holds no text of the request: each part of a path is a word from a fixed
//! list or the kind and length of what stood there.
//!
//! A shared shape says nothing about who sent the requests.

use std::collections::{BTreeMap, HashSet};

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::es::{internal_probe_exclusion, own_sources, shards_failed};
use crate::AppState;

/// Raised whenever the same request would get another key.
const VERSION: u32 = 1;
const INDICES: &str = "honeypot-v2-*";
/// The newest requests of a window that are read.
const CAP: u64 = 20_000;
const PAGE: u64 = 5_000;
/// Parts of a path that a key keeps.
const SEGMENTS: usize = 8;
const GROUPS: usize = 100;
const EXAMPLES: usize = 3;

const METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE",
    "LOCK", "UNLOCK", "REPORT", "SEARCH", "DESCRIBE", "ANNOUNCE", "SETUP", "PLAY", "PAUSE", "RECORD", "TEARDOWN", "GET_PARAMETER",
    "SET_PARAMETER",
];

/// Parts of a path that name an operation rather than a thing. Only these are
/// ever shown as they were sent (lower case).
const WORDS: &[&str] = &[
    "api", "v1", "v2", "v3", "admin", "administrator", "login", "logon", "signin", "logout", "auth", "oauth", "token", "user", "users",
    "account", "accounts", "config", "configuration", "settings", "setup", "install", "console", "manager", "portal", "dashboard",
    "panel", "wp-admin", "wp-content", "wp-includes", "wp-json", "wp-login.php", "xmlrpc.php", "cgi-bin", "cgi", "actuator", "health",
    "status", "info", "env", ".env", ".git", "backup", "backups", "db", "database", "debug", "test", "upload", "uploads", "download",
    "downloads", "files", "file", "static", "assets", "images", "img", "css", "js", "media", "public", "private", "internal", "docs",
    "swagger", "graphql", "index.php", "index.html", "robots.txt", "favicon.ico", "sitemap.xml", ".well-known", "owa", "autodiscover",
    "remote", "vpn", "boaform", "hnap1", "goform", "solr", "jenkins", "phpmyadmin", "server-status", "vendor", "printers", "ipp",
    "print", "stream", "video", "live", "onvif", "models", "chat", "completions", "generate", "embeddings", "tags",
];

const EXTENSIONS: &[&str] = &[
    "php", "asp", "aspx", "jsp", "cgi", "json", "xml", "yml", "yaml", "env", "ini", "conf", "cfg", "txt", "log", "sql", "bak", "zip",
    "gz", "tar", "html", "htm", "js", "css", "png", "jpg", "gif", "ico", "svg", "sh", "py", "pl", "exe", "dll",
];

/// The key of one request: its method and the shape of its path.
fn shape(method: &str, path: &str) -> String {
    let method = method.to_ascii_uppercase();
    let method = if METHODS.contains(&method.as_str()) { method.as_str() } else { "OTHER" };
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let path = path.strip_prefix('/').unwrap_or(path);
    let mut parts: Vec<String> = path.split('/').take(SEGMENTS).map(part).collect();
    if path.split('/').nth(SEGMENTS).is_some() {
        parts.push("…".into());
    }
    format!("{method} /{}", parts.join("/"))
}

fn part(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let lower = text.to_ascii_lowercase();
    if WORDS.contains(&lower.as_str()) {
        return lower;
    }
    if let Some((stem, extension)) = lower.rsplit_once('.') {
        if !stem.is_empty() && EXTENSIONS.contains(&extension) {
            return format!("{}.{extension}", kind(&text[..stem.len()]));
        }
    }
    kind(text)
}

fn kind(text: &str) -> String {
    let length = text.chars().count();
    let hex = |part: &str| part.bytes().all(|b| b.is_ascii_hexdigit());
    if text.bytes().all(|b| b.is_ascii_digit()) {
        return "{number}".into();
    }
    if text.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && text.split('-').all(hex) {
        return "{uuid}".into();
    }
    if length >= 8 && hex(text) {
        return "{hex}".into();
    }
    // Letters and digits mixed at this length are an identifier somebody made up.
    if length >= 12 && text.bytes().any(|b| b.is_ascii_digit()) && text.bytes().any(|b| b.is_ascii_alphabetic()) {
        return "{token}".into();
    }
    let lengths = match length {
        1..=3 => "1-3",
        4..=7 => "4-7",
        8..=15 => "8-15",
        16..=31 => "16-31",
        _ => "32+",
    };
    let what = if text.contains('%') { "encoded" } else { "text" };
    format!("{{{what}:{lengths}}}")
}

#[derive(Clone)]
struct Request {
    id: String,
    when: String,
    sensor: String,
    source: String,
    port: u64,
    session: String,
    method: String,
    path: String,
}

impl Request {
    /// One request, however often it was indexed.
    fn identity(&self) -> (String, String, String, u64, String, String) {
        (self.sensor.clone(), self.when.clone(), self.source.clone(), self.port, self.method.clone(), self.path.clone())
    }
}

#[derive(Serialize, Debug, PartialEq)]
struct SensorCount {
    key: String,
    count: u64,
}

#[derive(Serialize, Debug)]
struct Example {
    id: String,
    sensor: String,
    when: String,
}

#[derive(Serialize, Debug)]
struct Group {
    pattern: String,
    events: u64,
    /// Different paths as sent that have this shape.
    distinct_paths: u64,
    sessions: u64,
    /// Requests whose record names no session; `sessions` does not cover them.
    events_without_session: u64,
    sensors: Vec<SensorCount>,
    first: String,
    last: String,
    /// The newest requests, to open as events.
    examples: Vec<Example>,
}

#[derive(Serialize, Debug, Default)]
struct Grouped {
    events: u64,
    duplicates: u64,
    without_path: u64,
    groups_total: u64,
    groups: Vec<Group>,
}

/// `requests` newest first.
fn group(requests: &[Request]) -> Grouped {
    #[derive(Default)]
    struct Collected<'a> {
        events: u64,
        paths: HashSet<&'a str>,
        sessions: HashSet<&'a str>,
        without_session: u64,
        sensors: BTreeMap<&'a str, u64>,
        first: &'a str,
        last: &'a str,
        examples: Vec<&'a Request>,
    }
    let mut out = Grouped::default();
    let mut seen = HashSet::new();
    let mut groups: BTreeMap<String, Collected> = BTreeMap::new();
    for request in requests {
        if !seen.insert(request.identity()) {
            out.duplicates += 1;
            continue;
        }
        if request.path.is_empty() {
            out.without_path += 1;
            continue;
        }
        out.events += 1;
        let found = groups.entry(shape(&request.method, &request.path)).or_default();
        found.events += 1;
        found.paths.insert(&request.path);
        if request.session.is_empty() {
            found.without_session += 1;
        } else {
            found.sessions.insert(&request.session);
        }
        *found.sensors.entry(&request.sensor).or_default() += 1;
        if found.first.is_empty() || request.when.as_str() < found.first {
            found.first = &request.when;
        }
        if request.when.as_str() > found.last {
            found.last = &request.when;
        }
        if found.examples.len() < EXAMPLES {
            found.examples.push(request);
        }
    }
    out.groups_total = groups.len() as u64;
    let mut rows: Vec<Group> = groups
        .into_iter()
        .map(|(pattern, found)| {
            let mut sensors: Vec<SensorCount> =
                found.sensors.into_iter().map(|(key, count)| SensorCount { key: key.into(), count }).collect();
            sensors.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
            Group {
                pattern,
                events: found.events,
                distinct_paths: found.paths.len() as u64,
                sessions: found.sessions.len() as u64,
                events_without_session: found.without_session,
                sensors,
                first: found.first.into(),
                last: found.last.into(),
                examples: found
                    .examples
                    .into_iter()
                    .map(|r| Example { id: r.id.clone(), sensor: r.sensor.clone(), when: r.when.clone() })
                    .collect(),
            }
        })
        .collect();
    // Stable, so equal counts stay in the order of their keys.
    rows.sort_by(|a, b| b.events.cmp(&a.events));
    rows.truncate(GROUPS);
    out.groups = rows;
    out
}

#[derive(Deserialize)]
pub struct PatternQuery {
    #[serde(default = "default_range")]
    range: String,
}

fn default_range() -> String {
    "7d".into()
}

#[derive(Serialize)]
pub struct Patterns {
    version: u32,
    range: String,
    /// False when the window holds more than was read, or a shard failed.
    complete: bool,
    /// Requests with a path whose sensor records no method: they are in no group.
    without_method: Vec<SensorCount>,
    #[serde(flatten)]
    grouped: Grouped,
}

fn request(hit: &Value) -> Request {
    let source = &hit["_source"];
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let path = Some(text(&source["url"]["path"])).filter(|p| !p.is_empty()).unwrap_or_else(|| text(&source["honeypot"]["path"]));
    Request {
        id: text(&hit["_id"]),
        when: text(&source["@timestamp"]),
        sensor: text(&source["event"]["sensor"]),
        source: text(&source["source"]["ip"]),
        port: source["source"]["port"].as_u64().unwrap_or(0),
        session: text(&source["session"]["id"]),
        method: text(&source["honeypot"]["method"]),
        path,
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/charts/request-patterns",
    summary = "Web requests of one shape, grouped across paths and sensors.",
    params(
        ("range" = inline(Option<String>), Query, description = "1h, 6h, 24h, 7d (default) or 30d."),
    ),
    responses(
        (status = 200, description = "`{version, range, complete, without_method: [{key, count}], events, duplicates, without_path, groups_total, groups: [{pattern, events, distinct_paths, sessions, events_without_session, sensors: [{key, count}], first, last, examples: [{id, sensor, when}]}]}`. A pattern holds no text of a request beyond words of a fixed list. The newest 20,000 requests are read and at most 100 groups given; `complete` is false when there were more requests or a shard failed. A shared pattern says nothing about who sent the requests.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn request_patterns(
    State(state): State<AppState>,
    Query(query): Query<PatternQuery>,
) -> Result<Json<Patterns>, (StatusCode, String)> {
    if !matches!(query.range.as_str(), "1h" | "6h" | "24h" | "7d" | "30d") {
        return Err((StatusCode::BAD_REQUEST, "range must be 1h, 6h, 24h, 7d, or 30d".into()));
    }
    let failed = |error: anyhow::Error| (StatusCode::BAD_GATEWAY, error.to_string());
    // Our own checks and hosts are no visitors.
    let filter = json!([{"range": {"@timestamp": {"gte": format!("now-{}", query.range)}}}]);
    let not_ours = json!([internal_probe_exclusion(), own_sources()]);
    let has_method = json!({"exists": {"field": "honeypot.method"}});
    let counted = state
        .es
        .search_index(
            &[INDICES],
            json!({
                "size": 0,
                "query": {"bool": {"filter": filter, "must_not": not_ours}},
                "aggs": {
                    "with_method": {"filter": has_method},
                    "without_method": {
                        "filter": {"bool": {"filter": [{"exists": {"field": "honeypot.path"}}], "must_not": [has_method]}},
                        "aggs": {"sensors": {"terms": {"field": "event.sensor", "size": 50}}}
                    }
                }
            }),
        )
        .await
        .map_err(failed)?;
    let total = counted["aggregations"]["with_method"]["doc_count"].as_u64().unwrap_or(0);
    let without_method = counted["aggregations"]["without_method"]["sensors"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| SensorCount { key: b["key"].as_str().unwrap_or_default().into(), count: b["doc_count"].as_u64().unwrap_or(0) })
        .collect();
    let mut must = filter.clone();
    must.as_array_mut().expect("an array").push(has_method);
    let hits = state
        .es
        .search_paginated(
            INDICES,
            |after| {
                let mut body = json!({
                    "query": {"bool": {"filter": must, "must_not": not_ours}},
                    "sort": [{"@timestamp": {"order": "desc"}}],
                    "_source": ["@timestamp", "event.sensor", "session.id", "source.ip", "source.port", "url.path", "honeypot.path", "honeypot.method"]
                });
                if let Some(after) = after {
                    body["search_after"] = after.clone();
                }
                body
            },
            PAGE,
            (CAP / PAGE) as u32,
        )
        .await
        .map_err(failed)?;
    // The walk itself does not report failed shards: fewer than counted shows them.
    let complete = shards_failed(&counted) == 0 && total <= CAP && hits.len() as u64 >= total;
    let requests: Vec<Request> = hits.iter().map(request).collect();
    Ok(Json(Patterns { version: VERSION, range: query.range, complete, without_method, grouped: group(&requests) }))
}

#[cfg(test)]
#[path = "http_patterns_tests.rs"]
mod tests;
