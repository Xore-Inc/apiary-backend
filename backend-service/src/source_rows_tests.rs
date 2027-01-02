//! APIARY#5013: the rows per source address against a stand-in Elasticsearch
//! that counts a list of events the way the real one does, and shows a write
//! only after a refresh.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration as Span;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{json, Value};

use crate::source_rows::{self, Limits, INDEX, LIMITS, SUMMARY};
use crate::AppState;

#[derive(Clone)]
struct Event {
    ip: &'static str,
    at: DateTime<Utc>,
    session: &'static str,
    login: bool,
    country: &'static str,
    org: &'static str,
}

#[derive(Default)]
pub(crate) struct Fake {
    events: Vec<Event>,
    written: BTreeMap<String, Value>,
    pub(crate) visible: BTreeMap<String, Value>,
    /// Addresses of each counting search.
    counted: Vec<Vec<String>>,
    /// Refuse the bulk request after this many.
    bulks_until_failure: Option<usize>,
    /// Say that shards failed.
    partial: bool,
}

type Shared = Arc<Mutex<Fake>>;

fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn grouped<'a>(events: &[&'a Event], key: impl Fn(&Event) -> &'a str) -> BTreeMap<&'a str, usize> {
    let mut groups = BTreeMap::new();
    for event in events {
        *groups.entry(key(event)).or_default() += 1;
    }
    groups
}

fn bucket(events: &[&Event]) -> Value {
    let first = events.iter().map(|e| e.at).min().unwrap();
    let last = events.iter().map(|e| e.at).max().unwrap();
    let sessions: BTreeSet<_> = events.iter().map(|e| e.session).collect();
    json!({
        "doc_count": events.len(),
        "first": {"value_as_string": stamp(first)}, "last": {"value_as_string": stamp(last)},
        "sessions": {"value": sessions.len()},
        "logins": {"doc_count": events.iter().filter(|e| e.login).count()},
        "country": {"buckets": [{"key": events[0].country}]},
        "sensors": {"buckets": [{"key": "cowrie"}]},
        "org": {"buckets": [{"key": events[0].org}]}
    })
}

fn number(ip: &str) -> u128 {
    match ip.parse().unwrap() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().into(),
        IpAddr::V6(ip) => ip.into(),
    }
}

/// `*part*` with its escapes, as Elasticsearch reads a wildcard.
fn part_of(pattern: &str) -> String {
    let inner = pattern.strip_prefix('*').and_then(|p| p.strip_suffix('*')).unwrap();
    let mut part = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        assert!(!matches!(c, '*' | '?'), "an open wildcard in {pattern}");
        part.push(if c == '\\' { chars.next().unwrap() } else { c });
    }
    part
}

fn holds(doc: &Value, clause: &Value) -> bool {
    let (kind, inner) = clause.as_object().unwrap().iter().next().unwrap();
    let only = || inner.as_object().unwrap().iter().next().unwrap();
    match kind.as_str() {
        "term" => doc[only().0] == *only().1,
        "terms" => only().1.as_array().unwrap().contains(&doc[only().0]),
        "wildcard" => doc[only().0].as_str().unwrap().contains(&part_of(only().1["value"].as_str().unwrap())),
        "bool" => inner["should"].as_array().unwrap().iter().any(|clause| holds(doc, clause)),
        "match_none" => false,
        other => panic!("{other}"),
    }
}

impl Fake {
    fn events(&mut self, body: &Value) -> Value {
        if !body["aggs"]["ips"].is_object() && !body["aggs"]["source_events"].is_object() {
            return json!({"timed_out": false, "_shards": {"failed": 0, "total": 1, "successful": 1}, "aggregations": {"points": {"doc_count": 0, "by_place": {"buckets": []}}}});
        }
        let filter = body["query"]["bool"]["filter"].as_array().unwrap();
        let range = &filter[0]["range"]["@timestamp"];
        let edge = |name: &str| range[name].as_str().map(|at| DateTime::parse_from_rfc3339(at).unwrap().with_timezone(&Utc));
        // A live read has no end.
        let (from, to) = (edge("gte").unwrap(), edge("lte").unwrap_or_else(Utc::now));
        let events: Vec<&Event> = self.events.iter().filter(|e| e.at >= from && e.at <= to).collect();
        let mut by_ip: BTreeMap<IpAddr, Vec<&Event>> = BTreeMap::new();
        for event in &events {
            by_ip.entry(event.ip.parse().unwrap()).or_default().push(event);
        }
        let mut aggregations = json!({});
        if body["aggs"]["source_events"].is_object() {
            let ours = &body["aggs"]["source_events"]["filter"]["bool"]["must_not"][0]["terms"]["source.ip"];
            let events: Vec<&Event> = events.iter().filter(|e| !ours.as_array().unwrap().contains(&json!(e.ip))).copied().collect();
            let countries: Vec<_> = grouped(&events, |e| e.country).into_iter().map(|(key, n)| json!({"key": key, "doc_count": n})).collect();
            aggregations["source_events"] = json!({"doc_count": events.len(), "countries": {
                "buckets": countries, "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0}});
        }
        let ips = &body["aggs"]["ips"];
        if ips["composite"].is_object() {
            let size = ips["composite"]["size"].as_u64().unwrap() as usize;
            let after = ips["composite"]["after"]["ip"].as_str().map(|ip| ip.parse::<IpAddr>().unwrap());
            let page: Vec<_> = by_ip.iter().filter(|(ip, _)| after.is_none_or(|after| **ip > after)).take(size).map(|(ip, events)| {
                let mut bucket = bucket(events);
                bucket["key"] = json!({"ip": ip.to_string()});
                bucket
            }).collect();
            aggregations["ips"] = json!({"after_key": page.last().map(|last| last["key"].clone()), "buckets": page});
        } else if ips["terms"].is_object() {
            let everyone = || by_ip.keys().map(IpAddr::to_string).collect();
            let wanted: Vec<String> = filter.get(1).map_or_else(everyone, |named| serde_json::from_value(named["terms"]["source.ip"].clone()).unwrap());
            aggregations["unique"] = json!({"value": by_ip.len()});
            aggregations["ips"] = json!({"sum_other_doc_count": 0, "doc_count_error_upper_bound": 0,
                "buckets": by_ip.iter().filter(|(ip, _)| wanted.contains(&ip.to_string())).map(|(ip, events)| {
                    let mut bucket = bucket(events);
                    bucket["key"] = json!(ip.to_string());
                    bucket
                }).collect::<Vec<_>>()});
            self.counted.push(wanted);
        }
        let failed = u8::from(self.partial);
        json!({"timed_out": false, "_shards": {"total": 1, "successful": 1 - failed, "failed": failed}, "hits": {"total": {"value": events.len(), "relation": "eq"}, "hits": []}, "aggregations": aggregations})
    }

    /// The readers' search over the visible rows.
    fn read(&self, body: &Value) -> Value {
        let query = &body["query"]["bool"];
        let mut found: Vec<&Value> = self.visible.values()
            .filter(|doc| query["filter"].as_array().unwrap().iter().all(|clause| holds(doc, clause)))
            .filter(|doc| !query["must_not"].as_array().unwrap().iter().any(|clause| holds(doc, clause)))
            .collect();
        assert_eq!(body["sort"], json!([{"events": "desc"}, {"ip": "asc"}]));
        found.sort_by_key(|doc| (std::cmp::Reverse(doc["events"].as_u64()), number(doc["ip"].as_str().unwrap())));
        let (from, size) = (body["from"].as_u64().unwrap() as usize, body["size"].as_u64().unwrap() as usize);
        let hits: Vec<_> = found.iter().skip(from).take(size).map(|doc| json!({"_source": doc})).collect();
        let all: Vec<_> = self.visible.values().filter(|doc| doc["kind"] == "source").collect();
        let sum = |name: &str| json!({"value": all.iter().map(|doc| doc[name].as_f64().unwrap()).sum::<f64>()});
        let summary: Vec<_> = self.visible.get(SUMMARY).into_iter().map(|doc| json!({"_source": doc})).collect();
        json!({"timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0},
            "hits": {"total": {"value": found.len()}, "hits": hits},
            "aggregations": {"all": {"rows": {"doc_count": all.len(), "sessions": sum("sessions"), "logins": sum("logins")},
                "summary": {"newest": {"hits": {"hits": summary}}}}}})
    }

    fn bulk(&mut self, body: &str) -> Response {
        if let Some(left) = &mut self.bulks_until_failure {
            if *left == 0 {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            *left -= 1;
        }
        let mut lines = body.lines().map(|line| serde_json::from_str::<Value>(line).unwrap());
        let mut items = Vec::new();
        while let Some(action) = lines.next() {
            if let Some(id) = action["index"]["_id"].as_str() {
                self.written.insert(id.into(), lines.next().unwrap());
                items.push(json!({"index": {"_id": id, "status": 201}}));
            } else {
                let id = action["delete"]["_id"].as_str().unwrap();
                let status = if self.written.remove(id).is_some() { 200 } else { 404 };
                items.push(json!({"delete": {"_id": id, "status": status}}));
            }
        }
        Json(json!({"items": items})).into_response()
    }
}

async fn answer(State(fake): State<Shared>, method: Method, uri: Uri, body: Bytes) -> Response {
    let mut fake = fake.lock().unwrap();
    let parsed = || serde_json::from_slice::<Value>(&body).unwrap();
    let path = uri.path();
    if path == "/_bulk" {
        return fake.bulk(std::str::from_utf8(&body).unwrap());
    }
    if path == format!("/{INDEX}/_refresh") {
        fake.visible = fake.written.clone();
        return Json(json!({})).into_response();
    }
    if path.ends_with("/_pit") {
        return Json(json!({"id": "pit"})).into_response();
    }
    if path == format!("/{INDEX}") {
        assert_eq!(method, Method::HEAD, "the index is there");
        return StatusCode::OK.into_response();
    }
    if path == "/_search" {
        assert_eq!(parsed()["query"], json!({"term": {"kind": "source"}}));
        let hits: Vec<_> = fake.visible.values().filter(|doc| doc["kind"] == "source").map(|doc| json!({"_source": doc, "sort": [1]})).collect();
        return Json(json!({"hits": {"hits": hits}})).into_response();
    }
    if path == format!("/{INDEX}/_search") {
        return Json(fake.read(&parsed())).into_response();
    }
    if path.starts_with("/honeypot-v2-") && path.ends_with("/_search") {
        return Json(fake.events(&parsed())).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn start(events: Vec<Event>) -> (AppState, Shared) {
    let fake = Arc::new(Mutex::new(Fake { events, ..Default::default() }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(answer).with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    (crate::page_rollup_tests::state_at(&url), fake)
}

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

fn event(ip: &'static str, ago: Duration, session: &'static str) -> Event {
    Event { ip, at: now() - ago, session, login: false, country: "NL", org: "Example Net" }
}

fn row(fake: &Shared, ip: &str) -> Option<Value> {
    fake.lock().unwrap().visible.get(ip).cloned()
}

fn last_counted(fake: &Shared) -> Vec<String> {
    fake.lock().unwrap().counted.last().cloned().unwrap_or_default()
}

/// The visible state, and what a count of everything from nothing gives.
async fn matches_a_full_count(fake: &Shared, cutoff: DateTime<Utc>) {
    let (state, events) = { let fake = fake.lock().unwrap(); (fake.visible.clone(), fake.events.clone()) };
    let (fresh, full) = start(events).await;
    source_rows::refresh(&fresh, cutoff).await.unwrap();
    assert_eq!(state, full.lock().unwrap().visible);
}

#[tokio::test]
async fn only_changed_addresses_are_counted_again() {
    let quiet = event("192.0.2.1", Duration::days(3), "a");
    let (state, fake) = start(vec![quiet, event("192.0.2.2", Duration::hours(1), "b")]).await;
    source_rows::refresh(&state, now()).await.unwrap();
    assert_eq!(last_counted(&fake), ["192.0.2.1", "192.0.2.2"]);

    let later = now() + Duration::minutes(5);
    fake.lock().unwrap().events.push(Event { login: true, ..event("192.0.2.2", Duration::minutes(-4), "c") });
    source_rows::refresh(&state, later).await.unwrap();
    assert_eq!(last_counted(&fake), ["192.0.2.2"]);
    let changed = row(&fake, "192.0.2.2").unwrap();
    assert_eq!((&changed["events"], &changed["sessions"], &changed["logins"]), (&json!(2), &json!(2), &json!(1)));
    let summary = row(&fake, SUMMARY).unwrap();
    assert_eq!((&summary["as_of"], &summary["complete"], &summary["sources"]), (&json!(stamp(later)), &json!(true), &json!(2)));
    assert_eq!(summary["countries"]["doc_count"], 3);
    matches_a_full_count(&fake, later).await;

    let searches = fake.lock().unwrap().counted.len();
    source_rows::refresh(&state, later).await.unwrap();
    assert_eq!(fake.lock().unwrap().counted.len(), searches, "nothing changed, nothing counted");
}

#[tokio::test]
async fn a_quiet_address_loses_its_old_events_and_then_its_row() {
    let old = [event("192.0.2.1", Duration::days(10) - Duration::minutes(2), "a"), event("192.0.2.1", Duration::days(9), "b")];
    let (state, fake) = start([&old[..], &[event("192.0.2.2", Duration::hours(1), "c")]].concat()).await;
    source_rows::refresh(&state, now()).await.unwrap();
    assert_eq!(row(&fake, "192.0.2.1").unwrap()["events"], 2);

    let later = now() + Duration::minutes(5);
    source_rows::refresh(&state, later).await.unwrap();
    let left = row(&fake, "192.0.2.1").unwrap();
    assert_eq!((&left["events"], &left["first"]), (&json!(1), &json!(stamp(old[1].at))));
    assert_eq!(last_counted(&fake), ["192.0.2.1"]);
    matches_a_full_count(&fake, later).await;

    let end = now() + Duration::days(1) + Duration::minutes(5);
    source_rows::refresh(&state, end).await.unwrap();
    assert!(row(&fake, "192.0.2.1").is_none(), "no event left, no row");
    assert_eq!(row(&fake, SUMMARY).unwrap()["sources"], 1);
    matches_a_full_count(&fake, end).await;
}

#[tokio::test]
async fn a_late_event_and_a_late_address_are_seen() {
    let span = [event("192.0.2.1", Duration::days(2), "a"), event("192.0.2.1", Duration::hours(1), "a"), event("192.0.2.9", Duration::hours(2), "z")];
    let (state, fake) = start(span.to_vec()).await;
    source_rows::refresh(&state, now()).await.unwrap();
    assert_eq!(row(&fake, "192.0.2.1").unwrap()["sessions"], 1, "one session over two days");

    // An event from the middle of the window arrives, and a stored event is
    // given to another address, as the relay's attribution does.
    let mut late = event("192.0.2.1", Duration::days(1), "b");
    late.country = "DE";
    {
        let mut fake = fake.lock().unwrap();
        fake.events.push(late);
        fake.events[2].ip = "2001:db8::7";
    }
    let later = now() + Duration::minutes(5);
    source_rows::refresh(&state, later).await.unwrap();
    let grown = row(&fake, "192.0.2.1").unwrap();
    assert_eq!((&grown["events"], &grown["sessions"]), (&json!(3), &json!(2)));
    assert!(row(&fake, "192.0.2.9").is_none());
    assert_eq!(row(&fake, "2001:db8::7").unwrap()["events"], 1);
    matches_a_full_count(&fake, later).await;
}

#[tokio::test]
async fn a_failed_cycle_changes_nothing_that_is_seen_and_the_next_one_repairs_it() {
    let (state, fake) = start(vec![event("192.0.2.1", Duration::hours(1), "a"), event("192.0.2.2", Duration::hours(1), "b")]).await;
    source_rows::refresh(&state, now()).await.unwrap();
    let before = fake.lock().unwrap().visible.clone();
    let later = now() + Duration::minutes(5);
    {
        let mut fake = fake.lock().unwrap();
        fake.events.push(event("192.0.2.1", Duration::minutes(-1), "c"));
        fake.events.remove(1);
    }
    // The rows, the removal, the summary: each of them fails once.
    for written in 0..3 {
        fake.lock().unwrap().bulks_until_failure = Some(written);
        assert!(source_rows::refresh(&state, later).await.is_err(), "bulk {written}");
        assert_eq!(fake.lock().unwrap().visible, before, "bulk {written}");
    }
    fake.lock().unwrap().bulks_until_failure = None;
    fake.lock().unwrap().partial = true;
    assert!(source_rows::refresh(&state, later).await.is_err(), "a partial answer is none");
    assert_eq!(fake.lock().unwrap().visible, before);

    fake.lock().unwrap().partial = false;
    source_rows::refresh(&state, later).await.unwrap();
    assert!(row(&fake, "192.0.2.2").is_none());
    matches_a_full_count(&fake, later).await;
}

#[tokio::test]
async fn a_long_count_is_marked_incomplete_and_goes_on() {
    let ips: Vec<&'static str> = (0..1500).map(|i| &*format!("198.18.{}.{}", i / 250, i % 250).leak()).collect();
    let (state, fake) = start(ips.iter().map(|ip| event(ip, Duration::hours(1), "a")).collect()).await;
    source_rows::refresh_within(&state, now(), Limits { count: Span::ZERO, ..LIMITS }).await.unwrap();
    let summary = row(&fake, SUMMARY).unwrap();
    assert_eq!((&summary["complete"], &summary["sources"]), (&json!(false), &json!(1500)));
    assert_eq!(fake.lock().unwrap().visible.len(), 1001);

    source_rows::refresh_within(&state, now(), Limits { count: Span::ZERO, ..LIMITS }).await.unwrap();
    assert_eq!(last_counted(&fake).len(), 500);
    assert_eq!(row(&fake, SUMMARY).unwrap()["complete"], true);
    matches_a_full_count(&fake, now()).await;
}

#[tokio::test]
async fn rows_counted_another_way_are_counted_again() {
    let (state, fake) = start(vec![event("192.0.2.1", Duration::hours(1), "a")]).await;
    source_rows::refresh(&state, now()).await.unwrap();
    for docs in 0..2 {
        let mut fake = fake.lock().unwrap();
        let docs = if docs == 0 { &mut fake.written } else { &mut fake.visible };
        docs.get_mut("192.0.2.1").unwrap()["definition"] = json!("older");
    }
    source_rows::refresh(&state, now()).await.unwrap();
    assert_eq!(fake.lock().unwrap().counted.len(), 2);
    matches_a_full_count(&fake, now()).await;
}

fn query<T: serde::de::DeserializeOwned>(value: Value) -> Query<T> {
    Query(serde_json::from_value(value).unwrap())
}

async fn page(state: &AppState, q: Value) -> Value {
    crate::sources_list::page(State(state.clone()), None, query(q)).await.unwrap().0
}

async fn csv(state: &AppState, q: Value) -> (String, Vec<String>) {
    let response = crate::exports::ips_csv(State(state.clone()), query(q)).await.unwrap().into_response();
    let coverage = response.headers()["x-export-state"].to_str().unwrap().to_string();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let mut lines = std::str::from_utf8(&bytes).unwrap().lines().map(str::to_string);
    assert_eq!(lines.next().unwrap(), "ip,country,events,logins,sessions_estimated,sensors,first,last");
    (coverage, lines.map(|line| line.split(',').next().unwrap().to_string()).collect())
}

fn addresses(page: &Value) -> Vec<String> {
    page["rows"].as_array().unwrap().iter().map(|row| row["ip"].as_str().unwrap().to_string()).collect()
}

fn recent(ip: &'static str, session: &'static str) -> Event {
    Event { at: Utc::now() - Duration::hours(1), ..event(ip, Duration::zero(), session) }
}

#[tokio::test]
async fn page_api_and_csv_list_the_same_rows() {
    // 1003 addresses: the first 1000 with two events, the rest with one.
    let mut events: Vec<Event> = (0..1000).flat_map(|i| {
        let ip: &'static str = format!("192.0.{}.{}", 2 + i / 256, i % 256).leak();
        [recent(ip, "a"), recent(ip, "b")]
    }).collect();
    events.extend(["203.0.113.1", "203.0.113.2", "203.0.113.3"].map(|ip| Event { country: "DE", org: "Rare + Co*", ..recent(ip, "c") }));
    let (state, _fake) = start(events).await;
    source_rows::refresh(&state, Utc::now()).await.unwrap();

    for (q, expected) in [
        ("", 1003), ("203.0.113.", 3), ("  rArE + co ", 3), ("co*", 3), ("r*e", 0), ("?", 0), ("de", 3), ("d", 0), ("  ", 1003),
    ] {
        let size = if expected > 3 { 200 } else { 2 };
        let mut paged = Vec::new();
        for number in 1..=6 {
            let answer = page(&state, json!({"q": q, "page": number, "size": size})).await;
            assert_eq!(answer["total"], expected, "{q:?}");
            assert_eq!((&answer["truncated"], &answer["stats"]["unique"]), (&json!(false), &json!(1003)));
            assert_eq!(answer["stats"]["sessions"], 2003);
            paged.extend(addresses(&answer));
            if answer["pages"] == number { break; }
        }
        assert_eq!(paged.len(), expected, "{q:?}");
        let ask = json!({"q": q, "size": size});
        let viewer = crate::credential_view::scope(true, page(&state, ask.clone())).await;
        let admin = page(&state, ask).await;
        assert_eq!((&viewer["rows"], &viewer["total"]), (&admin["rows"], &admin["total"]), "{q:?}: a viewer sees every row in full");
        assert_eq!(csv(&state, json!({"q": q})).await, ("complete".to_string(), paged), "{q:?}");
    }
    let last = page(&state, json!({"page": 99, "size": 200})).await;
    assert_eq!((&last["page"], addresses(&last).len()), (&json!(6), 3), "past the end is the last page");
    assert_eq!(last["range_text"], "1,001\u{2013}1,003 of 1,003");

    let api = crate::aggregates::sources(State(state.clone()), query(json!({"offset": 1000, "size": 10}))).await.unwrap().0;
    assert_eq!((api.rows.len(), api.total_unique, api.truncated), (3, 1003, false));
    let named = ["203.0.113.3", "192.0.2.0", "198.51.100.1"].map(String::from);
    let profiles = crate::aggregates::profiles(&state, &named).await.unwrap();
    assert_eq!(profiles.iter().map(|row| row.ip.as_str()).collect::<Vec<_>>(), ["203.0.113.3", "192.0.2.0"]);
}

#[tokio::test]
async fn equal_counts_are_sorted_by_address() {
    let ips = ["198.51.100.20", "198.51.100.3", "2001:db8::1", "9.0.0.1"];
    let (state, _fake) = start(ips.iter().map(|ip| recent(ip, "a")).collect()).await;
    source_rows::refresh(&state, Utc::now()).await.unwrap();
    assert_eq!(addresses(&page(&state, json!({})).await), ["9.0.0.1", "198.51.100.3", "198.51.100.20", "2001:db8::1"]);
}

#[tokio::test]
async fn an_unfinished_or_old_list_says_so() {
    let (state, fake) = start(vec![recent("192.0.2.1", "a")]).await;
    // No cycle has run: the busiest are read live.
    let live = page(&state, json!({"q": "nl"})).await;
    assert_eq!((addresses(&live), &live["total"]), (vec!["192.0.2.1".to_string()], &json!(1)));

    source_rows::refresh(&state, Utc::now()).await.unwrap();
    let summary = |name: &str, value: Value| fake.lock().unwrap().visible.get_mut(SUMMARY).unwrap()[name] = value;
    summary("complete", json!(false));
    summary("sources", json!(5000));
    let filling = page(&state, json!({})).await;
    assert_eq!(filling["truncated"], true);
    assert!(filling["listed_note"].as_str().unwrap().contains("The list is being filled: 1 of 5,000 sources"));
    assert_eq!(csv(&state, json!({})).await.0, "limited");
    let wanted = || source_rows::Wanted { size: 1, ..Default::default() };
    assert!(crate::sources_list::recent(&state, &wanted()).await.is_none());

    // More sources than the list holds: the busiest are listed, and that is said.
    summary("complete", json!(true));
    summary("sources", json!(1));
    summary("found", json!(300_000));
    let cut = page(&state, json!({})).await;
    assert_eq!((&cut["truncated"], &cut["stats"]["unique"], &cut["total"]), (&json!(true), &json!(300_000), &json!(1)));
    assert!(cut["listed_note"].as_str().unwrap().contains("The busiest 1 of 300,000 sources are listed"));
    assert_eq!(csv(&state, json!({})).await.0, "limited");
    let api = crate::aggregates::sources(State(state.clone()), query(json!({"offset": 0, "size": 10}))).await.unwrap().0;
    assert_eq!((api.total_unique, api.truncated), (300_000, true));
    summary("found", json!(1));
    assert!(crate::sources_list::recent(&state, &wanted()).await.is_some());
    summary("as_of", json!(stamp(Utc::now() - Duration::hours(3))));
    let old = page(&state, json!({})).await;
    assert!(old["listed_note"].as_str().unwrap().contains("The list is 3 hours old"));
    assert!(old["snapshot_age_seconds"].as_i64().unwrap() >= 3 * 3600);
    assert!(crate::sources_list::recent(&state, &wanted()).await.is_none(), "the API promises recent rows");
    assert!(state.observability.metrics.render().contains("apiary_backend_page_expired_reads_total{page=\"sources\"} 2"));

    summary("as_of", json!(stamp(Utc::now() - Duration::hours(25))));
    let live = page(&state, json!({})).await;
    assert!(live["snapshot_age_seconds"].as_i64().unwrap() < 60, "too old: read live");
}

/// Anybody can make up source addresses: the list keeps the busiest, says how
/// many there are, and stays the same while nothing changes.
#[tokio::test]
async fn more_addresses_than_the_ceiling_leave_the_busiest_and_say_so() {
    let ips: Vec<&'static str> = (0..40).map(|i| &*format!("198.18.0.{i}").leak()).collect();
    let mut events: Vec<_> = ips.iter().map(|ip| event(ip, Duration::hours(1), "a")).collect();
    events.extend([event("203.0.113.5", Duration::hours(1), "b"), event("203.0.113.5", Duration::hours(2), "b")]);
    let (state, fake) = start(events).await;
    let limits = Limits { keep: 10, ..LIMITS };
    source_rows::refresh_within(&state, now(), limits).await.unwrap();
    let first = fake.lock().unwrap().visible.clone();
    assert_eq!(first.len(), 11, "ten rows and the summary");
    assert_eq!(first["203.0.113.5"]["events"], 2, "the busiest stays");
    let summary = &first[SUMMARY];
    assert_eq!((&summary["sources"], &summary["found"], &summary["complete"]), (&json!(10), &json!(41), &json!(true)));

    let searches = fake.lock().unwrap().counted.len();
    source_rows::refresh_within(&state, now(), limits).await.unwrap();
    assert_eq!(fake.lock().unwrap().counted.len(), searches);
    assert_eq!(fake.lock().unwrap().visible, first);

    // One of the others grows: it comes in, the last of the equal ones goes.
    fake.lock().unwrap().events.push(event("198.18.0.39", Duration::minutes(5), "c"));
    source_rows::refresh_within(&state, now(), limits).await.unwrap();
    assert_eq!(fake.lock().unwrap().visible.len(), 11);
    assert_eq!(row(&fake, "198.18.0.39").unwrap()["events"], 2);
}

/// The walk goes page by page and ends the cycle when its time is over.
#[tokio::test]
async fn a_walk_over_many_pages_is_bounded_in_time() {
    let ips: Vec<&'static str> = (0..60_001).map(|i| &*format!("10.{}.{}.{}", i / 62_500, i / 250 % 250, i % 250).leak()).collect();
    let (state, fake) = start(ips.iter().map(|ip| event(ip, Duration::hours(1), "a")).collect()).await;
    let limits = Limits { keep: 5, ..LIMITS };
    let stopped = source_rows::refresh_within(&state, now(), Limits { walk: Span::ZERO, ..limits }).await;
    assert!(stopped.unwrap_err().to_string().contains("after 60000 addresses"));
    assert!(fake.lock().unwrap().visible.is_empty(), "nothing half is shown");
    source_rows::refresh_within(&state, now(), limits).await.unwrap();
    let summary = row(&fake, SUMMARY).unwrap();
    assert_eq!((&summary["sources"], &summary["found"]), (&json!(5), &json!(60_001)));
}

/// The relay's own address is always one of ours ([`crate::dashboard::self_networks`]).
#[tokio::test]
async fn a_viewer_is_not_shown_our_own_addresses_as_a_source() {
    let ours: &'static str = crate::dashboard::self_networks()[0].clone().leak();
    let (state, _fake) = start(vec![recent(ours, "a"), recent("192.0.2.1", "b")]).await;
    let api = async || {
        let rows = crate::aggregates::sources(State(state.clone()), query(json!({"offset": 0, "size": 10}))).await.unwrap().0.rows;
        rows.into_iter().map(|row| row.ip).collect::<Vec<_>>()
    };
    // First read live, then from the rows.
    for stored in [false, true] {
        if stored {
            source_rows::refresh(&state, Utc::now()).await.unwrap();
        }
        let viewer = crate::credential_view::scope(true, async { (addresses(&page(&state, json!({})).await), api().await) }).await;
        assert_eq!(viewer, (vec!["192.0.2.1".to_string()], vec!["192.0.2.1".to_string()]), "stored: {stored}");
        let found = crate::credential_view::scope(true, page(&state, json!({"q": ours}))).await;
        assert_eq!(found["total"], 0);
        let everything = page(&state, json!({})).await;
        assert_eq!((addresses(&everything).len(), api().await.len()), (2, 2), "stored: {stored}");
        // No place counts our own hosts, for nobody.
        let by_country: u64 = everything["by_country"].as_array().unwrap().iter().map(|one| one["events"].as_u64().or(one["count"].as_u64()).unwrap()).sum();
        assert_eq!(by_country, 1, "stored: {stored} {}", everything["by_country"]);
        // Naming one of ours tells a viewer no more than the list does.
        let named = async || {
            let ips = format!("{ours},192.0.2.1");
            let rows = crate::aggregates::sources(State(state.clone()), query(json!({"ips": ips}))).await.unwrap().0.rows;
            let known = crate::aggregates::profiles(&state, &[ours.to_string(), "192.0.2.1".to_string()]).await.unwrap();
            (rows.len(), known.len())
        };
        assert_eq!(crate::credential_view::scope(true, named()).await, (1, 1), "stored: {stored}");
        assert_eq!(named().await, (2, 2), "stored: {stored}");
        let only = crate::credential_view::scope(true, crate::aggregates::sources(State(state.clone()), query(json!({"ips": ours})))).await.unwrap().0;
        assert!(only.rows.is_empty());
    }
}
