//! APIARY#5013: the rows per source address against a stand-in Elasticsearch
//! that counts a list of events the way the real one does, and shows a write
//! only after a refresh.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration as Span;

use axum::body::Bytes;
use axum::extract::State;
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
        "org": {"buckets": [{"key": "Example Net"}]}
    })
}

impl Fake {
    fn events(&mut self, body: &Value) -> Value {
        let filter = body["query"]["bool"]["filter"].as_array().unwrap();
        let range = &filter[0]["range"]["@timestamp"];
        let edge = |name: &str| DateTime::parse_from_rfc3339(range[name].as_str().unwrap()).unwrap().with_timezone(&Utc);
        let (from, to) = (edge("gte"), edge("lte"));
        let events: Vec<&Event> = self.events.iter().filter(|e| e.at >= from && e.at <= to).collect();
        let mut by_ip: BTreeMap<IpAddr, Vec<&Event>> = BTreeMap::new();
        for event in &events {
            by_ip.entry(event.ip.parse().unwrap()).or_default().push(event);
        }
        let mut aggregations = json!({});
        if body["aggs"]["source_events"].is_object() {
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
            let wanted: Vec<String> = serde_json::from_value(filter[1]["terms"]["source.ip"].clone()).unwrap();
            assert_eq!(ips["terms"]["size"], wanted.len());
            aggregations["ips"] = json!({"sum_other_doc_count": 0, "doc_count_error_upper_bound": 0,
                "buckets": by_ip.iter().filter(|(ip, _)| wanted.contains(&ip.to_string())).map(|(ip, events)| {
                    let mut bucket = bucket(events);
                    bucket["key"] = json!(ip.to_string());
                    bucket
                }).collect::<Vec<_>>()});
            self.counted.push(wanted);
        }
        json!({"timed_out": false, "_shards": {"failed": u8::from(self.partial)}, "aggregations": aggregations})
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
    assert!(path.starts_with("/honeypot-v2-") && path.ends_with("/_search"), "{method} {path}");
    Json(fake.events(&parsed())).into_response()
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
    Event { ip, at: now() - ago, session, login: false, country: "NL" }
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
