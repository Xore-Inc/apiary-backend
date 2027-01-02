//! #3910: the snapshot-served handlers against a stand-in Elasticsearch.
//!
//! Each test stores page documents the way the worker does
//! (`page_rollup::snapshot_doc`), answers every `_search` with a fixed live
//! answer, and records which searches the handler made. A fresh snapshot
//! must answer without a search and parse exactly like the live answer; a
//! stale, foreign-schema or missing snapshot must send the handler to its
//! live search; a parameterised request must stay live; and the worker must
//! not store a partial answer.
//!
//! No test writes `HONEYPOT_SELF_IPS` (#4319: the one that needs a list sets a
//! per-thread override), so the fleet address list cannot change between
//! building a snapshot and the handler checking it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};

use crate::page_rollup::{self, snapshot_doc};
use crate::{audit, config_history, es, obs, trust, AppState};

#[derive(Default)]
struct Seen {
    preference_reads: usize,
    map_reads: usize,
    searches: Vec<String>,
    writes: Vec<String>,
    prunes: Vec<Value>,
}

struct Stub {
    docs: HashMap<String, Value>,
    answer: Value,
    seen: Mutex<Seen>,
}

async fn answer(
    State(stub): State<Arc<Stub>>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> axum::response::Response {
    let path = uri.path().to_string();
    if path == "/dashboard-users-v1/_doc/users" {
        stub.seen.lock().unwrap().preference_reads += 1;
        return axum::Json(json!({"_source":{"payload":{"users":[
            {"subject":"alice","preferences":{"timezone":"Europe/Berlin"}}
        ]}}})).into_response();
    }
    if path == "/geo-rollup-v1/_doc/current" && method == Method::GET {
        stub.seen.lock().unwrap().map_reads += 1;
        if let Some(doc) = stub.docs.get("geo") {
            return axum::Json(json!({"_source": doc})).into_response();
        }
    }
    if let Some(id) = path.strip_prefix(&format!("/{}/_doc/", page_rollup::INDEX)) {
        if method == Method::GET {
            return match stub.docs.get(id) {
                Some(doc) => axum::Json(json!({"_id": id, "found": true, "_seq_no": 1, "_primary_term": 1, "_source": doc})).into_response(),
                None => (StatusCode::NOT_FOUND, axum::Json(json!({"_id": id, "found": false}))).into_response(),
            };
        }
        stub.seen.lock().unwrap().writes.push(id.to_string());
        return (
            StatusCode::CREATED,
            axum::Json(json!({"result": "created"})),
        )
            .into_response();
    }
    if path == format!("/{}/_delete_by_query", page_rollup::INDEX) {
        let query = serde_json::from_slice(&body).unwrap();
        stub.seen.lock().unwrap().prunes.push(query);
        return axum::Json(json!({"deleted": 1})).into_response();
    }
    if let Some(rows) = path.strip_suffix("/_search").and_then(|index| stub.docs.get(index.trim_start_matches('/'))) {
        return axum::Json(rows.clone()).into_response();
    }
    if path.ends_with("/_search") {
        stub.seen.lock().unwrap().searches.push(path);
        let mut answer = stub.answer.clone();
        if answer["aggregations"] == AS_ASKED {
            answer["aggregations"] = crate::es::whole_answer(&serde_json::from_slice(&body).unwrap(), 1)["aggregations"].take();
        }
        return axum::Json(answer).into_response();
    }
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({"error": "not stubbed"})),
    )
        .into_response()
}

async fn state_with(docs: HashMap<String, Value>, live: Value) -> (AppState, Arc<Stub>) {
    let stub = Arc::new(Stub {
        docs,
        answer: live,
        seen: Mutex::new(Seen::default()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let url = format!("http://{}", listener.local_addr().expect("stub addr"));
    let app = Router::new().fallback(answer).with_state(stub.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    (state_at(&url), stub)
}

/// A state whose Elasticsearch does not answer, for tests that never ask it.
pub(crate) fn offline_state() -> AppState {
    state_at("http://127.0.0.1:1")
}

pub(crate) fn state_at(url: &str) -> AppState {
    AppState {
        es: Arc::new(es::Es::connect(url).expect("client")),
        trust: Arc::new(trust::Trust::bff_only(None)),
        audit: Arc::new(audit::AuditLogger::new(
            std::env::temp_dir().join("apiary-3910-audit.jsonl"),
        )),
        config_history: Arc::new(config_history::ConfigHistory::new(
            std::env::temp_dir().join("apiary-3910-history.jsonl"),
        )),
        observability: Arc::new(obs::Obs::new(String::new())),
    }
}

/// In the place of `aggregations`: one of each that the search asks for.
const AS_ASKED: &str = "as asked";

fn searches(stub: &Stub) -> Vec<String> {
    stub.seen.lock().unwrap().searches.clone()
}

/// An Elasticsearch answer carrying `aggregations`.
fn es_answer(aggregations: Value) -> Value {
    json!({
        "took": 12,
        "timed_out": false,
        "_shards": {"total": 3, "successful": 3, "failed": 0},
        "hits": {"total": {"value": 42, "relation": "eq"}, "hits": []},
        "aggregations": aggregations
    })
}

fn stacks(key: &str, ips: u64) -> Value {
    es_answer(
        json!({"stacks": {"buckets": [{"key": key, "doc_count": ips * 10, "ips": {"value": ips}}]}}),
    )
}

fn fresh(id: &str, result: &Value) -> (String, Value) {
    (
        id.to_string(),
        snapshot_doc(id, Utc::now() - Duration::seconds(30), result),
    )
}

async fn tcp_stack(state: AppState) -> Value {
    let response = crate::charts::tcp_stack_clusters(State(state))
        .await
        .expect("200");
    serde_json::to_value(&response.0).unwrap()
}

#[tokio::test]
async fn a_recent_snapshot_answers_without_a_search_and_parses_like_live() {
    let snapshot = stacks("t_snapshot", 7);
    let (state, stub) = state_with(
        HashMap::from([fresh(page_rollup::TCP_STACK_CLUSTERS, &snapshot)]),
        stacks("t_live", 3),
    )
    .await;
    assert_eq!(
        tcp_stack(state.clone()).await,
        json!([{"name": "t_snapshot", "value": 7}])
    );
    assert!(
        searches(&stub).is_empty(),
        "served from the snapshot: {:?}",
        searches(&stub)
    );

    let metrics = state.observability.metrics.render();
    assert!(metrics.contains(r#"apiary_backend_page_live_fallbacks_total{page="tcp-stack-clusters"} 0"#));

    // The same answer read live gives the same payload.
    let (state, stub) = state_with(HashMap::new(), snapshot).await;
    assert_eq!(
        tcp_stack(state).await,
        json!([{"name": "t_snapshot", "value": 7}])
    );
    assert_eq!(searches(&stub).len(), 1);
}

#[tokio::test]
async fn a_stale_foreign_or_missing_snapshot_falls_back_to_the_live_search() {
    let id = page_rollup::TCP_STACK_CLUSTERS;
    let snapshot = stacks("t_snapshot", 7);
    let stale = snapshot_doc(id, Utc::now() - Duration::seconds(901), &snapshot);
    let mut schema = snapshot_doc(id, Utc::now(), &snapshot);
    schema["schema"] = json!(1);
    let mut request = snapshot_doc(id, Utc::now(), &snapshot);
    request["request"] = json!("written for another request");
    for (case, docs) in [
        ("stale", HashMap::from([(id.to_string(), stale)])),
        ("schema", HashMap::from([(id.to_string(), schema)])),
        ("request", HashMap::from([(id.to_string(), request)])),
        ("missing", HashMap::new()),
    ] {
        let (state, stub) = state_with(docs, stacks("t_live", 3)).await;
        assert_eq!(
            tcp_stack(state.clone()).await,
            json!([{"name": "t_live", "value": 3}]),
            "{case}"
        );
        assert_eq!(searches(&stub).len(), 1, "{case}: one live search");
        let metrics = state.observability.metrics.render();
        let expired = u8::from(case == "stale");
        assert!(metrics.contains(&format!(r#"apiary_backend_page_live_fallbacks_total{{page="{id}"}} 1"#)));
        assert!(metrics.contains(&format!(r#"apiary_backend_page_expired_reads_total{{page="{id}"}} {expired}"#)));
        assert_eq!(metrics.contains("apiary_backend_page_last_read_age_ms{"), case != "missing");
    }
}

#[tokio::test]
async fn only_the_unfiltered_explorer_reads_the_facet_snapshots() {
    let snapshot = es_answer(json!({"sensors": {"buckets": [{"key": "cowrie", "doc_count": 5}]}}));
    let providers =
        es_answer(json!({"providers": {"buckets": [{"key": "hosting", "doc_count": 4}]}}));
    let docs = HashMap::from([
        fresh(page_rollup::FACETS_EVENTS, &snapshot),
        fresh(page_rollup::FACETS_EVENTS_PROVIDERS, &providers),
    ]);
    let live = es_answer(json!({"sensors": {"buckets": [{"key": "dionaea", "doc_count": 9}]}}));

    // What the events page sends: `offset=0`, no filter.
    let (state, stub) = state_with(docs.clone(), live.clone()).await;
    let default = serde_json::from_value(json!({"offset": 0})).unwrap();
    let facets = crate::facets::get(State(state), Path("events".to_string()), Query(default))
        .await
        .expect("200")
        .0;
    assert!(searches(&stub).is_empty(), "{:?}", searches(&stub));
    assert_eq!(
        (
            facets.total,
            facets.sensors[0].value.as_str(),
            facets.providers[0].value.as_str()
        ),
        (42, "cowrie", "hosting")
    );

    // A filter makes it another request: live, both searches.
    let (state, stub) = state_with(docs, live).await;
    let filtered = serde_json::from_value(json!({"sensor": "cowrie"})).unwrap();
    let facets = crate::facets::get(State(state), Path("events".to_string()), Query(filtered))
        .await
        .expect("200")
        .0;
    assert_eq!(searches(&stub).len(), 2);
    assert_eq!(facets.sensors[0].value, "dionaea");
}

#[tokio::test]
async fn only_the_hubs_catalog_request_reads_the_ioc_snapshot() {
    let docs = HashMap::from([fresh(page_rollup::IOC_CATALOG, &es_answer(json!({})))]);
    let call = |query: Value, docs: HashMap<String, Value>| async move {
        let (state, stub) = state_with(docs, es_answer(json!({}))).await;
        let query = serde_json::from_value(query).unwrap();
        let response = crate::entity_details::ioc_catalog(State(state), Query(query)).await;
        assert!(response.is_ok());
        searches(&stub).len()
    };
    assert_eq!(
        call(json!({"size": 100, "range": "30d"}), docs.clone()).await,
        0
    );
    assert_eq!(
        call(json!({"size": 100, "range": "7d"}), docs.clone()).await,
        1
    );
    assert_eq!(
        call(
            json!({"size": 100, "range": "30d", "kind": "hash"}),
            docs.clone()
        )
        .await,
        1
    );
    assert_eq!(
        call(json!({}), docs).await,
        1,
        "the endpoint default (7d, 25) is not the hub's request"
    );
}

#[tokio::test]
async fn each_ics_protocol_falls_back_on_its_own() {
    let fns = |key: &str| es_answer(json!({"fn": {"buckets": [{"key": key, "doc_count": 2}]}}));
    let docs = HashMap::from([fresh("ics-functions-modbus", &fns("READ_COILS"))]);
    let (state, stub) = state_with(docs, fns("live")).await;
    let bar = crate::charts::ics_functions(State(state))
        .await
        .expect("200")
        .0;
    assert_eq!(
        bar.categories,
        vec![
            "modbus: READ_COILS",
            "s7comm: live",
            "dnp3: live",
            "iec104: live"
        ]
    );
    assert_eq!(
        searches(&stub).len(),
        3,
        "only the three protocols without a snapshot"
    );
}

#[tokio::test]
async fn the_sankey_snapshot_answers_before_the_rollup() {
    let groups = es_answer(json!({
        "sessions": {"buckets": [{"key": "s1", "doc_count": 3, "techs": {"buckets": [{"key": "T1110"}, {"key": "T1059"}]}}]},
        "ips": {"buckets": []}
    }));
    let (state, stub) = state_with(
        HashMap::from([fresh(page_rollup::KILL_CHAIN_SANKEY, &groups)]),
        es_answer(json!({})),
    )
    .await;
    let data = serde_json::to_value(
        crate::kill_chain::sankey(State(state), axum::extract::Query(Default::default()))
            .await
            .expect("200")
            .0,
    )
    .unwrap();
    assert!(searches(&stub).is_empty(), "{:?}", searches(&stub));
    assert_eq!(
        data["nodes"],
        json!([{"name": "Execution"}, {"name": "Credential Access"}])
    );
    assert_eq!(
        data["links"],
        json!([{"source": "Execution", "target": "Credential Access", "value": 1}])
    );
}

#[tokio::test]
async fn page_refresh_precedes_bucket_work_and_coverage_consumes_the_budget() {
    use crate::rollups;
    use std::time::Duration as Span;

    let (state, stub) = state_with(HashMap::new(), es_answer(json!({}))).await;
    page_rollup::write_cycle(&state).await;
    let pages = searches(&stub);
    stub.seen.lock().unwrap().searches.clear();
    rollups::run_cycle(&state, Span::ZERO).await;
    let cycle = searches(&stub);
    assert!(cycle.starts_with(&pages));
    assert!(cycle.len() > pages.len());
    assert!(!cycle.iter().any(|path| path.contains(rollups::OVERVIEW_INDEX)));

    // The scan reports a completely empty index. With one nanosecond
    // left the HTTP round trip alone exhausts the budget.
    stub.seen.lock().unwrap().searches.clear();
    let count = rollups::backfill(&state, Utc::now(), &[], Span::from_nanos(1)).await;
    assert_eq!(count, 0);
    assert_eq!(searches(&stub).len(), 1);
    assert!(searches(&stub)[0].contains(rollups::OVERVIEW_INDEX));
}

#[tokio::test]
async fn the_worker_stores_complete_answers_and_skips_partial_ones() {
    let (state, stub) = state_with(HashMap::new(), es_answer(json!(AS_ASKED))).await;
    page_rollup::write_cycle(&state).await;
    let pages = stub.seen.lock().unwrap().writes.len();
    assert_eq!(pages, searches(&stub).len(), "one write per page searched");
    assert!(pages >= 16);

    let mut partial = es_answer(json!(AS_ASKED));
    partial["_shards"]["failed"] = json!(1);
    let (state, stub) = state_with(HashMap::new(), partial).await;
    page_rollup::write_cycle(&state).await;
    assert!(
        stub.seen.lock().unwrap().writes.is_empty(),
        "a partial answer is never stored"
    );
}

/// #5132: a page that is renamed or removed leaves its document behind, which
/// nothing renews again. The cycle removes it, and only it: a registered
/// page whose refresh failed keeps its old snapshot for the freshness watch.
#[tokio::test]
async fn the_worker_removes_the_documents_of_pages_it_no_longer_has() {
    let mut partial = es_answer(json!(AS_ASKED));
    partial["_shards"]["failed"] = json!(1);
    let (state, stub) = state_with(HashMap::new(), partial).await;
    page_rollup::write_cycle(&state).await;

    let seen = stub.seen.lock().unwrap();
    assert!(seen.writes.is_empty(), "no page was refreshed");
    assert_eq!(seen.prunes.len(), 1, "one sweep a cycle");
    let must_not = &seen.prunes[0]["query"]["bool"]["must_not"];
    let kept = must_not[0]["ids"]["values"].as_array().expect("kept ids");
    assert_eq!(kept.len(), seen.searches.len(), "every page it has, refreshed or not");
    assert!(kept.contains(&json!(page_rollup::SOURCE_HEALTH)));
    assert!(!kept.contains(&json!("source-health-modbus")));
}

#[tokio::test]
async fn kpis_without_rollup_coverage_read_the_fallback_snapshot() {
    let mut answer = es_answer(
        json!({"last24h": {"doc_count": 30, "hourly": {"buckets": []}}, "previous24h": {"doc_count": 12}}),
    );
    answer["hits"]["total"]["value"] = json!(42);
    let docs = HashMap::from([fresh(page_rollup::OVERVIEW_KPIS, &answer)]);
    // The stand-in has no rollup hours, so the handler takes its fallback.
    let (state, stub) = state_with(docs, es_answer(json!({}))).await;
    let kpis =
        serde_json::to_value(crate::overview::kpis_24h(state).await.expect("200").0).unwrap();
    assert_eq!(
        searches(&stub),
        vec!["/overview-rollup-v1/_search".to_string()],
        "only the rollup probe"
    );
    assert_eq!(
        (
            kpis["total"].as_u64(),
            kpis["last24h"].as_u64(),
            kpis["previous24h"].as_u64()
        ),
        (Some(42), Some(30), Some(12))
    );
}

#[tokio::test]
async fn a_quiet_geo_snapshot_skips_the_live_search_and_partial_live_results_fail() {
    let end = Utc::now() - Duration::seconds(60);
    let doc = json!({
        "generation": end.timestamp_micros(), "window_start": end - Duration::hours(24),
        "window_end": end, "completed_at": end, "source_status": "complete",
        "row_count": 0, "rows": []
    });
    let mut partial = es_answer(json!({"points": {"doc_count": 0, "by_place": {"buckets": []}}}));
    partial["_shards"]["failed"] = json!(1);
    let map = |state| crate::dashboard::dashboard(State(state), Query(crate::dashboard::DashboardQuery { parts: Some("map_points".into()) }));
    let (state, stub) = state_with(HashMap::from([("geo".into(), doc)]), partial.clone()).await;
    let page = map(state.clone()).await.unwrap().0;
    assert!(page.map_points.is_empty());
    assert!(page.map_snapshot_age_seconds.unwrap() >= 60);
    assert!(searches(&stub).is_empty());
    assert!(crate::rollups::geo::refresh(&state).await.is_err());
    assert!(state.observability.metrics.render().contains("apiary_backend_geo_rejected_publications_total 1"));
    assert!(map(state).await.unwrap().0.map_points.is_empty());

    let (state, _) = state_with(HashMap::new(), partial).await;
    assert!(matches!(map(state.clone()).await, Err((StatusCode::BAD_GATEWAY, _))));
    assert!(state.observability.metrics.render().contains("apiary_backend_geo_live_fallbacks_total 1"));
}

/// A stored map: `places` cities of one event each, `age` old.
fn stored_map(places: usize, age: Duration, coverage: Value) -> Value {
    let end = Utc::now() - age;
    let rows: Vec<_> = (0..places)
        .map(|i| json!({"city": format!("City-{i}"), "country": "DE", "lat": 49.0, "lon": 11.0, "events": 1, "unique_ips": 1}))
        .collect();
    json!({
        "generation": end.timestamp_micros(), "window_start": end - Duration::hours(24), "window_end": end,
        "completed_at": end, "source_status": "complete", "row_count": places, "rows": rows, "coverage": coverage
    })
}

/// The list of sources as its index answers: one row and the country totals.
fn stored_sources() -> (String, Value) {
    let row = json!({"kind": "source", "ip": "192.0.2.1", "country": "NL", "events": 7, "logins": 0, "sessions": 1,
        "sensors": ["cowrie"], "first": "2026-12-20T00:00:00.000Z", "last": "2026-12-21T00:00:00.000Z", "org": "Example"});
    let summary = json!({"as_of": Utc::now(), "complete": true, "sources": 1, "found": 1, "countries": {"doc_count": 30, "countries": {
        "buckets": (0..9).map(|i| json!({"key": format!("A{}", (b'A' + i) as char), "doc_count": 3})).chain([json!({"key": "-", "doc_count": 3})]).collect::<Vec<_>>(),
        "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0
    }}});
    let mut answer = es_answer(json!({"all": {
        "rows": {"doc_count": 1, "sessions": {"value": 1.0}, "logins": {"value": 0.0}},
        "summary": {"newest": {"hits": {"hits": [{"_source": summary}]}}}
    }}));
    answer["hits"] = json!({"total": {"value": 1}, "hits": [{"_source": row}]});
    (crate::source_rows::INDEX.to_string(), answer)
}

async fn geography(state: &AppState, tz: Option<&str>) -> Result<Value, StatusCode> {
    let query = crate::sources_geography::GeographyQuery { tz: tz.map(str::to_owned) };
    crate::sources_geography::geography(State(state.clone()), None, Query(query)).await.map(|answer| answer.0).map_err(|e| e.0)
}

/// APIARY#4684: filters and pages of the list read and send no map.
#[tokio::test]
async fn the_list_alone_never_reads_the_map() {
    let docs = HashMap::from([("geo".to_string(), stored_map(2, Duration::seconds(60), Value::Null)), stored_sources()]);
    let (state, stub) = state_with(docs, es_answer(json!({}))).await;
    let map = geography(&state, None).await.unwrap();
    assert_eq!(map["map"]["points"].as_array().unwrap().len(), 2);
    assert_eq!(stub.seen.lock().unwrap().map_reads, 1);
    let list = |q: &str, page: usize, view: &str| {
        let query = json!({"q": q, "page": page, "view": view});
        crate::sources_list::page(State(state.clone()), None, Query(serde_json::from_value(query).unwrap()))
    };
    for (q, page) in [("a", 1), ("192", 1), ("nl", 1), ("", 1), ("", 2)] {
        let answer = list(q, page, "rows").await.unwrap().0;
        for left_out in ["map_points", "map_window_hours", "map_snapshot_age_seconds", "by_country", "country_coverage"] {
            assert!(answer.get(left_out).is_none(), "{left_out}");
        }
        assert_eq!(answer["stats"]["unique"], 1);
        assert_eq!(answer["listed_note"], "");
    }
    assert_eq!(stub.seen.lock().unwrap().map_reads, 1, "none for five lists");
    assert!(searches(&stub).iter().all(|path| !path.contains("suricata-v2")), "{:?}", searches(&stub));
    assert_eq!(list("", 1, "map").await.unwrap_err().0, StatusCode::BAD_REQUEST);
}

/// apiary-dashboard#717: every event is accounted for, and a new time zone
/// changes the words only.
#[tokio::test]
async fn the_map_says_what_it_leaves_out_and_when_it_is_from() {
    let coverage = json!({"eligible_events": 1503, "country_events": 1502, "placed_events": 1501, "places": 501});
    let docs = HashMap::from([("geo".to_string(), stored_map(500, Duration::seconds(60), coverage)), stored_sources()]);
    let (state, stub) = state_with(docs, es_answer(json!({}))).await;
    let utc = geography(&state, Some("UTC")).await.unwrap();
    let map = &utc["map"];
    assert_eq!((&map["state"], &map["shown_places"], &map["events_range"]), (&json!("current"), &json!(500), &json!("24h")));
    assert_eq!(map["coverage"], json!({
        "eligible_events": 1503, "placed_events": 1501, "country_only_events": 1, "unknown_events": 1,
        "omitted_events": 1001, "places": 501, "omitted_places": 1
    }));
    assert_eq!(map["coverage_text"], "1,501 of 1,503 events have a known city. 1 are known by country only, 1 have no known location. \
        The map shows the busiest 500 of about 501 places and leaves out 1,001 events.");
    let countries = &utc["countries"];
    assert_eq!((&countries["state"], &countries["total"]), (&json!("current"), &json!(9)));
    assert_eq!(countries["coverage_text"], "3 of 30 events have no known country. 1 more country with 3 events is not listed.");
    let href = countries["rows"][0]["href"].as_str().unwrap();
    assert!(href.starts_with("/events?country=AA&range=20") && href.contains(".."), "the ten days, not the default day: {href}");

    let tokyo = geography(&state, Some("Asia/Tokyo")).await.unwrap();
    assert_eq!(tokyo["map"]["points"], map["points"]);
    assert_eq!(tokyo["map"]["generation"], map["generation"]);
    assert!(searches(&stub).is_empty(), "no bucket is counted again: {:?}", searches(&stub));
}

#[tokio::test]
async fn an_old_an_empty_and_a_missing_map_are_told_apart() {
    let mut failing = es_answer(json!({}));
    failing["_shards"]["failed"] = json!(1);
    // Old, and the live search fails: the last map, with its age and its window.
    let docs = HashMap::from([("geo".to_string(), stored_map(2, Duration::hours(3), Value::Null)), stored_sources()]);
    let (state, _) = state_with(docs, failing.clone()).await;
    let map = geography(&state, None).await.unwrap()["map"].take();
    assert_eq!(map["state"], "stale");
    assert!(map["caption"].as_str().unwrap().contains("3 hours old"), "{map}");
    assert!(map["events_range"].as_str().unwrap().contains(".."));
    assert_eq!(map["coverage"], Value::Null, "not counted is not zero");
    // Read, and nothing there.
    let nothing = json!({"eligible_events": 0, "country_events": 0, "placed_events": 0, "places": 0});
    let docs = HashMap::from([("geo".to_string(), stored_map(0, Duration::seconds(60), nothing)), stored_sources()]);
    let (state, _) = state_with(docs, failing.clone()).await;
    let map = geography(&state, None).await.unwrap()["map"].take();
    assert_eq!((&map["state"], &map["coverage"]["eligible_events"]), (&json!("current"), &json!(0)));
    assert!(!map["empty_text"].as_str().unwrap().is_empty());
    // No map at all: the countries and the list still answer.
    let (state, _) = state_with(HashMap::from([stored_sources()]), failing.clone()).await;
    let answer = geography(&state, None).await.unwrap();
    assert_eq!((&answer["map"]["state"], &answer["countries"]["state"]), (&json!("unavailable"), &json!("current")));
    let rows = crate::sources_list::PageQuery { view: Some("rows".into()), ..Default::default() };
    let list = crate::sources_list::page(State(state), None, Query(rows)).await.unwrap().0;
    assert_eq!(list["rows"][0]["ip"], "192.0.2.1");
    // A map without country totals.
    let docs = HashMap::from([("geo".to_string(), stored_map(2, Duration::seconds(60), Value::Null))]);
    let (state, _) = state_with(docs, failing.clone()).await;
    let answer = geography(&state, None).await.unwrap();
    assert_eq!((&answer["map"]["state"], &answer["countries"]["state"]), (&json!("current"), &json!("unavailable")));
    assert_eq!(answer["countries"]["total"], Value::Null);
    // Neither.
    let (state, _) = state_with(HashMap::new(), failing).await;
    assert_eq!(geography(&state, None).await.unwrap_err(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn only_overview_regions_formatting_timestamps_read_preferences() {
    use crate::overview_page::{page, PageQuery};
    let (state, stub) = state_with(HashMap::new(), es_answer(json!({}))).await;
    let actor = trust::VerifiedActor {
        subject: "alice".into(),
        username: "alice".into(),
        role: trust::Role::Viewer,
    };
    let load = |part: &str, custom: bool| {
        let q = PageQuery {
            part: part.into(),
            tz: Some("Asia/Tokyo".into()),
            from: custom.then(|| "2026-01-01T00:00:00Z".into()),
            to: custom.then(|| "2026-01-02T00:00:00Z".into()),
            ..Default::default()
        };
        page(State(state.clone()), Some(axum::Extension(actor.clone())), Query(q))
    };
    let reads = || stub.seen.lock().unwrap().preference_reads;
    for part in ["activity", "origins", "vectors"] {
        let _ = load(part, false).await.unwrap();
        assert_eq!(reads(), 0, "{part}");
    }
    assert!(matches!(load("unknown", false).await, Err((StatusCode::BAD_REQUEST, _))));
    assert_eq!(reads(), 0);
    let head = load("head", false).await.unwrap().0;
    assert_eq!(reads(), 1);
    assert!(matches!(head["zone"].as_str(), Some("CET" | "CEST")));
    let vectors = load("vectors", true).await.unwrap().0;
    assert_eq!(reads(), 2);
    assert!(vectors["empty_text"].as_str().unwrap().contains("01:00:00"));
}

#[tokio::test]
async fn sensor_summary_skips_the_history_search_but_legacy_pages_keep_it() {
    use crate::page_compose::sensor_page;
    use axum::Json;
    let (state, stub) = state_with(HashMap::new(), es_answer(json!({}))).await;
    let load = |params| sensor_page(State(state.clone()), Path("mailoney".into()), Query(params));
    let (_, Json(summary)) = load(HashMap::from([("view".into(), "summary".into())])).await.unwrap();
    assert!(summary.get("events").is_none());
    assert_eq!(summary["overview"]["events"], 42);
    let count = || searches(&stub).iter().filter(|p| *p == "/honeypot-v2-*/_search").count();
    let shared = count();
    let (_, Json(mut legacy)) = load(HashMap::new()).await.unwrap();
    assert_eq!(count(), shared * 2 + 1);
    assert_eq!(legacy["events"]["total"], 42);
    assert!(legacy["events"].get("pageable").is_none());
    legacy.as_object_mut().unwrap().remove("events");
    assert_eq!(summary, legacy);
}
