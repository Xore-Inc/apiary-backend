//! What the three readers of `answer.rs` do with an answer that is not whole:
//! the sensor overview and list, the page snapshots, and the list of additional
//! sensors. A stand-in Elasticsearch answers every search in full, as asked,
//! and a test takes something away from that.

use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{Method, StatusCode, Uri};
use axum::{Json, Router};
use serde_json::{json, Value};

/// An answer with a value for every aggregation asked, over `events` events.
pub(crate) fn whole_answer(body: &Value, events: u64) -> Value {
    fn of(asked: &Value, events: u64) -> Value {
        let has = |kind: &str| asked.get(kind).is_some();
        if has("terms") {
            json!({"buckets": if events == 0 { json!([]) } else { json!([{"key": "x", "doc_count": events}]) }})
        } else if has("date_histogram") {
            json!({"buckets": [{"key": 0, "doc_count": events}]})
        } else if has("cardinality") {
            json!({"value": events})
        } else if has("min") || has("max") {
            if events == 0 { json!({"value": null}) } else { json!({"value": 1.0, "value_as_string": "2027-01-01T00:00:00.000Z"}) }
        } else if has("filter") || has("global") || has("missing") || has("nested") {
            let mut one = json!({"doc_count": events});
            for (name, inner) in asked["aggs"].as_object().into_iter().flatten() {
                one[name] = of(inner, events);
            }
            one
        } else if has("filters") || has("composite") || has("multi_terms") || has("range") || has("histogram") || has("significant_terms") {
            json!({"buckets": []})
        } else {
            json!({"count": events, "sum": events, "max": events})
        }
    }
    let mut answer = json!({
        "took": 1, "timed_out": false, "_shards": {"total": 3, "successful": 3, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": events, "relation": "eq"}, "hits": []},
    });
    if let Some(asked) = body["aggs"].as_object() {
        answer["aggregations"] = asked.iter().map(|(name, one)| (name.clone(), of(one, events))).collect::<serde_json::Map<_, _>>().into();
    }
    answer
}

type Seen = Arc<Mutex<Vec<(Method, String, Value)>>>;

/// A state whose Elasticsearch answers as `answer` says: method, path and body.
async fn store(answer: impl Fn(&Method, &str, &Value) -> (u16, Value) + Clone + Send + Sync + 'static) -> (crate::AppState, Seen) {
    let seen = Seen::default();
    let log = seen.clone();
    let app = Router::new().fallback(move |method: Method, uri: Uri, body: String| {
        let (answer, log) = (answer.clone(), log.clone());
        async move {
            let body: Value = serde_json::from_str(&body).unwrap_or_default();
            let path = crate::trust::percent_decode(uri.path());
            let (status, json) = answer(&method, &path, &body);
            log.lock().unwrap().push((method, path, body));
            (StatusCode::from_u16(status).unwrap(), Json(json))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (crate::page_rollup_tests::state_at(&url), seen)
}

/// An answer of Elasticsearch to a search over indices that are not there.
fn no_index() -> Value {
    json!({"took": 0, "timed_out": false, "_shards": {"total": 0, "successful": 0, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": 0, "relation": "eq"}, "max_score": 0.0, "hits": []}})
}

type Change = fn(&mut Value);

/// Each way an answer can fall short, with the code it gets.
fn short_of_whole() -> Vec<(&'static str, &'static str, Change)> {
    vec![
        ("a shard failed", "shards_failed", |a| a["_shards"] = json!({"total": 3, "successful": 2, "skipped": 0, "failed": 1})),
        ("a shard without a copy", "shards_failed", |a| a["_shards"] = json!({"total": 3, "successful": 2, "skipped": 0, "failed": 0})),
        ("out of time", "timed_out", |a| a["timed_out"] = json!(true)),
        ("ended early", "ended_early", |a| a["terminated_early"] = json!(true)),
        ("no shard information", "unconfirmed", |a| { a.as_object_mut().unwrap().remove("_shards"); }),
        ("a zero that is a text", "unconfirmed", |a| a["_shards"]["failed"] = json!("0")),
        ("no word about the time", "unconfirmed", |a| { a.as_object_mut().unwrap().remove("timed_out"); }),
    ]
}

async fn overview(sensor: &str, viewer: bool, change: impl Fn(&mut Value) + Clone + Send + Sync + 'static, events: u64) -> Result<Value, StatusCode> {
    let (state, _) = store(move |_, _, body| {
        let mut answer = whole_answer(body, events);
        change(&mut answer);
        (200, answer)
    })
    .await;
    let asked = crate::sensors::overview(State(state), Path(sensor.to_string()));
    let answer = crate::credential_view::scope(viewer, asked).await;
    answer.map(|Json(found)| serde_json::to_value(found).unwrap()).map_err(|(status, _)| status)
}

#[tokio::test]
async fn the_overview_says_whether_its_numbers_are_whole() {
    let mut wrong = Vec::new();
    for (case, code, change) in short_of_whole() {
        let found = overview("cowrie", false, change, 3).await.unwrap();
        assert_eq!(found["events"], 3, "{case}: what was found stays");
        let said = &found["coverage"];
        let sentence = said["reasons"][0]["text"].as_str().is_some_and(|text| text.ends_with('.'));
        if said["state"] != "partial" || said["comparable"] != false || said["reasons"][0]["code"] != code || !sentence {
            wrong.push(format!("{case}: {said}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    for events in [3, 0] {
        let found = overview("cowrie", false, |_| (), events).await.unwrap();
        assert_eq!((&found["events"], &found["unique_sources"]), (&json!(events), &json!(events)));
        assert_eq!(found["coverage"], json!({"state": "complete", "comparable": true}));
    }
}

#[tokio::test]
async fn a_number_that_did_not_come_is_not_a_zero() {
    let found = overview("cowrie", false, |answer| {
        let parts = answer["aggregations"].as_object_mut().unwrap();
        parts.remove("unique_sources");
        parts.remove("top_0");
        parts["hourly"] = json!({});
    }, 3)
    .await
    .unwrap();
    assert_eq!((&found["events"], &found["unique_sources"]), (&json!(3), &Value::Null));
    assert_eq!(found["coverage"]["state"], "partial");
    assert_eq!(found["coverage"]["reasons"][0]["code"], "parts_missing");
    assert_eq!(found["coverage"]["missing"], json!(["events per hour", "commands run", "unique sources"]));

    let found = overview("cowrie", false, |answer| { answer["hits"].as_object_mut().unwrap().remove("total"); }, 3).await.unwrap();
    assert_eq!((&found["events"], &found["coverage"]["missing"]), (&Value::Null, &json!(["events"])));
}

#[tokio::test]
async fn nothing_stored_yet_is_a_zero_and_a_failed_read_is_none() {
    let found = overview("cowrie", false, |answer| *answer = no_index(), 0).await.unwrap();
    assert_eq!((&found["events"], &found["coverage"]["state"]), (&json!(0), &json!("complete")), "{found}");
    for change in [
        |answer: &mut Value| *answer = json!({}),
        |answer: &mut Value| answer["_shards"] = json!({"total": 3, "successful": 0, "skipped": 0, "failed": 3}),
    ] {
        assert_eq!(overview("cowrie", false, change, 3).await.unwrap_err(), StatusCode::BAD_GATEWAY);
    }
}

/// What a view-only account is not given it was not asked for either, so it
/// cannot be missing. The list's name is in `admin_only_lists`, as always.
#[tokio::test]
async fn a_part_that_is_withheld_is_not_called_missing() {
    let nothing = |answer: &mut Value| answer["aggregations"] = json!({});
    let all = overview("cowrie", false, nothing, 3).await.unwrap()["coverage"].take();
    assert!(all["missing"].as_array().unwrap().contains(&json!("passwords tried")), "{all}");
    let shown = overview("cowrie", true, nothing, 3).await.unwrap()["coverage"].take();
    assert!(shown["missing"].as_array().unwrap().contains(&json!("usernames tried")), "{shown}");
    assert!(!shown.to_string().contains("password"), "{shown}");
    for (case, _, change) in short_of_whole() {
        let (all, shown) = (overview("cowrie", false, change, 3).await.unwrap(), overview("cowrie", true, change, 3).await.unwrap());
        assert_eq!(all["coverage"], shown["coverage"], "{case}: the same words for everyone");
    }
}

#[tokio::test]
async fn the_sensor_list_says_whether_it_is_whole() {
    let list = |change: fn(&mut Value)| async move {
        let (state, _) = store(move |_, _, body| {
            let mut answer = whole_answer(body, 3);
            change(&mut answer);
            (200, answer)
        })
        .await;
        serde_json::to_value(crate::sensors::catalog(State(state)).await.unwrap().0).unwrap()
    };
    let mut wrong = Vec::new();
    for (case, code, change) in short_of_whole() {
        let found = list(change).await;
        assert_eq!(found["sensors"][0]["sensor"], "x", "{case}");
        if found["coverage"]["state"] != "partial" || found["coverage"]["reasons"][0]["code"] != code {
            wrong.push(format!("{case}: {}", found["coverage"]));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(list(|_| ()).await["coverage"]["state"], "complete");
}

#[tokio::test]
async fn only_a_whole_answer_replaces_a_page_snapshot() {
    let written = |change: fn(&mut Value), events: u64| async move {
        let (state, seen) = store(move |_, path, body| {
            if !path.ends_with("/_search") {
                return (200, json!({"result": "updated", "deleted": 0}));
            }
            let mut answer = whole_answer(body, events);
            change(&mut answer);
            (200, answer)
        })
        .await;
        crate::page_rollup::write_cycle(&state).await;
        let seen = seen.lock().unwrap();
        let count = |part: &str| seen.iter().filter(|(_, path, _)| path.contains(part)).count();
        (count("/_search"), count("/_doc/"))
    };
    // A whole answer replaces the former one, also one that found nothing.
    for events in [3, 0] {
        let (asked, stored) = written(|_| (), events).await;
        assert!(asked >= 16);
        assert_eq!(stored, asked, "{events} events");
    }
    let mut cases: Vec<(&str, Change)> = short_of_whole().into_iter().map(|(case, _, change)| (case, change)).collect();
    cases.push(("every part is missing", |answer| answer["aggregations"] = json!({})));
    cases.push(("no index, nothing to keep", |answer| *answer = no_index()));
    let mut replaced = Vec::new();
    for (case, change) in cases {
        if written(change, 3).await.1 > 0 {
            replaced.push(case);
        }
    }
    assert!(replaced.is_empty(), "these replaced the former snapshot: {replaced:?}");
}

/// The store of the additional sensors with `rows` rows, `change` applied to
/// page number `of` (from 0).
async fn additions(rows: usize, of: usize, change: impl Fn(&mut Value) + Clone + Send + Sync + 'static) -> (anyhow::Result<Vec<Value>>, Seen) {
    let (state, seen) = store(move |method, path, body| {
        if path == "/_pit" || path.ends_with("/_pit") {
            return (200, json!({"id": "snapshot", "succeeded": true}));
        }
        if *method == Method::HEAD {
            return (200, Value::Null);
        }
        let from = body["search_after"][0].as_u64().map_or(0, |last| last as usize + 1);
        let size = body["size"].as_u64().unwrap() as usize;
        let hits: Vec<Value> = (from..rows).take(size).map(|n| json!({"_id": format!("s{n}"), "_source": {"id": format!("s{n}")}, "sort": [n]})).collect();
        let mut answer = whole_answer(body, rows as u64);
        answer["hits"]["hits"] = hits.into();
        if from / size.max(1) == of {
            change(&mut answer);
        }
        if answer["status"].is_u64() { (answer["status"].as_u64().unwrap() as u16, answer) } else { (200, answer) }
    })
    .await;
    (crate::sensor_catalog::read_additions(&state.es).await, seen)
}

#[tokio::test]
async fn every_additional_sensor_is_read() {
    for rows in [200, 201, 400, 401, 1, 0] {
        let (read, _) = additions(rows, usize::MAX, |_| ()).await;
        let ids: std::collections::BTreeSet<String> = read.unwrap().iter().map(|row| row["id"].as_str().unwrap().to_string()).collect();
        assert_eq!(ids.len(), rows);
    }
    for rows in [0, 200, 201] {
        let (_, seen) = additions(rows, usize::MAX, |_| ()).await;
        let last = seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!((last.0, last.1.as_str()), (Method::DELETE, "/_pit"), "{rows}: the snapshot is given back");
    }
}

#[tokio::test]
async fn a_list_that_is_not_whole_is_a_failed_read() {
    let mut cases: Vec<(&str, Change)> = short_of_whole().into_iter().map(|(case, _, change)| (case, change)).collect();
    cases.push(("refused", |answer| answer["status"] = json!(503)));
    cases.push(("no rows in it", |answer| { answer["hits"].as_object_mut().unwrap().remove("hits"); }));
    cases.push(("an empty page", |answer| answer["hits"]["hits"] = json!([])));
    cases.push(("a row less", |answer| { answer["hits"]["hits"].as_array_mut().unwrap().pop(); }));
    let mut wrong = Vec::new();
    for (case, change) in cases {
        for (rows, page) in [(3, 0), (201, 1)] {
            let (read, seen) = additions(rows, page, change).await;
            if let Ok(read) = read {
                wrong.push(format!("{case}, page {page}: taken for a list of {}", read.len()));
            } else if seen.lock().unwrap().last().unwrap().0 != Method::DELETE {
                wrong.push(format!("{case}, page {page}: the snapshot is not given back"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn without_the_index_there_are_no_additional_sensors() {
    let (state, _) = store(|method, path, _| match *method {
        Method::HEAD => (404, Value::Null),
        _ if path.ends_with("/_search") => (200, no_index()),
        _ => (404, json!({"error": {"type": "index_not_found_exception"}, "status": 404})),
    })
    .await;
    assert_eq!(crate::sensor_catalog::read_additions(&state.es).await.unwrap(), Vec::<Value>::new());
}

/// The same against Elasticsearch itself: that its whole answers are taken for
/// whole, by every kind of reader that needs one, and a shard without a copy
/// for a gap.
#[tokio::test]
#[ignore = "needs a disposable Elasticsearch in SEARCH_ANSWER_TEST_ES"]
async fn elasticsearch_itself_is_understood() {
    let base = std::env::var("SEARCH_ANSWER_TEST_ES").expect("SEARCH_ANSWER_TEST_ES");
    let http = reqwest::Client::new();
    let send = |method: Method, path: &str, body: Value| {
        let request = http.request(method, format!("{base}{path}")).json(&body);
        async move {
            let answer = request.send().await.unwrap();
            assert!(answer.status().is_success(), "{}", answer.text().await.unwrap());
            answer.json::<Value>().await.unwrap()
        }
    };
    let state = crate::page_rollup_tests::state_at(&base);
    let overview = |sensor: &'static str| {
        let asked = crate::sensors::overview(State(state.clone()), Path(sensor.to_string()));
        async move { serde_json::to_value(asked.await.unwrap().0).unwrap() }
    };
    let stored = || async {
        state.es.refresh("page-rollup-v1").await.unwrap();
        let found = send(Method::POST, "/page-rollup-v1/_search", json!({"size": 50})).await;
        found["hits"]["hits"].as_array().unwrap().iter().map(|hit| (hit["_id"].to_string(), hit["_source"]["generated_at"].to_string())).collect::<Vec<_>>()
    };

    // No index at all.
    assert_eq!(overview("cowrie").await["coverage"]["state"], "complete");
    assert_eq!(crate::sensor_catalog::read_additions(&state.es).await.unwrap().len(), 0);

    let ours = crate::dashboard::override_self_ips("198.51.100.1");
    let keyword = || json!({"type": "keyword"});
    let mappings = json!({"properties": {
        "@timestamp": {"type": "date"}, "honeypot": {"type": "flattened"}, "event": {"properties": {"sensor": keyword(), "kind": keyword()}},
        "source": {"properties": {"ip": {"type": "ip"}, "geo": {"properties": {"country_iso_code": keyword(), "city_name": keyword(), "location": {"type": "geo_point"}}}}},
        "destination": {"properties": {"port": {"type": "integer"}, "ip": {"type": "ip"}}}, "url": {"properties": {"path": keyword()}},
        "network": {"properties": {"transport": keyword()}}, "zeek": {"type": "flattened"}, "zeek_kw": {"properties": {"schema": {"type": "integer"}}},
    }});
    send(Method::PUT, "/honeypot-v2-one", json!({"settings": {"number_of_replicas": 0}, "mappings": mappings})).await;
    let sensors = ["cowrie", "hellpot", crate::ipp::SENSOR];
    for (n, sensor) in sensors.iter().cycle().take(9).enumerate() {
        let event = json!({"@timestamp": chrono::Utc::now().to_rfc3339(), "event": {"sensor": sensor}, "source": {"ip": format!("192.0.2.{n}"), "geo": {"country_iso_code": "DE", "city_name": "Example", "location": {"lat": 50.0, "lon": 10.0}}},
            "honeypot": {"duration_ms": "5", "session": format!("s{n}"), "eventid": "cowrie.command.input", "input": "id", "canonical_shasum": "0".repeat(64)}});
        send(Method::POST, "/honeypot-v2-one/_doc?refresh=true", event).await;
    }
    for sensor in sensors.into_iter().chain(["mailoney"]) {
        let found = overview(sensor).await;
        assert_eq!(found["coverage"]["state"], "complete", "{sensor}: {found}");
        assert_eq!(found["events"], if sensor == "mailoney" { 0 } else { 3 });
    }
    for (index, field) in [("conn", "ja4l"), ("modbus_detailed", "func"), ("s7comm", "function_name"), ("dnp3", "fc_request"), ("iec104_asdu", "type_id")] {
        let index = format!("/zeek-v1-{index}-one");
        send(Method::PUT, &index, json!({"settings": {"number_of_replicas": 0}, "mappings": mappings})).await;
        let record = json!({"@timestamp": chrono::Utc::now().to_rfc3339(), "event": {"sensor": "zeek"}, "source": {"ip": "192.0.2.1"}, "destination": {"port": 502},
            "network": {"transport": "tcp"}, "zeek": {field: "x", "conn_state": "S0"}});
        send(Method::POST, &format!("{index}/_doc?refresh=true"), record).await;
    }
    send(Method::POST, "/dashboard-canarytokens-v1/_doc?refresh=true", json!({"id": "tokenforthistest0123456", "hostname": ""})).await;
    send(Method::PUT, "/dashboard-payload-inventory-v1", json!({"mappings": {"properties": {"Hash": keyword(), "SHA256": keyword()}}})).await;

    crate::rollups::run_cycle(&state, std::time::Duration::from_secs(1)).await;
    let before = stored().await;
    assert_eq!(before.len(), 16, "every page: {before:?}");
    let kept = |index: &'static str, query: Value| {
        let es = state.es.clone();
        async move { es.search_complete(&[index], json!({"size": 1, "query": query})).await.unwrap()["hits"]["total"]["value"].as_u64().unwrap() }
    };
    for index in ["attack-rollup-v1", "geo-rollup-v1", "dashboard-port-demand-v1"] {
        state.es.refresh(index).await.unwrap();
    }
    assert!(kept("attack-rollup-v1", json!({"match": {"kind": crate::rollups::session_classes::KIND}})).await > 0, "session classes");
    assert_eq!(kept("geo-rollup-v1", json!({"match_all": {}})).await, 1, "map");
    assert!(kept("dashboard-port-demand-v1", json!({"match_all": {}})).await > 0, "port demand");
    crate::source_rows::refresh(&state, chrono::Utc::now()).await.expect("source rows");
    crate::canary_values::current(&state).await.expect("the values a view-only account is not shown");
    let _ = crate::capture_coverage::coverage(State(state.clone()), None, axum::extract::Query(Default::default())).await.expect("capture coverage");
    drop(ours);

    // Another day's index, whose shard is nowhere.
    let nowhere = json!({"settings": {"number_of_replicas": 0, "index.routing.allocation.require._name": "nowhere"}, "mappings": mappings});
    send(Method::PUT, "/honeypot-v2-two?wait_for_active_shards=0", nowhere).await;
    let raw = send(Method::POST, "/honeypot-v2-*/_search?ignore_unavailable=true", json!({"size": 0})).await;
    println!("a shard without a copy: {}", raw["_shards"]);
    let found = overview("cowrie").await;
    assert_eq!((&found["events"], &found["coverage"]["state"], &found["coverage"]["reasons"][0]["code"]), (&json!(3), &json!("partial"), &json!("shards_failed")), "{found}");
    crate::page_rollup::write_cycle(&state).await;
    let after = stored().await;
    for page in &before {
        // Those read other indices, whose shards are all there.
        let whole = ["ja4l", "tcp-stack", "ics-"].iter().any(|part| page.0.contains(part));
        assert_eq!(after.contains(page), !whole, "{}", page.0);
    }

    // The list of additional sensors, with the index as its writer makes it.
    send(Method::PUT, "/dashboard-sensor-catalog-v1", json!({"settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": {"dynamic": false}})).await;
    for n in 0..401 {
        send(Method::PUT, &format!("/dashboard-sensor-catalog-v1/_doc/s{n}"), json!({"id": format!("s{n}")})).await;
        if [200, 201, 401].contains(&(n + 1)) {
            state.es.refresh("dashboard-sensor-catalog-v1").await.unwrap();
            let rows = crate::sensor_catalog::read_additions(&state.es).await.unwrap();
            let ids: std::collections::BTreeSet<String> = rows.iter().map(|row| row["id"].to_string()).collect();
            assert_eq!(ids.len(), n + 1);
        }
    }

    // A limit of the search's own: fine for "is there one", not for a count.
    let one = json!({"size": 0, "terminate_after": 1, "track_total_hits": 1, "query": {"term": {"event.sensor": "cowrie"}}});
    let whole = |body: Value| state.es.ask(&["honeypot-v2-one"], body);
    assert!(whole(one.clone()).await.whole().is_ok());
    let mut counted = one;
    counted["aggs"] = json!({"sources": {"terms": {"field": "source.ip"}}});
    let error = whole(counted).await.whole().unwrap_err();
    assert!(error.to_string().contains("EndedEarly"), "{error}");
}
