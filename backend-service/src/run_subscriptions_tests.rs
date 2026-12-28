use super::*;
use std::sync::Mutex;

use axum::body::Body;
use axum::http::{Method, Request, Uri};
use axum::Router;
use tower::ServiceExt;

use crate::run_tags::RunTag;
use crate::trust::Role;

type Docs = Arc<Mutex<BTreeMap<(String, String), (Value, i64)>>>;

/// Marks in the store below: how `owner` is mapped there.
const BY_WORD: &str = "owner is matched by word";
const TEXT: &str = "owner is text";

/// An Elasticsearch that keeps what it is given: create, compare-and-swap,
/// delete and the searches the module sends.
async fn store() -> (Docs, AppState) {
    let docs: Docs = Arc::default();
    let kept = docs.clone();
    let app = Router::new().fallback(move |method: Method, uri: Uri, body: String| {
        let kept = kept.clone();
        async move { answer(&kept, &method, &uri, serde_json::from_str(&body).unwrap_or_default()) }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (docs, crate::caller_limits_router_tests::state(&address))
}

fn answer(docs: &Docs, method: &Method, uri: &Uri, body: Value) -> (StatusCode, Json<Value>) {
    let mut docs = docs.lock().unwrap();
    let path = uri.path().trim_start_matches('/').to_string();
    let query = uri.query().unwrap_or("");
    let mut parts = path.splitn(3, '/');
    let (index, action, id) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or(""), parts.next().unwrap_or("").to_string());
    let hit = |(index, id): &(String, String), source: &Value| json!({"_index": index, "_id": id, "_source": source});
    // An index made without the set-up: `owner` is text, matched word by word.
    let by_word = docs.contains_key(&(BY_WORD.into(), String::new()));
    let mut body = body;
    if let Some(filter) = body["query"]["bool"]["filter"].as_array_mut().filter(|_| by_word && action != "_doc") {
        filter.retain(|part| part["term"].get("owner").is_none());
    }
    let fitting = |docs: &BTreeMap<(String, String), (Value, i64)>| -> Vec<Value> {
        docs.iter().filter(|((of, _), _)| *of == index).map(|(key, (source, _))| hit(key, source)).filter(|doc| crate::test_store::matches(doc, &body["query"])).collect()
    };
    let key = (index.clone(), id);
    match (method.as_str(), action) {
        ("GET", "_doc") => match docs.get(&key) {
            Some((source, seq)) => (StatusCode::OK, Json(json!({"found": true, "_seq_no": seq, "_primary_term": 1, "_source": source}))),
            None => (StatusCode::NOT_FOUND, Json(json!({"found": false}))),
        },
        ("POST" | "PUT", "_doc") => {
            let seq = docs.get(&key).map(|(_, seq)| *seq);
            let stale = query.split('&').find_map(|part| part.strip_prefix("if_seq_no=")).is_some_and(|want| seq.map(|seq| seq.to_string()).as_deref() != Some(want));
            if stale || (query.contains("op_type=create") && seq.is_some()) {
                return (StatusCode::CONFLICT, Json(json!({})));
            }
            docs.insert(key, (body, seq.unwrap_or(-1) + 1));
            (StatusCode::OK, Json(json!({})))
        }
        ("DELETE", "_doc") => {
            docs.remove(&key);
            (StatusCode::OK, Json(json!({})))
        }
        ("POST", "_delete_by_query") => {
            let ids: Vec<String> = fitting(&docs).iter().map(|doc| doc["_id"].as_str().unwrap().to_string()).collect();
            ids.iter().for_each(|id| drop(docs.remove(&(index.clone(), id.clone()))));
            (StatusCode::OK, Json(json!({"deleted": ids.len()})))
        }
        ("POST", "_update_by_query") => {
            assert_eq!(body["script"]["source"], "ctx._source.remove('updates_due')");
            let ids: Vec<String> = fitting(&docs).iter().map(|doc| doc["_id"].as_str().unwrap().to_string()).collect();
            ids.iter().for_each(|id| drop(docs.get_mut(&(index.clone(), id.clone())).unwrap().0.as_object_mut().unwrap().remove("updates_due")));
            (StatusCode::OK, Json(json!({"updated": ids.len()})))
        }
        ("PUT", "_mapping") if docs.contains_key(&(TEXT.into(), String::new())) => (StatusCode::BAD_REQUEST, Json(json!({"error": "mapper [owner] cannot be changed from type [text] to [keyword]"}))),
        ("HEAD", _) | ("PUT", "_mapping") => (StatusCode::OK, Json(json!({}))),
        (_, "_search") => {
            let mut hits = fitting(&docs);
            hits.sort_by_key(|doc| std::cmp::Reverse(doc["_source"]["due_at"].to_string()));
            let total = hits.len();
            if body["sort"][1]["id"] == "asc" {
                hits.sort_by_key(|doc| doc["_id"].to_string());
                hits.iter_mut().for_each(|doc| doc["sort"] = json!([0, doc["_id"]]));
                hits.retain(|doc| body["search_after"][1].is_null() || doc["_id"].to_string() > body["search_after"][1].to_string());
            }
            hits.truncate(body["size"].as_u64().unwrap() as usize);
            (StatusCode::OK, Json(json!({"hits": {"total": {"value": total}, "hits": hits}, "_shards": {"total": 1, "successful": 1, "failed": 0}})))
        }
        other => panic!("not known here: {other:?} {path}"),
    }
}

fn run(n: u32, owner: &str, state: &str) -> WorkbenchRun {
    WorkbenchRun {
        schema_version: crate::workbench_domain::SCHEMA_VERSION,
        id: format!("run_{n:064x}"),
        payload_sha256: "a".repeat(64),
        payload_kind: "elf".into(),
        owner: owner.into(),
        state: state.into(),
        // Long ago: what counts is when it finished, not when it was made.
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
        children: vec![crate::workbench_domain::WorkbenchChild { analyzer_id: "linux-sandbox".into(), attempts: 1, ..Default::default() }],
        ..Default::default()
    }
}

fn subscription(owner: &str, filter: RunFilter) -> Subscription {
    Subscription { id: format!("sub_{owner}"), owner: owner.into(), name: owner.into(), revision: 1, filter, starts_at: "2026-12-01T00:00:00Z".into(), created_at: "2026-12-01T00:00:00Z".into(), ..Default::default() }
}

fn follow(docs: &Docs, sub: &Subscription) {
    docs.lock().unwrap().insert((SUBSCRIPTIONS_INDEX.into(), sub.id.clone()), (json!(sub), 0));
}

fn own_runs() -> RunFilter {
    RunFilter { scope: "own".into(), ..Default::default() }
}

fn everyones() -> RunFilter {
    RunFilter { scope: "all".into(), ..Default::default() }
}

fn delivered(docs: &Docs) -> Vec<Update> {
    docs.lock().unwrap().iter().filter(|((index, _), _)| index == UPDATES_INDEX).map(|(_, (source, _))| serde_json::from_value(source.clone()).unwrap()).collect()
}

fn due(docs: &Docs, id: &str) -> Value {
    docs.lock().unwrap()[&(RUNS_INDEX.to_string(), id.to_string())].0["updates_due"].clone()
}

async fn finish(state: &AppState, run: &WorkbenchRun, how: &str) {
    workbench_es::update_run(&state.es, &run.id, &run.owner, |run| {
        run.state = how.into();
        Ok(true)
    })
    .await
    .unwrap();
}

async fn tag(state: &AppState, run: &WorkbenchRun, label: &str) {
    workbench_es::update_run(&state.es, &run.id, &run.owner, |run| {
        run.tag_log.push(RunTag { id: label.into(), label: label.into(), ..Default::default() });
        Ok(true)
    })
    .await
    .unwrap();
}

/// A running run of `owner`, stored.
async fn started(state: &AppState, n: u32, owner: &str) -> WorkbenchRun {
    workbench_es::create_or_reuse_run(&state.es, run(n, owner, "running")).await.unwrap().0
}

#[tokio::test]
async fn a_finished_run_is_told_once_also_after_a_crash_before_the_mark_was_taken() {
    let (docs, state) = store().await;
    follow(&docs, &subscription("one", own_runs()));
    let run = started(&state, 1, "one").await;
    assert!(due(&docs, &run.id).is_null(), "a running run is no news");
    assert_eq!(deliver(&state.es, &run.id).await.unwrap(), 0);

    finish(&state, &run, "completed").await;
    let marked = docs.lock().unwrap()[&(RUNS_INDEX.to_string(), run.id.clone())].clone();
    assert_eq!(deliver(&state.es, &run.id).await.unwrap(), 1);
    assert!(due(&docs, &run.id).is_null());

    // The item was written, the process died before the mark was taken away.
    docs.lock().unwrap().insert((RUNS_INDEX.into(), run.id.clone()), marked);
    assert_eq!(deliver(&state.es, &run.id).await.unwrap(), 0);
    assert!(due(&docs, &run.id).is_null());
    assert_eq!(delivered(&docs).len(), 1);

    // Another tag is no news; a retry that ends the same way is.
    tag(&state, &run, "seen").await;
    assert_eq!(deliver(&state.es, &run.id).await.unwrap(), 0);
    workbench_es::update_run(&state.es, &run.id, "one", |run| {
        run.children[0].attempts += 1;
        Ok(true)
    })
    .await
    .unwrap();
    assert_eq!(deliver(&state.es, &run.id).await.unwrap(), 1);
}

#[tokio::test]
async fn a_mark_nobody_took_is_found_by_the_sweep() {
    let (docs, state) = store().await;
    follow(&docs, &subscription("one", own_runs()));
    let mut lost = run(1, "one", "completed");
    lost.updates_due = Some(Due { at: "2026-12-20T00:00:00Z".into(), outcome: true, tags: Vec::new() });
    let mut doc = json!(lost);
    doc["updates_due"] = json!(lost.updates_due);
    docs.lock().unwrap().insert((RUNS_INDEX.into(), lost.id.clone()), (doc, 0));
    assert!(is_late(&state.es, RunScope::Owner("one")).await.unwrap());
    assert!(!is_late(&state.es, RunScope::Owner("two")).await.unwrap(), "another account's wait is not told");
    sweep(&state).await;
    assert_eq!(delivered(&docs).len(), 1);
    assert!(!is_late(&state.es, RunScope::Owner("one")).await.unwrap());
}

#[tokio::test]
async fn nothing_older_than_the_subscription_is_told_and_a_tag_only_to_who_asks_for_it() {
    let (docs, state) = store().await;
    let old = started(&state, 1, "one").await;
    finish(&state, &old, "completed").await;
    let mut later = subscription("one", own_runs());
    later.starts_at = Utc::now().to_rfc3339();
    follow(&docs, &later);
    let mut tagged = Subscription { id: "sub_tagged".into(), ..later.clone() };
    tagged.filter.tag = "Loader".into();
    follow(&docs, &tagged);
    // Finished before, delivered late: still not told.
    assert_eq!(deliver(&state.es, &old.id).await.unwrap(), 0);
    tag(&state, &old, "other").await;
    assert_eq!(deliver(&state.es, &old.id).await.unwrap(), 0);
    tag(&state, &old, "loader").await;
    assert_eq!(deliver(&state.es, &old.id).await.unwrap(), 1);
    assert_eq!(delivered(&docs)[0].subscription_id, "sub_tagged");
    // One more tag on a run that has the right one already is not another match.
    tag(&state, &old, "third").await;
    assert_eq!(deliver(&state.es, &old.id).await.unwrap(), 0);
}

#[test]
fn a_filter_asks_for_what_it_says_and_an_own_scope_ends_at_the_account() {
    let mut finished = run(1, "one", "partial");
    finished.tag_log = vec![RunTag { label: "Loader".into(), ..Default::default() }];
    let fits = |filter: RunFilter, owner: &str| filter.checked().unwrap().fits(owner, &finished);
    assert!(fits(RunFilter::default(), "one") && !fits(RunFilter::default(), "two"));
    assert!(fits(everyones(), "two"));
    let full = RunFilter { payload_sha256: "A".repeat(64), payload_kind: "elf".into(), analyzer_id: "linux-sandbox".into(), outcome: "partial".into(), tag: " loader ".into(), ..Default::default() };
    assert!(fits(full.clone(), "one"));
    for other in [
        RunFilter { payload_sha256: "b".repeat(64), ..full.clone() },
        RunFilter { payload_kind: "pe-exe".into(), ..full.clone() },
        RunFilter { analyzer_id: "cape".into(), ..full.clone() },
        RunFilter { outcome: "completed".into(), ..full.clone() },
        RunFilter { tag: "miner".into(), ..full.clone() },
    ] {
        assert!(!fits(other.clone(), "one"), "{other:?}");
    }
    finished.archived = true;
    assert!(!full.checked().unwrap().fits("one", &finished), "the run list leaves an archived run out as well");
    for wrong in [
        RunFilter { scope: "team".into(), ..Default::default() },
        RunFilter { payload_sha256: "abc".into(), ..Default::default() },
        RunFilter { payload_kind: "a b".into(), ..Default::default() },
        RunFilter { analyzer_id: "none".into(), ..Default::default() },
        RunFilter { outcome: "running".into(), ..Default::default() },
    ] {
        assert!(wrong.clone().checked().is_err(), "{wrong:?}");
    }
}

#[test]
fn the_analyzers_are_the_catalogs() {
    let catalog: Vec<(String, String)> = crate::workbench_domain::registry(&crate::workbench_domain::url_classification()).into_iter().map(|a| (a.id, a.display_name)).collect();
    assert_eq!(catalog, ANALYZERS.iter().map(|(id, name)| (id.to_string(), name.to_string())).collect::<Vec<_>>());
}

#[test]
fn a_new_filter_or_the_end_of_a_pause_starts_anew_and_a_name_does_not() {
    let sub = subscription("one", own_runs());
    let renamed = changed(sub.clone(), "New".into(), own_runs(), false, "2026-12-20T00:00:00Z");
    assert_eq!((renamed.name.as_str(), renamed.revision, renamed.starts_at.as_str()), ("New", 1, "2026-12-01T00:00:00Z"));
    let paused = changed(sub.clone(), "one".into(), own_runs(), true, "2026-12-20T00:00:00Z");
    assert_eq!((paused.revision, paused.starts_at.as_str()), (1, "2026-12-01T00:00:00Z"));
    assert_eq!(changed(paused, "one".into(), own_runs(), false, "2026-12-21T00:00:00Z").starts_at, "2026-12-21T00:00:00Z");
    let filtered = changed(sub, "one".into(), RunFilter { outcome: "failed".into(), ..own_runs() }, false, "2026-12-22T00:00:00Z");
    assert_eq!((filtered.revision, filtered.starts_at.as_str()), (2, "2026-12-22T00:00:00Z"));
}

fn app(state: &AppState) -> Router {
    Router::new()
        .route("/s", axum::routing::get(list).post(create))
        .route("/s/preview", axum::routing::get(preview))
        .route("/s/updates", axum::routing::get(updates))
        .route("/s/updates/read", axum::routing::post(mark_read))
        .route("/s/{id}", axum::routing::put(update).delete(delete))
        .with_state(state.clone())
}

async fn ask(state: &AppState, who: &str, role: Role, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let verified = VerifiedActor { subject: format!("sub-{who}"), username: who.into(), role };
    let request = Request::builder().method(method).uri(path).header("x-actor-username", who).header("content-type", "application/json").extension(verified).body(Body::from(body.to_string())).unwrap();
    let response = app(state).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

#[tokio::test]
async fn a_right_that_is_lost_takes_the_rows_and_the_numbers_with_it() {
    let (docs, state) = store().await;
    let (status, saved) = ask(&state, "boss", Role::Admin, "POST", "/s", json!({"name": "All", "filter": {"scope": "all"}})).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    for (n, owner) in [(1, "boss"), (2, "other")] {
        let run = started(&state, n, owner).await;
        finish(&state, &run, "completed").await;
        assert_eq!(deliver(&state.es, &run.id).await.unwrap(), 1);
    }
    let (_, admin) = ask(&state, "boss", Role::Admin, "GET", "/s", Value::Null).await;
    assert_eq!((&admin["unread"], &admin["subscriptions"][0]["state"]), (&json!(2), &json!("active")));

    // The same account without the role: only its own run is there.
    let (_, viewer) = ask(&state, "boss", Role::Viewer, "GET", "/s", Value::Null).await;
    assert_eq!((&viewer["unread"], &viewer["subscriptions"][0]["total"], &viewer["subscriptions"][0]["state"]), (&json!(1), &json!(1), &json!("limited")));
    assert_eq!(viewer["subscriptions"][0]["state_label"], "Limited");
    let (_, rows) = ask(&state, "boss", Role::Viewer, "GET", "/s/updates", Value::Null).await;
    assert_eq!((&rows["pager"]["total"], &rows["rows"][0]["run_id"]), (&json!(1), &json!(run(1, "boss", "").id)));
    assert_eq!(ask(&state, "boss", Role::Viewer, "GET", "/s/preview?scope=all", Value::Null).await.0, StatusCode::FORBIDDEN);

    // Another account has nothing of it, and cannot touch it by its id.
    let id = saved["id"].as_str().unwrap();
    let (_, foreign) = ask(&state, "other", Role::Admin, "GET", "/s/updates", Value::Null).await;
    assert_eq!(foreign["pager"]["total"], 0);
    assert_eq!(ask(&state, "other", Role::Admin, "DELETE", &format!("/s/{id}"), Value::Null).await.0, StatusCode::NOT_FOUND);
    let update = delivered(&docs)[0].id.clone();
    let (_, marked) = ask(&state, "other", Role::Admin, "POST", "/s/updates/read", json!({"ids": [update]})).await;
    assert_eq!(marked["marked"], 0);

    // A deleted subscription takes its updates along.
    assert_eq!(ask(&state, "boss", Role::Admin, "DELETE", &format!("/s/{id}"), Value::Null).await.0, StatusCode::OK);
    assert!(delivered(&docs).is_empty());
}

#[tokio::test]
async fn equal_filters_of_two_accounts_stay_two_and_reading_one_leaves_the_other_unread() {
    let (docs, state) = store().await;
    for who in ["one", "two"] {
        assert_eq!(ask(&state, who, Role::Admin, "POST", "/s", json!({"name": "Mine"})).await.0, StatusCode::OK);
    }
    assert_eq!(ask(&state, "one", Role::Admin, "POST", "/s", json!({"name": "Again"})).await.0, StatusCode::CONFLICT);
    for (n, owner) in [(1, "one"), (2, "one"), (3, "two")] {
        let run = started(&state, n, owner).await;
        finish(&state, &run, "completed").await;
        assert_eq!(deliver(&state.es, &run.id).await.unwrap(), 1);
    }
    let (_, mine) = ask(&state, "one", Role::Admin, "GET", "/s/updates", Value::Null).await;
    assert_eq!(mine["pager"]["total"], 2);
    let first = mine["rows"][0]["id"].clone();
    for marked in [1, 0] {
        assert_eq!(ask(&state, "one", Role::Admin, "POST", "/s/updates/read", json!({"ids": [first]})).await.1["marked"], marked);
    }
    let (_, unread) = ask(&state, "one", Role::Admin, "GET", "/s/updates?unread=true", Value::Null).await;
    assert_eq!(unread["pager"]["total"], 1);
    assert_ne!(unread["rows"][0]["id"], first);
    assert_eq!(ask(&state, "two", Role::Admin, "GET", "/s", Value::Null).await.1["unread"], 1);
    assert_eq!(delivered(&docs).len(), 3);
}

#[test]
fn an_update_and_an_answered_run_hold_nothing_they_should_not() {
    let mut finished = run(1, "one", "completed");
    finished.updates_due = Some(Due { at: "2026-12-20T00:00:00Z".into(), outcome: true, tags: Vec::new() });
    assert!(json!(finished).get("updates_due").is_none());
    let update = json!(updates_for(&finished, &[subscription("two", everyones())], "2026-12-20T00:00:01Z")[0]);
    assert!(!update.to_string().contains(&finished.payload_sha256), "{update}");
    assert!(update.get("read_at").is_none(), "an unset date is absent");
}

#[tokio::test]
async fn another_accounts_filters_are_not_told_whatever_the_search_finds() {
    let (docs, state) = store().await;
    assert_eq!(ask(&state, "ana-ops", Role::Admin, "POST", "/s", json!({"name": "Case 17"})).await.0, StatusCode::OK);
    let run = started(&state, 1, "ana-ops").await;
    finish(&state, &run, "completed").await;
    assert_eq!(deliver(&state.es, &run.id).await.unwrap(), 1);
    docs.lock().unwrap().insert((BY_WORD.into(), String::new()), (Value::Null, 0));
    for (who, role) in [("ana", Role::Admin), ("ops", Role::Viewer)] {
        assert_eq!(ask(&state, who, role, "GET", "/s", Value::Null).await.1["subscriptions"], json!([]), "{who}");
        assert_eq!(ask(&state, who, role, "GET", "/s/updates", Value::Null).await.1["pager"]["total"], 0, "{who}");
    }
    let (_, own) = ask(&state, "ana-ops", Role::Admin, "GET", "/s", Value::Null).await;
    assert_eq!((&own["subscriptions"][0]["name"], &own["unread"]), (&json!("Case 17"), &json!(1)));
}

#[tokio::test]
async fn a_store_that_would_match_a_part_of_a_name_is_refused() {
    let (docs, state) = store().await;
    docs.lock().unwrap().insert((TEXT.into(), String::new()), (Value::Null, 0));
    let id = places("ana").next().unwrap();
    for (method, path, body) in [
        ("GET", "/s".to_string(), Value::Null),
        ("GET", "/s/updates".to_string(), Value::Null),
        ("POST", "/s".to_string(), json!({"name": "Mine"})),
        ("POST", "/s/updates/read".to_string(), json!({"ids": ["a".repeat(64)]})),
        ("PUT", format!("/s/{id}"), json!({"name": "Mine"})),
        ("DELETE", format!("/s/{id}"), Value::Null),
    ] {
        assert_eq!(ask(&state, "ana", Role::Admin, method, &path, body).await.0, StatusCode::BAD_GATEWAY, "{method} {path}");
    }
    let run = started(&state, 1, "ana").await;
    finish(&state, &run, "completed").await;
    assert!(deliver(&state.es, &run.id).await.is_err());
    assert!(!due(&docs, &run.id).is_null(), "the mark waits for the set-up");
}

#[tokio::test]
async fn the_limit_holds_for_requests_at_the_same_moment() {
    let (_, state) = store().await;
    let save = |n: usize| {
        let state = &state;
        async move { ask(state, "one", Role::Admin, "POST", "/s", json!({"name": format!("Filter {n}"), "filter": {"tag": format!("tag{n}")}})).await.0 }
    };
    let answers = futures::future::join_all((0..60).map(save)).await;
    assert_eq!(answers.iter().filter(|status| **status == StatusCode::OK).count(), MAX_PER_ACCOUNT, "{answers:?}");
    let (_, listed) = ask(&state, "one", Role::Admin, "GET", "/s", Value::Null).await;
    let listed = listed["subscriptions"].as_array().unwrap().clone();
    assert_eq!(listed.len(), MAX_PER_ACCOUNT);
    // One that is removed makes room for one.
    assert_eq!(ask(&state, "one", Role::Admin, "DELETE", &format!("/s/{}", listed[0]["id"].as_str().unwrap()), Value::Null).await.0, StatusCode::OK);
    assert_eq!((save(98).await, save(99).await), (StatusCode::OK, StatusCode::BAD_REQUEST));
    assert_eq!(save(97).await, StatusCode::BAD_REQUEST);
    assert_eq!(ask(&state, "two", Role::Admin, "POST", "/s", json!({"name": "Mine"})).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_new_filter_does_not_take_over_the_items_of_the_one_before_it() {
    let (docs, state) = store().await;
    let (_, first) = ask(&state, "one", Role::Admin, "POST", "/s", json!({"name": "First"})).await;
    let run = started(&state, 1, "one").await;
    finish(&state, &run, "completed").await;
    assert_eq!(deliver(&state.es, &run.id).await.unwrap(), 1);
    let left = docs.lock().unwrap().iter().find(|((index, _), _)| index == UPDATES_INDEX).map(|(key, doc)| (key.clone(), doc.clone())).unwrap();
    ask(&state, "one", Role::Admin, "DELETE", &format!("/s/{}", first["id"].as_str().unwrap()), Value::Null).await;
    // The clean-up failed.
    docs.lock().unwrap().insert(left.0, left.1);
    let (_, second) = ask(&state, "one", Role::Admin, "POST", "/s", json!({"name": "Second"})).await;
    assert_eq!(first["id"], second["id"]);
    assert_eq!(ask(&state, "one", Role::Admin, "GET", "/s", Value::Null).await.1["unread"], 0);
}

#[tokio::test]
async fn every_active_filter_is_compared_however_many_there_are() {
    let (docs, state) = store().await;
    for n in 0..READ_PAGE + 1 {
        follow(&docs, &Subscription { id: format!("sub_{n:05}"), ..subscription("one", own_runs()) });
    }
    assert_eq!(active(&state.es).await.unwrap().len(), READ_PAGE + 1);
}

#[tokio::test]
async fn a_mark_that_can_never_be_delivered_is_given_up_and_a_young_one_is_not() {
    let (docs, state) = store().await;
    let (old, young) = (run(1, "", "").id, run(2, "", "").id);
    for (id, hours) in [(&old, GIVE_UP_HOURS + 1), (&young, 1)] {
        let at = (Utc::now() - chrono::Duration::hours(hours)).to_rfc3339();
        docs.lock().unwrap().insert((RUNS_INDEX.into(), id.to_string()), (json!({"id": id, "owner": "one", "children": "not a list", "updates_due": {"at": at, "outcome": true}}), 0));
    }
    sweep(&state).await;
    assert!(due(&docs, &old).is_null());
    assert!(!due(&docs, &young).is_null());
    assert_eq!(docs.lock().unwrap()[&(RUNS_INDEX.to_string(), old)].0["owner"], "one", "the rest of the document stays");
}
