//! APIARY#4674: a comparison through the served router, with real request and
//! result folders and this file playing the sandbox host. No sample is run.
//!
//! The store is a small stand-in. `TEST_ES_URL` points the tests at an empty,
//! disposable Elasticsearch instead; the one that needs a failing write is
//! skipped there.
//!
//! A program of its own, because the folders are process-wide settings.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use apiary_backend::{audit, config_history, es, obs, run_groups, service_identity, trust, AppState};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode, Uri};
use axum::{routing::any, Json, Router};
use serde_json::{json, Value};
use tower::ServiceExt;

const TOKEN: &str = "bff-token-for-comparisons";
const RUNS: &str = "dashboard-workbench-runs-v1";
const GROUPS: &str = "dashboard-workbench-comparisons-v1";
const ROUTE: &str = "/api/v1/workbench/comparisons";

// ------------------------------------------------------------------- store

#[derive(Default)]
struct Store {
    docs: BTreeMap<(String, String), (u64, Value)>,
    writes: u64,
    /// How many more creates succeed before one fails.
    creates_left: Option<usize>,
}

type Shared = Arc<Mutex<Store>>;

fn matches(doc: &Value, query: &Value) -> bool {
    let (kind, spec) = query.as_object().and_then(|q| q.iter().next()).expect("a query");
    let list = |part: &str| match &spec[part] {
        Value::Null => Vec::new(),
        Value::Array(parts) => parts.clone(),
        one => vec![one.clone()],
    };
    let field = |name: &str| name.split('.').fold(doc, |value, part| &value[part]).clone();
    match kind.as_str() {
        "match_all" => true,
        "bool" => {
            list("filter").iter().chain(&list("must")).all(|q| matches(doc, q))
                && !list("must_not").iter().any(|q| matches(doc, q))
                && (list("should").is_empty() || list("should").iter().any(|q| matches(doc, q)))
        }
        "term" => spec.as_object().unwrap().iter().all(|(name, wanted)| field(name) == *wanted.get("value").unwrap_or(wanted)),
        "terms" => spec.as_object().unwrap().iter().all(|(name, wanted)| wanted.as_array().unwrap().contains(&field(name))),
        // Only used here to leave young documents alone; all are young.
        "range" => false,
        other => panic!("the stand-in does not know {other}"),
    }
}

async fn answer(State(store): State<Shared>, method: Method, uri: Uri, body: String) -> (StatusCode, Json<Value>) {
    let mut store = store.lock().unwrap();
    let parts: Vec<&str> = uri.path().trim_matches('/').split('/').collect();
    let query = uri.query().unwrap_or("");
    let body: Value = serde_json::from_str(&body).unwrap_or_default();
    let key = (parts[0].to_string(), parts.get(2).unwrap_or(&"").to_string());
    match (method.as_str(), parts.get(1).copied().unwrap_or("")) {
        ("GET", "_doc") => match store.docs.get(&key) {
            Some((seq, doc)) => (StatusCode::OK, Json(json!({"found": true, "_id": key.1, "_seq_no": seq, "_primary_term": 1, "_source": doc}))),
            None => (StatusCode::NOT_FOUND, Json(json!({"found": false}))),
        },
        ("POST" | "PUT", "_doc") => {
            let stored = store.docs.get(&key).map(|(seq, _)| *seq);
            if query.contains("op_type=create") {
                if stored.is_some() {
                    return (StatusCode::CONFLICT, Json(json!({})));
                }
                if let Some(left) = store.creates_left.as_mut() {
                    if *left == 0 {
                        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "as asked"})));
                    }
                    *left -= 1;
                }
            }
            let expected = query.split('&').find_map(|part| part.strip_prefix("if_seq_no=")).map(|seq| seq.parse::<u64>().unwrap());
            if expected.is_some() && expected != stored {
                return (StatusCode::CONFLICT, Json(json!({})));
            }
            store.writes += 1;
            let seq = store.writes;
            store.docs.insert(key, (seq, body));
            (StatusCode::OK, Json(json!({"result": "stored"})))
        }
        ("POST", "_update") => {
            store.writes += 1;
            let writes = store.writes;
            let Some((seq, doc)) = store.docs.get_mut(&key) else { return (StatusCode::NOT_FOUND, Json(json!({}))) };
            *seq = writes;
            for (name, value) in body["doc"].as_object().unwrap() {
                doc[name] = value.clone();
            }
            (StatusCode::OK, Json(json!({"result": "updated"})))
        }
        ("DELETE", "_doc") => {
            store.docs.remove(&key);
            (StatusCode::OK, Json(json!({})))
        }
        (_, "_search") => {
            let hits: Vec<Value> = store
                .docs
                .iter()
                .filter(|((index, _), (_, doc))| *index == key.0 && body.get("query").is_none_or(|query| matches(doc, query)))
                .map(|((index, id), (_, doc))| json!({"_index": index, "_id": id, "_source": doc}))
                .collect();
            let total = hits.len();
            let page: Vec<Value> = hits.into_iter().take(body["size"].as_u64().unwrap_or(10) as usize).collect();
            (StatusCode::OK, Json(json!({"timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": total, "relation": "eq"}, "hits": page}})))
        }
        _ => (StatusCode::OK, Json(json!({"indices": [], "fields": {}}))),
    }
}

// ------------------------------------------------------------------- bench

/// One test at a time: they share the folders.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn folder() -> &'static PathBuf {
    static FOLDER: OnceLock<PathBuf> = OnceLock::new();
    FOLDER.get_or_init(|| {
        let folder = std::env::temp_dir().join(format!("apiary-comparisons-{}", std::process::id()));
        // SAFETY: once, before any test reads them (every test starts here).
        unsafe {
            std::env::set_var("PAYLOAD_DIRS", folder.join("samples"));
            std::env::set_var("SANDBOX_REQUEST_DIR", folder.join("requests"));
            std::env::set_var("SANDBOX_RESULTS_DIR", folder.join("results"));
            std::env::set_var("ANALYZER_READINESS_FILE", folder.join("readiness.json"));
        }
        folder
    })
}

struct Bench {
    state: AppState,
    /// None against a real Elasticsearch.
    store: Option<Shared>,
    account: String,
    sample: String,
    _turn: tokio::sync::MutexGuard<'static, ()>,
}

impl Bench {
    async fn new(account: &str) -> Bench {
        let turn = ONE_AT_A_TIME.lock().await;
        let folder = folder();
        std::fs::remove_dir_all(folder).ok();
        for part in ["samples", "requests", "results"] {
            std::fs::create_dir_all(folder.join(part)).unwrap();
        }
        // Each account its own harmless script, so that a shared store keeps them apart.
        let account = format!("{account}-{}", std::process::id());
        let script = format!("#!/bin/sh\necho {account}\n");
        let sample = sha256(&script);
        std::fs::write(folder.join("samples").join(&sample), script).unwrap();
        ready(true);
        let (url, store) = match std::env::var("TEST_ES_URL") {
            Ok(url) => (url, None),
            Err(_) => {
                let store = Shared::default();
                let app = Router::new().fallback(any(answer)).with_state(store.clone());
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
                (url, Some(store))
            }
        };
        let state = AppState {
            es: Arc::new(es::Es::connect(&url).unwrap()),
            trust: Arc::new(trust::Trust {
                bff: Some(trust::Rotating::new(TOKEN.into())),
                mode: trust::AssertionMode::Off,
                keys: None,
                dev: None,
                callers: Vec::new(),
                identity: service_identity::Identity::default(),
            }),
            audit: Arc::new(audit::AuditLogger::new(folder.join("audit.jsonl"))),
            config_history: Arc::new(config_history::ConfigHistory::new(folder.join("history.jsonl"))),
            observability: Arc::new(obs::Obs::new(String::new())),
        };
        Bench { state, store, account, sample, _turn: turn }
    }

    async fn call_as(&self, account: &str, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-service-token", TOKEN)
            .header("x-actor-username", account)
            .header("x-actor-role", "admin")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = apiary_backend::router(self.state.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes))))
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.call_as(&self.account, "POST", path, body).await
    }

    /// Two runs of the sample that differ in their duration.
    fn body(&self, operation: &str) -> Value {
        json!({"operation_id": operation, "name": "Longer run", "payload_sha256": self.sample, "variants": [variant("Short", 60), variant("Long", 120)]})
    }

    async fn submit(&self, operation: &str) -> Value {
        let (status, answer) = self.post(ROUTE, self.body(operation)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["comparison"].clone()
    }

    async fn group(&self, id: &str) -> Value {
        let (status, answer) = self.call_as(&self.account, "GET", &format!("{ROUTE}/{id}"), Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["comparison"].clone()
    }

    async fn runs_stored(&self) -> usize {
        self.state.es.refresh(RUNS).await.ok();
        let query = json!({"size": 0, "track_total_hits": true, "query": {"term": {"owner": self.account}}});
        self.state.es.search_index(&[RUNS], query).await.map_or(0, |found| found["hits"]["total"]["value"].as_u64().unwrap() as usize)
    }

    /// The run named by the request waiting on the host, if one waits.
    fn waiting(&self) -> Option<Value> {
        let body = std::fs::read(self.request("request")).ok()?;
        Some(serde_json::from_slice(&body).unwrap())
    }

    fn request(&self, suffix: &str) -> PathBuf {
        folder().join("requests").join(format!("{}.{suffix}", self.sample))
    }

    /// The host takes the request up. Returns the run it names.
    fn take_up(&self) -> String {
        let run = self.waiting().expect("a waiting request")["run_id"].as_str().unwrap().to_string();
        std::fs::remove_file(self.request("request")).unwrap();
        run
    }

    /// The host has finished a run and writes its result as it does live.
    fn finish(&self, run: &str, status: &str) {
        let now = chrono::Utc::now().to_rfc3339();
        let job = format!("linux-{}", &run[4..20]);
        let result = json!({"job": job, "sha256": self.sample, "run_id": run, "requested_at": now, "completed_at": now, "run_status": status,
            "failure_reason": if status == "failed" { "the guest did not start" } else { "" }, "exit_status": "0"});
        let results = folder().join("results");
        std::fs::write(results.join(format!("{job}.json.new")), result.to_string()).unwrap();
        std::fs::rename(results.join(format!("{job}.json.new")), results.join(format!("{job}.json"))).unwrap();
    }

    async fn advance(&self) {
        self.state.es.refresh(RUNS).await.ok();
        self.state.es.refresh(GROUPS).await.ok();
        run_groups::advance(&self.state).await.unwrap();
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        std::fs::remove_dir_all(folder()).ok();
    }
}

fn sha256(text: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

fn ready(ready: bool) {
    let report = json!({"probed_at": chrono::Utc::now().to_rfc3339(), "routes": {"linux-sandbox": {"ready": ready, "reason": "the guest image is being replaced"}}});
    std::fs::write(folder().join("readiness.json"), report.to_string()).unwrap();
}

fn variant(label: &str, seconds: u32) -> Value {
    json!({"label": label, "analyzers": [{"analyzer_id": "linux-sandbox", "run": {"duration_seconds": seconds}}]})
}

fn states(group: &Value) -> Vec<&str> {
    group["members"].as_array().unwrap().iter().map(|member| member["state"].as_str().unwrap()).collect()
}

fn run_of(group: &Value, member: usize) -> String {
    group["members"][member]["run_id"].as_str().unwrap().to_string()
}

fn error_of(answer: &Value) -> &str {
    answer["error"].as_str().unwrap_or("")
}

// ------------------------------------------------------------------- tests

/// The result file of the first run starts the second one, long before the
/// regular check would.
#[tokio::test(flavor = "multi_thread")]
async fn the_end_of_the_first_run_starts_the_second() {
    let bench = Bench::new("in-order").await;
    let (status, preview) = bench.post(&format!("{ROUTE}/preview"), bench.body("")).await;
    assert_eq!((status, &preview["ok"]), (StatusCode::OK, &json!(true)), "{preview}");
    assert_eq!(preview["quota"]["runs"], 2);
    assert_eq!(preview["left_out"].as_array().unwrap().len(), 2);
    assert_eq!(bench.runs_stored().await, 0, "a preview stores nothing");
    assert!(bench.waiting().is_none(), "a preview starts nothing");

    let looper = tokio::spawn(run_groups::group_loop(bench.state.clone()));
    let group = bench.submit("operation-in-order").await;
    let id = group["id"].as_str().unwrap();
    assert_eq!(bench.runs_stored().await, 2, "both count from the start");
    assert_eq!(states(&group)[1], "waiting");
    let first = bench.take_up();
    assert_eq!(first, run_of(&group, 0));
    // Past the loop's first look and the folder watch being set up.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(bench.waiting().is_none(), "the second run waits for the first");

    bench.finish(&first, "completed");
    let since = Instant::now();
    while bench.waiting().is_none() {
        assert!(since.elapsed() < Duration::from_secs(20), "not started by the first run's end");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let request = bench.waiting().unwrap();
    assert_eq!(request["options"]["duration_seconds"], 120);
    let second = bench.take_up();
    assert_eq!(second, run_of(&group, 1));
    let shown = bench.group(id).await;
    assert_eq!((states(&shown)[0], shown["compare"]["ready"].as_bool()), ("completed", Some(false)));

    bench.finish(&second, "completed");
    looper.abort();
    bench.advance().await;
    let shown = bench.group(id).await;
    assert_eq!((states(&shown), shown["state"].as_str()), (vec!["completed", "completed"], Some("completed")), "{shown}");
    assert_eq!(shown["compare"]["ready"], true);
    assert_eq!((shown["compare"]["run_id"].as_str(), shown["compare"]["with"].as_str()), (Some(first.as_str()), Some(second.as_str())));
    assert!(bench.waiting().is_none() && bench.runs_stored().await == 2, "exactly two runs in total");
}

/// The submit stops after storing the first run; it is finished later, and
/// sending it again finds the same comparison.
#[tokio::test]
async fn an_interrupted_submit_ends_with_exactly_two_runs() {
    let bench = Bench::new("interrupted").await;
    let Some(store) = bench.store.clone() else { return };
    store.lock().unwrap().creates_left = Some(2); // the group and one run
    let (status, answer) = bench.post(ROUTE, bench.body("operation-interrupted")).await;
    assert_eq!((status, bench.runs_stored().await), (StatusCode::OK, 1), "{answer}");
    assert!(bench.waiting().is_none(), "nothing starts before both are stored");

    store.lock().unwrap().creates_left = None;
    bench.advance().await;
    assert_eq!(bench.runs_stored().await, 2);
    let first = bench.take_up();
    bench.advance().await;
    assert!(bench.waiting().is_none());

    let (status, again) = bench.post(ROUTE, bench.body("operation-interrupted")).await;
    assert_eq!((status, &again["reused"], &again["comparison"]["id"]), (StatusCode::OK, &json!(true), &answer["comparison"]["id"]));
    let mut other = bench.body("operation-interrupted");
    other["variants"][1] = variant("Long", 180);
    assert_eq!(bench.post(ROUTE, other).await.0, StatusCode::CONFLICT);

    bench.finish(&first, "completed");
    bench.advance().await;
    assert_ne!(bench.take_up(), first);
    bench.advance().await;
    assert!(bench.waiting().is_none() && bench.runs_stored().await == 2);
}

/// Two services looking at once, or a stop in the middle of a start, never
/// send a request twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_run_is_started_once() {
    let bench = Bench::new("once").await;
    let group = bench.submit("operation-only-once").await;
    let first = bench.take_up();
    bench.finish(&first, "completed");
    tokio::join!(bench.advance(), bench.advance(), bench.advance());
    let second = bench.take_up();
    assert_eq!(second, run_of(&group, 1));
    // As a stop between handing the request over and noting it leaves it.
    let mut run = bench.state.es.get_doc(RUNS, &second).await.unwrap().unwrap();
    run["comparison"]["stage"] = json!("starting");
    run["comparison"]["stage_at"] = json!((chrono::Utc::now() - chrono::Duration::minutes(3)).to_rfc3339());
    bench.state.es.index_doc(RUNS, &second, run).await.unwrap();
    bench.advance().await;
    assert!(bench.waiting().is_none(), "not sent a second time");
    bench.finish(&second, "completed");
    assert_eq!(states(&bench.group(group["id"].as_str().unwrap()).await), ["completed", "completed"]);
}

#[tokio::test]
async fn with_room_for_only_one_run_none_starts() {
    let bench = Bench::new("full").await;
    for n in 0..99 {
        let id = format!("run_{}", sha256(&format!("{} {n}", bench.account)));
        bench.state.es.index_doc(RUNS, &id, json!({"id": id, "owner": bench.account, "state": "completed", "children": []})).await.unwrap();
    }
    assert_eq!(bench.runs_stored().await, 99);
    let (status, answer) = bench.post(ROUTE, bench.body("operation-no-room")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(error_of(&answer).contains("needs room for both"), "{answer}");
    let (_, preview) = bench.post(&format!("{ROUTE}/preview"), bench.body("")).await;
    assert_eq!(preview["ok"], false, "the preview says so before: {preview}");
    bench.advance().await;
    assert!(bench.waiting().is_none() && bench.runs_stored().await == 99);
}

#[tokio::test]
async fn cancelling_only_touches_what_still_waits() {
    let bench = Bench::new("cancel").await;
    let group = bench.submit("operation-cancelled").await;
    let id = group["id"].as_str().unwrap();
    let first = bench.take_up();
    let path = format!("{ROUTE}/{id}/cancel");
    assert_eq!(bench.call_as("somebody-else", "POST", &path, json!({})).await.0, StatusCode::NOT_FOUND);

    let (status, answer) = bench.post(&path, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!((&answer["outcome"][0]["cancelled"], &answer["outcome"][1]["cancelled"]), (&json!(false), &json!(true)), "{answer}");
    assert_eq!(answer["comparison"]["cancelled_by"], json!(bench.account));
    bench.finish(&first, "completed");
    bench.advance().await;
    assert!(bench.waiting().is_none(), "the cancelled run never starts");
    assert_eq!(states(&bench.group(id).await), ["completed", "cancelled"]);

    // Before the host has taken anything up, both go.
    let group = bench.submit("operation-cancelled-early").await;
    assert!(bench.waiting().is_some());
    let (_, answer) = bench.post(&format!("{ROUTE}/{}/cancel", group["id"].as_str().unwrap()), json!({})).await;
    assert_eq!(states(&answer["comparison"]), ["cancelled", "cancelled"], "{answer}");
    bench.advance().await;
    assert!(bench.waiting().is_none());
}

#[tokio::test]
async fn a_failed_run_does_not_hide_or_stop_the_other() {
    let bench = Bench::new("one-fails").await;
    let group = bench.submit("operation-one-fails").await;
    bench.finish(&bench.take_up(), "failed");
    bench.advance().await;
    bench.finish(&bench.take_up(), "completed");
    let shown = bench.group(group["id"].as_str().unwrap()).await;
    assert_eq!((states(&shown), shown["state"].as_str()), (vec!["failed", "completed"], Some("partial")), "{shown}");
    assert!(shown["members"][0]["reason"].as_str().unwrap().contains("the guest did not start"));
    assert_eq!(shown["compare"]["ready"], false);
}

/// The checks of a single run are made again when the second one starts.
#[tokio::test]
async fn a_second_run_that_may_no_longer_start_does_not() {
    for (case, change) in [("not-ready", (|_| ready(false)) as fn(&Bench)), ("sample-gone", |bench| std::fs::remove_file(folder().join("samples").join(&bench.sample)).unwrap())] {
        let bench = Bench::new(case).await;
        let group = bench.submit("operation-check-again").await;
        bench.finish(&bench.take_up(), "completed");
        change(&bench);
        bench.advance().await;
        assert!(bench.waiting().is_none(), "{case}");
        let shown = bench.group(group["id"].as_str().unwrap()).await;
        assert_eq!(states(&shown), ["completed", "failed"], "{case}: {shown}");
        assert!(shown["members"][1]["reason"].as_str().unwrap().contains("not started: "), "{shown}");
    }
}

#[tokio::test]
async fn what_cannot_be_compared_is_refused_and_nothing_starts() {
    let bench = Bench::new("refused").await;
    let with = |change: &dyn Fn(&mut Value)| {
        let mut body = bench.body("operation-refused-one");
        change(&mut body);
        body
    };
    let cases = [
        (with(&|body| body["variants"][1] = variant("Another name", 60)), "the same way"),
        (with(&|body| body["variants"][1]["analyzers"][0]["analyzer_id"] = json!("cape")), "CAPE"),
        (with(&|body| body["variants"][1]["analyzers"][0] = json!({"analyzer_id": "windows-ghosts"})), "GHOSTS"),
        (with(&|body| body["privacy"] = json!({"visibility": "link"})), "share links"),
        (with(&|body| body["variants"].as_array_mut().unwrap().truncate(1)), "exactly two"),
        (with(&|body| body["operation_id"] = json!("short")), "operation_id"),
    ];
    for (body, reason) in cases {
        let (status, answer) = bench.post(ROUTE, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert!(error_of(&answer).contains(reason), "{reason}: {answer}");
    }
    assert!(bench.waiting().is_none() && bench.runs_stored().await == 0);
}

/// Two submits at once by an account with room for one: one is taken.
#[tokio::test(flavor = "multi_thread")]
async fn room_for_two_runs_is_given_once() {
    let bench = Bench::new("room").await;
    let owner = bench.submit("operation-for-room").await["owner"].as_str().unwrap().to_string();
    let stored = bench.runs_stored().await;
    for n in stored..98 {
        let run = json!({"id": format!("run_{n:064}"), "owner": owner, "state": "completed", "payload_sha256": "0", "expires_at": "2099-01-01T00:00:00Z"});
        bench.state.es.index_doc_create(RUNS, &format!("run_{n:064}"), run).await.unwrap();
    }
    let (one, two) = tokio::join!(bench.post(ROUTE, bench.body("operation-at-once-1")), bench.post(ROUTE, bench.body("operation-at-once-2")));
    let mut answers = [one.0, two.0];
    answers.sort();
    assert_eq!(answers, [StatusCode::OK, StatusCode::BAD_REQUEST], "{one:?} {two:?}");
    assert_eq!(bench.runs_stored().await, 100);
}

/// A first run that ended without its host leaves its request there for a
/// while; the second waits for that place.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_run_waits_until_the_first_ones_request_is_gone() {
    let bench = Bench::new("left-over").await;
    let group = bench.submit("operation-left-over").await;
    let first = run_of(&group, 0);
    let (doc, _, _) = bench.state.es.get_doc_meta(RUNS, &first).await.unwrap().unwrap();
    assert_eq!(doc["attempt_log"].as_array().map(Vec::len), Some(1), "the start is on record: {doc}");
    let mut children = doc["children"].clone();
    children[0]["state"] = json!("timed_out");
    bench.state.es.update_doc(RUNS, &first, json!({"state": "timed_out", "children": children})).await.unwrap();
    bench.advance().await;
    let shown = bench.group(group["id"].as_str().unwrap()).await;
    assert_eq!(states(&shown), ["timed_out", "waiting"]);
    assert_eq!(bench.take_up(), first);
    bench.advance().await;
    assert_eq!(bench.waiting().expect("the second run's request")["run_id"], run_of(&group, 1).as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_is_not_started_for_an_account_that_lost_the_role() {
    let bench = Bench::new("demoted").await;
    let group = bench.submit("operation-demoted").await;
    let users = json!({"revision": 1, "payload": {"users": [
        {"subject": "s", "last_username": group["owner"], "role_snapshot": "viewer", "last_seen_at": "2026-01-02T00:00:00Z"},
        {"subject": "r", "last_username": group["owner"], "role_snapshot": "admin", "last_seen_at": "2026-01-01T00:00:00Z"},
    ]}});
    bench.state.es.index_doc_create("dashboard-users-v1", "users", users).await.unwrap();
    let first = bench.take_up();
    bench.finish(&first, "completed");
    bench.advance().await;
    assert!(bench.waiting().is_none());
    let shown = bench.group(group["id"].as_str().unwrap()).await;
    assert_eq!(states(&shown)[1], "failed", "{shown}");
    assert!(shown.to_string().contains("no longer an administrator"), "{shown}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_during_a_start_says_so() {
    let bench = Bench::new("mid-start").await;
    let group = bench.submit("operation-mid-start").await;
    let second = run_of(&group, 1);
    let (doc, _, _) = bench.state.es.get_doc_meta(RUNS, &second).await.unwrap().unwrap();
    let mut place = doc["comparison"].clone();
    place["stage"] = json!("starting");
    place["stage_at"] = json!(chrono::Utc::now().to_rfc3339());
    bench.state.es.update_doc(RUNS, &second, json!({"comparison": place})).await.unwrap();
    let (status, answer) = bench.post(&format!("{ROUTE}/{}/cancel", group["id"].as_str().unwrap()), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!((&answer["outcome"][1]["cancelled"], answer["outcome"][1]["text"].as_str().unwrap().contains("cancel again in a moment")), (&json!(false), true), "{answer}");
}
