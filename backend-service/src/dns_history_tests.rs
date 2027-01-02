use super::*;
use crate::test_store::Doc;
use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use axum::body::Body;
use axum::http::Request;
use std::sync::Arc;
use tower::ServiceExt;

const OWN_ADDRESS: &str = "203.0.113.7";
const OWN_NAME: &str = "sensor.own.example";
const TOKEN: &str = "k3j9q2w8e5r1t7y4u6i0o3p5a8";

fn sha(letter: &str) -> String {
    letter.repeat(64)
}

fn run(id: &str, sample: &str, owner: &str, analyzer: &str, at: u32) -> Value {
    json!({"schema_version": crate::workbench_domain::SCHEMA_VERSION, "id": id, "payload_sha256": sha(sample), "payload_kind": "elf", "owner": owner,
        "idempotency_key": id, "state": "completed", "created_at": format!("2026-12-20T10:{at:02}:00Z"), "updated_at": "2026-12-20T11:00:00Z",
        "children": [{"analyzer_id": analyzer, "display_name": analyzer, "state": "completed", "options": {"timeout_seconds": 60, "max_queue_age_seconds": 60, "retry_limit": 0},
            "created_at": "2026-12-19T00:00:00Z", "updated_at": "2026-12-24T00:00:00Z", "deadline": "", "queue_deadline": "", "attempts": 1, "retryable": false, "cancelable": false, "detonates": true,
            "gpu_consuming": false, "local_only": true, "stale": false, "job": format!("job-{id}")}]})
}

const R1: &str = "run_1111111111111111111111111111111111111111111111111111111111111111";
const R2: &str = "run_2222222222222222222222222222222222222222222222222222222222222222";
const R3: &str = "run_3333333333333333333333333333333333333333333333333333333333333333";
const FOREIGN: &str = "run_4444444444444444444444444444444444444444444444444444444444444444";

fn stored_run(id: &'static str, sample: &str, owner: &str, analyzer: &str, at: u32) -> Doc {
    (crate::workbench_es::RUNS_INDEX, id, run(id, sample, owner, analyzer, at))
}

fn cape(sample: &str, mode: &str, at: &str, dns: Value) -> (&'static str, &'static str, Value) {
    let id: &'static str = Box::leak(format!("cape:{}", sha(sample)).into_boxed_str());
    ("cape-analysis-v1", id, json!({"cape": {"netgw": {"mode": mode}, "completed_at": at, "report": {"network": {"dns": dns}}}}))
}

fn sandbox(run: &str, at: &str, names: &[&str]) -> Doc {
    let id: &'static str = Box::leak(format!("sandbox:job-{run}").into_boxed_str());
    ("sandbox-analysis-v1", id, json!({"sandbox": {"network": "isolated", "started_at": at, "network_summary": {"dns_queries": names}}}))
}

fn answers(of: &[(&str, &str)]) -> Value {
    json!(of.iter().map(|(rtype, data)| json!({"type": rtype, "data": data})).collect::<Vec<_>>())
}

/// One name: asked without an answer, answered by the simulated internet, and
/// later answered twice by the real one.
fn one_name() -> Vec<Doc> {
    let name = "one.example.org";
    vec![
        stored_run(R1, "a", "bob", "cape", 10),
        stored_run(R2, "b", "bob", "linux-sandbox", 20),
        stored_run(R3, "c", "bob", "cape", 30),
        cape("a", "isolated", "2026-12-20T10:00:00Z", json!([{"request": name, "type": "A", "answers": answers(&[("A", "192.0.2.66")])}])),
        sandbox(R2, "2026-12-21T10:00:00Z", &["One.Example.ORG."]),
        cape("c", "guarded", "2026-12-22T10:00:00Z", json!([{"request": name, "type": "A", "answers": answers(&[("CNAME", "host.example.org"), ("A", "192.0.2.7"), ("A", "192.0.2.9")])}])),
    ]
}

async fn get(docs: Vec<Doc>, actor: &str, role: &str, query: &str) -> Value {
    read_as(docs, actor, role, "/api/v1/dns/history", query).await
}

/// One read through the real router, as `actor` with `role`.
async fn read_as(docs: Vec<Doc>, actor: &str, role: &str, path: &str, query: &str) -> Value {
    let es = crate::test_store::serve(docs).await;
    let signer = Signer::generate();
    let mut state = crate::caller_limits_router_tests::state(&es);
    state.trust = Arc::new(Trust {
        bff: Some(Rotating::new(crate::caller_limits_router_tests::BFF.into())),
        mode: AssertionMode::Enforce,
        keys: Some(Rotating::new(signer.public())),
        dev: None,
        callers: Vec::new(),
        identity: crate::service_identity::Identity::default(),
    });
    let request = Request::get(format!("{path}{query}"))
        .header("x-service-token", crate::caller_limits_router_tests::BFF)
        .header("x-actor-assertion", signer.mint_as(actor, role, "GET", path, chrono::Utc::now().timestamp()))
        .header("x-actor-username", actor)
        .body(Body::empty())
        .unwrap();
    let response = crate::router(state).oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).unwrap()
}

fn rows(answer: &Value) -> Vec<(String, String, String, String, u64, String)> {
    let text = |row: &Value, key: &str| row[key].as_str().unwrap().to_string();
    answer["rows"].as_array().unwrap().iter().map(|row| (text(row, "name"), text(row, "type"), text(row, "data"), text(row, "origin"), row["records"].as_u64().unwrap(), text(row, "data_href"))).collect()
}

#[tokio::test]
async fn one_name_over_three_runs_keeps_its_observations_apart() {
    let answer = get(one_name(), "bob", "admin", "?name=ONE.example.org.").await;
    let mut seen = rows(&answer);
    seen.sort();
    let row = |rtype: &str, data: &str, origin: &str, href: &str| ("one.example.org".to_string(), rtype.to_string(), data.to_string(), origin.to_string(), 1, href.to_string());
    let mut expected = vec![
        row("A", "192.0.2.66", "synthetic", ""),
        ("One.Example.ORG.".to_string(), String::new(), String::new(), "query-only".to_string(), 1, String::new()),
        row("CNAME", "host.example.org", "recorded", "/ioc/domain/host.example.org"),
        row("A", "192.0.2.7", "recorded", "/sources/192.0.2.7"),
        row("A", "192.0.2.9", "recorded", "/sources/192.0.2.9"),
    ];
    expected.sort();
    assert_eq!(seen, expected);
    assert_eq!((&answer["runs_read"], &answer["pager"]["total"]), (&json!(3), &json!(5)));
}

#[tokio::test]
async fn a_record_written_again_or_reached_twice_counts_once() {
    let mut docs = one_name();
    // A second run of the same sample reaches the same CAPE record, and the
    // record says its answer twice.
    docs.push(stored_run(FOREIGN, "c", "bob", "cape", 31));
    docs.retain(|doc| doc.1 != format!("cape:{}", sha("c")));
    let twice = json!([{"type": "A", "data": "192.0.2.7"}, {"type": "A", "data": "192.0.2.7"}]);
    docs.push(cape("c", "guarded", "2026-12-22T10:00:00Z", json!([{"request": "one.example.org", "type": "A", "answers": twice}])));
    let answer = get(docs, "bob", "admin", "").await;
    let real: Vec<_> = rows(&answer).into_iter().filter(|row| row.2 == "192.0.2.7").map(|row| row.4).collect();
    assert_eq!(real, [1]);
}

#[tokio::test]
async fn a_run_the_caller_may_not_open_changes_no_row_and_no_number() {
    let visible = vec![stored_run(R1, "a", "bob", "linux-sandbox", 10), sandbox(R1, "2026-12-20T10:00:00Z", &["mine.example.org"])];
    let mut with_foreign = visible.clone();
    with_foreign.push(stored_run(FOREIGN, "d", "alice", "linux-sandbox", 20));
    with_foreign.push(sandbox(FOREIGN, "2026-12-23T10:00:00Z", &["theirs.example.org", "mine.example.org"]));
    for query in ["", "?name=mine.example.org", "?name=theirs.example.org"] {
        let before = get(visible.clone(), "bob", "viewer", query).await;
        assert_eq!(before, get(with_foreign.clone(), "bob", "viewer", query).await, "{query}");
    }
    let admin = get(with_foreign, "bob", "admin", "?name=theirs.example.org").await;
    assert_eq!(admin["pager"]["total"], 1);
}

#[tokio::test]
async fn a_viewer_reads_neither_our_addresses_our_names_nor_a_token() {
    let _addresses = crate::dashboard::override_self_ips(OWN_ADDRESS);
    crate::own_addresses::override_domains(&["own.example"]);
    let token_name = format!("{TOKEN}.tokens.example.net");
    let docs = vec![
        stored_run(R1, "a", "bob", "cape", 10),
        cape("a", "guarded", "2026-12-20T10:00:00Z", json!([
            {"request": OWN_NAME, "type": "A", "answers": answers(&[("A", OWN_ADDRESS)])},
            {"request": token_name, "type": "A", "answers": answers(&[("A", "192.0.2.5")])},
        ])),
        (crate::canarytokens::CANARY_INDEX, TOKEN, json!({"id": TOKEN, "hostname": token_name.clone()})),
    ];
    let admin = get(docs.clone(), "bob", "admin", "").await.to_string();
    for held in [OWN_ADDRESS, OWN_NAME, TOKEN] {
        assert!(admin.contains(held), "{held}: {admin}");
    }
    let viewer = get(docs.clone(), "bob", "viewer", "").await;
    for held in [OWN_ADDRESS, OWN_NAME, TOKEN] {
        assert!(!viewer.to_string().contains(held), "{held}: {viewer}");
    }
    assert!(rows(&viewer).iter().all(|row| row.5.is_empty() || !row.2.contains(crate::viewer_rule::OURS)));
    // Asking for a withheld name finds nothing that says it is there.
    let asked = get(docs, "bob", "viewer", &format!("?name={OWN_NAME}")).await;
    assert_eq!(asked["pager"]["total"], 0);
}

#[tokio::test]
async fn our_own_address_is_never_a_link() {
    let _addresses = crate::dashboard::override_self_ips(OWN_ADDRESS);
    let docs = vec![stored_run(R1, "a", "bob", "cape", 10), cape("a", "guarded", "2026-12-20T10:00:00Z", json!([{"request": "back.example.org", "type": "A", "answers": answers(&[("A", OWN_ADDRESS)])}]))];
    let answer = get(docs, "bob", "admin", "").await;
    assert_eq!(rows(&answer)[0].5, "");
}

#[tokio::test]
async fn a_cape_record_written_after_the_run_is_not_that_runs() {
    // Bob's run of the sample ended on the 20th. The record of the sample is
    // kept once, so what a later analysis by another account wrote replaces it.
    let mut mine = run(R1, "a", "bob", "cape", 10);
    mine["children"][0]["updated_at"] = json!("2026-12-20T11:00:00Z");
    let mine: Doc = (crate::workbench_es::RUNS_INDEX, R1, mine);
    let theirs = stored_run(FOREIGN, "a", "alice", "cape", 20);
    let record = |at: &str, address: &str| cape("a", "guarded", at, json!([{"request": "one.example.org", "type": "A", "answers": answers(&[("A", address)])}]));

    let own = get(vec![mine.clone(), record("2026-12-20T10:59:00Z", "192.0.2.7")], "bob", "viewer", "").await;
    assert_eq!(rows(&own).len(), 1);

    let later = record("2026-12-22T10:00:00Z", "192.0.2.9");
    let none = get(vec![mine.clone()], "bob", "viewer", "").await;
    for role in ["viewer", "admin"] {
        let with = get(vec![mine.clone(), later.clone()], "bob", role, "").await;
        assert_eq!(with["rows"], json!([]), "{role}");
    }
    assert_eq!(none, get(vec![mine.clone(), theirs.clone(), later.clone()], "bob", "viewer", "").await);
    // The account whose analysis wrote it reads it, and so does an administrator
    // through that run.
    assert_eq!(rows(&get(vec![mine.clone(), theirs.clone(), later.clone()], "alice", "viewer", "").await).len(), 1);
    assert_eq!(rows(&get(vec![mine, theirs, later], "bob", "admin", "").await).len(), 1);
}

#[tokio::test]
async fn the_dns_rows_of_a_cape_report_are_withheld_like_the_report() {
    let _addresses = crate::dashboard::override_self_ips(OWN_ADDRESS);
    crate::own_addresses::override_domains(&["own.example"]);
    let token_name = format!("{TOKEN}.tokens.example.net");
    // The written-out rows join name and data into one text.
    let docs = vec![
        cape("a", "guarded", "2026-12-20T10:00:00Z", json!([
            {"request": OWN_NAME, "type": "A", "answers": answers(&[("CNAME", token_name.as_str()), ("A", OWN_ADDRESS)])},
        ])),
        (crate::canarytokens::CANARY_INDEX, TOKEN, json!({"id": TOKEN, "hostname": token_name.clone()})),
    ];
    let path = format!("/api/v1/cape/{}/raw", sha("a"));
    let admin = read_as(docs.clone(), "bob", "admin", &path, "").await["dns_rows"].to_string();
    let viewer = read_as(docs, "bob", "viewer", &path, "").await;
    assert_eq!(viewer["dns_rows"].as_array().unwrap().len(), 1);
    for held in [OWN_ADDRESS, OWN_NAME, TOKEN] {
        assert!(admin.contains(held), "{held}: {admin}");
        assert!(!viewer.to_string().contains(held), "{held}: {viewer}");
    }
}
