use super::*;
use crate::test_store::Doc;
use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt;

fn sha(letter: &str) -> String {
    letter.repeat(64)
}

fn run(id: &str, sample: &str, owner: &str, analyzer: &str, at: u32) -> Value {
    json!({"schema_version": crate::workbench_domain::SCHEMA_VERSION, "id": id, "payload_sha256": sha(sample), "payload_kind": "elf", "owner": owner,
        "idempotency_key": id, "state": "completed", "created_at": format!("2026-12-20T10:{at:02}:00Z"), "updated_at": "2026-12-20T11:00:00Z",
        "children": [{"analyzer_id": analyzer, "display_name": analyzer, "state": "completed", "options": {"timeout_seconds": 60, "max_queue_age_seconds": 60, "retry_limit": 0},
            "created_at": "", "updated_at": "", "deadline": "", "queue_deadline": "", "attempts": 1, "retryable": false, "cancelable": false, "detonates": true,
            "gpu_consuming": false, "local_only": true, "stale": false, "job": format!("job-{id}")}]})
}

fn runs(list: Vec<Value>) -> Vec<WorkbenchRun> {
    list.into_iter().map(|run| serde_json::from_value(run).unwrap()).collect()
}

fn network(domains: &[&str], addresses: &[&str]) -> Value {
    json!({"sandbox": {"capture_name": "sample.bin", "iocs": {"dns_domains": domains, "confirmed_remote_ips": addresses}}})
}

fn records(sandbox: Vec<(&str, Value)>) -> Records {
    Records { sandbox: sandbox.into_iter().map(|(id, record)| (format!("sandbox:job-{id}"), record)).collect(), ..Records::default() }
}

fn ask(all: &[WorkbenchRun], records: &Records) -> Value {
    answer(&all[0], &all[1..].iter().collect::<Vec<_>>(), records, false, 1, &TimeDisplay::absolute_utc())
}

#[test]
fn six_runs_of_one_sample_are_one_row() {
    let mut all = vec![run("ref", "a", "one", "linux-sandbox", 59)];
    all.extend((0..6).map(|n| run(&format!("b{n}"), "b", "one", "linux-sandbox", 50 - n)));
    let all = runs(all);
    let mut stored = vec![("ref", network(&["evil.example"], &[]))];
    stored.extend(["b0", "b1", "b2", "b3", "b4", "b5"].map(|id| (id, network(&["evil.example"], &[]))));
    let answer = ask(&all, &records(stored));
    assert_eq!((&answer["pager"]["total"], &answer["compared"]["samples"]), (&json!(1), &json!(1)));
    let row = &answer["rows"][0];
    assert_eq!((&row["runs"], &row["run_id"], &row["reason"]), (&json!(6), &json!("b0"), &json!("Same domain")));
    // Repeats don't make a value common either.
    assert_eq!(answer["not_counted_total"], 0);
}

#[test]
fn the_most_telling_evidence_comes_first_and_says_how_each_side_has_it() {
    let all = runs(vec![
        run("ref", "a", "one", "cape", 59),
        run("net", "b", "one", "linux-sandbox", 58),
        run("dropper", "c", "one", "cape", 57),
        run("config", "d", "one", "cape", 56),
    ]);
    let cape = |configs: Value, dropped: &str| json!({"cape": {"report": {"CAPE": {"configs": configs}, "dropped": [{"sha256": dropped}], "network": {"domains": [{"domain": "evil.example"}, {"domain": "two.example"}]}}}});
    let mut stored = records(vec![("net", network(&["evil.example", "two.example"], &[]))]);
    stored.cape = HashMap::from([
        (format!("cape:{}", sha("a")), cape(json!([{"Family": {"c2": ["x", "y"], "key": "k"}, "_associated_config_hashes": [{"sha256": sha("a")}]}]), &sha("e"))),
        (format!("cape:{}", sha("c")), cape(json!([{"Family": {"c2": ["x"], "key": "k"}}]), &sha("a"))),
        // The same settings in another order, and other bookkeeping.
        (format!("cape:{}", sha("d")), cape(json!([{"Family": {"key": "k", "c2": ["y", "x"]}, "_associated_config_hashes": [{"sha256": sha("d")}]}]), &sha("f"))),
    ]);
    let answer = ask(&all, &stored);
    let order: Vec<&str> = answer["rows"].as_array().unwrap().iter().map(|row| row["run_id"].as_str().unwrap()).collect();
    assert_eq!(order, ["config", "dropper", "net"]);
    assert_eq!(answer["rows"][0]["reason"], "Same malware configuration, same domain");
    assert!(answer["rows"][0]["evidence"][0]["value"].as_str().unwrap().starts_with("Family, 2 settings (fingerprint "));
    // The other sample dropped this one.
    let file = &answer["rows"][1]["evidence"][0];
    assert_eq!((&file["value"], &file["here"], &file["there"]), (&json!(sha("a")), &json!("the sample itself"), &json!("dropped by the sample")));
    // A Linux run records no configuration, so its absence is no difference.
    let net = &answer["rows"][2];
    assert_eq!(net["not_recorded"][0], "Malware configuration: the other sample's runs did not record this.");
    assert!(net["differs"].as_array().unwrap().iter().all(|part| part["kind"] != "configuration"));
}

#[test]
fn a_value_most_samples_have_relates_none_of_them() {
    let ids = ["ref", "b", "c", "d", "e", "f", "0"];
    let all = runs(ids.iter().enumerate().map(|(n, id)| run(id, if *id == "ref" { "a" } else { id }, "one", "linux-sandbox", 59 - n as u32)).collect());
    let stored = records(ids.iter().map(|id| (*id, if ["ref", "b"].contains(id) { network(&["shared.example", "rare.example"], &[]) } else { network(&["shared.example"], &[]) })).collect());
    let answer = ask(&all, &stored);
    assert_eq!(answer["pager"]["total"], 1);
    assert_eq!(answer["rows"][0]["evidence_total"], 1);
    assert_eq!(answer["rows"][0]["evidence"][0]["value"], "rare.example");
    assert_eq!((&answer["not_counted"][0]["value"], &answer["not_counted"][0]["samples"]), (&json!("shared.example"), &json!(7)));
}

#[test]
fn what_the_guest_or_its_tools_bring_relates_nothing() {
    let mut with_tool = run("ref", "a", "one", "cape", 59);
    with_tool["tools"] = json!([{"sha256": sha("e"), "name": "tool.exe", "size": 1, "kind": "pe-exe"}]);
    let all = runs(vec![with_tool, run("other", "b", "one", "cape", 58)]);
    let report = json!({"cape": {"report": {
        "CAPE": {"configs": [{"Family": {"c2": []}}]},
        "dropped": [{"sha256": sha("e")}, {"sha256": EMPTY_FILE}],
        "network": {"dns": [{"request": "ctldl.windowsupdate.com"}], "hosts": ["8.8.8.8", "10.0.0.5"], "http": [{"uri": "http://www.msftconnecttest.com/connecttest.txt"}]},
    }}});
    let stored = Records { cape: HashMap::from([(format!("cape:{}", sha("a")), report.clone()), (format!("cape:{}", sha("b")), report)]), ..Records::default() };
    let answer = ask(&all, &stored);
    assert_eq!((&answer["pager"]["total"], &answer["compared"]["samples"]), (&json!(0), &json!(1)));
    assert_eq!(answer["empty_text"], "No other sample shares exact evidence with this run.");
}

#[test]
fn a_certificate_counts_by_its_fingerprint_and_only_on_the_file_it_was_made_for() {
    let all = runs(vec![run("ref", "a", "one", "windows-sandbox", 59), run("same", "b", "one", "windows-sandbox", 58), run("pasted", "c", "one", "windows-sandbox", 57), run("name", "d", "one", "windows-sandbox", 56)]);
    let signed = |cert: &str, integrity: &str| json!({"ghidra": {"lief": {"authenticode": {"signatures": [{"integrity": integrity, "signer": {"sha256": sha(cert), "subject": "CN=Same Name"}}]}}}});
    let stored = Records { signed: HashMap::from([(sha("a"), signed("1", "intact")), (sha("b"), signed("1", "intact")), (sha("c"), signed("1", "digest_mismatch")), (sha("d"), signed("2", "intact"))]), ..Records::default() };
    let answer = ask(&all, &stored);
    assert_eq!(answer["pager"]["total"], 1);
    assert_eq!((&answer["rows"][0]["run_id"], &answer["rows"][0]["reason"]), (&json!("same"), &json!("Same signing certificate")));
}

#[test]
fn a_run_without_a_record_says_so() {
    let all = runs(vec![run("ref", "a", "one", "linux-sandbox", 59), run("other", "b", "one", "linux-sandbox", 58)]);
    let answer = ask(&all, &records(vec![("other", network(&["evil.example"], &[]))]));
    assert!(answer["notice"].as_str().unwrap().starts_with("This run has no sandbox record"));
    assert_eq!((&answer["pager"]["total"], &answer["empty_text"]), (&json!(0), &json!("")));
    assert_eq!(answer["recorded"][5]["text"], "not recorded by this run");
}

const REF: &str = "run_1111111111111111111111111111111111111111111111111111111111111111";
const OWN: &str = "run_2222222222222222222222222222222222222222222222222222222222222222";
const FOREIGN: &str = "run_3333333333333333333333333333333333333333333333333333333333333333";

async fn get(docs: Vec<Doc>, id: &str, actor: &str) -> (StatusCode, String) {
    let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
    let request = Request::builder().uri(format!("/api/v1/workbench/runs/{id}/related")).header("x-actor-username", actor).body(Body::empty()).unwrap();
    let app = axum::Router::new().route("/api/v1/workbench/runs/{id}/related", axum::routing::get(related)).with_state(state);
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    (status, String::from_utf8(axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap())
}

#[tokio::test]
async fn a_run_the_caller_may_not_open_changes_nothing() {
    let named = |id: &'static str, sample: &str, owner: &str| (crate::workbench_es::RUNS_INDEX, id, run(id, sample, owner, "linux-sandbox", 30));
    let record = |id: &'static str| ("sandbox-analysis-v1", id, network(&["evil.example"], &[]));
    let visible = vec![
        named(REF, "a", "one"),
        named(OWN, "b", "one"),
        record("sandbox:job-run_1111111111111111111111111111111111111111111111111111111111111111"),
        record("sandbox:job-run_2222222222222222222222222222222222222222222222222222222222222222"),
    ];
    let mut with_foreign = visible.clone();
    with_foreign.push(named(FOREIGN, "c", "two"));
    with_foreign.push(record("sandbox:job-run_3333333333333333333333333333333333333333333333333333333333333333"));

    let (status, before) = get(visible, REF, "one").await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(serde_json::from_str::<Value>(&before).unwrap()["rows"][0]["run_id"], OWN);
    let (_, after) = get(with_foreign.clone(), REF, "one").await;
    assert_eq!(before, after);
    // And the run itself answers like one that isn't there.
    assert_eq!(get(with_foreign, REF, "two").await.0, StatusCode::NOT_FOUND);
}
