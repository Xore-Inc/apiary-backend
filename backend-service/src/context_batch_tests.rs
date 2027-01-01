use super::*;
use crate::test_store::{serve, Doc};
use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use axum::body::{to_bytes, Body};
use axum::http::Request;
use tower::ServiceExt;

const IP: &str = "198.51.100.7";
const FILE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn run(id: &'static str, owner: &str) -> Doc {
    (RUNS_INDEX, id, json!({"schema_version": crate::workbench_domain::SCHEMA_VERSION, "owner": owner, "payload_sha256": FILE, "created_at": "2026-12-30T10:00:00Z"}))
}

fn lookup(id: &'static str, source: &str, verdict: &str) -> Doc {
    ("apiary-knowledge-reputation-v1", id, json!({"source": source, "indicator": IP, "ip": IP, "type": "ip", "found": true, "verdict": verdict, "summary": format!("{source} says {verdict}"),
        "looked_up_at": "2026-12-31T10:00:00Z", "expires_at": "2099-01-01T00:00:00Z"}))
}

fn documents() -> Vec<Doc> {
    let event = |id, at: &str, sensor: &str| -> Doc { ("honeypot-v2-2026.12.30", id, json!({"@timestamp": at, "event": {"sensor": sensor}, "source": {"ip": IP}, "honeypot": {}})) };
    vec![
        event("e1", "2026-12-29T10:00:00.000Z", "cowrie"),
        event("e2", "2026-12-30T10:00:00.000Z", "galah"),
        (ALERT_INDEX, "a1", json!({"LastSeen": "2026-12-30T11:00:00Z", "Refs": {"sources": [IP], "files": [{"sha256": FILE}]}})),
        run("run_1", "alice"),
        run("run_2", "bob"),
        lookup("l1", "first", "malicious"),
        lookup("l2", "second", "benign"),
    ]
}

/// The route as production serves it.
async fn ask(user: &str, role: &str, query: &str) -> (u16, Value) {
    let mut state = crate::caller_limits_router_tests::state(&serve(documents()).await);
    let signer = Signer::generate();
    state.trust = std::sync::Arc::new(Trust {
        bff: Some(Rotating::new("bff-token-for-limits".into())),
        mode: AssertionMode::Enforce,
        keys: Some(Rotating::new(signer.public())),
        dev: None,
        callers: Vec::new(),
        identity: crate::service_identity::Identity::default(),
    });
    let path = format!("/api/v1/context?{query}");
    let assertion = signer.mint_as(user, role, "GET", "/api/v1/context", chrono::Utc::now().timestamp());
    let request = Request::builder().uri(path).header("x-service-token", "bff-token-for-limits").header("x-actor-assertion", assertion).body(Body::empty()).unwrap();
    let response = crate::router(state).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or_else(|_| json!(String::from_utf8_lossy(&body))))
}

#[tokio::test]
async fn one_call_joins_sightings_alerts_runs_and_opinions() {
    let (status, body) = ask("alice", "admin", &format!("values=ip:{IP},sha256:{FILE},domain:new.example")).await;
    assert_eq!(status, 200, "{body}");
    let row = &body["rows"][0];
    assert_eq!((&row["value"], &row["outcome"]), (&json!(IP), &json!("known")), "{row}");
    assert_eq!((&row["sightings"]["count"], &row["sightings"]["last_at"], &row["sightings"]["first_at"]), (&json!(2), &json!("2026-12-30T10:00:00Z"), &json!("2026-12-29T10:00:00Z")));
    assert_eq!(row["alerts"]["count"], 1);
    assert_eq!(row["runs"]["state"], "not_applicable");
    // Two sources that disagree are both there.
    let said: Vec<_> = row["opinions"]["sources"].as_array().unwrap().iter().map(|source| source["verdict"].as_str().unwrap()).collect();
    assert_eq!((said.len(), said.contains(&"malicious"), said.contains(&"benign")), (2, true, true), "{row}");
    assert_eq!((&body["rows"][1]["runs"]["count"], &body["rows"][1]["alerts"]["count"]), (&json!(2), &json!(1)), "{body}");
    assert_eq!(body["rows"][2]["outcome"], "no_record", "{body}");
}

/// Another account's run is not hinted at, by count, label or time.
#[tokio::test]
async fn runs_are_counted_in_the_readers_own_scope() {
    let query = format!("values=sha256:{FILE}");
    let (_, body) = ask("alice", "viewer", &query).await;
    assert_eq!((&body["runs_scope"], &body["rows"][0]["runs"]["count"]), (&json!("own"), &json!(1)), "{body}");
    let (_, body) = ask("carol", "viewer", &query).await;
    let runs = &body["rows"][0]["runs"];
    assert_eq!(runs, &json!({"state": "none", "label": "None of your runs", "count": 0, "last_at": "", "href": ""}), "{body}");
}

#[tokio::test]
async fn clue_gets_its_own_shape() {
    let (status, body) = ask("alice", "admin", &format!("values={IP},{FILE}&format=clue")).await;
    assert_eq!(status, 200, "{body}");
    let sources = &body["ipv4"][IP];
    assert_eq!(sources["apiary-sightings"]["items"][0]["count"], 2, "{body}");
    assert_eq!(sources["apiary-reputation"]["items"][0]["annotations"].as_array().unwrap().len(), 2, "{body}");
    assert!(sources.get("apiary-runs").is_none(), "an address has no runs");
    assert_eq!(body["sha256"][FILE]["apiary-runs"]["items"][0]["annotations"][0]["type"], "frequency");
    assert_eq!(ask("alice", "admin", "values=&format=other").await.0, 400);
}

fn ips(count: usize) -> String {
    (0..count).map(|n| format!("ip:192.0.2.{n}")).collect::<Vec<_>>().join(",")
}

#[test]
fn every_entry_has_an_outcome_in_the_order_asked() {
    for count in [99, 100] {
        assert!(asked(&ips(count)).unwrap().iter().all(|row| row.value.is_ok()), "{count}");
    }
    // The 101st does not cost the others their answer.
    let rows = asked(&ips(101)).unwrap();
    assert_eq!((rows.len(), rows.iter().filter(|row| row.value.is_ok()).count()), (101, 100));
    assert!(rows[100].value.is_err());
    // A hundred rows of a table with ten different values are ten.
    assert_eq!(asked(&vec![ips(10); 10].join(",")).unwrap().len(), 10);
    assert!(asked(&vec!["ip:192.0.2.1"; MAX_ENTRIES + 1].join(",")).is_err());
}

#[test]
fn a_value_is_read_with_its_kind() {
    let rows = asked(&format!("WWW.Example.org.,domain:www.example.org,mutex:abc,{},2001:DB8::1,ip:nothing", FILE.to_uppercase())).unwrap();
    assert_eq!(rows[0].inputs, ["WWW.Example.org.", "domain:www.example.org"]);
    assert_eq!(rows[0].value, Ok((Kind::Domain, "www.example.org".into())));
    assert_eq!(rows[1].value, Err("This kind of value is not answered here."));
    assert_eq!(rows[2].value, Ok((Kind::Sha256, FILE.into())));
    assert_eq!(rows[3].value, Ok((Kind::Ip, "2001:db8::1".into())));
    assert_eq!(rows[4].value, Err("Not an IP address."));
}

/// A store that fails costs its own part only, and is never "no record".
#[test]
fn a_part_that_could_not_be_read_says_so() {
    let clock = crate::display::TimeDisplay::absolute_utc();
    let known = Known { sightings: Some(BTreeMap::new()), alerts: None, opinions: (Default::default(), false) };
    let (sightings, alerts) = (sighting_part(&known, Kind::Ip, IP, &clock), alert_part(&known, Kind::Ip, IP));
    let (opinions, runs) = (opinion_part(&known, IP, &clock), run_part(&None, None, Kind::Sha256, FILE));
    let states = [&sightings, &alerts, &opinions, &runs].map(|part| part["state"].as_str().unwrap().to_string());
    assert_eq!(states, ["none", "unavailable", "unavailable", "unavailable"]);
    assert_eq!(outcome([&sightings, &alerts, &runs, &opinions], false).0, "incomplete");
    assert_eq!(outcome([&sightings; 4], true).0, "no_record");
}
