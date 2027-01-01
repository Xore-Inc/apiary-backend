use super::*;
use crate::test_store::{serve, Doc};
use axum::body::{to_bytes, Body};
use axum::http::Request;
use tower::ServiceExt;

const FLOW: &str = "faaaaaaaaaaaaaaaaaaaaaaaa";
const ATTACKER: &str = "198.51.100.7";

fn cowrie(id: &'static str, session: &str, flow: &str, at: &str) -> Doc {
    ("honeypot-v2-2026.12.20", id, json!({"@timestamp": at, "event": {"sensor": "cowrie"}, "source": {"ip": ATTACKER}, "session": {"id": flow}, "honeypot": {"session": session, "event": "cowrie.command.input"}}))
}

fn wire(index: &'static str, id: &'static str, flow: &str, at: &str) -> Doc {
    (index, id, json!({"@timestamp": at, "event": {"sensor": index.split('-').next().unwrap()}, "source": {"ip": ATTACKER}, "session": {"id": flow}}))
}

fn mailoney(id: &'static str, number: &str, flow: Option<&str>, ip: &str, at: &str) -> Doc {
    ("honeypot-v2-2026.12.20", id, json!({"@timestamp": at, "event": {"sensor": "mailoney"}, "source": {"ip": ip}, "session": {"id": flow.unwrap_or(number)}, "honeypot": {"session_id": number}}))
}

/// Two Cowrie sessions of one address over the same ports, 70 minutes apart,
/// each with its network records, and one record of the flow between them.
fn a_flow_that_came_back() -> Vec<Doc> {
    vec![
        cowrie("a1", "aaaa00000001", FLOW, "2026-12-20T10:00:00.000Z"),
        cowrie("a2", "aaaa00000001", FLOW, "2026-12-20T10:00:30.000Z"),
        wire("huginn-v1-2026.12.20", "ha", FLOW, "2026-12-20T09:59:59.000Z"),
        wire("suricata-v2-2026.12.20", "sa", FLOW, "2026-12-20T10:01:20.000Z"),
        wire("zeek-v1-2026.12.20", "between", FLOW, "2026-12-20T10:30:00.000Z"),
        cowrie("b1", "bbbb00000002", FLOW, "2026-12-20T11:10:00.000Z"),
        cowrie("b2", "bbbb00000002", FLOW, "2026-12-20T11:10:05.000Z"),
        cowrie("b3", "bbbb00000002", FLOW, "2026-12-20T11:10:06.000Z"),
        wire("huginn-v1-2026.12.20", "hb", FLOW, "2026-12-20T11:09:58.000Z"),
    ]
}

async fn state(docs: Vec<Doc>) -> AppState {
    crate::caller_limits_router_tests::state(&serve(docs).await)
}

async fn events(state: &AppState, scope: &SessionScope) -> Vec<String> {
    let body = json!({"size": 100, "sort": [{"_id": "asc"}], "query": scope.clause()});
    let answer = state.es.search(body).await.unwrap();
    answer["hits"]["hits"].as_array().unwrap().iter().map(|hit| hit["_id"].as_str().unwrap().to_string()).collect()
}

async fn get(state: &AppState, address: &str) -> (u16, Value) {
    let request = Request::builder().uri(address).header("x-service-token", "bff-token-for-limits").header("x-actor-username", "alice").header("x-actor-role", "admin").body(Body::empty()).unwrap();
    let response = crate::router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or_else(|_| json!(String::from_utf8_lossy(&body))))
}

#[tokio::test]
async fn two_sessions_over_the_same_ports_are_two_sessions() {
    let state = state(a_flow_that_came_back()).await;
    let first = resolve(&state, "aaaa00000001").await.unwrap();
    assert_eq!(events(&state, &first).await, ["a1", "a2", "ha", "sa"], "the network's records of its own time, nothing of the other");
    assert_eq!((first.several, first.note, first.flows.as_slice()), (false, "", [FLOW.to_string()].as_slice()));
    let second = resolve(&state, "bbbb00000002").await.unwrap();
    assert_eq!(events(&state, &second).await, ["b1", "b2", "b3", "hb"]);

    // The rest stays one click away.
    let rest = others(&state, &first).await.unwrap();
    assert_eq!((rest.events, rest.session_count), (5, 1));
    assert_eq!(rest.sessions, [Listed { id: "bbbb00000002".into(), href: "/sessions/bbbb00000002".into(), sensor: "cowrie".into(), ip: ATTACKER.into(), first: "2026-12-20T11:10:00.000Z".into(), last: "2026-12-20T11:10:06.000Z".into(), events: 3 }]);
}

#[tokio::test]
async fn the_id_of_a_flow_that_came_back_names_its_sessions() {
    let state = state(a_flow_that_came_back()).await;
    let scope = resolve(&state, FLOW).await.unwrap();
    assert_eq!((scope.several, scope.note, scope.session_count), (true, FLOW_CAME_BACK, 2));
    assert_eq!(scope.sessions.iter().map(|session| session.href.as_str()).collect::<Vec<_>>(), ["/sessions/bbbb00000002", "/sessions/aaaa00000001"], "newest first");
    assert_eq!(events(&state, &scope).await.len(), 9, "nothing is hidden");
    // An event of the network has only the flow's id, and a time.
    assert_eq!(resolve_at(&state, FLOW, "2026-12-20T10:01:20.000Z").await.unwrap().name(), "aaaa00000001");
    assert_eq!(resolve_at(&state, FLOW, "2026-12-20T11:09:58.000Z").await.unwrap().name(), "bbbb00000002");
    assert_eq!(resolve_at(&state, FLOW, "2026-12-20T10:30:00.000Z").await.unwrap().name(), FLOW, "between the two it was neither");
}

#[tokio::test]
async fn a_flow_with_one_session_is_another_name_of_it() {
    // A session over midnight: its flow has another id on each day.
    let next = "fbbbbbbbbbbbbbbbbbbbbbbbb";
    let docs = vec![
        cowrie("a1", "aaaa00000001", FLOW, "2026-12-20T23:59:30.000Z"),
        cowrie("a2", "aaaa00000001", next, "2026-12-21T00:03:00.000Z"),
        wire("zeek-v1-2026.12.20", "z1", FLOW, "2026-12-20T23:59:29.000Z"),
        wire("zeek-v1-2026.12.21", "z2", next, "2026-12-21T00:03:10.000Z"),
    ];
    let state = state(docs).await;
    for id in ["aaaa00000001", FLOW, next] {
        let scope = resolve(&state, id).await.unwrap();
        assert_eq!((scope.id.as_str(), scope.name(), scope.several), (id, "aaaa00000001", false));
        assert_eq!(events(&state, &scope).await, ["a1", "a2", "z1", "z2"], "{id}");
    }
}

#[tokio::test]
async fn a_number_a_sensor_gave_twice_is_two_sessions() {
    let other = "fcccccccccccccccccccccccc";
    let docs = vec![
        mailoney("m1", "7", Some(FLOW), ATTACKER, "2026-12-20T10:00:00.000Z"),
        mailoney("m2", "7", Some(other), "203.0.113.9", "2026-12-20T12:00:00.000Z"),
        wire("huginn-v1-2026.12.20", "h1", FLOW, "2026-12-20T10:00:00.000Z"),
    ];
    let state = state(docs).await;
    let number = resolve(&state, "7").await.unwrap();
    assert_eq!((number.several, number.note, number.session_count), (true, NUMBER_CAME_BACK, 2));
    assert_eq!(number.sessions.iter().map(|session| (session.id.as_str(), session.ip.as_str())).collect::<Vec<_>>(), [(other, "203.0.113.9"), (FLOW, ATTACKER)]);
    assert_eq!(events(&state, &resolve(&state, FLOW).await.unwrap()).await, ["h1", "m1"]);
    assert_eq!(events(&state, &resolve(&state, other).await.unwrap()).await, ["m2"]);
}

#[tokio::test]
async fn a_number_without_a_connection_says_what_it_cannot_tell() {
    let one = state(vec![mailoney("m1", "7", None, ATTACKER, "2026-12-20T10:00:00.000Z")]).await;
    let scope = resolve(&one, "7").await.unwrap();
    assert_eq!((scope.several, scope.note, scope.name()), (false, NO_CONNECTION_ID, "7"));
    // From two addresses it is certain, though no event tells the connections apart.
    let two = state(vec![mailoney("m1", "7", None, ATTACKER, "2026-12-20T10:00:00.000Z"), mailoney("m2", "7", None, "203.0.113.9", "2026-12-20T12:00:00.000Z")]).await;
    let scope = resolve(&two, "7").await.unwrap();
    assert_eq!((scope.several, scope.note), (true, NUMBER_CAME_BACK));
}

#[tokio::test]
async fn a_session_only_the_network_saw_and_one_nobody_saw() {
    let state = state(vec![wire("huginn-v1-2026.12.20", "h1", FLOW, "2026-12-20T10:00:00.000Z"), wire("zeek-v1-2026.12.20", "z1", FLOW, "2026-12-20T18:00:00.000Z")]).await;
    let scope = resolve(&state, FLOW).await.unwrap();
    assert_eq!((scope.known, scope.several, scope.note, scope.own.len()), (true, false, ONLY_A_FLOW, 0));
    assert_eq!(events(&state, &scope).await, ["h1", "z1"]);
    let none = resolve(&state, "dddd00000004").await.unwrap();
    assert_eq!((none.known, none.note), (false, ""));
}

#[tokio::test]
async fn every_page_of_a_session_has_the_same_events() {
    let state = state(a_flow_that_came_back()).await;
    let (status, page) = get(&state, "/api/v1/sessions/aaaa00000001").await;
    assert_eq!(status, 200, "{page}");
    assert_eq!((&page["total"], &page["several"], &page["note"]), (&json!(4), &json!(false), &json!("")), "{page}");
    assert_eq!((&page["first"], &page["last"]), (&json!("2026-12-20T09:59:59.000Z"), &json!("2026-12-20T10:01:20.000Z")));
    assert_eq!(page["keys"], json!(["aaaa00000001", FLOW]));
    let others = &page["other_sessions"];
    assert_eq!((&others["count"], &others["more"], &others["other_events"], &others["rows"][0]["href"]), (&json!(1), &json!(false), &json!(5), &json!("/sessions/bbbb00000002")));

    // The list's default period ends today; the events have a fixed date.
    let (_, list) = get(&state, "/api/v1/events?session=aaaa00000001&since=2026-12-20T00:00Z..2026-12-21T00:00Z").await;
    assert_eq!(list["total"], 4, "{list}");
    let (_, summary) = get(&state, "/api/v1/investigate/session/aaaa00000001/summary").await;
    assert_eq!(summary["events"], 4, "{summary}");
    let (_, timeline) = get(&state, "/api/v1/entities/session:aaaa00000001/timeline?range=all").await;
    assert_eq!(timeline["total"], 4, "{timeline}");

    let (_, page) = get(&state, &format!("/api/v1/sessions/{FLOW}")).await;
    assert_eq!((&page["several"], &page["total"], &page["other_sessions"]["count"]), (&json!(true), &json!(9), &json!(2)), "{page}");
    assert_eq!(get(&state, "/api/v1/sessions/dddd00000004").await.0, 404);
}

#[tokio::test]
async fn the_page_of_an_event_shows_the_session_of_its_time() {
    let state = state(a_flow_that_came_back()).await;
    let (status, page) = get(&state, "/api/v1/event/sa").await;
    assert_eq!(status, 200, "{page}");
    assert_eq!((&page["session"], &page["session_events"]["key"], &page["session_events"]["total"]), (&json!("aaaa00000001"), &json!("aaaa00000001"), &json!(3)), "{page}");
}

#[test]
fn the_rule_matches_of_a_session_are_those_of_its_flows_and_time() {
    let scope = SessionScope { id: "aaaa00000001".into(), known: true, own: vec!["aaaa00000001".into()], flows: vec![FLOW.into()], span: Some(("2026-12-20T10:00:00.000Z".into(), "2026-12-20T10:00:30.000Z".into())), ..Default::default() };
    let hit = |at: &str| json!({"_id": "d", "_source": {"@timestamp": at, "session": {"id": FLOW}}});
    assert!(crate::test_store::matches(&hit("2026-12-20T10:00:10.000Z"), &scope.detections_clause()));
    assert!(!crate::test_store::matches(&hit("2026-12-20T11:10:00.000Z"), &scope.detections_clause()));
}

/// APIARY#4664: a download that ends after the attacker left is reported late.
/// It is the session's event, with its own time, and nothing more.
#[tokio::test]
async fn a_late_result_moves_neither_the_end_nor_the_window_of_a_session() {
    let mut late = cowrie("late", "aaaa00000001", FLOW, "2026-12-20T10:05:00.000Z");
    late.2["honeypot"]["late"] = json!(true);
    let docs = vec![
        cowrie("a1", "aaaa00000001", FLOW, "2026-12-20T10:00:00.000Z"),
        cowrie("a2", "aaaa00000001", FLOW, "2026-12-20T10:00:30.000Z"),
        wire("suricata-v2-2026.12.20", "in-margin", FLOW, "2026-12-20T10:01:00.000Z"),
        wire("zeek-v1-2026.12.20", "after", FLOW, "2026-12-20T10:04:30.000Z"),
        late,
    ];
    let state = state(docs).await;
    let scope = resolve(&state, "aaaa00000001").await.unwrap();
    assert_eq!(events(&state, &scope).await, ["a1", "a2", "in-margin", "late"]);
    let (status, page) = get(&state, "/api/v1/sessions/aaaa00000001").await;
    assert_eq!(status, 200, "{page}");
    // The page ends with its last record that is not late, here the network's.
    assert!(page["last"].as_str().unwrap().contains("10:01:00"), "{page}");
    assert!(page["events"].to_string().contains("10:05:00"), "the late result keeps its own time: {page}");
    // The rule match of the late event is still the session's, one the network
    // raised at that time is not.
    let found = |sensor: &str| json!({"_id": "d", "_source": {"@timestamp": "2026-12-20T10:05:00.000Z", "event": {"sensor": sensor}, "session": {"id": FLOW}}});
    assert!(crate::test_store::matches(&found("cowrie"), &scope.detections_clause()));
    assert!(!crate::test_store::matches(&found("suricata"), &scope.detections_clause()));
}

#[tokio::test]
async fn a_session_of_late_events_alone_ends_with_the_last_of_them() {
    let docs: Vec<Doc> = ["2026-12-20T10:00:00.000Z", "2026-12-20T10:05:00.000Z"]
        .iter()
        .enumerate()
        .map(|(index, at)| {
            let mut late = cowrie(["l1", "l2"][index], "aaaa00000001", FLOW, at);
            late.2["honeypot"]["late"] = json!(true);
            late
        })
        .collect();
    let state = state(docs).await;
    let scope = resolve(&state, "aaaa00000001").await.unwrap();
    assert_eq!(scope.span.as_ref().map(|(_, last)| last.contains("10:05:00")), Some(true), "{scope:?}");
    let (status, page) = get(&state, "/api/v1/sessions/aaaa00000001").await;
    assert_eq!(status, 200, "{page}");
    assert!(page["last"].as_str().unwrap().contains("10:05:00"), "{page}");
}
