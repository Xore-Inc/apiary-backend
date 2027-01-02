//! APIARY#4709: the review's transitions, when new evidence opens a resolved
//! alert, and what the routes write and show.

use super::*;
use crate::alert_windows::tests::Store;
use crate::finding::{AlertKind, EventRef};
use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use axum::body::Body;
use axum::http::Request;
use std::sync::Arc;
use tower::ServiceExt;

fn who(name: &str) -> Caller {
    Caller { subject: format!("sub-{name}"), username: name.into() }
}

fn ask(action: &str, revision: u64, reason: &str) -> Change {
    Change { action: action.into(), revision, request: format!("request-{revision}-{action}"), reason: reason.into(), assignee: String::new(), evidence: Vec::new() }
}

fn done(review: &Review, name: &str, change: &Change) -> Review {
    apply(review, &who(name), change, None, Utc::now()).expect("allowed").expect("a change")
}

fn status(review: &Review, name: &str, change: &Change) -> StatusCode {
    apply(review, &who(name), change, None, Utc::now()).expect_err("refused").0
}

#[test]
fn taking_over_needs_a_reason_and_keeps_who_held_it() {
    let held = done(&Review::default(), "alice", &ask("claim", 0, ""));
    assert_eq!((held.state.as_str(), held.owner.as_str(), held.revision), (IN_REVIEW, "alice", 1));
    assert!(apply(&held, &who("alice"), &ask("claim", 1, ""), None, Utc::now()).unwrap().is_none());

    for action in ["claim", "release", "resolve"] {
        assert_eq!(status(&held, "bob", &ask(action, 1, "")), StatusCode::BAD_REQUEST, "{action}");
    }
    let taken = done(&held, "bob", &ask("claim", 1, "alice is away"));
    let entry = taken.history.last().unwrap();
    assert_eq!((entry.action.as_str(), entry.by.as_str(), entry.previous_owner.as_str()), ("takeover", "bob", "alice"));
    assert_eq!(taken.history.len(), 2);

    // Handing one's own on asks for nothing; somebody else's does.
    let mut hand = ask("assign", 2, "");
    hand.assignee = "sub-carol".into();
    let carol = who("carol");
    let handed = apply(&taken, &who("bob"), &hand, Some(&carol), Utc::now()).unwrap().unwrap();
    assert_eq!((handed.owner.as_str(), handed.history.last().unwrap().previous_owner.as_str()), ("carol", "bob"));
    assert_eq!(apply(&taken, &who("alice"), &hand, Some(&carol), Utc::now()).unwrap_err().0, StatusCode::BAD_REQUEST);
    assert_eq!(apply(&taken, &who("bob"), &hand, None, Utc::now()).unwrap_err().0, StatusCode::BAD_REQUEST);
}

#[test]
fn a_resolved_alert_is_opened_again_only_with_a_reason() {
    assert_eq!(status(&Review::default(), "alice", &ask("resolve", 0, "")), StatusCode::BAD_REQUEST);
    let resolved = done(&Review::default(), "alice", &ask("resolve", 0, "our own scanner"));
    assert_eq!((resolved.state.as_str(), resolved.owner.as_str()), (RESOLVED, "alice"));
    for action in ["claim", "release", "resolve"] {
        assert_eq!(status(&resolved, "bob", &ask(action, 1, "why")), StatusCode::CONFLICT, "{action}");
    }
    assert_eq!(status(&resolved, "bob", &ask("reopen", 1, "")), StatusCode::BAD_REQUEST);
    let again = done(&resolved, "bob", &ask("reopen", 1, "it was not ours"));
    assert_eq!((again.state.as_str(), again.owner.as_str(), again.occurrence), (IN_REVIEW, "bob", 1));
}

#[test]
fn the_same_request_again_is_the_same_change() {
    let change = ask("claim", 0, "");
    let held = done(&Review::default(), "alice", &change);
    assert!(replayed(&held, &who("alice"), &change).unwrap().is_some());
    assert!(replayed(&held, &who("bob"), &change).unwrap().is_none());
    let mut other = ask("claim", 0, "something else");
    other.request = change.request.clone();
    assert_eq!(replayed(&held, &who("alice"), &other).unwrap_err().0, StatusCode::CONFLICT);
}

fn resolved_record(decided: DateTime<Utc>, last_seen: DateTime<Utc>) -> Value {
    let review = apply(&Review::default(), &who("alice"), &ask("resolve", 0, "seen"), None, decided).unwrap().unwrap();
    json!({"Key": "k", "LastSeen": last_seen.to_rfc3339(), "Acknowledged": true, "LastNotified": decided.to_rfc3339(), "Review": review})
}

#[test]
fn only_something_newer_than_the_decision_opens_it_again() {
    let now = Utc::now();
    let decided = now - chrono::Duration::hours(3);
    let watching = now - chrono::Duration::days(1);
    let event = |at: DateTime<Utc>| {
        Finding::new(AlertKind::OtCommand, "192.0.2.1 via conpot").event(EventRef { id: "e".into(), at: at.to_rfc3339(), ..Default::default() })
    };
    // A condition that lasts, and events a late look-up finds: both older.
    let mut record = resolved_record(decided, now);
    assert!(reopen(&mut record, &event(decided - chrono::Duration::minutes(1)), watching, now).is_none());
    assert_eq!(record["Acknowledged"], true);

    assert!(reopen(&mut record, &event(decided + chrono::Duration::minutes(1)), watching, now).is_some());
    let review = Review::of(&record);
    assert_eq!((review.state.as_str(), review.occurrence, review.owner.as_str(), review.revision), (UNASSIGNED, 2, "", 2));
    assert_eq!((record["Acknowledged"].clone(), record["LastNotified"].clone()), (json!(false), Value::Null));
    let follows = review.history.last().unwrap().follows.clone().unwrap();
    assert_eq!((follows.by.as_str(), follows.reason.as_str(), follows.occurrence), ("alice", "seen", 1));
    // Already open: nothing more happens.
    assert!(reopen(&mut record, &event(now), watching, now).is_none());
}

#[test]
fn a_condition_without_events_opens_it_again_only_after_it_was_gone() {
    let now = Utc::now();
    let decided = now - chrono::Duration::hours(3);
    let watching = now - chrono::Duration::days(1);
    let finding = Finding::new(AlertKind::DeadLetters, "");
    let lasting = now - chrono::Duration::minutes(1);
    let gone = now - chrono::Duration::hours(2);
    assert!(reopen(&mut resolved_record(decided, lasting), &finding, watching, now).is_none());
    // A worker that was not running has not seen it gone.
    assert!(reopen(&mut resolved_record(decided, gone), &finding, now - chrono::Duration::minutes(2), now).is_none());
    assert!(reopen(&mut resolved_record(decided, gone), &finding, watching, now).is_some());
    // A worker a few passes old has seen what lasts: what it only now sees is
    // back. A resolved alert is quiet, so missing this would miss the outage.
    assert!(reopen(&mut resolved_record(decided, gone), &finding, now - chrono::Duration::minutes(10), now).is_some());
}

fn app(url: &str, user: &Signer) -> axum::Router {
    let mut state = crate::caller_limits_router_tests::state(url);
    state.trust = Arc::new(Trust {
        bff: Some(Rotating::new("bff-token-for-limits".into())),
        mode: AssertionMode::Enforce,
        keys: Some(Rotating::new(user.public())),
        dev: None,
        callers: Vec::new(),
        identity: crate::service_identity::Identity::default(),
    });
    crate::router(state)
}

async fn call(app: &axum::Router, user: &Signer, name: &str, role: &str, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let path = uri.split('?').next().unwrap();
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-service-token", "bff-token-for-limits")
        .header("x-actor-assertion", user.mint_as(name, role, method, path, Utc::now().timestamp()))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into())))
}

#[tokio::test]
async fn an_administrator_changes_a_review_and_a_viewer_only_reads_where_it_stands() {
    let store = Store::start().await;
    store.put(ALERT_INDEX, "dead-letters", json!({"Key": "dead-letters", "Message": "3 rejected events", "Acknowledged": false, "Count": 4}));
    store.put(
        "dashboard-users-v1",
        "users",
        json!({"payload": {"users": [
            {"subject": "bob", "last_username": "bob", "role_snapshot": "admin"},
            {"subject": "eve", "last_username": "eve", "role_snapshot": "viewer"},
        ]}}),
    );
    let user = Signer::generate();
    let app = app(&store.url, &user);
    let post = "/api/v1/alerts/dead-letters/review";
    let body = |action: &str, revision: u64, reason: &str, request: &str| json!({"action": action, "revision": revision, "reason": reason, "request": request});

    let (status, _) = call(&app, &user, "eve", "viewer", "POST", post, body("claim", 0, "", "request-viewer")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let as_alice = format!("{post}?actor_subject=alice&actor_username=alice");
    let (status, view) = call(&app, &user, "alice", "admin", "POST", &as_alice, body("claim", 0, "", "request-alice")).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!((view["owner"].as_str(), view["mine"].as_bool(), view["revision"].as_u64()), (Some("alice"), Some(true), Some(1)));
    assert_eq!(view["assignees"], json!([{"subject": "bob", "username": "bob"}]));
    // The winner's request again writes nothing; a second claim on the old
    // revision is told that it changed.
    let (status, again) = call(&app, &user, "alice", "admin", "POST", &as_alice, body("claim", 0, "", "request-alice")).await;
    assert_eq!((status, again["revision"].as_u64()), (StatusCode::OK, Some(1)));
    let as_bob = format!("{post}?actor_subject=bob&actor_username=bob");
    let (status, _) = call(&app, &user, "bob", "admin", "POST", &as_bob, body("claim", 0, "", "request-bob01")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // An account that is no administrator's holds nothing.
    let mut hand = body("assign", 1, "", "request-hand1");
    hand["assignee"] = json!("eve");
    assert_eq!(call(&app, &user, "alice", "admin", "POST", &as_alice, hand).await.0, StatusCode::BAD_REQUEST);

    let stored = store.get(ALERT_INDEX, "dead-letters");
    assert_eq!(stored["Acknowledged"], false, "claiming silences nothing");
    assert_eq!(stored["Review"]["history"].as_array().unwrap().len(), 1);

    let (status, _) = call(&app, &user, "bob", "admin", "POST", "/api/v1/alerts/dead-letters/ack", json!({"ack": true})).await;
    assert_eq!(status, StatusCode::OK);

    let (_, page) = call(&app, &user, "eve", "viewer", "GET", "/api/v1/alerts/dead-letters", Value::Null).await;
    assert_eq!(page["review"]["state"], IN_REVIEW);
    assert_eq!(page["review"].as_object().unwrap().keys().collect::<Vec<_>>(), ["occurrence", "since_label", "state", "state_label"]);
    let (_, list) = call(&app, &user, "eve", "viewer", "GET", "/api/v1/alerts", Value::Null).await;
    assert!(!list["rows"].to_string().contains("alice"), "{list}");
    let (_, list) = call(&app, &user, "bob", "admin", "GET", "/api/v1/alerts", Value::Null).await;
    let row = &list["rows"][0]["Review"];
    assert_eq!((row["owner"].as_str(), row.get("history")), (Some("alice"), None));
}

#[test]
fn the_list_filters_and_the_waiting_times_name_what_they_say() {
    assert_eq!(filter(Some("all"), None).unwrap(), None);
    assert!(filter(Some("someone"), None).is_err());
    assert_eq!(filter(Some("mine"), None).unwrap(), Some(json!({"match_none": {}})));
    assert!(filter(Some("mine"), Some("sub-alice")).unwrap().unwrap().to_string().contains("sub-alice"));
    let aggs = json!({
        "review": {"buckets": {"unassigned": {"doc_count": 3}, "in_review": {"doc_count": 1}}},
        "waiting": {"severity": {"buckets": [
            {"key": "low", "doc_count": 1, "new": {"at": {}}, "back": {}},
            {"key": "critical", "doc_count": 2, "new": {"at": {"value_as_string": "2026-12-02T00:00:00Z"}}, "back": {"value_as_string": "2026-12-01T00:00:00Z"}}
        ]}}
    });
    let (states, waiting) = counts(&aggs);
    assert_eq!((states["unassigned"].as_u64(), states["resolved"].as_u64()), (Some(3), Some(0)));
    assert_eq!(waiting[0]["severity"], "critical");
    assert_eq!(waiting[0]["oldest"], "2026-12-01T00:00:00Z");
}

#[test]
fn resolving_is_recorded_as_what_silenced_it() {
    let resolved = done(&Review::default(), "alice", &ask("resolve", 0, "our own scanner"));
    let entry = resolved.history.last().unwrap();
    assert_eq!((entry.action.as_str(), entry.by.as_str(), entry.silenced), ("resolve", "alice", true));
    assert_eq!(action_label(entry), "Resolved it; quiet until there is new evidence");
    let again = done(&resolved, "bob", &ask("reopen", 1, "not ours"));
    assert!(!again.history.last().unwrap().silenced);
}

/// apiary-backend#263: an account made again in the identity provider is stored twice.
#[tokio::test]
async fn an_account_made_again_is_offered_once_as_it_was_seen_last() {
    let store = Store::start().await;
    let user = |subject: &str, name: &str, role: &str, month: u32| {
        json!({"subject": subject, "last_username": name, "role_snapshot": role, "last_seen_at": format!("2026-{month:02}-01T00:00:00Z")})
    };
    store.put(
        "dashboard-users-v1",
        "users",
        json!({"payload": {"users": [
            user("bob-before", "bob", "admin", 1), user("bob-now", "bob", "admin", 12),
            user("carl-before", "carl", "admin", 1), user("carl-now", "carl", "viewer", 12),
        ]}}),
    );
    let state = crate::caller_limits_router_tests::state(&store.url);
    let offered = crate::preferences::administrators(&state).await.unwrap();
    assert_eq!(offered, [("bob-now".to_string(), "bob".to_string())]);
}

/// Decided 1 January: gone and back within the hour is the same occurrence,
/// and the page and the history say so.
#[test]
fn a_resolved_condition_back_within_the_hour_is_noted_and_stays_quiet() {
    let now = Utc::now();
    let decided = now - chrono::Duration::hours(3);
    let watching = now - chrono::Duration::days(1);
    let finding = Finding::new(AlertKind::DeadLetters, "");
    let absent_after = chrono::Duration::minutes(3);
    let back = |record: &mut Value, watching| back_within(record, &finding, absent_after, watching, now);
    let minutes = |n| now - chrono::Duration::minutes(n);

    // Seen a pass ago, gone for over an hour (that reopens), or a worker that
    // was not watching all that time: nothing to note.
    assert!(!back(&mut resolved_record(decided, minutes(1)), watching));
    assert!(!back(&mut resolved_record(decided, minutes(90)), watching));
    assert!(!back(&mut resolved_record(decided, minutes(20)), minutes(5)));

    let mut record = resolved_record(decided, minutes(20));
    assert!(back(&mut record, watching));
    assert!(back(&mut record, watching), "once more");
    let review = Review::of(&record);
    assert_eq!((review.history.len(), review.state.as_str(), review.revision, review.since), (2, RESOLVED, 1, Some(decided)));
    let entry = review.history.last().unwrap();
    assert_eq!((entry.by.as_str(), action_label(entry)), ("system", "Back within an hour, counted as the same occurrence"));
    let shown = standing(&review, None, &TimeDisplay::default());
    assert!(shown["quiet"].as_str().unwrap().starts_with("It was back within an hour and counts as the same occurrence."), "{shown}");
}

/// apiary-backend#283: the decision keeps what the alert said, the worker says
/// what is new against it, and a viewer reads that, too.
#[tokio::test]
async fn resolving_keeps_what_was_affected_and_the_alert_says_what_is_new() {
    let store = Store::start().await;
    let mut record = crate::alert_findings::dead_letters(40).stored();
    record["Key"] = json!("pipeline:dead-letters");
    store.put(ALERT_INDEX, "pipeline:dead-letters", record);
    let user = Signer::generate();
    let app = app(&store.url, &user);
    let uri = |name: &str| format!("/api/v1/alerts/pipeline%3Adead-letters/review?actor_subject={name}&actor_username={name}");
    let resolve = |name: &'static str| {
        let (app, user) = (&app, &user);
        let uri = uri(name);
        async move { call(app, user, name, "admin", "POST", &uri, json!({"action": "resolve", "revision": 0, "reason": "known", "request": format!("request-{name}")})).await }
    };
    // Two at once: one decides, the other one is told.
    let (alice, bob) = tokio::join!(resolve("alice"), resolve("bob"));
    let mut statuses = [alice.0, bob.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    let won = if alice.0 == StatusCode::OK { alice.1 } else { bob.1 };
    assert_eq!(won["quiet"], "It was resolved with 40 rejected events. No message is sent for it until there is new evidence.");
    let mut record = store.get(ALERT_INDEX, "pipeline:dead-letters");
    assert_eq!((&record["Review"]["known"]["affected"]["count"], record["Review"]["history"].as_array().unwrap().len()), (&json!(40), 1));

    let now = Utc::now();
    assert_eq!(reopen(&mut record, &crate::alert_findings::dead_letters(59), now, now), None);
    let news = reopen(&mut record, &crate::alert_findings::dead_letters(60), now, now);
    assert_eq!(news.as_deref(), Some("New since it was resolved: 60 rejected events now, 40 then."));
    assert!(record["Review"].get("known").is_none(), "only while it is resolved");
    store.put(ALERT_INDEX, "pipeline:dead-letters", record);
    let (_, page) = call(&app, &user, "eve", "viewer", "GET", "/api/v1/alerts/pipeline%3Adead-letters", Value::Null).await;
    assert_eq!(page["review"]["new_evidence"].as_str(), news.as_deref(), "{page}");
    assert!(page["review"].get("history").is_none());
    let (_, page) = call(&app, &user, "bob", "admin", "GET", "/api/v1/alerts/pipeline%3Adead-letters", Value::Null).await;
    assert_eq!(page["review"]["history"][0]["reason"].as_str(), news.as_deref());
    let (_, list) = call(&app, &user, "eve", "viewer", "GET", "/api/v1/alerts", Value::Null).await;
    assert!(list["rows"][0].get("Affected").is_none(), "{list}");
}

/// A pass of the worker that gets in between the reading and the writing of a
/// decision: what it adds was not there to decide on.
#[tokio::test]
async fn what_the_worker_writes_while_somebody_decides_is_new() {
    let store = Store::start().await;
    let of = |count| {
        let mut record = crate::alert_findings::dead_letters(count).stored();
        record["Key"] = json!("pipeline:dead-letters");
        record
    };
    store.put(ALERT_INDEX, "pipeline:dead-letters", of(40));
    let url = store.meddled(ALERT_INDEX, "pipeline:dead-letters", move |_| of(400)).await;
    let state = crate::caller_limits_router_tests::state(&url);
    let review = changed(&state, &who("alice"), "pipeline:dead-letters", &mut ask("resolve", 0, "known")).await.expect("resolved");
    let record = store.get(ALERT_INDEX, "pipeline:dead-letters");
    assert_eq!(record["Affected"]["count"], 400, "the worker's write stays");
    assert_eq!(review.known.unwrap().affected.unwrap().count, Some(40));
}
