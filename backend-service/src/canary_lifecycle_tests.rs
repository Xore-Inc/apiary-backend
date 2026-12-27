use super::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;

fn at(second: u32) -> chrono::DateTime<chrono::Utc> {
    format!("2026-12-27T10:{:02}:{:02}Z", second / 60, second % 60).parse().expect("time")
}

fn token(id: &str) -> Value {
    json!({"id": id, "token_type": "web", "memo": "m", "created_at": "2026-12-27T09:00:00Z", "pair_issued_at": "2026-12-27T09:00:00Z", "self_test": false})
}

#[test]
fn confirming_a_place_twice_keeps_one_and_two_places_are_two() {
    let mut record = token("t1");
    let (first, changed) = confirm(&mut record, "mail", "Finance inbox", "", "ada", "a").expect("confirmed");
    assert!(changed);
    let (again, changed) = confirm(&mut record, "mail", "finance inbox", "ops", "bob", "b").expect("repeat");
    assert!(!changed, "the same place again");
    assert_eq!(again["id"], first["id"]);
    assert!(confirm(&mut record, "file_share", "Finance inbox", "", "ada", "c").expect("another kind").1);
    assert_eq!(placement_text(&record), "2 confirmed");

    let id = first["id"].as_str().expect("id").to_string();
    assert!(end(&mut record, |e| text(e, "id") == id, "bob", "d", "removed by an administrator"));
    assert!(!end(&mut record, |e| text(e, "id") == id, "eve", "e", "removed by an administrator"), "already removed");
    assert_eq!(entries(&record).count(), 2, "the removed one stays in the history");
    assert_eq!(placement_text(&record), "1 confirmed");
    end(&mut record, |_| true, "bob", "f", "removed by an administrator");
    assert_eq!(placement_text(&record), "removed");
    assert_eq!(placement_text(&token("t2")), "unknown", "nothing was ever recorded");
}

#[test]
fn a_written_file_ends_the_earlier_receipt_and_names_only_what_it_carries() {
    let same = vec!["cred_a".to_string()];
    let mut record = token("t1");
    assert!(written(&mut record, &same, "cred_a", true, "ada", "1").expect("written"));
    assert_eq!(evidence(entries(&record).next().expect("entry")), "written by the decoy file writer, started by ada");
    assert!(written(&mut record, &same, "cred_a", true, "bob", "2").expect("rotated"));
    assert_eq!(entries(&record).count(), 2);
    assert_eq!(placement_text(&record), "1 confirmed", "the new write replaces the old");
    assert!(written(&mut record, &same, "cred_a", false, "bob", "3").expect("written without it"));
    assert_eq!(placement_text(&record), "removed");
    assert!(!written(&mut record, &same, "cred_a", false, "bob", "4").expect("nothing to end"));

    // An operator's word is not a receipt and a write does not end it.
    confirm(&mut record, "ssh_files", "bait credential file", "", "ada", "5").expect("confirmed");
    written(&mut record, &same, "cred_a", false, "bob", "6").expect("written");
    assert_eq!(placement_text(&record), "1 confirmed");
}

#[test]
fn paths_addresses_and_the_tokens_id_are_refused_as_names() {
    let refused = [
        "root/.aws/credentials", r"C:\share", "ops@example.test", "see abcdefghij", "see ABCDEFGHIJ", "two\nlines",
        "a\u{202e}b", "a\u{2028}b", "10.0.0.5", "share on 10.0.0.5:445", "(fe80::1)", "files.example.test.", "report.docx",
    ];
    for bad in refused {
        assert!(words(bad, "The name", 80, "abcdefghij").is_err(), "{bad}");
    }
    for fine in ["finance share", "e.g. the intranet", "floor 3.5", "since 12:30", "team A: mail"] {
        assert!(words(fine, "The name", 80, "abcdefghij").is_ok(), "{fine}");
    }
    assert!(words(&"x".repeat(81), "The name", 80, "").is_err());
    assert_eq!(words("  Finance share ", "The name", 80, "abcdefghij").expect("fine"), "Finance share");
}

#[test]
fn totals_count_every_token_and_neither_benchmarks_nor_retired_places() {
    // Only the last of 26 tokens in service has places: two of them.
    let mut records: Vec<Value> = (0..26).map(|n| token(&format!("t{n}"))).collect();
    confirm(&mut records[25], "mail", "one", "", "ada", "a").expect("confirmed");
    confirm(&mut records[25], "code", "two", "", "ada", "a").expect("confirmed");
    let mut benchmark = token("bench");
    confirm(&mut benchmark, "mail", "bench", "", "ada", "a").expect("confirmed");
    benchmark["self_test"] = json!(true);
    records.push(benchmark);
    let mut old = token("old");
    confirm(&mut old, "mail", "old", "", "ada", "a").expect("confirmed");
    old["retired_at"] = json!("2026-12-01T00:00:00Z");
    records.push(old);

    let t = totals(&records, true);
    assert_eq!(
        (t["minted"].as_u64(), t["retired"].as_u64(), t["placed"].as_u64(), t["placements"].as_u64(), t["placementUnknown"].as_u64()),
        (Some(27), Some(1), Some(1), Some(2), Some(25)),
    );
    assert!(totals_text(&t).starts_with("27 minted, 1 retired. Of the 26 in service, 1 with a confirmed placement (2 places, 2 distinct targets)"));
    assert!(totals_text(&totals(&records, false)).contains("lower bounds"));
}

#[test]
fn a_second_request_waits_and_a_stale_one_keeps_who_asked_first() {
    let mut record = token("t1");
    let (_, first) = claim(&mut record, "ada", "leaked", at(0));
    let Claim::Go(first) = first else { panic!("ada goes") };
    assert!(out_of_service(&record));
    assert!(matches!(claim(&mut record, "bob", "me too", at(5)).1, Claim::Busy));
    assert_eq!(record["retirement"]["attempts"].as_array().map(Vec::len), Some(2), "both are noted");
    assert_eq!(record["retirement"]["operation_id"], first.as_str());

    let (_, later) = claim(&mut record, "bob", "again", at(200));
    let Claim::Go(later) = later else { panic!("the stale one is taken over") };
    assert_eq!(record["retirement"]["requested_by"], "ada");
    assert_eq!(record["retirement"]["reason"], "leaked");
    assert!(!finish(&mut record, &first, &Outcome::Confirmed(ACKNOWLEDGED), "z"), "a late answer of the older one");
    assert!(!retired(&record));
    assert!(finish(&mut record, &later, &Outcome::Confirmed(GONE), "z"));
    assert_eq!(record["retired_by"], "ada");
    assert!(matches!(claim(&mut record, "bob", "", at(400)).1, Claim::Done));
    assert!(!finish(&mut record, &later, &Outcome::Unconfirmed, "zz"), "a retired token stays retired");
}

/// A token store and a token service in one, with switches for what goes wrong.
#[derive(Default)]
struct World {
    docs: HashMap<String, (i64, Value)>,
    /// The service still has the token.
    there: bool,
    /// A delete takes effect.
    deletes: bool,
    /// A delete is answered.
    answers: bool,
    /// Query strings seen by the service.
    addressed: Vec<String>,
    delete_calls: usize,
}

type Shared = Arc<Mutex<World>>;

async fn world(docs: Vec<Value>) -> (AppState, Service, Shared) {
    let shared: Shared = Arc::new(Mutex::new(World {
        docs: docs.into_iter().map(|d| (d["id"].as_str().expect("id").to_string(), (1, d))).collect(),
        there: true,
        deletes: true,
        answers: true,
        ..Default::default()
    }));
    let inner = shared.clone();
    let app = Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri, body: String| {
        let inner = inner.clone();
        async move {
            let (status, answer) = answer(&mut inner.lock().expect("world"), method.as_str(), &uri, &body);
            (status, [("content-type", "application/json"), ("x-elastic-product", "Elasticsearch")], answer.to_string())
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    let service = Service { base: format!("{url}/service"), client: reqwest::Client::new() };
    (crate::page_rollup_tests::state_at(&url), service, shared)
}

fn answer(world: &mut World, method: &str, uri: &axum::http::Uri, body: &str) -> (StatusCode, Value) {
    let path = uri.path();
    if path == "/service/delete" {
        world.delete_calls += 1;
        world.addressed.extend(uri.query().map(str::to_string));
        let sent: Value = serde_json::from_str(body).expect("a body");
        assert!(sent["token"].is_string() && sent["auth"].is_string(), "the credential travels in the body");
        if !world.there {
            return (StatusCode::FORBIDDEN, json!({"detail": "Token not found. Invalid `auth` and `token` pair."}));
        }
        if world.deletes {
            world.there = false;
        }
        return if world.answers { (StatusCode::OK, json!({"message": "success"})) } else { (StatusCode::GATEWAY_TIMEOUT, json!({})) };
    }
    let id = path.rsplit('/').next().unwrap_or_default().to_string();
    let Some((seq, source)) = world.docs.get_mut(&id) else {
        return (StatusCode::NOT_FOUND, json!({"found": false}));
    };
    if method == "GET" {
        return (StatusCode::OK, json!({"found": true, "_seq_no": *seq, "_primary_term": 1, "_source": source}));
    }
    if !uri.query().unwrap_or_default().split('&').any(|p| p == format!("if_seq_no={seq}")) {
        return (StatusCode::CONFLICT, json!({}));
    }
    *seq += 1;
    *source = serde_json::from_str(body).expect("a record");
    (StatusCode::OK, json!({"result": "updated"}))
}

fn record_of(shared: &Shared, id: &str) -> Value {
    shared.lock().expect("world").docs[id].1.clone()
}

async fn retire_it(state: &AppState, service: &Service, by: &str) -> Result<Value, Refused> {
    retire_with(state, service, "auth", "t1", by, "leaked").await
}

#[tokio::test]
async fn an_acknowledged_delete_retires_and_a_repeat_sends_nothing() {
    let (state, service, shared) = world(vec![token("t1")]).await;
    let record = retire_it(&state, &service, "ada").await.expect("retired");
    assert_eq!(record["retired_by"], "ada");
    assert_eq!(record["retirement"]["outcome"], ACKNOWLEDGED);
    assert!(record.get("auth_token").is_none());
    retire_it(&state, &service, "bob").await.expect("a repeat answers the record");
    assert_eq!(shared.lock().expect("world").delete_calls, 1);
}

/// Nothing listens: a request to it never leaves.
fn silent() -> Service {
    Service { base: "http://127.0.0.1:1/root".into(), client: reqwest::Client::new() }
}

#[tokio::test]
async fn a_lost_answer_stays_unconfirmed_until_the_service_answers_again() {
    let (state, service, shared) = world(vec![token("t1")]).await;
    shared.lock().expect("world").answers = false;
    assert_eq!(retire_it(&state, &service, "ada").await.expect_err("not known").0, StatusCode::BAD_GATEWAY);
    let record = record_of(&shared, "t1");
    assert_eq!(record["retirement"]["state"], "unconfirmed");
    assert!(out_of_service(&record) && !retired(&record));
    // Unreachable: the earlier delete stays open, nothing more is claimed.
    retire_it(&state, &silent(), "bob").await.expect_err("still not known");
    assert_eq!(record_of(&shared, "t1")["retirement"]["state"], "unconfirmed");
    let record = retire_it(&state, &service, "bob").await.expect("gone");
    assert_eq!(record["retirement"]["outcome"], GONE);
    assert_eq!(record["retired_by"], "ada", "who asked first");
    assert!(shared.lock().expect("world").addressed.is_empty(), "nothing travels in an address");
}

#[tokio::test]
async fn unknown_after_an_error_is_unclear_without_a_record_that_the_pair_was_issued() {
    let mut older = token("t1");
    older.as_object_mut().expect("object").remove("pair_issued_at");
    let (state, service, shared) = world(vec![older]).await;
    shared.lock().expect("world").answers = false;
    shared.lock().expect("world").deletes = false;
    retire_it(&state, &service, "ada").await.expect_err("an error answer");
    shared.lock().expect("world").there = false;
    let refused = retire_it(&state, &service, "ada").await.expect_err("unclear");
    assert_eq!(refused.1, UNCLEAR);
    let record = record_of(&shared, "t1");
    assert_eq!((record["retirement"]["state"].as_str(), retired(&record)), (Some("unconfirmed"), false));
    assert!(out_of_service(&record));
}

#[test]
fn an_unconfirmed_retirement_says_what_it_means_and_what_to_do() {
    for outcome in [NO_ANSWER, UNCLEAR] {
        let words = headline("retirement unconfirmed", outcome);
        assert!(words.contains("not known whether the token still works") && words.contains("Check again"), "{words}");
    }
    assert!(headline("retirement unconfirmed", UNCLEAR).contains("remove the placed copies"));
    assert_eq!(headline("retired", ACKNOWLEDGED), format!("retired: {ACKNOWLEDGED}"));
}

#[tokio::test]
async fn nothing_is_claimed_when_nothing_was_deleted() {
    // The service does not know the token with this credential.
    let (state, service, shared) = world(vec![token("t1")]).await;
    shared.lock().expect("world").there = false;
    retire_it(&state, &service, "ada").await.expect_err("no proof it was ever there");
    let record = record_of(&shared, "t1");
    assert_eq!((record["retirement"]["outcome"].as_str(), retired(&record)), (Some(UNKNOWN_THERE), false));

    // Unreachable before anything was sent: the token is as before.
    shared.lock().expect("world").there = true;
    retire_it(&state, &silent(), "ada").await.expect_err("unreachable");
    let record = record_of(&shared, "t1");
    assert_eq!(record["retirement"]["outcome"], NOT_REACHED);
    assert!(!out_of_service(&record));

    // The delete fails: it may have happened, and the next try sends it again.
    {
        let mut w = shared.lock().expect("world");
        w.deletes = false;
        w.answers = false;
    }
    retire_it(&state, &service, "ada").await.expect_err("not known");
    assert_eq!(record_of(&shared, "t1")["retirement"]["outcome"], NO_ANSWER);
    {
        let mut w = shared.lock().expect("world");
        w.deletes = true;
        w.answers = true;
    }
    let record = retire_it(&state, &service, "ada").await.expect("retired");
    assert_eq!(record["retirement"]["outcome"], ACKNOWLEDGED);
    assert_eq!(shared.lock().expect("world").delete_calls, 3);
}

#[tokio::test]
async fn a_silent_token_service_leaves_no_credential_in_the_record_or_the_answer() {
    let (state, _, shared) = world(vec![token("t1")]).await;
    assert_eq!(silent().delete("t1", "s3cretauth").await, Answer::NotSent);
    let (_, message) = retire_with(&state, &silent(), "s3cretauth", "t1", "ada", "leaked").await.expect_err("nothing listens");
    let stored = record_of(&shared, "t1").to_string();
    assert!(!message.contains("s3cretauth") && !stored.contains("s3cretauth"), "{message} {stored}");
}
