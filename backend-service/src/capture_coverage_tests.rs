use super::*;
use crate::test_store::{self, Doc};

const NOW: &str = "2026-12-28T12:00:00.000Z";

fn now() -> DateTime<Utc> {
    NOW.parse().unwrap()
}

/// A SHA-256 or an MD5 made of one character.
fn sha(c: char) -> String {
    c.to_string().repeat(64)
}

fn md5(c: char) -> String {
    c.to_string().repeat(32)
}

fn utc() -> TimeDisplay {
    TimeDisplay::absolute_utc()
}

fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

fn event(sensor: &str, name: &str, at: &str) -> Doc {
    ("honeypot-v2-x", "e", json!({"@timestamp": at, "event": {"sensor": sensor}, "honeypot": {"canonical_shasum": name}}))
}

fn alive(sensor: &str, at: &str) -> Doc {
    ("honeypot-v2-x", "e", json!({"@timestamp": at, "event": {"sensor": sensor}}))
}

fn stored(id: String, record: Value) -> Doc {
    ("dashboard-payload-inventory-v1", leak(id), record)
}

fn kept(c: char) -> Doc {
    stored(sha(c), json!({"Kind": "ELF", "Sources": ["one"], "Truncated": false, "md5": ""}))
}

async fn read(days: i64, docs: Vec<Doc>) -> Value {
    read_by(days, docs, PAGE, CEILING).await
}

async fn read_by(days: i64, docs: Vec<Doc>, page: usize, ceiling: usize) -> Value {
    let url = test_store::serve(docs).await;
    answer(&gather(&crate::caller_limits_router_tests::state(&url), days, now(), page, ceiling).await.unwrap(), &utc())
}

/// `(complete, exclusive, shared)` of the fleet or of one sensor.
fn counts(row: &Value) -> (u64, u64, u64) {
    let n = |name: &str| row[name].as_u64().unwrap();
    (n("complete"), n("exclusive"), n("shared"))
}

fn of<'a>(answer: &'a Value, sensor: &str) -> &'a Value {
    answer["sensors"].as_array().unwrap().iter().find(|row| row["sensor"] == sensor).unwrap_or_else(|| panic!("{sensor} in {answer}"))
}

/// The issue's own example, over two days: A sees x and y, B sees y and z.
fn two_days() -> Vec<Doc> {
    vec![
        event("a", &sha('1'), "2026-12-26T23:59:59.000Z"),
        event("a", &sha('2'), "2026-12-26T10:00:00.000Z"),
        event("b", &sha('2'), "2026-12-27T00:00:01.000Z"),
        event("b", &sha('3'), "2026-12-27T10:00:00.000Z"),
        kept('1'),
        kept('2'),
        kept('3'),
    ]
}

#[tokio::test]
async fn two_sensors_on_two_days_are_compared_over_the_whole_window() {
    let answer = read(7, two_days()).await;
    assert_eq!(counts(&answer["fleet"]), (3, 2, 1));
    let bars: u64 = answer["exclusive_by_sensor"].as_array().unwrap().iter().map(|bar| bar["count"].as_u64().unwrap()).sum();
    assert_eq!(bars, 2, "the chart shows only files of one sensor, none for a sensor without any");
    assert!(answer["exclusive_by_sensor"].as_array().unwrap().iter().all(|bar| bar["count"] != 0));
    assert_eq!(counts(of(&answer, "a")), (2, 1, 1));
    assert_eq!(counts(of(&answer, "b")), (2, 1, 1));
    assert_eq!(of(&answer, "a")["overlaps"], json!([{"sensor": "b", "files": 1}]));
    assert_eq!(of(&answer, "a")["exclusive_files"], json!([{"sha256": sha('1'), "kind": "ELF", "last_seen_at": "2026-12-26T23:59:59.000Z", "last_seen_text": utc().absolute("2026-12-26T23:59:59.000Z")}]));
    assert_eq!(answer["complete_answer"], true);
}

#[tokio::test]
async fn the_inventory_is_linked_only_where_it_knows_the_sensors_name() {
    let mut docs = two_days();
    docs.push(event("one", &sha('1'), "2026-12-27T11:00:00.000Z"));
    let answer = read(7, docs).await;
    assert_eq!(of(&answer, "one")["inventory_href"], "/payloads?source=one&range=all");
    assert_eq!(of(&answer, "a")["inventory_href"], Value::Null, "its files are stored under another name");
}

#[tokio::test]
async fn a_replay_changes_no_file_count() {
    let mut docs = two_days();
    let before = read(7, docs.clone()).await;
    docs.extend(two_days());
    docs.push(event("a", &sha('1').to_uppercase(), "2026-12-27T11:00:00.000Z"));
    let after = read(7, docs).await;
    assert_eq!(after["fleet"], before["fleet"]);
    for sensor in ["a", "b"] {
        assert_eq!(counts(of(&after, sensor)), counts(of(&before, sensor)));
    }
    assert_eq!(of(&after, "a")["reports"], 5);
}

#[tokio::test]
async fn a_late_second_sighting_takes_exclusivity_and_adds_no_file() {
    let mut docs = two_days();
    docs.push(event("b", &sha('1'), "2026-12-25T10:00:00.000Z"));
    let answer = read(7, docs.clone()).await;
    assert_eq!(counts(&answer["fleet"]), (3, 1, 2));
    assert_eq!(counts(of(&answer, "a")), (2, 0, 2));
    // The same sighting lies outside the last day and changes nothing there.
    docs.push(event("a", &sha('1'), "2026-12-28T10:00:00.000Z"));
    assert_eq!(counts(&read(1, docs).await["fleet"]), (1, 1, 0));
}

#[tokio::test]
async fn three_sensors_that_share_one_file_do_not_add_up_to_the_fleet() {
    let at = "2026-12-28T10:00:00.000Z";
    let answer = read(1, vec![
        event("a", &sha('1'), at), event("a", &sha('2'), at), event("b", &sha('1'), at), event("c", &sha('1'), at), kept('1'), kept('2'),
    ])
    .await;
    assert_eq!(counts(&answer["fleet"]), (2, 1, 1));
    assert_eq!(counts(of(&answer, "a")), (2, 1, 1));
    assert_eq!(counts(of(&answer, "b")), (1, 0, 1));
    assert_eq!(answer["sensors"][0]["sensor"], "a");
}

/// One sensor names files by MD5, another by SHA-256.
#[tokio::test]
async fn an_md5_and_a_sha256_of_one_file_are_one_file() {
    let at = "2026-12-28T10:00:00.000Z";
    let answer = read(1, vec![
        event("a", &sha('1'), at),
        event("b", &md5('a'), at),
        // Only an MD5 is known of this one, and nothing at all of that one.
        event("b", &md5('b'), at),
        event("b", &md5('c'), at),
        // Two files with one MD5: the report does not say which.
        event("b", &md5('d'), at),
        stored(sha('1'), json!({"Sources": ["one"], "md5": md5('a')})),
        stored(md5('b'), json!({"Sources": ["one"], "md5": md5('b')})),
        stored(sha('4'), json!({"Sources": ["one"], "md5": md5('d')})),
        stored(sha('5'), json!({"Sources": ["one"], "md5": md5('d')})),
    ])
    .await;
    assert_eq!(counts(&answer["fleet"]), (1, 0, 1));
    let left_out = |row: &Value| row["left_out"].as_array().unwrap().iter().map(|r| (r["reason"].as_str().unwrap().to_string(), r["files"].as_u64().unwrap())).collect::<Vec<_>>();
    assert_eq!(left_out(of(&answer, "b")), [("unresolved".to_string(), 2), ("not_stored".to_string(), 1)]);
    assert_eq!(answer["fleet"]["reported"], 4);
}

#[tokio::test]
async fn cut_off_files_uploads_and_our_own_probes_never_count() {
    let at = "2026-12-28T10:00:00.000Z";
    let mut probe = event("a", &sha('4'), at);
    probe.2["honeypot"]["internal_probe"] = json!(true);
    let answer = read(1, vec![
        event("a", &sha('1'), at),
        event("a", &sha('2'), at),
        event("a", &sha('3'), at),
        probe,
        stored(sha('1'), json!({"Sources": ["one"], "Truncated": true})),
        stored(sha('2'), json!({"Sources": [crate::payload_inventory::UPLOADED]})),
        stored(sha('3'), json!({"Sources": [crate::payload_inventory::SANDBOX_DOWNLOAD]})),
        kept('4'),
    ])
    .await;
    assert_eq!(counts(&answer["fleet"]), (0, 0, 0));
    let a = of(&answer, "a");
    assert_eq!(a["state"], "none_counted");
    assert_eq!(a["left_out"], answer["fleet"]["left_out"]);
    assert_eq!(a["left_out"].as_array().unwrap().iter().map(|r| r["files"].as_u64().unwrap()).collect::<Vec<_>>(), [1, 2]);
}

/// The file rows of the network sensor: only a whole extraction is a file.
#[tokio::test]
async fn of_the_file_rows_only_whole_extractions_count() {
    let row = |c: char, more: Value| -> Doc {
        let mut zeek = json!({"sha256": sha(c), "disposition": "extraction_requested", "extracted_cutoff": "false", "missing_bytes": "0", "seen_bytes": "9"});
        zeek.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        ("zeek-proxy-v1-files-x", "z", json!({"@timestamp": "2026-12-28T10:00:00.000Z", "event": {"sensor": "net"}, "zeek": zeek}))
    };
    let answer = read(1, vec![
        row('1', json!({})),
        row('2', json!({"extracted_cutoff": "true"})),
        row('3', json!({"missing_bytes": "4"})),
        row('4', json!({"timedout": "true"})),
        row('5', json!({"seen_bytes": "0"})),
        row('6', json!({"disposition": "skipped_own_service"})),
        event("a", &sha('1'), "2026-12-28T10:00:00.000Z"),
        kept('1'), kept('2'), kept('3'), kept('4'), kept('5'), kept('6'),
    ])
    .await;
    assert_eq!(counts(&answer["fleet"]), (1, 0, 1));
    assert_eq!(counts(of(&answer, "net")), (1, 0, 1));
}

#[tokio::test]
async fn nothing_captured_and_not_observed_are_two_things() {
    let early = "2026-12-20T10:00:00.000Z";
    let mut other = alive("other", early);
    other.2["honeypot"] = json!({"shasum": sha('9')});
    let answer = read(1, vec![
        event("quiet", &sha('1'), early),
        event("gone", &sha('1'), early),
        alive("quiet", "2026-12-28T10:10:00.000Z"),
        alive("quiet", "2026-12-28T10:20:00.000Z"),
        alive("quiet", "2026-12-28T11:20:00.000Z"),
        alive("never", "2026-12-28T11:20:00.000Z"),
        other,
        kept('1'),
    ])
    .await;
    assert_eq!(of(&answer, "quiet")["state"], "none");
    assert_eq!(of(&answer, "quiet")["observed"], json!({
        "hours": 2, "of_hours": 24, "whole_window": false, "first_at": "2026-12-28T10:10:00.000Z", "last_at": "2026-12-28T11:20:00.000Z",
        "text": format!("Observed in 2 of 24 hours, from {} to {}", utc().absolute("2026-12-28T10:10:00.000Z"), utc().absolute("2026-12-28T11:20:00.000Z")),
    }));
    assert_eq!(of(&answer, "gone")["state"], "not_observed");
    assert_eq!(of(&answer, "gone")["observed"]["text"], "Not observed in this period");
    assert_eq!(answer["sensors"].as_array().unwrap().len(), 2, "a sensor that never reports a file has no row");
    assert_eq!(answer["not_covered"].as_array().unwrap().iter().map(|row| &row["sensor"]).collect::<Vec<_>>(), ["other"]);
}

#[tokio::test]
async fn the_walk_reads_every_page_and_says_when_it_stopped() {
    let whole = read(7, two_days()).await;
    for page in 1..5 {
        assert_eq!(read_by(7, two_days(), page, CEILING).await, whole, "{page} a page");
    }
    let cut = read_by(7, two_days(), 1, 2).await;
    assert_eq!(cut["complete_answer"], false);
    assert_ne!(cut["note"], "");
}

#[tokio::test]
async fn a_report_without_a_sensor_is_counted_apart() {
    let mut nameless = event("x", &sha('1'), "2026-12-28T10:00:00.000Z");
    nameless.2.as_object_mut().unwrap().remove("event");
    let answer = read(1, vec![nameless, kept('1')]).await;
    assert_eq!(answer["unattributed_reports"], 1);
    assert_eq!(counts(&answer["fleet"]), (0, 0, 0));
}

/// An inventory that does not answer must not read as files never kept.
#[tokio::test]
async fn a_failed_lookup_gives_no_numbers() {
    let store = test_store::serve(two_days()).await;
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri, body: String| {
        let store = store.clone();
        async move {
            if uri.path().contains("inventory") {
                return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "down"})));
            }
            let answer = reqwest::Client::new().post(format!("{store}{uri}")).body(body).send().await.unwrap();
            (StatusCode::OK, Json(answer.json::<Value>().await.unwrap()))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let state = crate::caller_limits_router_tests::state(&url);
    assert!(gather(&state, 7, now(), PAGE, CEILING).await.is_err());
    let refused = coverage(State(state), None, Query(CoverageQuery { days: Some(2), tz: None })).await.unwrap_err();
    assert_eq!(refused.0, StatusCode::BAD_REQUEST);
}

/// Readers who come together or shortly after one another share one read of the
/// store; another period is another read, and a failed read is not kept.
#[tokio::test]
async fn one_read_answers_everybody_for_a_while() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let store = test_store::serve(vec![event("one", &sha('a'), "2026-12-20T00:00:00Z"), kept('a')]).await;
    let (asked, down) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(true)));
    let (count, broken) = (asked.clone(), down.clone());
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri, body: String| {
        let (store, count, broken) = (store.clone(), count.clone(), broken.clone());
        async move {
            count.fetch_add(1, Ordering::SeqCst);
            if broken.load(Ordering::SeqCst) {
                return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "down"})));
            }
            let answer = reqwest::Client::new().post(format!("{store}{uri}")).body(body).send().await.unwrap();
            (StatusCode::OK, Json(answer.json::<Value>().await.unwrap()))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let state = crate::caller_limits_router_tests::state(&url);
    assert!(shared_count(&state, 7).await.is_err());
    down.store(false, Ordering::SeqCst);
    asked.store(0, Ordering::SeqCst);
    let first = shared_count(&state, 7).await.unwrap();
    let one_read = asked.load(Ordering::SeqCst);
    assert!(one_read > 0);
    for again in futures::future::join_all((0..5).map(|_| shared_count(&state, 7))).await {
        assert!(Arc::ptr_eq(&first, &again.unwrap()));
    }
    assert_eq!(asked.load(Ordering::SeqCst), one_read);
    let together = futures::future::join_all((0..5).map(|_| shared_count(&state, 30))).await;
    assert!(together.iter().all(|one| Arc::ptr_eq(one.as_ref().unwrap(), together[0].as_ref().unwrap())));
    // One read of the longer period, not five.
    assert!(asked.load(Ordering::SeqCst) < 3 * one_read);
}
