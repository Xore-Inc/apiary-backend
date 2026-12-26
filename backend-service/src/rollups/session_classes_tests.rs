use chrono::TimeZone;
use serde_json::json;

use super::*;

fn hour() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 2, 3, 0, 0).unwrap()
}

fn bucket(session: &str, event: &str, input: Option<&str>, minute: i64, techniques: &[(&str, u64)]) -> Value {
    json!({
        "key": {"session": session, "event": event, "input": input},
        "doc_count": 1,
        "at": {"value": (hour() + Duration::minutes(minute)).timestamp_millis()},
        "techniques": {"buckets": techniques.iter().map(|(id, n)| json!({"key": id, "doc_count": n})).collect::<Vec<_>>()}
    })
}

fn counted(buckets: &[Value], complete: bool) -> Totals {
    let mut sessions = HashMap::new();
    for bucket in buckets {
        take(&mut sessions, bucket);
    }
    let docs: Vec<Value> = documents(hour(), &sessions, complete, "now").into_iter().map(|(_, doc)| doc).collect();
    totals(&docs)
}

#[test]
fn a_session_counts_in_the_hour_it_ended_by_what_it_did() {
    let totals = counted(
        &[
            bucket("looked", "cowrie.command.input", Some("uname -a"), -3, &[("T1059", 2)]),
            bucket("looked", "cowrie.session.closed", None, 1, &[]),
            bucket("acted", "cowrie.command.input", Some("rm x"), 2, &[("T1059", 5)]),
            bucket("acted", "cowrie.session.closed", None, 3, &[]),
            bucket("still-open", "cowrie.command.input", Some("id"), 4, &[]),
            bucket("earlier", "cowrie.command.input", Some("id"), -20, &[]),
            bucket("earlier", "cowrie.session.closed", None, -10, &[]),
            bucket("no-command", "cowrie.session.closed", None, 5, &[]),
        ],
        true,
    );
    assert_eq!(totals.counted_hours, 1);
    assert_eq!(totals.sessions[RECONNAISSANCE_ONLY], 1);
    assert_eq!(totals.sessions[MORE_THAN_READING], 1);
    assert_eq!(totals.sessions[NOT_JUDGED], 0);
    assert_eq!(totals.lower_confidence, HashMap::from([("T1059".to_string(), 2)]));
}

#[test]
fn a_command_without_its_line_is_not_reading() {
    let totals = counted(
        &[
            bucket("long", "cowrie.command.input", None, 1, &[]),
            bucket("long", "cowrie.session.closed", None, 2, &[]),
        ],
        true,
    );
    assert_eq!(totals.sessions[MORE_THAN_READING], 1);
    assert_eq!(totals.sessions[RECONNAISSANCE_ONLY], 0);
}

#[test]
fn an_hour_cut_short_judges_no_session_as_only_reading() {
    let totals = counted(
        &[
            bucket("looked", "cowrie.command.input", Some("uname"), 1, &[("T1059", 1)]),
            bucket("looked", "cowrie.session.closed", None, 2, &[]),
        ],
        false,
    );
    assert_eq!(totals.sessions[NOT_JUDGED], 1);
    assert!(totals.lower_confidence.is_empty());
}

#[test]
fn an_hour_with_nothing_is_counted_all_the_same() {
    let totals = counted(&[], true);
    assert_eq!(totals.counted_hours, 1);
    assert_eq!(totals.sessions.values().sum::<u64>(), 0);
}

#[test]
fn the_answer_says_how_much_of_the_window_it_covers() {
    let mut totals = Totals { counted_hours: 2, ..Totals::default() };
    totals.sessions.insert(RECONNAISSANCE_ONLY.into(), 1);
    totals.sessions.insert(MORE_THAN_READING.into(), 3999);
    let partial = answer(&totals, 24);
    assert_eq!((partial.sessions, partial.counted_hours), (4000, 2));
    assert_eq!(partial.rows[0].share, "under 0.1%");
    assert_eq!(partial.rows[2].share, "0%");
    assert!(partial.note.contains("2 of the 24 hours"));
    totals.counted_hours = 25;
    assert!(!answer(&totals, 24).note.contains("hours"));
    assert_eq!(share(0, 0), "-");
}

#[test]
fn the_queries_leave_our_own_traffic_out() {
    for body in [sessions_body(hour()), records_body(hour(), &["a".into()], None)] {
        assert!(body["query"]["bool"]["must_not"].to_string().contains("honeypot.internal_probe"));
    }
}
