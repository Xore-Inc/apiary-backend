//! Every kind of alert, from a record of the shape its check reads. The
//! records are invented; their fields are those of the stored ones.

use super::*;
use crate::finding::{names_one_thing, RecordRef};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ANALYSIS: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn session_analysis() -> Value {
    json!({
        "@timestamp": "2026-12-24T14:56:00Z", "analysis_id": ANALYSIS, "doc_type": "session", "session_id": "0123456789ab",
        "source_id": "0123456789ab", "source_index": ".ds-honeypot-v2-2026.12.24-000001", "src_ip": "192.0.2.7", "payload_sha256": "",
        "summary": "The session downloads a program and starts it.", "intent": "payload-deployment", "severity": "high",
        "model_severity": "high", "confidence": "high", "model": "example/model:1", "mitre_attack": ["T1105"], "iocs": ["198.51.100.9"],
        "deterministic_flags": [],
    })
}

fn session_events() -> Value {
    let hit = |id: &str, at: &str| json!({"_id": id, "_index": ".ds-honeypot-v2-2026.12.24-000001", "_source": {"@timestamp": at, "event": {"sensor": "cowrie"}}});
    json!({
        "hits": {"total": {"value": 9}},
        "aggregations": {
            "first": {"value_as_string": "2026-12-24T14:50:00.000Z"}, "last": {"value_as_string": "2026-12-24T14:51:00.000Z"},
            "sensors": {"buckets": [{"key": "cowrie", "doc_count": 9}]},
            "sources": {"buckets": [{"key": "192.0.2.7", "doc_count": 9}]},
            "commands": {"doc_count": 2, "events": {"hits": {"hits": [hit("c1", "2026-12-24T14:50:10.000Z"), hit("c2", "2026-12-24T14:50:20.000Z")]}}},
            "events": {"hits": {"hits": [hit("e1", "2026-12-24T14:50:00.000Z")]}},
        }
    })
}

fn names(all: &[&str]) -> FileNames {
    FileNames { all: all.iter().map(|name| name.to_string()).collect(), known: all.len() > 1, only_zeek: false }
}

/// Dionaea's deliveries: an address, and no session.
fn deliveries() -> Value {
    let events = json!({"hits": {"hits": [{"_id": "d1", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T15:20:31.654Z", "event": {"sensor": "dionaea"}}}]}});
    json!({
        "hits": {"total": {"value": 40}},
        "aggregations": {"before": {"events": events, "sensors": {"buckets": [{"key": "dionaea"}]}, "sources": {"buckets": [{"key": "192.0.2.7"}, {"key": "10.8.0.1"}]}, "sessions": {"ids": {"buckets": []}}},
                         "first": {"value_as_string": "2026-12-04T00:00:00.000Z"}, "last": {"value_as_string": "2026-12-24T15:20:31.654Z"}}
    })
}

/// What the kind's check hands to its function. No wildcard arm: a new kind
/// needs its example here.
fn examples(kind: AlertKind) -> Vec<Finding> {
    let ghidra = json!({"sha256": SHA, "findcrypt": [{}], "imports": ["a"], "ai_triage": {"risk_level": "Critical", "model": "m", "family_guess": "x"}});
    let minutes = |n: u64| Duration::from_secs(n * 60);
    match kind {
        AlertKind::Campaign => vec![campaign(
            &json!({"cidr": "192.0.2.0/24", "score": 82, "events": 900, "unique_ips": 4, "sensors": ["cowrie", "multipot"], "ports": [22, 2375],
                    "first": "2026-12-20T08:20:54.145Z", "last": "2026-12-20T08:40:13.767Z", "explanation": "cross-sensor activity (2)"}),
            80,
        )],
        AlertKind::SensorStale => vec![sensor_stale("endlessh", "2026-12-24T12:00:00.000Z", 143, 60)],
        AlertKind::ActivitySpike => {
            let days = |sensor: &str, last, before| SensorDays { sensor: sensor.into(), last, before };
            let window = || ("2026-12-23T00:00:00Z".to_string(), "2026-12-24T00:00:00Z".to_string());
            vec![
                activity_spike(300, 100, 200, vec![days("cowrie", 100, 90), days("multipot", 200, 10)], window().0, window().1),
                activity_spike(300, 100, 200, vec![], window().0, window().1),
            ]
        }
        AlertKind::DeadLetters => vec![dead_letters(1), dead_letters(12)],
        AlertKind::Yara => vec![
            with_delivery(yara(&json!({"sha256": SHA, "matches": ["Rule_A"]})), &names(&[SHA, &"c".repeat(32)]), &deliveries()),
            with_delivery(yara(&json!({"sha256": SHA, "matches": ["Rule_A"]})), &names(&[SHA]), &json!({"hits": {"total": {"value": 0}}})),
            yara(&json!({"sha256": SHA, "matches": ["Rule_A", "Rule_B", "Rule_C"], "source": "dionaea", "scanned_at": "2026-12-24T10:00:00Z"})),
            yara(&json!({"sha256": SHA, "matches": ["Rule_A"]})),
        ],
        AlertKind::SandboxRisk => vec![
            sandbox_risk(&json!({"sandbox": {"job": "linux-20261204T235656Z-aaaaaaaaaaaa"}, "file": {"hash": {"sha256": SHA}}, "risk_score": 65, "risk_level": "high"}), 50),
            sandbox_risk(&json!({"sandbox": {"job": "linux-1"}, "risk_score": 65}), 50),
        ],
        AlertKind::LlmFlagged => {
            let mut of_file = session_analysis();
            of_file["session_id"] = json!("");
            of_file["src_ip"] = json!("");
            of_file["analysis_id"] = json!(SHA);
            of_file["payload_sha256"] = json!(SHA);
            let gone = json!({"hits": {"total": {"value": 0}}});
            vec![
                llm_flagged(&session_analysis()),
                with_session_events(llm_flagged(&session_analysis()), &session_events()),
                with_session_events(llm_flagged(&session_analysis()), &gone),
                llm_flagged(&of_file),
                llm_flagged(&json!({"analysis_id": ANALYSIS, "severity": "high"})),
            ]
        }
        AlertKind::OtCommand => {
            let hit = json!({"_id": "o1", "_index": "honeypot-v2-x", "_source": {"@timestamp": "2026-12-24T10:00:00Z", "source": {"ip": "192.0.2.7"},
                "event": {"sensor": "conpot"}, "honeypot": {"session_id": "s1", "canonical_severity": "critical", "canonical_command": "write coil"}}});
            let bare = json!({"_id": "o2", "_index": "honeypot-v2-x", "_source": {"event": {"sensor": "dnp3"}}});
            vec![ot_command("192.0.2.7", "conpot", &[&hit, &hit]), ot_command("192.0.2.7", "dnp3", &[&bare])]
        }
        AlertKind::LogStreamSize => vec![log_stream("enriched/dionaea.json", "60.3 MB", "64.0 MB", 90, minutes(1))],
        AlertKind::SandboxValidator => vec![sandbox_validator()],
        AlertKind::SandboxHandoff | AlertKind::GithubHandoff => vec![handoff(kind, "the sandbox", 1, minutes(11))],
        AlertKind::SandboxWorker | AlertKind::GhidraWorker | AlertKind::CapeWorker | AlertKind::GithubWorker => {
            vec![worker_stopped(kind, "The sandbox", "It reports an error.", 0, 0)]
        }
        AlertKind::SandboxFailed => vec![
            sandbox_failed(1, &[json!({"sha256": SHA, "source": "cowrie", "requested_at": "2026-12-24T10:00:00Z", "state": "failed"})]),
            sandbox_failed(6, &[]),
        ],
        AlertKind::GhidraFailed | AlertKind::CapeFailed | AlertKind::GithubFailed => vec![queue_failed(kind, "Ghidra", 6)],
        AlertKind::PayloadCapture => [("cowrie", vec![]), ("cowrie", vec![SHA.to_string()]), ("dionaea", vec!["c".repeat(32)]), ("zeek-proxy-extract", vec![])]
            .into_iter()
            .map(|(sensor, missing)| {
                payload_capture(&PayloadCaptureHealth { sensor: sensor.into(), seen_24h: 9, captured_24h: 4, truncated_24h: 0, seen_not_captured: 5, state: "gap".into(), missing: missing.clone() })
            })
            .collect(),
        AlertKind::GhidraError => vec![ghidra_error(&json!({"sha256": SHA, "error": "job completed but returned nothing"})), ghidra_error(&json!({"sha256": SHA}))],
        AlertKind::GhidraFlagged => vec![ghidra_flagged(&ghidra, true), ghidra_flagged(&ghidra, false)],
        AlertKind::GithubVerdict => vec![github_verdict(&json!({"sha256": SHA, "family": "x", "verdict": {"malicious": 40, "total": 70}}), 10)],
        AlertKind::Ingestion => vec![ingestion("unreachable"), ingestion("")],
        AlertKind::FilebeatLoss => vec![filebeat_loss(873, 0, 0)],
        AlertKind::IngestLag => vec![ingest_lag("suricata", &["suricata-v2-smtp-* has had no data for 2h9m39s".into()], 8)],
        AlertKind::DeliveryLag => vec![delivery_lag(46_182, 50, minutes(30))],
    }
}

#[test]
fn every_kind_of_alert_can_be_followed() {
    for kind in AlertKind::ALL {
        for finding in examples(*kind) {
            assert_eq!(finding.kind, *kind);
            assert_eq!(finding.problems(), Vec::<String>::new(), "{}: {finding:#?}", kind.spec().name);
            assert_eq!(AlertKind::of_key(&finding.key()), Some((*kind, finding.subject.as_str())));
            let mut record = finding.stored();
            record["Key"] = json!(finding.key());
            record["Link"] = json!(finding.link);
            let back = Finding::from_stored(&record).expect("a stored finding");
            assert_eq!((back.title, back.severity, back.refs), (finding.title, finding.severity, finding.refs));
        }
    }
}

#[test]
fn an_old_alert_of_every_kind_can_be_followed_as_far_as_its_key_goes() {
    for kind in AlertKind::ALL {
        for finding in examples(*kind) {
            let old = from_key(*kind, &finding.subject, "the sentence it was written with", "/llm-analysis");
            assert_eq!(old.problems(), Vec::<String>::new(), "{}: {old:#?}", kind.spec().name);
            assert_eq!(old.key(), finding.key());
            assert!(old.link.is_empty() || names_one_thing(&old.link));
        }
    }
}

/// The alert of APIARY#5328.
#[test]
fn a_flagged_session_names_its_session_and_not_a_file() {
    let finding = with_session_events(llm_flagged(&session_analysis()), &session_events());
    assert_eq!(finding.title, "Payload deployment in a cowrie session from 192.0.2.7");
    assert_eq!(finding.reason, "The session downloads a program and starts it.");
    assert_eq!(finding.severity, "high");
    assert_eq!(finding.severity_from, "Language model example/model:1, not verified");
    assert_eq!(finding.link, format!("/llm-analysis/{ANALYSIS}"));
    assert_eq!((finding.event_count, finding.event_count_of.as_str()), (Some(9), "events the sensor recorded in this session"));
    let refs = &finding.refs;
    assert!(refs.files.is_empty(), "an analysis id is no file");
    assert_eq!(refs.records, [RecordRef { store: "llm-analysis".into(), id: ANALYSIS.into() }]);
    assert_eq!((refs.sensors.as_slice(), refs.sessions.as_slice()), (["cowrie".to_string()].as_slice(), ["0123456789ab".to_string()].as_slice()));
    assert_eq!(refs.sources, ["192.0.2.7"]);
    assert_eq!(refs.events.iter().map(|event| event.id.as_str()).collect::<Vec<_>>(), ["c1", "c2"]);
    assert!(refs.missing.is_empty(), "{:?}", refs.missing);
}

#[test]
fn a_session_without_commands_names_its_first_events() {
    let mut events = session_events();
    events["aggregations"]["commands"] = json!({"doc_count": 0, "events": {"hits": {"hits": []}}});
    let finding = with_session_events(llm_flagged(&session_analysis()), &events);
    assert_eq!(finding.refs.events[0].id, "e1");
}

#[test]
fn a_severity_the_rules_raised_says_so() {
    let mut source = session_analysis();
    source["model_severity"] = json!("low");
    let finding = llm_flagged(&source);
    assert_eq!(finding.severity, "high");
    assert!(finding.severity_from.starts_with("Fixed rules of the analysis."), "{}", finding.severity_from);
}

#[test]
fn a_session_with_one_of_our_own_addresses_names_no_attacker() {
    let mut source = session_analysis();
    source["src_ip"] = json!("10.8.0.1");
    let finding = llm_flagged(&source);
    assert!(finding.refs.sources.is_empty());
    assert_eq!(finding.problems(), Vec::<String>::new());
}

#[test]
fn a_password_in_a_command_is_not_stored() {
    let hit = json!({"_id": "o1", "_source": {"event": {"sensor": "conpot"}, "honeypot": {"canonical_command": "login password=hush-1"}}});
    let finding = ot_command("192.0.2.7", "conpot", &[&hit]);
    assert!(!finding.stored().to_string().contains("hush-1"), "{:?}", finding.refs.facts);
}

#[test]
fn a_file_is_followed_to_who_delivered_it() {
    let finding = with_delivery(yara(&json!({"sha256": SHA, "matches": ["Rule_A"]})), &names(&[SHA, &"c".repeat(32)]), &deliveries());
    let refs = &finding.refs;
    assert_eq!((refs.files[0].sha256.as_str(), refs.files[0].md5.as_str()), (SHA, "c".repeat(32).as_str()));
    assert_eq!((refs.sensors.clone(), refs.sources.clone(), refs.events[0].id.as_str()), (vec!["dionaea".to_string()], vec!["192.0.2.7".to_string()], "d1"));
    assert_eq!((finding.event_count, finding.event_count_of.as_str()), (Some(40), "events about deliveries of this file"));
    assert_eq!(refs.missing.iter().map(|missing| missing.what.as_str()).collect::<Vec<_>>(), ["sessions"]);
}

/// The analysis outlives its events and still knows the sensor.
#[test]
fn a_session_without_events_keeps_the_sensor_of_its_analysis() {
    let analysis = |sensor: &str| llm_flagged(&json!({"analysis_id": ANALYSIS, "session_id": "0123456789ab", "src_ip": "192.0.2.7", "severity": "high", "sensor": sensor}));
    let known = with_session_events(analysis("cowrie"), &Value::Null);
    assert_eq!(known.refs.sensors, ["cowrie"]);
    let mut source = json!({"analysis_id": ANALYSIS, "session_id": "0123456789ab", "severity": "high", "sensor": "cowrie", "event_ids": ["e7", "e8"]});
    let kept = with_session_events(llm_flagged(&source), &Value::Null);
    assert_eq!(kept.stored()["Refs"]["events"], json!([{"id": "e7", "index": "", "sensor": "cowrie"}, {"id": "e8", "index": "", "sensor": "cowrie"}]), "no empty time, which the store would refuse");
    assert_eq!(kept.problems(), Vec::<String>::new());
    // While they are stored, those of the look-up come first, and once.
    source["event_ids"] = json!(["c2", "e7"]);
    let stored = with_session_events(llm_flagged(&source), &session_events());
    assert_eq!(stored.refs.events.iter().map(|event| event.id.as_str()).collect::<Vec<_>>(), ["c1", "c2", "e7"]);
    assert_eq!(known.refs.missing.iter().map(|missing| missing.what.as_str()).collect::<Vec<_>>(), ["events"]);
    assert!(with_session_events(analysis(""), &Value::Null).refs.missing.iter().any(|missing| missing.what == "sensors"));
}

/// An analysis of a file whose delivery names a session.
#[test]
fn a_file_with_a_session_is_not_said_to_have_none() {
    let mut answer = deliveries();
    answer["aggregations"]["before"]["sessions"]["ids"]["buckets"] = json!([{"key": "aaaaaaaaaaaa"}]);
    let finding = with_delivery(llm_flagged(&json!({"analysis_id": ANALYSIS, "payload_sha256": SHA})), &names(&[SHA]), &answer);
    assert_eq!(finding.refs.sessions, ["aaaaaaaaaaaa"]);
    assert!(!finding.refs.missing.iter().any(|missing| missing.what == "sessions"), "{:?}", finding.refs.missing);
}

/// A file that came again and again, before the sandbox ran it and after.
#[tokio::test]
async fn a_run_leads_to_the_deliveries_before_it() {
    let md5 = "b".repeat(32);
    let delivery = |id: &'static str, day: u32, ip: String, name: &str| {
        ("honeypot-v2-2026.12.05", id, json!({"@timestamp": format!("2026-12-{day:02}T11:14:00.000Z"), "event": {"sensor": "dionaea"}, "source": {"ip": ip}, "honeypot": {"canonical_shasum": name}}))
    };
    let mut docs = vec![("dashboard-payload-inventory-v1", SHA, json!({"sha256": SHA, "md5": md5}))];
    for (n, id) in ["b01", "b02", "b03", "b04", "b05", "b06", "b07", "b08", "b09", "b10", "b11", "b12"].into_iter().enumerate() {
        docs.push(delivery(id, n as u32 + 1, "192.0.2.1".into(), &md5));
    }
    for (n, id) in ["a1", "a2", "a3", "a4", "a5", "a6", "a7"].into_iter().enumerate() {
        docs.push(delivery(id, n as u32 + 14, format!("198.51.100.{n}"), &md5));
    }
    let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
    let run = json!({"sandbox": {"job": "linux-1"}, "risk_score": 65, "file": {"hash": {"sha256": SHA}}, "@timestamp": "2026-12-12T15:56:00+00:00"});
    let finding = look_up(&state, sandbox_risk(&run, 50)).await.unwrap();
    let events: Vec<(&str, String)> = finding.refs.events.iter().map(|event| (event.id.as_str(), finding.event_note(event))).collect();
    let (before, rest) = events.split_at(10);
    assert_eq!(before.iter().map(|(id, _)| *id).collect::<Vec<_>>(), ["b12", "b11", "b10", "b09", "b08", "b07", "b06", "b05", "b04", "b03"], "the newest before the run come first");
    assert!(before.iter().all(|(_, note)| note.is_empty()));
    assert_eq!(rest[..5].iter().map(|(id, note)| (*id, note.as_str())).collect::<Vec<_>>(), ["a7", "a6", "a5", "a4", "a3"].map(|id| (id, "after this run")));
    assert_eq!(rest[5..].iter().map(|(id, note)| (*id, note.as_str())).collect::<Vec<_>>(), [("b01", "first delivery")]);
    assert_eq!(finding.refs.sources[..2], ["192.0.2.1", "198.51.100.6"], "who delivered it before the run is named first");
    assert_eq!((finding.event_count, &finding.list_counts()["sources"]), (Some(19), &json!({"count": 8, "more": false})));
    // An old alert has only its own time.
    let old = of_old_alert(&state, &format!("yara:{SHA}"), "m", "", "2026-12-03T12:00:00Z").await.unwrap();
    assert_eq!((old.refs.events[0].id.as_str(), old.event_note(&old.refs.events[3])), ("b03", "after this alert".into()));
}

#[tokio::test]
async fn a_file_that_came_from_many_sessions_says_how_many() {
    let ids: Vec<&'static str> = (0..13).map(|n| &*Box::leak(format!("e{n:02}").into_boxed_str())).collect();
    let docs = ids.iter().map(|id| ("honeypot-v2-2026.12.05", *id, json!({"@timestamp": "2026-12-05T11:14:00.000Z", "event": {"sensor": "cowrie"}, "source": {"ip": "192.0.2.1"}, "honeypot": {"canonical_shasum": SHA, "session": format!("s-{id}")}}))).collect();
    let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
    let finding = look_up(&state, yara(&json!({"sha256": SHA, "matches": ["Rule_A"], "scanned_at": "2026-12-06T00:00:00.123456+00:00"}))).await.unwrap();
    assert_eq!(finding.refs.sessions.len(), 10);
    assert_eq!(finding.list_counts()["sessions"], json!({"count": 13, "more": true}));
}

/// Dionaea's events name a file by its MD5, the inventory by its SHA-256.
#[tokio::test]
async fn an_md5_finds_the_file_it_names() {
    let md5 = "b".repeat(32);
    let docs = vec![("dashboard-payload-inventory-v1", SHA, json!({"sha256": SHA, "md5": md5})), ("dashboard-payload-inventory-v1", "other", json!({"sha256": "other"}))];
    let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
    let found = crate::entity_details::file_names(&state, &md5).await.unwrap();
    assert_eq!((found.all, found.known), (vec![md5.clone(), SHA.to_string()], true));
    let unknown = crate::entity_details::file_names(&state, &"d".repeat(32)).await.unwrap();
    assert_eq!((unknown.all.len(), unknown.known), (1, false));
}

#[test]
fn a_record_without_a_file_asks_for_no_look_up() {
    assert!(sandbox_risk(&json!({"sandbox": {"job": "linux-1"}, "risk_score": 65}), 50).looked_up_for.is_empty());
    assert!(llm_flagged(&json!({"analysis_id": ANALYSIS, "severity": "high"})).looked_up_for.is_empty());
}

#[test]
fn an_activity_peak_says_why_it_names_no_event() {
    let peak = &examples(AlertKind::ActivitySpike)[0];
    assert!(peak.refs.missing.iter().any(|missing| missing.what == "events" && !missing.why.is_empty()));
    assert!(!peak.link.is_empty());
}

#[test]
fn spans_are_short() {
    for (seconds, says) in [(50, "50 s"), (240, "4 min"), (8580, "2 h 23 min"), (7200, "2 h"), (90_000, "1 d 1 h"), (172_800, "2 d")] {
        assert_eq!(span(seconds), says);
    }
}

#[test]
fn a_file_only_zeek_saw_says_why_nothing_names_it() {
    let none = json!({"hits": {"total": {"value": 0}}});
    let why = |only_zeek| {
        let names = FileNames { only_zeek, known: true, ..names(&[SHA]) };
        let finding = with_delivery(yara(&json!({"sha256": SHA, "matches": ["Rule_A"]})), &names, &none);
        finding.refs.missing.iter().find(|missing| missing.what == "events").map(|missing| missing.why.clone()).unwrap_or_default()
    };
    assert!(why(true).starts_with("Zeek took this file from the network traffic."), "{}", why(true));
    assert!(why(false).starts_with("No stored event names this file."), "{}", why(false));
}

#[test]
fn a_failed_job_without_an_origin_names_the_time_only() {
    let at = "2026-12-24T10:00:00Z";
    let finding = sandbox_failed(1, &[json!({"sha256": SHA, "source": "", "requested_at": at, "state": "failed"})]);
    assert_eq!(finding.refs.facts.iter().find(|fact| fact.label == "Requested").map(|fact| fact.value.as_str()), Some(at));
}
