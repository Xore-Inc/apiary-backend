//! What each check of the alert notifier says, as a [`Finding`]: one function
//! per kind, from the record or numbers the check read. No function here
//! decides whether to raise an alert; that stays in `worker.rs`.
//!
//! No password goes into a finding: its facts are free text, and a viewer's
//! answer loses passwords by the name of their field (`credential_view`).

use std::time::Duration;

use serde_json::{json, Value};

use crate::alert_known::{Affected, Listed, UNNAMED};
use crate::events::{any_of, suricata_noise_exclusion, SESSION_FIELDS};
use crate::entity_details::FileNames;
use crate::finding::{is_sha256, page, AlertKind, EventFilter, EventRef, Finding, Kind, Part};
use crate::payload_seen::PayloadCaptureHealth;
use crate::session_scope::{session_of, REUSED_IDS};
use crate::AppState;

const NO_EVENT: &str = "This is about the platform itself. No attacker's event is behind it.";
const ON_THE_FILE_PAGE: &str = "The page of the file lists the events that delivered it.";
const BEFORE_REFERENCES: &str = "This alert was written before alerts stored what they are about.";

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn strings(value: &Value) -> Vec<&str> {
    value.as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

fn plural(count: u64, one: &str, many: &str) -> String {
    format!("{} {}", crate::display::count(count), if count == 1 { one } else { many })
}

/// "2 h 23 min", "4 min", "50 s".
pub fn span(seconds: u64) -> String {
    match (seconds / 86400, seconds % 86400 / 3600, seconds % 3600 / 60, seconds) {
        (0, 0, 0, seconds) => format!("{seconds} s"),
        (0, 0, minutes, _) => format!("{minutes} min"),
        (0, hours, 0, _) => format!("{hours} h"),
        (0, hours, minutes, _) => format!("{hours} h {minutes} min"),
        (days, 0, ..) => format!("{days} d"),
        (days, hours, ..) => format!("{days} d {hours} h"),
    }
}

/// A condition that is only counted.
fn amount(count: u64) -> Affected {
    Affected { count: Some(count), ..Default::default() }
}

/// "payload-deployment" as words, with a capital.
fn words(slug: &str) -> String {
    let words = slug.replace(['-', '_'], " ");
    let mut chars = words.trim().chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

pub fn campaign(source: &Value, threshold: u64) -> Finding {
    let cidr = text(&source["cidr"]);
    let score = source["score"].as_f64().unwrap_or(0.0).round() as u64;
    let (first, last) = (text(&source["first"]), text(&source["last"]));
    let addresses = source["unique_ips"].as_u64().unwrap_or(0);
    let ports: Vec<String> = source["ports"].as_array().into_iter().flatten().map(|port| port.to_string().replace('"', "")).collect();
    let mut finding = Finding::new(AlertKind::Campaign, cidr)
        .says(
            format!("Attack campaign from {cidr}"),
            format!("Its score of {score} reached the threshold of {threshold}: {}.", text(&source["explanation"])),
        )
        .link(page::record("campaigns", cidr).unwrap_or_default())
        .network(cidr)
        .record("campaigns", cidr)
        .filter(EventFilter { cidr: cidr.into(), from: first.into(), to: last.into(), ..Default::default() })
        .counted(source["events"].as_u64().unwrap_or(0), "events from this network during the campaign")
        .fact("Score", score)
        .fact("Addresses", addresses)
        .fact("Ports", ports.join(", "))
        .fact_at("First event", first)
        .fact_at("Last event", last)
        .missing(Part::Sources, "The campaign counts its addresses and does not store them. The page of the network lists them.");
    for sensor in strings(&source["sensors"]) {
        finding = finding.sensor(sensor);
    }
    finding.missing_unless_set(Part::Sensors, "The campaign names no sensor.")
}

pub fn sensor_stale(sensor: &str, last: &str, age_minutes: u64, limit_minutes: u64) -> Finding {
    let age = span(age_minutes * 60);
    let mut finding = Finding::new(AlertKind::SensorStale, sensor)
        .says(format!("No events from {sensor} for {age}"), format!("Its last event is {age} old. A sensor is reported after {limit_minutes} minutes."))
        .link(page::sensor(sensor))
        .sensor(sensor)
        .filter(EventFilter { sensor: sensor.into(), ..Default::default() })
        .fact_at("Last event", last)
        .to_look_up(last);
    // The age grows with every pass; the last event stays the same one.
    finding.text_moves = true;
    finding
}

/// One sensor's events in the last 24 hours and in the 24 before.
pub struct SensorDays {
    pub sensor: String,
    pub last: u64,
    pub before: u64,
}

pub fn activity_spike(last: u64, before: u64, percent: i64, mut sensors: Vec<SensorDays>, from: String, to: String) -> Finding {
    sensors.retain(|days| days.last > days.before);
    sensors.sort_by_key(|days| std::cmp::Reverse(days.last - days.before));
    // A quarter of the rise makes a sensor part of the peak; one that had a
    // tenth of it is no surprise later.
    let risen: u64 = sensors.iter().map(|days| days.last - days.before).sum();
    let share = |days: &SensorDays| (days.last - days.before) * 100 / risen.max(1);
    let with_share = |from: u64, to: u64| sensors.iter().filter(|days| (from..to).contains(&share(days))).map(|days| days.sensor.clone()).collect();
    let affected = Affected { names: with_share(25, 101), minor: with_share(10, 25), count: Some(last), ..Default::default() };
    let mut finding = Finding::new(AlertKind::ActivitySpike, "")
        .says(
            format!("{percent}% more events than the day before"),
            format!("{} in the last 24 hours, {} in the 24 hours before. Reported from 100% more.", plural(last, "event", "events"), crate::display::count(before)),
        )
        .filter(EventFilter { from, to, ..Default::default() })
        .counted(last, "events in 24 hours")
        .affects(affected);
    if let Some(top) = sensors.first() {
        finding = finding.link(page::sensor(&top.sensor));
    }
    for days in sensors.iter().take(5) {
        finding = finding
            .sensor(&days.sensor)
            .fact(&format!("More from {}", days.sensor), format!("{} instead of {}", crate::display::count(days.last), crate::display::count(days.before)));
    }
    finding
        .fact("Events before", crate::display::count(before))
        .missing(Part::Events, "The alert counts every event of the platform, so no page lists them alone. The pages of the sensors named here list theirs.")
        .missing_unless_set(Part::Sensors, "No single sensor saw more events than the day before.")
}

/// An alert about the platform: no sensor, no attacker.
fn platform(kind: AlertKind, subject: &str, title: String, reason: String) -> Finding {
    Finding::new(kind, subject).says(title, reason).missing(Part::Events, NO_EVENT)
}

pub fn dead_letters(count: u64) -> Finding {
    let rejected = plural(count, "event was", "events were");
    platform(
        AlertKind::DeadLetters,
        "",
        format!("{rejected} rejected by Elasticsearch"),
        "This is the number of the last 24 hours. Rejected events are missing from every page and every count.".into(),
    )
    .link("/dead-letters")
    .affects(amount(count))
    .counted(count, "events rejected in 24 hours")
    .fact("Rejected in 24 hours", count)
    .missing(Part::Events, "Only administrators can read the rejected events, on the dead letters page.")
}

/// An alert about a captured file.
fn file(kind: AlertKind, subject: &str, sha256: &str) -> Finding {
    Finding::new(kind, subject)
        .file(sha256, "")
        .missing(Part::Events, ON_THE_FILE_PAGE)
        .missing_unless_set(Part::Files, "The record names no file.")
}

/// Asks for the events that delivered the finding's file, again when the
/// record it is built on was written anew. `what` that record is, in a word:
/// the deliveries before it are those it can be about.
fn with_deliveries(finding: Finding, what: &str, version: &Value) -> Finding {
    if finding.has(Part::Files) { finding.to_look_up(text(version)).made_by(what, text(version)) } else { finding }
}

pub fn yara(yara: &Value) -> Finding {
    let (sha, from) = (text(&yara["sha256"]), text(&yara["source"]));
    let rules = strings(&yara["matches"]);
    let from = if from.is_empty() { String::new() } else { format!(" from {from}") };
    let more = match rules.len() {
        0 | 1 => " matches".to_string(),
        2 => " and 1 more YARA rule match".to_string(),
        n => format!(" and {} more YARA rules match", n - 1),
    };
    let named = rules.iter().take(5).copied().collect::<Vec<_>>().join(", ");
    let rest = if rules.len() > 5 { format!(" and {} more", rules.len() - 5) } else { String::new() };
    let mut finding = file(AlertKind::Yara, sha, sha)
        .says(
            format!("{}{more} a file{from}", rules.first().unwrap_or(&"A YARA rule")),
            format!("Matching rules: {named}{rest}."),
        )
        .link(page::record("yara", sha).unwrap_or_default())
        .record("yara", sha)
        .fact("Captured by", text(&yara["source"]))
        .fact("Matching rules", rules.len())
        .fact_at("Scanned at", text(&yara["scanned_at"]));
    for rule in rules {
        finding = finding.rule(rule);
    }
    with_deliveries(finding, "scan", &yara["scanned_at"])
}

pub fn sandbox_risk(source: &Value, threshold: u64) -> Finding {
    let job = source["sandbox"]["job"].as_str().or(source["job"].as_str()).unwrap_or("");
    let sha = text(&source["file"]["hash"]["sha256"]);
    let score = source["risk_score"].as_f64().unwrap_or(0.0).round() as u64;
    // The dashboard's run page lives on the payload (#4041).
    let link = if sha.is_empty() { format!("/sandbox/{}", crate::services_control::urlencode(job)) } else { format!("{}/sandbox", page::file(sha)) };
    let finding = file(AlertKind::SandboxRisk, job, sha)
        .says(
            "A file behaved dangerously in the sandbox",
            format!("The run's risk score of {score} reached the threshold of {threshold}."),
        )
        .severity(text(&source["risk_level"]), "Risk level of the sandbox run")
        .link(link)
        .record("sandbox", job)
        .fact("Risk score", score)
        .fact("Family", text(&source["family"]))
        .fact("Platform", text(&source["platform"]))
        .fact_at("Run finished", text(&source["@timestamp"]));
    with_deliveries(finding, "run", &source["@timestamp"])
}

/// An analysis of the language model. A session's events are looked up
/// afterwards ([`look_up`]), for a file those that delivered it.
pub fn llm_flagged(source: &Value) -> Finding {
    let id = text(&source["analysis_id"]);
    let (session, ip, sha) = (text(&source["session_id"]), text(&source["src_ip"]), text(&source["payload_sha256"]));
    let (severity, by_model) = (text(&source["severity"]), text(&source["model_severity"]));
    let intent = match text(&source["intent"]) {
        "" => "Suspicious activity".to_string(),
        intent => words(intent),
    };
    let model = text(&source["model"]);
    let origin = if by_model.is_empty() || by_model == severity {
        format!("Language model {model}, not verified")
    } else {
        format!("Fixed rules of the analysis. The language model {model} said {by_model}, not verified")
    };
    let mut finding = Finding::new(AlertKind::LlmFlagged, id)
        .severity(severity, origin)
        .link(page::record("llm-analysis", id).unwrap_or_default())
        .record("llm-analysis", id)
        .fact("Intent", &intent)
        .fact("Confidence", text(&source["confidence"]))
        .fact("ATT&CK", strings(&source["mitre_attack"]).join(", "))
        .fact("Indicators", strings(&source["iocs"]).join(", "))
        .fact("Decided by rules", strings(&source["deterministic_flags"]).join(", "))
        .fact_at("Analysed at", text(&source["@timestamp"]))
        .source(ip);
    let found = source["summary"].as_str().filter(|summary| !summary.trim().is_empty()).unwrap_or("The analysis has no summary.");
    if session.is_empty() {
        finding = finding.says(format!("{intent} in a captured file"), found);
        let on_file = if is_sha256(sha) { ON_THE_FILE_PAGE } else { "The analysis names neither a session nor a file." };
        finding = finding
            .file(sha, "")
            .missing(Part::Sessions, "The analysis is about a file, not about a session.")
            .missing(Part::Sensors, on_file)
            .missing(Part::Events, on_file)
            .missing_unless_set(Part::Sources, on_file);
        return with_deliveries(finding, "analysis", &source["@timestamp"]);
    }
    let from = finding.refs.sources.first().map(|ip| format!(" from {ip}")).unwrap_or_default();
    finding = finding
        .says(format!("{intent} in a session{from}"), found)
        .session(session)
        .filter(EventFilter { session: session.into(), ..Default::default() })
        // Analyses name their sensor since apiary-analysis' part of #5328.
        .sensor(text(&source["sensor"]))
        .missing_unless_set(Part::Sensors, "The events of this session have not been looked up yet.")
        .missing_unless_set(Part::Sources, "The analysis stores no public address.");
    // The events the model read, for when they are no longer stored.
    for id in strings(&source["event_ids"]) {
        finding = finding.event(EventRef { id: id.into(), sensor: text(&source["sensor"]).into(), ..Default::default() });
    }
    finding.to_look_up(text(&source["@timestamp"]))
}

/// The events a query finds, as those of one session: the commands first of
/// all, for they are what is analysed.
pub fn session_events_body(session: Value) -> Value {
    let hits = |size: u64| json!({"top_hits": {"size": size, "sort": [{"@timestamp": {"order": "asc"}}], "_source": ["@timestamp", "event.sensor", "honeypot.canonical_command", "honeypot.command", "honeypot.input"]}});
    json!({
        "size": 0,
        "timeout": SEARCH_TIMEOUT,
        "track_total_hits": true,
        "query": {"bool": {"filter": [session], "must_not": suricata_noise_exclusion()}},
        "aggs": {
            "first": {"min": {"field": "@timestamp"}},
            "last": {"max": {"field": "@timestamp"}},
            "sensors": {"terms": {"field": "event.sensor", "size": 10}}, "sensors_count": count_of("event.sensor"),
            "sources": {"terms": {"field": "source.ip", "size": 10}}, "sources_count": count_of("source.ip"),
            // All that one answer may hold: the lines an analysis turns on are picked from them.
            "commands": {"filter": {"term": {"honeypot.eventid": "cowrie.command.input"}}, "aggs": {"events": hits(100)}},
            "events": hits(5)
        }
    })
}

/// The longest one look-up takes, here and in Elasticsearch.
pub const LOOK_UP_LIMIT: Duration = Duration::from_secs(5);
const SEARCH_TIMEOUT: &str = "5s";

/// How long an empty answer about a new file is asked for again: its entry in
/// the inventory, and with it the name the events use, can come later.
const FILE_SETTLES: chrono::Duration = chrono::Duration::hours(6);

/// Adds what the stored events say about the finding's session, file, control
/// commands or silent sensor. An error leaves the finding to be looked up on a
/// later pass, and so does an answer that is not final (`looked_up`).
pub async fn look_up(state: &AppState, finding: Finding) -> anyhow::Result<Finding> {
    let whole = |answer: Value| {
        anyhow::ensure!(crate::es::shards_failed(&answer) == 0 && answer["timed_out"] != json!(true), "the events were only partly read");
        Ok(answer)
    };
    let filter = &finding.refs.query;
    match finding.kind {
        AlertKind::OtCommand => {
            let answer = whole(state.es.search_index(&["honeypot-v2-*", "suricata-v2-*"], ot_events_body(&filter.ip, &filter.sensor)).await?)?;
            return Ok(with_ot_events(finding, &answer));
        }
        AlertKind::SensorStale => {
            let body = json!({"size": 1, "timeout": SEARCH_TIMEOUT, "track_total_hits": false, "sort": [{"@timestamp": {"order": "desc"}}], "_source": ["@timestamp", "event.sensor"],
                "query": {"bool": {"filter": [{"term": {"event.sensor": finding.subject}}, {"range": {"@timestamp": {"gte": "now-49h"}}}],
                                   "must_not": [crate::es::internal_probe_exclusion()]}}});
            let answer = whole(state.es.search_index(&["honeypot-v2-*", "suricata-v2-*"], body).await?)?;
            return Ok(with_last_event(finding, &answer));
        }
        _ => {}
    }
    if let Some(session) = finding.refs.sessions.first().filter(|_| !filter.session.is_empty()).cloned() {
        let answer = whole(state.es.search_index(&["honeypot-v2-*"], session_events_body(any_of(SESSION_FIELDS, &session))).await?)?;
        return Ok(with_session_events(finding, &answer));
    }
    let Some(file) = finding.refs.files.first().cloned() else { return Ok(finding) };
    let names = crate::entity_details::file_names(state, &file.sha256).await?;
    let answer = whole(state.es.search_index(&["honeypot-v2-*"], delivery_body(&names.all, finding.refs.made_by.as_ref().map(|made| made.at.as_str()))).await?)?;
    let settled = is_older(&finding.looked_up_for, FILE_SETTLES);
    let mut finding = with_delivery(finding, &names, &answer);
    finding.looked_up = settled || (names.known && finding.event_count.is_some());
    Ok(finding)
}

/// Whether the version of a look-up (`<number> <time>`) is older than this. A
/// version without a time is as old as it gets.
fn is_older(version: &str, age: chrono::Duration) -> bool {
    let time = version.split_once(' ').and_then(|(_, time)| chrono::DateTime::parse_from_rfc3339(time).ok());
    time.is_none_or(|time| chrono::Utc::now().signed_duration_since(time) > age)
}

fn with_last_event(mut finding: Finding, answer: &Value) -> Finding {
    finding.looked_up = true;
    match answer["hits"]["hits"].as_array().and_then(|hits| hits.first()) {
        Some(hit) => finding.event(EventRef::from_hit(hit)),
        None => finding,
    }
}

/// The events that delivered a file, by any of its names: the newest up to the
/// time of the finding's record, for one of those led to it, some later ones,
/// and the first of all.
pub fn delivery_body(names: &[String], until: Option<&str>) -> Value {
    let events = |size: u64, order: &str| json!({"top_hits": {"size": size, "sort": [{"@timestamp": {"order": order}}], "_source": ["@timestamp", "event.sensor"]}});
    let part = |range: Value, size: u64| {
        json!({"filter": range, "aggs": {
            "events": events(size, "desc"), "sensors": newest("event.sensor", 10), "sources": newest("source.ip", 20),
            "sessions": own_sessions(), "flow_sessions": flow_sessions()
        }})
    };
    let mut body = json!({
        "size": 0,
        "timeout": SEARCH_TIMEOUT,
        "track_total_hits": true,
        "query": {"bool": {"filter": [{"terms": {"honeypot.canonical_shasum": names}}], "must_not": suricata_noise_exclusion()}},
        "aggs": {
            "first": {"min": {"field": "@timestamp"}},
            "last": {"max": {"field": "@timestamp"}},
            "earliest": events(1, "asc"),
            "sensors_count": count_of("event.sensor"),
            "sources_count": count_of("source.ip"),
            "sessions": own_sessions(),
            "flow_sessions": flow_sessions(),
            "before": part(until.map_or(json!({"match_all": {}}), |until| json!({"range": {"@timestamp": {"lte": until}}})), 10)
        }
    });
    if let Some(until) = until {
        body["aggs"]["after"] = part(json!({"range": {"@timestamp": {"gt": until}}}), 5);
    }
    body
}

/// The values of a field, the one whose event is the newest first.
fn newest(field: &str, size: u64) -> Value {
    json!({"terms": {"field": field, "size": size, "order": {"last": "desc"}}, "aggs": {"last": {"max": {"field": "@timestamp"}}}})
}

/// The sessions named by a sensor's own id.
pub fn own_sessions() -> Value {
    json!({"filter": {"bool": {"must_not": [{"terms": {"event.sensor": REUSED_IDS}}]}}, "aggs": {"ids": newest("honeypot.session", 10), "count": count_of("honeypot.session")}})
}

/// The sessions named by `session.id`: of the sensors that write no
/// `honeypot.session` (Conpot has its own id in another field) or none that
/// lasts. Where a sensor writes both, as Cowrie does, this is another id of the
/// same session.
pub fn flow_sessions() -> Value {
    let by_flow = json!([{"bool": {"must_not": [{"exists": {"field": "honeypot.session"}}]}}, {"terms": {"event.sensor": REUSED_IDS}}]);
    json!({"filter": {"bool": {"should": by_flow, "minimum_should_match": 1}}, "aggs": {"ids": newest("session.id", 10), "count": count_of("session.id")}})
}

/// The sessions among the aggregations `sessions` ([`own_sessions`]) and
/// [`flow_sessions`].
pub fn session_keys(aggs: &Value) -> Vec<String> {
    let ids = |name: &str| aggs[name]["ids"]["buckets"].as_array().cloned().unwrap_or_default();
    ids("sessions").iter().chain(&ids("flow_sessions")).filter_map(|bucket| bucket["key"].as_str().map(String::from)).take(10).collect()
}

/// Adds the sessions of an answer, and how many there are in all.
pub fn with_sessions<K: Kind>(mut finding: Finding<K>, aggs: &Value) -> Finding<K> {
    for session in session_keys(aggs) {
        finding = finding.session(&session);
    }
    let all: u64 = ["sessions", "flow_sessions"].iter().filter_map(|name| aggs[*name]["count"]["value"].as_u64()).sum();
    if all > finding.refs.sessions.len() as u64 { finding.in_all(Part::Sessions, all) } else { finding }
}

pub fn bucket_keys(answer: &Value, name: &str) -> Vec<String> {
    keys_of(&answer["aggregations"], name)
}

fn keys_of(aggs: &Value, name: &str) -> Vec<String> {
    aggs[name]["buckets"].as_array().into_iter().flatten().filter_map(|bucket| bucket["key"].as_str().map(String::from)).collect()
}

pub fn with_delivery<K: Kind>(mut finding: Finding<K>, names: &FileNames, answer: &Value) -> Finding<K> {
    if let (Some(file), Some(md5)) = (finding.refs.files.first_mut(), names.all.iter().find(|name| name.len() == 32)) {
        file.md5 = md5.clone();
    }
    let total = answer["hits"]["total"]["value"].as_u64().unwrap_or(0);
    if total == 0 {
        let why = if names.only_zeek {
            "Zeek took this file from the network traffic. No stored event carries its checksum, so its sensor, address and session are not named here."
        } else if names.known {
            "No stored event names this file. The events are only kept for some weeks, and a file that was uploaded by hand has none."
        } else {
            "No stored event names this file by the checksum known here. The file is not in the payload inventory, so an event that uses its other checksum is not found."
        };
        for part in [Part::Sensors, Part::Sources, Part::Events] {
            finding = finding.missing(part, why);
        }
        return finding;
    }
    finding = finding.found(Part::Events).found(Part::Sensors).found(Part::Sources).found(Part::Sessions).counted(total, "events about deliveries of this file");
    let aggs = &answer["aggregations"];
    let hits = |list: &Value| list["hits"]["hits"].as_array().cloned().unwrap_or_default();
    for part in [&aggs["before"], &aggs["after"]] {
        for hit in hits(&part["events"]) {
            finding = finding.event(EventRef::from_hit(&hit));
        }
        for sensor in keys_of(part, "sensors") {
            finding = finding.sensor(&sensor);
        }
        for ip in keys_of(part, "sources") {
            finding = finding.source(&ip);
        }
        for session in session_keys(part) {
            finding = finding.session(&session);
        }
    }
    for hit in hits(&aggs["earliest"]) {
        finding = finding.event(EventRef::from_hit(&hit));
    }
    finding = with_sessions(finding, aggs);
    for (part, listed) in [(Part::Sensors, finding.refs.sensors.len()), (Part::Sources, finding.refs.sources.len())] {
        if let Some(all) = aggs[format!("{}_count", part.name())]["value"].as_u64().filter(|all| *all > listed as u64) {
            finding = finding.in_all(part, all);
        }
    }
    finding
        .fact_at(crate::finding::FIRST_DELIVERY, text(&aggs["first"]["value_as_string"]))
        .fact_at("Last delivery", text(&aggs["last"]["value_as_string"]))
        .missing_unless_set(Part::Sessions, "The sensors that received this file record no session.")
        .missing_unless_set(Part::Sources, "The events name no public address.")
}

/// Every stored control command of one address to one sensor, not only those
/// of the check's last ten minutes.
fn ot_events_body(ip: &str, sensor: &str) -> Value {
    json!({
        "size": 10,
        "timeout": SEARCH_TIMEOUT,
        "track_total_hits": true,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": ["@timestamp", "event.sensor", "honeypot.session", "honeypot.session_id", "session.id"],
        "query": ot_events(ip, sensor),
        "aggs": {"first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}
    })
}

fn ot_events(ip: &str, sensor: &str) -> Value {
    json!({"bool": {
        "filter": [{"term": {"honeypot.canonical_attck_techniques": OT_TECHNIQUE}}, {"term": {"source.ip": ip}}, {"term": {"event.sensor": sensor}}],
        "must_not": [crate::es::internal_probe_exclusion()]
    }})
}

/// The stored events that a finding's `event_count` counted, to count those of
/// another period: where they are and the query. None for a kind that counts
/// something else, or nothing.
pub fn counted_events(finding: &Finding) -> Option<(&'static [&'static str], Value)> {
    let (refs, filter) = (&finding.refs, &finding.refs.query);
    let sensors_own = |query: Value| (SENSOR_EVENTS, json!({"bool": {"filter": [query], "must_not": suricata_noise_exclusion()}}));
    Some(match finding.kind {
        AlertKind::OtCommand => (OT_EVENTS, ot_events(&filter.ip, &filter.sensor)),
        AlertKind::Campaign => {
            let (from, to) = (crate::finding::moment(&filter.from)?, crate::finding::moment(&filter.to)?);
            (SENSOR_EVENTS, crate::correlator::campaign_window_query(from, to, Some(json!({"term": {"source.ip": filter.cidr}}))))
        }
        AlertKind::LlmFlagged if !filter.session.is_empty() => sensors_own(any_of(SESSION_FIELDS, &filter.session)),
        kind if kind.is_about_a_file() => {
            let file = refs.files.first()?;
            let names: Vec<&String> = [&file.sha256, &file.md5].into_iter().filter(|name| !name.is_empty()).collect();
            sensors_own(json!({"terms": {"honeypot.canonical_shasum": names}}))
        }
        _ => return None,
    })
}

const SENSOR_EVENTS: &[&str] = &[crate::correlator::HONEYPOT_INDEX_PATTERN];
const OT_EVENTS: &[&str] = &[crate::correlator::HONEYPOT_INDEX_PATTERN, "suricata-v2-*"];

fn with_ot_events(mut finding: Finding, answer: &Value) -> Finding {
    finding.looked_up = true;
    let total = answer["hits"]["total"]["value"].as_u64().unwrap_or(0);
    if total == 0 {
        return finding;
    }
    for hit in answer["hits"]["hits"].as_array().into_iter().flatten() {
        finding = finding.event(EventRef::from_hit(hit)).session(session_of(&hit["_source"]));
    }
    if total > finding.refs.events.len() as u64 && finding.has(Part::Sessions) {
        // Only the named events were asked for their session.
        finding = finding.and_more(Part::Sessions);
    }
    let at = |name: &str| text(&answer["aggregations"][name]["value_as_string"]);
    finding.counted(total, OT_COUNTED).fact_at("First command", at("first")).fact_at("Last command", at("last"))
}

pub const OT_TECHNIQUE: &str = "T1692.001";
const OT_COUNTED: &str = "control commands from this address to this sensor";

/// How many different values a field has; exact up to 40,000.
pub fn count_of(field: &str) -> Value {
    json!({"cardinality": {"field": field, "precision_threshold": 40_000}})
}

/// Adds how many there are in all, where the answer lists only some.
pub fn with_total<K: Kind>(finding: Finding<K>, part: Part, answer: &Value) -> Finding<K> {
    let aggs = &answer["aggregations"];
    let listed = aggs[part.name()]["buckets"].as_array().map_or(0, Vec::len) as u64;
    match aggs[format!("{}_count", part.name())]["value"].as_u64() {
        Some(all) if all > listed => finding.in_all(part, all),
        _ => finding,
    }
}

/// `answer` is one to [`session_events_body`].
pub fn with_session_events<K: Kind>(mut finding: Finding<K>, answer: &Value) -> Finding<K> {
    finding.looked_up = true;
    let total = answer["hits"]["total"]["value"].as_u64().unwrap_or(0);
    if total == 0 {
        // The page of a session without events is empty: the filter goes too.
        const GONE: &str = "The events of this session are no longer stored.";
        return finding.filter(EventFilter::default()).missing_unless_set(Part::Events, GONE).missing_unless_set(Part::Sensors, GONE);
    }
    let aggs = &answer["aggregations"];
    let commands = aggs["commands"]["doc_count"].as_u64().unwrap_or(0);
    let hits = if commands > 0 { &aggs["commands"]["events"] } else { &aggs["events"] };
    let known = std::mem::take(&mut finding.refs.events);
    finding = finding.counted(total, "events the sensor recorded in this session").fact("Commands", commands);
    // Of a long session the lines an analysis names an indicator in come
    // first, so that they are among those kept; the others follow in order.
    let needles = crate::deciding::indicators(&finding.refs.facts);
    let lines: Vec<&Value> = hits["hits"]["hits"].as_array().into_iter().flatten().collect();
    let holds = |hit: &Value| {
        let honeypot = &hit["_source"]["honeypot"];
        ["canonical_command", "command", "input"].iter().any(|field| crate::deciding::named(text(&honeypot[*field]), &needles))
    };
    let first: Vec<&Value> = lines.iter().copied().filter(|hit| holds(hit)).take(crate::deciding::MOST).collect();
    let rest = lines.iter().copied().filter(|hit| !first.iter().any(|named| named["_id"] == hit["_id"]));
    for hit in first.iter().copied().chain(rest).take(20) {
        finding = finding.event(EventRef::from_hit(hit));
    }
    for event in known {
        finding = finding.event(event);
    }
    let sensors = bucket_keys(answer, "sensors");
    for sensor in &sensors {
        finding = finding.sensor(sensor);
    }
    for ip in bucket_keys(answer, "sources") {
        finding = finding.source(&ip);
    }
    for part in [Part::Sensors, Part::Sources] {
        finding = with_total(finding, part, answer);
    }
    let at = |name: &str| text(&aggs[name]["value_as_string"]).to_string();
    finding = finding.fact_at("First event", &at("first")).fact_at("Last event", &at("last"));
    if finding.has(Part::Sources) {
        finding = finding.found(Part::Sources);
    }
    finding.sensor_in_title().found(Part::Sensors).missing_unless_set(Part::Sensors, "The events of this session name no sensor.")
}

/// Control commands of one address to one sensor; `hits` are the events.
pub fn ot_command(ip: &str, sensor: &str, hits: &[&Value]) -> Finding {
    let severity = hits.iter().find_map(|hit| hit["_source"]["honeypot"]["canonical_severity"].as_str()).unwrap_or("");
    let command = hits.iter().map(|hit| text(&hit["_source"]["honeypot"]["canonical_command"])).find(|command| !command.is_empty()).unwrap_or("");
    let count = hits.len() as u64;
    let mut finding = Finding::new(AlertKind::OtCommand, &format!("{ip} via {sensor}"))
        .says(
            format!("Control command from {ip} to {sensor}"),
            "Requests from this address tried to write to or control an industrial device.",
        )
        .severity(severity, "Severity of the event")
        .link(events_page(&EventFilter { ip: ip.into(), sensor: sensor.into(), ..Default::default() }))
        .sensor(sensor)
        .source(ip)
        .rule(OT_TECHNIQUE)
        .filter(EventFilter { ip: ip.into(), sensor: sensor.into(), ..Default::default() })
        .counted(count, OT_COUNTED)
        .fact("Command", crate::secrets_boundary::redact_values(command));
    for hit in hits {
        finding = finding.event(EventRef::from_hit(hit)).session(session_of(&hit["_source"]));
    }
    // The newest event is the version: a new command asks again.
    let newest = hits.iter().map(|hit| text(&hit["_source"]["@timestamp"])).max().unwrap_or("");
    finding
        .to_look_up(newest)
        .missing_unless_set(Part::Sessions, "This sensor records no session.")
        .missing_unless_set(Part::Sources, "The address is one of our own.")
}

/// The events list for a filter it knows; empty for one it does not.
pub fn events_page(filter: &EventFilter) -> String {
    let parts: Vec<String> = [("ip", &filter.ip), ("sensor", &filter.sensor)]
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| format!("{name}={}", crate::services_control::urlencode(value)))
        .collect();
    if parts.is_empty() { String::new() } else { format!("/events?{}&since=all", parts.join("&")) }
}

pub fn log_stream(name: &str, size: &str, limit: &str, percent: i64, age: Duration) -> Finding {
    platform(
        AlertKind::LogStreamSize,
        name,
        format!("The log {name} has almost reached its limit"),
        format!("It holds {size} of {limit}. Reported from {percent}%. At the limit it should start a new file."),
    )
    .fact("Size", size)
    .fact("Limit", limit)
    .fact("Last written", format!("{} ago", span(age.as_secs())))
}

pub fn sandbox_validator() -> Finding {
    platform(
        AlertKind::SandboxValidator,
        "",
        "Requests for the Windows sandbox could not be checked".into(),
        "The check failed in the last 30 minutes. Look at honeypot-windows-sandbox-web-requests.service.".into(),
    )
    .fact("Service", "honeypot-windows-sandbox-web-requests.service")
}

/// Requests the dashboard wrote that no worker took.
pub fn handoff(kind: AlertKind, what: &str, waiting: i64, oldest: Duration) -> Finding {
    platform(
        kind,
        "",
        format!("Requests to {what} are not being picked up"),
        format!("{} waiting, the oldest for {}.", plural(waiting.max(0) as u64, "request is", "requests are"), span(oldest.as_secs())),
    )
    .affects(amount(waiting.max(0) as u64))
    .fact("Waiting", waiting)
    .fact("Oldest", span(oldest.as_secs()))
}

/// An analyser that has stopped working off its queue. `why` is a sentence.
pub fn worker_stopped(kind: AlertKind, what: &str, why: &str, queued: i64, running: i64) -> Finding {
    platform(kind, "", format!("{what} has stopped working"), why.to_string()).fact("Queued", queued).fact("Running", running)
}

pub fn queue_failed(kind: AlertKind, what: &str, failed: i64) -> Finding {
    let jobs = plural(failed.max(0) as u64, "job has", "jobs have");
    platform(kind, "", format!("{jobs} failed in {what}"), format!("{jobs} the state \"failed\" in the queue and got no result."))
        .affects(amount(failed.max(0) as u64))
        .fact("Failed", failed)
        .missing(Part::Records, "The queue's status says how many failed, not which.")
}

/// The sandbox's failed jobs, with the files its status names.
pub fn sandbox_failed(failed: i64, jobs: &[Value]) -> Finding {
    let mut finding = queue_failed(AlertKind::SandboxFailed, "the sandbox", failed);
    // The same file requested again is another job. The status names the
    // newest jobs only.
    let names: Vec<String> = jobs.iter().filter(|job| is_sha256(text(&job["sha256"]))).map(|job| format!("{} {}", text(&job["requested_at"]), text(&job["sha256"]))).collect();
    let listed = if (names.len() as i64) < failed { Listed::Newest } else { Listed::All };
    finding = finding.affects(Affected { names, listed, count: Some(failed.max(0) as u64), ..Default::default() });
    for job in jobs {
        let sha = text(&job["sha256"]);
        finding = finding.file(sha, "");
        if is_sha256(sha) {
            // A job of a run that hides its source names none.
            let (at, source) = (text(&job["requested_at"]), text(&job["source"]));
            let from = if source.is_empty() { at.to_string() } else { format!("{at} from {source}") };
            finding = finding.fact("Requested", from);
        }
    }
    if finding.has(Part::Files) {
        finding = finding.missing(Part::Records, "A failed job leaves no run to open. The files are named here.");
    }
    finding
}

pub fn payload_capture(row: &PayloadCaptureHealth) -> Finding {
    let sensor = row.sensor.as_str();
    // Zeek's extraction is a feed, not a sensor with a page.
    let link = if sensor.starts_with("zeek") { "/source-health".to_string() } else { page::sensor(sensor) };
    let mut finding = Finding::new(AlertKind::PayloadCapture, sensor)
        .says(
            format!("{} seen on {sensor} but not captured", plural(row.seen_not_captured, "download was", "downloads were")),
            "In the last 24 hours the sensor recorded these downloads, and no file arrived: the download failed, or the file is missing.",
        )
        .link(link)
        .sensor(sensor)
        .missing(Part::Events, "The check compares the downloads of 24 hours with the stored files. The page of the sensor lists its events.")
        .fact("Not captured", row.seen_not_captured)
        .fact("Files seen", row.seen_24h)
        .fact("Files captured", row.captured_24h);
    let files: Vec<&String> = row.missing.iter().filter(|name| !name.starts_with(UNNAMED)).collect();
    for hash in files.iter().take(10) {
        // Dionaea names a file by its MD5, which is no file reference.
        finding = if is_sha256(hash) { finding.file(hash, "") } else { finding.fact("Missing file (MD5)", hash) };
    }
    finding = finding.affects(Affected { names: row.missing.clone(), count: Some(row.seen_not_captured), ..Default::default() });
    finding.missing_unless_set(Part::Files, if files.is_empty() { "These downloads failed, so the files have no checksum." } else { "The sensor names these files by their MD5." })
}

/// Says of which missing files it is too early to tell: they do not open a
/// resolved alert by themselves.
pub fn still_arriving(mut finding: Finding, recent: &[String]) -> Finding {
    if let Some(affected) = finding.affected.as_mut() {
        (affected.minor, affected.names) = std::mem::take(&mut affected.names).into_iter().partition(|name| recent.contains(name));
    }
    finding
}

pub fn ghidra_error(ghidra: &Value) -> Finding {
    let sha = text(&ghidra["sha256"]);
    let error = ghidra["error"].as_str().filter(|error| !error.is_empty()).unwrap_or("The result gives no reason.");
    let finding = file(AlertKind::GhidraError, sha, sha)
        .says("Ghidra could not analyse a file", error)
        .link(page::record("ghidra", sha).unwrap_or_default())
        .record("ghidra", sha);
    with_deliveries(finding, "analysis", &ghidra["completed_at"])
}

/// `risky` is the triage's own rating; otherwise only crypto constants spoke.
pub fn ghidra_flagged(ghidra: &Value, risky: bool) -> Finding {
    let sha = text(&ghidra["sha256"]);
    let triage = &ghidra["ai_triage"];
    let count = |name: &str| ghidra[name].as_array().map_or(0, Vec::len);
    let finding = file(AlertKind::GhidraFlagged, sha, sha)
        .link(page::record("ghidra", sha).unwrap_or_default())
        .record("ghidra", sha)
        .fact("Family (guess)", text(&triage["family_guess"]))
        .fact("Crypto constants", count("findcrypt"))
        .fact("Imports", count("imports"));
    let finding = with_deliveries(finding, "analysis", &ghidra["completed_at"]);
    if risky {
        let level = text(&triage["risk_level"]).to_lowercase();
        finding
            .says(format!("Ghidra's triage rates a file {level}"), format!("A language model read the analysis and guessed the risk: {level}."))
            .severity(&level, format!("Language model {}, not verified", text(&triage["model"])))
    } else {
        finding.says("Ghidra found crypto constants in a file", "The file holds constants of known encryption methods.")
    }
}

pub fn github_verdict(github: &Value, threshold: i64) -> Finding {
    let sha = text(&github["sha256"]);
    let (malicious, total) = (github["verdict"]["malicious"].as_i64().unwrap_or(0), github["verdict"]["total"].as_i64().unwrap_or(0));
    let finding = file(AlertKind::GithubVerdict, sha, sha)
        .says(
            format!("{malicious} of {total} scanners call a file malicious"),
            format!("Reported from {threshold} scanners. The result is from the GitHub analysis."),
        )
        .link(page::record("github-analysis", sha).unwrap_or_default())
        .record("github-analysis", sha)
        .fact("Family", text(&github["family"]))
        .fact("Scanners", format!("{malicious} of {total}"));
    with_deliveries(finding, "analysis", &github["completed_at"])
}

pub fn ingestion(state: &str) -> Finding {
    let state = if state.is_empty() { "unreadable" } else { state };
    platform(
        AlertKind::Ingestion,
        "",
        "Filebeat does not answer".into(),
        format!("Filebeat brings the sensors' logs into Elasticsearch. Its state is \"{state}\"."),
    )
    .link("/source-health")
    .fact("State", state)
}

pub fn filebeat_loss(failed: i64, dropped: i64, active: i64) -> Finding {
    platform(
        AlertKind::FilebeatLoss,
        "",
        "Filebeat could not deliver some events".into(),
        format!("Since its start {failed} deliveries failed and {dropped} events were dropped. Failed ones are usually sent again."),
    )
    .affects(Affected {
        names: [("failed deliveries", failed), ("dropped events", dropped)].into_iter().filter(|(_, count)| *count > 0).map(|(name, _)| name.to_string()).collect(),
        count: Some(failed.max(0).saturating_add(dropped.max(0)) as u64),
        ..Default::default()
    })
    .link("/source-health")
    .fact("Failed", failed)
    .fact("Dropped", dropped)
    .fact("On the way", active)
}

pub fn ingest_lag(feed: &str, stalls: &[String], checked: usize) -> Finding {
    let mut finding = platform(
        AlertKind::IngestLag,
        feed,
        format!("The feed {feed} has stopped or slowed down"),
        format!("{} of {checked} indices: {}.", stalls.len(), stalls.join("; ")),
    )
    // A stall begins with the name of its index; the rest changes every time.
    .affects(Affected { names: stalls.iter().filter_map(|stall| stall.split_whitespace().next()).map(String::from).collect(), ..Default::default() })
    .link("/source-health");
    for stall in stalls {
        finding = finding.fact("Index", stall);
    }
    finding
}

pub fn delivery_lag(seconds: u64, sampled: usize, limit: Duration) -> Finding {
    let lag = span(seconds);
    platform(
        AlertKind::DeliveryLag,
        "",
        format!("Events arrive {lag} late"),
        format!("That is the middle value of the newest {sampled} events. Reported from {}.", span(limit.as_secs())),
    )
    .affects(amount(seconds))
    .link("/source-health")
    .fact("Delay", lag)
    .fact("Events checked", sampled)
}

/// An alert written before references were stored, as far as its key says what
/// it is about.
pub fn from_key(kind: AlertKind, subject: &str, message: &str, link: &str) -> Finding {
    let mut finding = Finding::new(kind, subject).says(kind.spec().label, message).link(if crate::finding::names_one_thing(link) { link } else { "" });
    finding = match kind {
        AlertKind::Yara => finding.file(subject, "").record("yara", subject),
        AlertKind::GhidraError | AlertKind::GhidraFlagged => finding.file(subject, "").record("ghidra", subject),
        AlertKind::GithubVerdict => finding.file(subject, "").record("github-analysis", subject),
        AlertKind::SandboxRisk => {
            let sha = link.strip_prefix("/payloads/").and_then(|rest| rest.split('/').next()).unwrap_or("");
            finding.file(sha, "").record("sandbox", subject)
        }
        AlertKind::LlmFlagged => finding.record("llm-analysis", subject),
        AlertKind::Campaign => finding.network(subject).record("campaigns", subject).link(page::record("campaigns", subject).unwrap_or_default()),
        AlertKind::SensorStale | AlertKind::PayloadCapture => finding.sensor(subject).link(page::sensor(subject)),
        AlertKind::OtCommand => match subject.split_once(" via ") {
            Some((ip, sensor)) => {
                let filter = EventFilter { ip: ip.into(), sensor: sensor.into(), ..Default::default() };
                finding.source(ip).sensor(sensor).link(events_page(&filter)).filter(filter)
            }
            None => finding,
        },
        _ => finding.missing(Part::Events, NO_EVENT),
    };
    if finding.has(Part::Files) {
        finding = finding.missing(Part::Events, ON_THE_FILE_PAGE);
    }
    for part in kind.spec().needs {
        if !finding.refs.missing.iter().any(|missing| missing.what == part.name()) {
            finding = finding.missing_unless_set(*part, BEFORE_REFERENCES);
        }
    }
    finding
}

/// The finding of an old alert whose analysis is not stored any more.
pub fn analysis_gone(kind: AlertKind, subject: &str, message: &str, link: &str) -> Finding {
    let mut finding = from_key(kind, subject, message, link);
    finding.refs.records.clear();
    finding.link.clear();
    for part in kind.spec().needs {
        finding = finding.missing_unless_set(*part, "The analysis is no longer stored.");
    }
    finding
}

/// The finding of an old alert: read again from its analysis where the key
/// names one that is still stored, otherwise from the key alone. `raised` is
/// when the alert was first seen, soon after its record was written.
pub async fn of_old_alert(state: &AppState, key: &str, message: &str, link: &str, raised: &str) -> Option<Finding> {
    let (kind, subject) = AlertKind::of_key(key)?;
    if kind != AlertKind::LlmFlagged {
        let finding = from_key(kind, subject, message, link).made_by("alert", raised);
        if !finding.has(Part::Files) {
            return Some(finding);
        }
        return Some(match look_up(state, finding.clone()).await {
            Ok(finding) => finding,
            Err(error) => {
                tracing::warn!(%error, "the events of an old alert's file could not be read");
                finding
            }
        });
    }
    let body = json!({"size": 1, "query": {"term": {"analysis_id": subject}}, "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]});
    let found = match state.es.search_index(&["llm-analysis"], body).await {
        Ok(found) => found,
        Err(error) => {
            tracing::warn!(%error, "an old alert's analysis could not be read");
            return Some(from_key(kind, subject, message, link).missing(Part::Records, "The analysis could not be read just now."));
        }
    };
    let Some(source) = found["hits"]["hits"][0].get("_source") else {
        return Some(analysis_gone(kind, subject, message, link));
    };
    let finding = llm_flagged(source);
    Some(match look_up(state, finding.clone()).await {
        Ok(finding) => finding,
        Err(error) => {
            tracing::warn!(%error, "an old alert's session could not be read");
            finding.missing(Part::Sensors, "The events of this session could not be read just now.")
        }
    })
}

#[cfg(test)]
#[path = "alert_findings_tests.rs"]
mod tests;
