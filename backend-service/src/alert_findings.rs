//! What each check of the alert notifier says, as a [`Finding`]: one function
//! per kind, from the record or numbers the check read. No function here
//! decides whether to raise an alert; that stays in `worker.rs`.
//!
//! No password goes into a finding: its facts are free text, and a viewer's
//! answer loses passwords by the name of their field (`credential_view`).

use std::time::Duration;

use serde_json::{json, Value};

use crate::events::{any_of, suricata_noise_exclusion, SESSION_FIELDS};
use crate::finding::{is_sha256, page, AlertKind, EventFilter, EventRef, Finding, Kind, Part};
use crate::payload_seen::PayloadCaptureHealth;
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
fn span(seconds: u64) -> String {
    match (seconds / 86400, seconds % 86400 / 3600, seconds % 3600 / 60, seconds) {
        (0, 0, 0, seconds) => format!("{seconds} s"),
        (0, 0, minutes, _) => format!("{minutes} min"),
        (0, hours, 0, _) => format!("{hours} h"),
        (0, hours, minutes, _) => format!("{hours} h {minutes} min"),
        (days, 0, ..) => format!("{days} d"),
        (days, hours, ..) => format!("{days} d {hours} h"),
    }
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
        .fact("First event", first)
        .fact("Last event", last)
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
        .fact("Last event", last)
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
    let mut finding = Finding::new(AlertKind::ActivitySpike, "")
        .says(
            format!("{percent}% more events than the day before"),
            format!("{} in the last 24 hours, {} in the 24 hours before. Reported from 100% more.", plural(last, "event", "events"), crate::display::count(before)),
        )
        .filter(EventFilter { from, to, ..Default::default() })
        .counted(last, "events in 24 hours");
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
/// record it is built on was written anew.
fn with_deliveries(finding: Finding, version: &Value) -> Finding {
    if finding.has(Part::Files) { finding.to_look_up(text(version)) } else { finding }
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
        .fact("Scanned at", text(&yara["scanned_at"]));
    for rule in rules {
        finding = finding.rule(rule);
    }
    with_deliveries(finding, &yara["scanned_at"])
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
        .fact("Run finished", text(&source["@timestamp"]));
    with_deliveries(finding, &source["@timestamp"])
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
        .fact("Analysed at", text(&source["@timestamp"]))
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
        return with_deliveries(finding, &source["@timestamp"]);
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
    finding.to_look_up(text(&source["@timestamp"]))
}

/// The events of one session: the commands first of all, for they are what is
/// analysed.
pub fn session_events_body(session: &str) -> Value {
    let hits = |size: u64| json!({"top_hits": {"size": size, "sort": [{"@timestamp": {"order": "asc"}}], "_source": ["@timestamp", "event.sensor"]}});
    json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"bool": {"filter": [any_of(SESSION_FIELDS, session)], "must_not": suricata_noise_exclusion()}},
        "aggs": {
            "first": {"min": {"field": "@timestamp"}},
            "last": {"max": {"field": "@timestamp"}},
            "sensors": {"terms": {"field": "event.sensor", "size": 10}},
            "sources": {"terms": {"field": "source.ip", "size": 10}},
            "flows": {"terms": {"field": "session.id", "size": 10}},
            "commands": {"filter": {"term": {"honeypot.eventid": "cowrie.command.input"}}, "aggs": {"events": hits(20)}},
            "events": hits(5)
        }
    })
}

/// Adds what the stored events say about the finding's session, file or silent
/// sensor. An error leaves the finding to be looked up on a later pass.
pub async fn look_up(state: &AppState, finding: Finding) -> anyhow::Result<Finding> {
    let whole = |answer: Value| {
        anyhow::ensure!(crate::es::shards_failed(&answer) == 0, "the events were only partly read");
        Ok(answer)
    };
    if finding.kind == AlertKind::SensorStale {
        let body = json!({"size": 1, "track_total_hits": false, "sort": [{"@timestamp": {"order": "desc"}}], "_source": ["@timestamp", "event.sensor"],
            "query": {"bool": {"filter": [{"term": {"event.sensor": finding.subject}}, {"range": {"@timestamp": {"gte": "now-49h"}}}],
                               "must_not": [crate::es::internal_probe_exclusion()]}}});
        let answer = whole(state.es.search_index(&["honeypot-v2-*", "suricata-v2-*"], body).await?)?;
        return Ok(with_last_event(finding, &answer));
    }
    if let Some(session) = finding.refs.sessions.first().filter(|_| finding.kind == AlertKind::LlmFlagged).cloned() {
        let answer = whole(state.es.search_index(&["honeypot-v2-*"], session_events_body(&session)).await?)?;
        return Ok(with_session_events(finding, &answer));
    }
    let Some(file) = finding.refs.files.first().cloned() else { return Ok(finding) };
    let names = crate::entity_details::file_names(state, &file.sha256).await?;
    let answer = whole(state.es.search_index(&["honeypot-v2-*"], delivery_body(&names)).await?)?;
    Ok(with_delivery(finding, &names, &answer))
}

fn with_last_event(mut finding: Finding, answer: &Value) -> Finding {
    finding.looked_up = true;
    match answer["hits"]["hits"].as_array().and_then(|hits| hits.first()) {
        Some(hit) => finding.event(EventRef::from_hit(hit)),
        None => finding,
    }
}

/// The newest events that delivered a file, by any of its names.
pub fn delivery_body(names: &[String]) -> Value {
    let top = |field: &str, size: u64| json!({"terms": {"field": field, "size": size}});
    json!({
        "size": 10,
        "track_total_hits": true,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": ["@timestamp", "event.sensor"],
        "query": {"bool": {"filter": [{"terms": {"honeypot.canonical_shasum": names}}], "must_not": suricata_noise_exclusion()}},
        "aggs": {
            "first": {"min": {"field": "@timestamp"}},
            "last": {"max": {"field": "@timestamp"}},
            "sensors": top("event.sensor", 10),
            "sources": top("source.ip", 20),
            "sessions": top("honeypot.session", 10),
            "flow_sessions": flow_sessions()
        }
    })
}

/// The sessions of the sensors that write no `honeypot.session` and name them
/// in `session.id` only (Conpot). Where a sensor writes both, as Cowrie does,
/// the second is another id of the same session.
pub fn flow_sessions() -> Value {
    json!({"filter": {"bool": {"must_not": [{"exists": {"field": "honeypot.session"}}]}}, "aggs": {"ids": {"terms": {"field": "session.id", "size": 10}}}})
}

/// The sessions of an answer to `sessions` and [`flow_sessions`].
pub fn session_keys(answer: &Value) -> Vec<String> {
    let flows = answer["aggregations"]["flow_sessions"]["ids"]["buckets"].as_array();
    let flows = flows.into_iter().flatten().filter_map(|bucket| bucket["key"].as_str().map(String::from));
    bucket_keys(answer, "sessions").into_iter().chain(flows).take(10).collect()
}

pub fn bucket_keys(answer: &Value, name: &str) -> Vec<String> {
    answer["aggregations"][name]["buckets"].as_array().into_iter().flatten().filter_map(|bucket| bucket["key"].as_str().map(String::from)).collect()
}

pub fn with_delivery<K: Kind>(mut finding: Finding<K>, names: &[String], answer: &Value) -> Finding<K> {
    finding.looked_up = true;
    if let (Some(file), Some(md5)) = (finding.refs.files.first_mut(), names.iter().find(|name| name.len() == 32)) {
        file.md5 = md5.clone();
    }
    let total = answer["hits"]["total"]["value"].as_u64().unwrap_or(0);
    if total == 0 {
        const NONE: &str = "No stored event names this file. The events are only kept for some weeks, and a file that was uploaded by hand has none.";
        for part in [Part::Sensors, Part::Sources, Part::Events] {
            finding = finding.missing(part, NONE);
        }
        return finding;
    }
    finding = finding.found(Part::Events).found(Part::Sensors).found(Part::Sources).counted(total, "events that delivered this file");
    for hit in answer["hits"]["hits"].as_array().into_iter().flatten() {
        finding = finding.event(EventRef::from_hit(hit));
    }
    for sensor in bucket_keys(answer, "sensors") {
        finding = finding.sensor(&sensor);
    }
    for ip in bucket_keys(answer, "sources") {
        finding = finding.source(&ip);
    }
    for session in session_keys(answer) {
        finding = finding.session(&session);
    }
    let aggs = &answer["aggregations"];
    finding
        .fact("First delivery", text(&aggs["first"]["value_as_string"]))
        .fact("Last delivery", text(&aggs["last"]["value_as_string"]))
        .missing_unless_set(Part::Sessions, "The sensors that received this file record no session.")
        .missing_unless_set(Part::Sources, "The events name no public address.")
}

pub fn with_session_events<K: Kind>(mut finding: Finding<K>, answer: &Value) -> Finding<K> {
    finding.looked_up = true;
    let total = answer["hits"]["total"]["value"].as_u64().unwrap_or(0);
    if total == 0 {
        // The page of a session without events is empty: the filter goes too.
        const GONE: &str = "The events of this session are no longer stored.";
        return finding.filter(EventFilter::default()).missing(Part::Events, GONE).missing_unless_set(Part::Sensors, GONE);
    }
    let aggs = &answer["aggregations"];
    let commands = aggs["commands"]["doc_count"].as_u64().unwrap_or(0);
    let hits = if commands > 0 { &aggs["commands"]["events"] } else { &aggs["events"] };
    finding = finding.counted(total, "events of this session").fact("Commands", commands);
    for hit in hits["hits"]["hits"].as_array().into_iter().flatten() {
        finding = finding.event(EventRef::from_hit(hit));
    }
    let sensors = bucket_keys(answer, "sensors");
    for sensor in &sensors {
        finding = finding.sensor(sensor);
    }
    for ip in bucket_keys(answer, "sources") {
        finding = finding.source(&ip);
    }
    let at = |name: &str| text(&aggs[name]["value_as_string"]).to_string();
    finding = finding.fact("First event", at("first")).fact("Last event", at("last"));
    if let [sensor] = sensors.as_slice() {
        finding.title = finding.title.replacen(" in a session", &format!(" in a {sensor} session"), 1);
    }
    if finding.has(Part::Sources) {
        finding = finding.found(Part::Sources);
    }
    finding.found(Part::Sensors).missing_unless_set(Part::Sensors, "The events of this session name no sensor.")
}

/// Control commands of one address to one sensor; `hits` are the events.
pub fn ot_command(ip: &str, sensor: &str, hits: &[&Value]) -> Finding {
    let severity = hits.iter().find_map(|hit| hit["_source"]["honeypot"]["canonical_severity"].as_str()).unwrap_or("");
    let command = hits.iter().map(|hit| text(&hit["_source"]["honeypot"]["canonical_command"])).find(|command| !command.is_empty()).unwrap_or("");
    let count = hits.len() as u64;
    let mut finding = Finding::new(AlertKind::OtCommand, &format!("{ip} via {sensor}"))
        .says(
            format!("Control command from {ip} to {sensor}"),
            format!("{} tried to write to or control an industrial device.", plural(count, "request", "requests")),
        )
        .severity(severity, "Severity of the event")
        .link(events_page(&EventFilter { ip: ip.into(), sensor: sensor.into(), ..Default::default() }))
        .sensor(sensor)
        .source(ip)
        .rule("T1692.001")
        .filter(EventFilter { ip: ip.into(), sensor: sensor.into(), ..Default::default() })
        .counted(count, "control commands in 10 minutes")
        .fact("Command", crate::secrets_boundary::redact_values(command));
    for hit in hits {
        let honeypot = &hit["_source"]["honeypot"];
        let session = [&honeypot["session"], &honeypot["session_id"], &hit["_source"]["session"]["id"]].into_iter().map(text).find(|id| !id.is_empty()).unwrap_or("");
        finding = finding.event(EventRef::from_hit(hit)).session(session);
    }
    finding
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
        .fact("Failed", failed)
        .missing(Part::Records, "The queue's status says how many failed, not which.")
}

/// The sandbox's failed jobs, with the files its status names.
pub fn sandbox_failed(failed: i64, jobs: &[Value]) -> Finding {
    let mut finding = queue_failed(AlertKind::SandboxFailed, "the sandbox", failed);
    for job in jobs {
        let sha = text(&job["sha256"]);
        finding = finding.file(sha, "");
        if is_sha256(sha) {
            finding = finding.fact("Requested", format!("{} from {}", text(&job["requested_at"]), text(&job["source"])));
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
        .filter(EventFilter { sensor: sensor.into(), ..Default::default() })
        .fact("Not captured", row.seen_not_captured)
        .fact("Files seen", row.seen_24h)
        .fact("Files captured", row.captured_24h);
    for hash in &row.missing {
        // Dionaea names a file by its MD5, which is no file reference.
        finding = if is_sha256(hash) { finding.file(hash, "") } else { finding.fact("Missing file (MD5)", hash) };
    }
    finding.missing_unless_set(Part::Files, if row.missing.is_empty() { "These downloads failed, so the files have no checksum." } else { "The sensor names these files by their MD5." })
}

pub fn ghidra_error(ghidra: &Value) -> Finding {
    let sha = text(&ghidra["sha256"]);
    let error = ghidra["error"].as_str().filter(|error| !error.is_empty()).unwrap_or("The result gives no reason.");
    let finding = file(AlertKind::GhidraError, sha, sha)
        .says("Ghidra could not analyse a file", error)
        .link(page::record("ghidra", sha).unwrap_or_default())
        .record("ghidra", sha);
    with_deliveries(finding, &ghidra["completed_at"])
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
    let finding = with_deliveries(finding, &ghidra["completed_at"]);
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
    with_deliveries(finding, &github["completed_at"])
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
/// names one that is still stored, otherwise from the key alone.
pub async fn of_old_alert(state: &AppState, key: &str, message: &str, link: &str) -> Option<Finding> {
    let (kind, subject) = AlertKind::of_key(key)?;
    if kind != AlertKind::LlmFlagged {
        let finding = from_key(kind, subject, message, link);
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
