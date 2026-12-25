//! `/api/v1/trail/{kind}/{id}`: from any finding to its events, sensor,
//! session, address and file, and from each of those back to every finding
//! that names it (APIARY#5328).
//!
//! Forward, a record is read once and turned into a [`Finding`]; `found_by`
//! is the way back. One call makes at most ten searches, each for an exact
//! value, with 20 rows and a time limit. A search that fails says so in
//! `missing` and leaves the rest of the answer as it is.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use futures::future::join_all;
use serde_json::{json, Value};

use crate::alert_detail::{described, stored_events, Zone};
use crate::alert_findings as findings;
use crate::events::{attacker_ip, suricata_noise_exclusion};
use crate::finding::{is_sha256, page, shorten, EventFilter, EventRef, Finding, Missing, Part, RecordKind};
use crate::trust::VerifiedActor;
use crate::AppState;

const ROWS: u64 = 20;

type Failed = (StatusCode, String);
type Record = Finding<RecordKind>;

fn bad_gateway(error: anyhow::Error) -> Failed {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn strings(value: &Value) -> Vec<&str> {
    value.as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

#[utoipa::path(
    get,
    path = "/api/v1/trail/{kind}/{id}",
    summary = "What one finding rests on, and every finding that names one event, session, address or file.",
    description = "The fields of GET /api/v1/alerts/{key} (without those of an alert's state), plus `id` and `found_by: {alerts, detections, analyses, anomalies, agent_campaigns, campaigns, attackers}`. Each part of `found_by` that applies to the kind is `{count, more, rows: [{id, title, severity, at, href, through}]}`, newest first, at most 20 rows; `more` says that there are more than `count`, and `through` how a row is related when it does not name the record itself. `severity` is empty where a record has none. A part that could not be read is left out and named in `missing`.",
    params(
        ("kind" = inline(String), Path, description = "llm-analysis, ml-anomaly, detection, agent-campaign, campaign, attacker, file, session, event or source. An alert has its own route."),
        ("id" = inline(String), Path, description = "The record's id: the analysis id, a campaign's network, a file's SHA-256, an address and so on. Percent-encoded."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "The id cannot be one of this kind.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such kind or record.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn trail(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    Path((kind, id)): Path<(String, String)>,
    Query(zone): Query<Zone>,
) -> Result<Json<Value>, Failed> {
    let Some(kind) = RecordKind::of_name(&kind) else { return Err((StatusCode::NOT_FOUND, "no such kind".into())) };
    let id = id.trim();
    // The stores write checksums in lower case.
    let id = if kind == RecordKind::File { id.to_ascii_lowercase() } else { id.to_string() };
    let fits = match kind {
        RecordKind::Source => id.parse::<std::net::IpAddr>().is_ok(),
        RecordKind::File => is_sha256(&id) || (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())),
        _ => !id.is_empty() && id.len() <= 512,
    };
    if !fits {
        return Err((StatusCode::BAD_REQUEST, "the id cannot be one of this kind".into()));
    }
    let (record, names) = forward(&state, kind, &id).await.map_err(bad_gateway)?;
    let Some(record) = record else { return Err((StatusCode::NOT_FOUND, "no such record".into())) };
    let subject = verified.as_ref().map(|Extension(actor)| actor.subject.as_str());
    let (stored, (found_by, mut unread), time) =
        tokio::join!(stored_events(&state, &record), back(&state, kind, &names), crate::preferences::time_display(&state, subject, zone.tz.as_deref()));
    let record = match &stored {
        Some(stored) => with_event_details(record, stored.values()),
        None => record,
    };
    let mut body = described(&explained(record), stored, &time);
    body["id"] = json!(id);
    body["found_by"] = found_by;
    if let Some(missing) = body["missing"].as_array_mut() {
        missing.append(&mut unread);
    }
    Ok(Json(body))
}

/// What a record is known by in the other stores.
#[derive(Default)]
struct Names {
    /// The record's own names.
    own: Vec<String>,
    /// What the network sensors and the rules call a session.
    flows: Vec<String>,
    /// Around the first and last event of a session. A flow's name comes back when
    /// the same two ports meet again, so it only counts between these.
    span: Option<(String, String)>,
    /// The session of an event.
    session: Vec<String>,
}

/// The record as a finding, and what it is known by.
async fn forward(state: &AppState, kind: RecordKind, id: &str) -> anyhow::Result<(Option<Record>, Names)> {
    let own = Names { own: vec![id.to_string()], ..Default::default() };
    let one = |index: &'static str, query: Value| async move {
        let body = json!({"size": 1, "timeout": "5s", "query": query, "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]});
        let mut answer = state.es.search_index(&[index], body).await?;
        anyhow::Ok(answer["hits"]["hits"].get_mut(0).map(Value::take))
    };
    let events = |body: Value| async move {
        let answer = state.es.search_index(&["honeypot-v2-*"], body).await?;
        anyhow::ensure!(crate::es::shards_failed(&answer) == 0, "the events were only partly read");
        anyhow::Ok(answer)
    };
    Ok(match kind {
        RecordKind::LlmAnalysis => {
            let hit = one("llm-analysis", json!({"term": {"analysis_id": id}})).await?;
            let Some(hit) = hit else { return Ok((None, own)) };
            let finding = findings::llm_flagged(&hit["_source"]);
            // Without its events the analysis is still worth showing.
            let finding = match findings::look_up(state, finding.clone()).await {
                Ok(finding) => finding,
                Err(error) => {
                    tracing::warn!(%error, "the events of an analysis could not be read");
                    finding.missing(Part::Sensors, "The events could not be read just now.")
                }
            };
            (Some(finding.as_kind(kind)), own)
        }
        RecordKind::MlAnomaly => (state.es.get_doc("ml-anomalies", id).await?.map(|source| ml_anomaly(id, &source)), own),
        RecordKind::Detection => {
            let hit = one("apiary-detections-v1", json!({"bool": {"filter": [{"ids": {"values": [id]}}], "must_not": [crate::detections::withdrawn()]}})).await?;
            (hit.map(|hit| detection(id, &hit["_source"])), own)
        }
        RecordKind::AgentCampaign => (state.es.get_doc("agent-intrusion-campaigns", id).await?.map(|source| agent_campaign(id, &source)), own),
        RecordKind::Campaign => {
            let Some(source) = state.es.get_doc("campaigns-v1", id).await? else { return Ok((None, own)) };
            let why = format!("Its score is {}: {}.", source["score"], text(&source["explanation"]));
            let mut record = findings::campaign(&source, 0).as_kind(kind).says(format!("Attack campaign from {id}"), why);
            match events_of(state, id, Some((text(&source["first"]), text(&source["last"])))).await {
                Ok(answer) => {
                    for hit in answer["hits"]["hits"].as_array().into_iter().flatten() {
                        record = record.event(EventRef::from_hit(hit));
                    }
                    for ip in findings::bucket_keys(&answer, "sources") {
                        record = record.source(&ip);
                    }
                    // The record only counts its addresses; the events name them.
                    if record.has(Part::Sources) {
                        record = record.found(Part::Sources);
                    }
                    if record.refs.events.is_empty() {
                        record = record.missing(Part::Events, "No event of this campaign is stored any more.");
                    }
                }
                // Without its events the campaign is still worth showing.
                Err(error) => {
                    tracing::warn!(%error, "the events of a campaign could not be read");
                    record = record.missing(Part::Events, "The events could not be read just now.");
                }
            }
            (Some(record), own)
        }
        RecordKind::Attacker => (state.es.get_doc("attackers-v1", id).await?.map(|source| attacker(id, &source)), own),
        RecordKind::File => {
            let names = crate::entity_details::file_names(state, id).await?;
            let answer = events(findings::delivery_body(&names.all)).await?;
            let sha256 = names.all.iter().find(|name| is_sha256(name)).map_or("", String::as_str);
            let record = Finding::new(kind, id)
                .says("A captured file", "This is where the file came from and what the analyses say about it.")
                .link(if sha256.is_empty() { String::new() } else { page::file(sha256) })
                .file(sha256, "")
                .missing_unless_set(Part::Files, "Only the MD5 of this file is known.");
            (Some(findings::with_delivery(record, &names, &answer)), Names { own: names.all, ..Default::default() })
        }
        RecordKind::Session => {
            let answer = events(findings::session_events_body(id)).await?;
            if answer["hits"]["total"]["value"].as_u64().unwrap_or(0) == 0 {
                return Ok((None, own));
            }
            let record = Finding::new(kind, id)
                .says("A recorded session", "Everything one connection did, from its first event to its last.")
                .link(page::session(id))
                .session(id)
                .filter(EventFilter { session: id.into(), ..Default::default() })
                .missing(Part::Sources, "The events of this session name no public address.");
            let record = findings::with_session_events(record, &answer);
            let flows = findings::bucket_keys(&answer, "flows");
            let reused = record.refs.sensors.iter().any(|sensor| findings::REUSED_IDS.contains(&sensor.as_str())) && flows.len() > 1;
            if reused || record.refs.sources.len() > 1 {
                let why = "The sensor used this id for several connections, so these events do not belong together. Each event names its own connection.";
                let count = record.event_count.unwrap_or(0);
                return Ok((Some(record.says("Several sessions with one id", why).counted(count, "events with this id")), own));
            }
            let at = |name: &str| text(&answer["aggregations"][name]["value_as_string"]).to_string();
            // The network sensors see a connection a little before the sensor
            // does, and report its end after it.
            let around = |at: String, margin: &str| if at.is_empty() { at } else { format!("{at}||{margin}") };
            (Some(record), Names { flows, span: Some((around(at("first"), "-1m"), around(at("last"), "+1m"))), ..own })
        }
        RecordKind::Event => {
            let answer = state.es.search(json!({"size": 1, "timeout": "5s", "query": {"ids": {"values": [id]}}})).await?;
            let hit = answer["hits"]["hits"].get(0);
            let session = hit.map(|hit| findings::session_of(&hit["_source"])).filter(|session| !session.is_empty());
            (hit.map(|hit| event(id, hit)), Names { session: session.into_iter().map(String::from).collect(), ..own })
        }
        RecordKind::Source => {
            let answer = events_of(state, id, None).await?;
            (Some(source(id, &answer)), own)
        }
    })
}

fn ml_anomaly(id: &str, source: &Value) -> Record {
    let sensor = text(&source["sensor"]);
    let what = match text(&source["event_type"]) {
        "" => "event".to_string(),
        kind => format!("{kind} event"),
    };
    let from = if sensor.is_empty() { String::new() } else { format!(" from {sensor}") };
    Finding::new(RecordKind::MlAnomaly, id)
        .says(format!("Unusual {what}{from}"), text(&source["explanation"]))
        .severity(text(&source["severity"]), "Score of the anomaly models")
        .link(page::record("ml-anomalies", id).unwrap_or_default())
        .event(EventRef {
            id: text(&source["source_event_id"]).into(),
            index: text(&source["source_index"]).into(),
            at: text(&source["@timestamp"]).into(),
            sensor: sensor.into(),
        })
        .sensor(sensor)
        .source(text(&source["src_ip"]))
        .counted(1, "event")
        .fact("Score", &source["composite_score"])
        .fact("Models", strings(&source["contributing_detectors"]).join(", "))
        .fact("Protocol", text(&source["proto"]))
        .fact("Flow", text(&source["community_id"]))
}

fn detection(id: &str, source: &Value) -> Record {
    let (rule, event) = (&source["rule"], &source["event"]);
    Finding::new(RecordKind::Detection, id)
        .says(text(&rule["title"]), Some(text(&rule["description"])).filter(|text| !text.is_empty()).unwrap_or("The rule has no description."))
        .severity(text(&rule["level"]), "Level of the Sigma rule")
        .link(format!("{}/detections", page::event(text(&event["id"]))))
        .event(EventRef { id: text(&event["id"]).into(), index: text(&event["index"]).into(), at: text(&source["@timestamp"]).into(), sensor: text(&event["sensor"]).into() })
        .sensor(text(&event["sensor"]))
        .session(text(&source["session"]["id"]))
        .source(text(&source["source"]["ip"]))
        .rule(text(&rule["id"]))
        .counted(1, "event")
        .fact("ATT&CK", strings(&rule["attack"]).join(", "))
        .fact("Rule by", text(&rule["author"]))
        .fact("Licence", text(&rule["license"]))
        .fact("Rule", text(&rule["id"]))
}

fn agent_campaign(id: &str, source: &Value) -> Record {
    let categories = strings(&source["matched_categories"]);
    let events = source["events"].as_array().cloned().unwrap_or_default();
    // The events a rule matched come first: they are the reason.
    let (matched, others): (Vec<&Value>, Vec<&Value>) = events.iter().partition(|event| event["matched_rules"].as_array().is_some_and(|rules| !rules.is_empty()));
    let why = matched.iter().map(|event| text(&event["matched_rules"][0]["reason"])).find(|reason| !reason.is_empty()).unwrap_or("The record gives no reason.");
    let mut record = Finding::new(RecordKind::AgentCampaign, id)
        .says(format!("Possible agent activity: {}", categories.join(", ")), why)
        .severity(text(&source["severity"]), "Fixed rules for agent activity, not verified")
        .link(page::record("agent-campaigns", id).unwrap_or_default())
        .counted(source["event_count"].as_u64().unwrap_or(events.len() as u64), "events of this activity")
        .fact_at("First event", text(&source["start"]))
        .fact_at("Last event", text(&source["end"]))
        .fact("Linked by", strings(&source["correlation_identifiers"]).join(", "));
    for event in matched.iter().chain(&others) {
        record = record.event(EventRef { id: text(&event["event_id"]).into(), index: text(&event["source_index"]).into(), at: text(&event["timestamp"]).into(), sensor: String::new() });
        for rule in event["matched_rules"].as_array().into_iter().flatten() {
            record = record.rule(text(&rule["rule"]));
        }
    }
    record
}

fn attacker(id: &str, source: &Value) -> Record {
    let addresses = strings(&source["ips"]);
    let mut record = Finding::new(RecordKind::Attacker, id)
        .says(
            format!("One attacker behind {} address{}", addresses.len(), if addresses.len() == 1 { "" } else { "es" }),
            "These addresses share tools, files or credentials.",
        )
        .link(page::record("attackers", id).unwrap_or_default())
        .counted(source["events"].as_u64().unwrap_or(0), "events from these addresses")
        .fact_at("First event", text(&source["first"]))
        .fact_at("Last event", text(&source["last"]))
        .fact("Verdicts", strings(&source["verdicts"]).join(", "))
        .fact("ATT&CK", strings(&source["techniques"]).join(", "));
    // Newest last in the store.
    for event in source["evidence"].as_array().into_iter().flatten().rev() {
        record = record.event(EventRef { id: text(&event["id"]).into(), at: text(&event["ts"]).into(), ..Default::default() });
    }
    for ip in addresses {
        record = record.source(ip);
    }
    for sensor in strings(&source["sensors"]) {
        record = record.sensor(sensor);
    }
    for hash in strings(&source["payloads"]) {
        record = record.file(hash, "");
    }
    record
}

fn event(id: &str, hit: &Value) -> Record {
    let source = &hit["_source"];
    let row = crate::events::row_from_hit(hit);
    let sensor = text(&source["event"]["sensor"]);
    let what = if row.detail.is_empty() { "The sensor recorded no more than this.".to_string() } else { shorten(&row.detail, 300) };
    Finding::new(RecordKind::Event, id)
        .says(if sensor.is_empty() { "An event".to_string() } else { format!("An event of {sensor}") }, what)
        .severity(row.severity.unwrap_or(""), "Severity of the event")
        .link(page::event(id))
        .event(EventRef::from_hit(hit))
        .file(text(&source["honeypot"]["canonical_shasum"]), "")
        .counted(1, "event")
}

/// The newest events of an address, or of a network in CIDR notation, if given
/// between two times.
fn source_body(ip: &str, span: Option<(&str, &str)>) -> Value {
    let mut filter = vec![json!({"term": {"source.ip": ip}})];
    filter.extend(span.map(|(first, last)| between(first, last)));
    let top = |field: &str| json!({"terms": {"field": field, "size": 10}});
    json!({
        "size": 10, "track_total_hits": true, "timeout": "5s", "sort": [{"@timestamp": {"order": "desc"}}], "_source": ["@timestamp", "event.sensor"],
        "query": {"bool": {"filter": filter, "must_not": suricata_noise_exclusion()}},
        "aggs": {"sensors": top("event.sensor"), "sessions": findings::own_sessions(), "flow_sessions": findings::flow_sessions(), "sources": top("source.ip"), "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}
    })
}

/// Events from the first time to the last, both included. A time that the
/// record does not have is no limit.
fn between(first: &str, last: &str) -> Value {
    let mut range = json!({});
    for (end, at) in [("gte", first), ("lte", last)] {
        if !at.is_empty() {
            range[end] = json!(at);
        }
    }
    json!({"range": {"@timestamp": range}})
}

async fn events_of(state: &AppState, ip: &str, span: Option<(&str, &str)>) -> anyhow::Result<Value> {
    let answer = state.es.search(source_body(ip, span)).await?;
    // Half an answer would show too few events as if they were all.
    anyhow::ensure!(crate::es::shards_failed(&answer) == 0 && answer["timed_out"] != json!(true), "the events were only partly read");
    Ok(answer)
}

fn source(ip: &str, answer: &Value) -> Record {
    let mut record = Finding::new(RecordKind::Source, ip)
        .says(format!("The address {ip}"), "This is what the address did and which findings name it.")
        .link(page::source(ip))
        .source(ip)
        .filter(EventFilter { ip: ip.into(), ..Default::default() })
        .counted(answer["hits"]["total"]["value"].as_u64().unwrap_or(0), "events from this address")
        .fact_at("First event", text(&answer["aggregations"]["first"]["value_as_string"]))
        .fact_at("Last event", text(&answer["aggregations"]["last"]["value_as_string"]))
        .missing_unless_set(Part::Sources, "This is one of our own addresses.")
        .missing_unless_set(Part::Facts, "No event of this address is stored.");
    for hit in answer["hits"]["hits"].as_array().into_iter().flatten() {
        record = record.event(EventRef::from_hit(hit));
    }
    for sensor in findings::bucket_keys(answer, "sensors") {
        record = record.sensor(&sensor);
    }
    for session in findings::session_keys(answer) {
        record = record.session(&session);
    }
    record.missing_unless_set(Part::Sensors, "No event of this address is stored.")
}

/// Adds the sensor, session and address the stored events name, for a record
/// that keeps only the events' ids.
fn with_event_details<'a>(mut record: Record, hits: impl Iterator<Item = &'a Value>) -> Record {
    if !matches!(record.kind, RecordKind::MlAnomaly | RecordKind::AgentCampaign | RecordKind::Event | RecordKind::Detection) {
        return record;
    }
    for hit in hits {
        let source = &hit["_source"];
        record = record.sensor(text(&source["event"]["sensor"])).source(&attacker_ip(source));
        // A sensor's own id and the flow's are two names of one session. The
        // first is the one its page is known by.
        let names = [&source["honeypot"]["session"], &source["honeypot"]["session_id"], &source["session"]["id"]].map(text);
        let name = findings::session_of(source);
        if !name.is_empty() {
            record.refs.sessions.retain(|known| known == name || !names.contains(&known.as_str()));
            record = record.session(name);
        }
    }
    record
}

/// A reason for each reference the record should have and has not.
fn explained(mut record: Record) -> Record {
    use crate::finding::Kind;
    for part in record.kind.needs() {
        if record.refs.missing.iter().any(|missing| missing.what == part.name()) {
            continue;
        }
        record = record.missing_unless_set(
            *part,
            match part {
                Part::Sessions => "Neither the record nor its stored events name a session. Many sensors record none.",
                Part::Sources => "Neither the record nor its stored events name a public address.",
                Part::Sensors => "Neither the record nor its stored events name a sensor.",
                Part::Events => "The record names no event.",
                _ => "The record does not have this.",
            },
        );
    }
    record
}

/// One search for the findings that name a record.
struct Search {
    part: &'static str,
    index: &'static str,
    time: &'static str,
    query: Value,
    row: fn(&str, &Value) -> Value,
}

fn row(id: &str, title: &str, severity: &str, at: &Value, href: String) -> Value {
    json!({"id": id, "title": shorten(title, 160), "severity": severity, "at": at, "href": href})
}

/// A store without a mapping of its own keeps the exact value in `.keyword`.
fn exact(field: &str, values: &[String]) -> Value {
    json!({"bool": {"should": [{"terms": {field: values}}, {"terms": {format!("{field}.keyword"): values}}], "minimum_should_match": 1}})
}

fn alerts(query: Value) -> Search {
    Search { part: "alerts", index: "dashboard-alert-state-v1", time: "LastSeen", query, row: |id, source| {
        let title = source["Title"].as_str().unwrap_or_else(|| text(&source["Message"]));
        row(id, title, text(&source["Severity"]), &source["LastSeen"], page::alert(id))
    } }
}

fn detections(query: Value) -> Search {
    let query = json!({"bool": {"filter": [query], "must_not": [crate::detections::withdrawn()]}});
    Search { part: "detections", index: "apiary-detections-v1", time: "@timestamp", query, row: |id, source| {
        row(id, text(&source["rule"]["title"]), text(&source["rule"]["level"]), &source["@timestamp"], format!("{}/detections", page::event(text(&source["event"]["id"]))))
    } }
}

fn analyses(query: Value) -> Search {
    let query = json!({"bool": {"filter": [query], "must_not": [{"terms": {"doc_type": ["report", "error"]}}]}});
    Search { part: "analyses", index: "llm-analysis", time: "@timestamp", query, row: |_, source| {
        let id = text(&source["analysis_id"]);
        row(id, text(&source["summary"]), text(&source["severity"]), &source["@timestamp"], page::record("llm-analysis", id).unwrap_or_default())
    } }
}

fn anomalies(query: Value) -> Search {
    Search { part: "anomalies", index: "ml-anomalies", time: "@timestamp", query, row: |id, source| {
        row(id, text(&source["explanation"]), text(&source["severity"]), &source["@timestamp"], page::record("ml-anomalies", id).unwrap_or_default())
    } }
}

fn agent_campaigns(query: Value) -> Search {
    Search { part: "agent_campaigns", index: "agent-intrusion-campaigns", time: "@timestamp", query, row: |id, source| {
        let title = strings(&source["matched_categories"]).join(", ");
        row(id, &title, text(&source["severity"]), &source["end"], page::record("agent-campaigns", id).unwrap_or_default())
    } }
}

fn campaigns(query: Value) -> Search {
    Search { part: "campaigns", index: "campaigns-v1", time: "last", query, row: |id, source| {
        row(id, &format!("{id}: {}", text(&source["explanation"])), "", &source["last"], page::record("campaigns", id).unwrap_or_default())
    } }
}

fn attackers(query: Value) -> Search {
    Search { part: "attackers", index: "attackers-v1", time: "last", query, row: |id, source| {
        let addresses = strings(&source["ips"]).into_iter().take(5).collect::<Vec<_>>().join(", ");
        row(id, &addresses, "", &source["last"], page::record("attackers", id).unwrap_or_default())
    } }
}

const THROUGH_SESSION: &str = "through its session";

/// Findings that name an event itself, and those that name its session. The
/// second are marked: they may be about another event of it.
fn named_or_through(event: Value, session: Value) -> Value {
    let marked = |query: Value, mark: &str| json!({"bool": {"filter": [query], "_name": mark}});
    json!({"bool": {"should": [marked(event, "event"), marked(session, THROUGH_SESSION)], "minimum_should_match": 1}})
}

/// How a hit is related to the record, if it does not name the record itself.
fn through(hit: &Value) -> &'static str {
    match strings(&hit["matched_queries"]).as_slice() {
        [THROUGH_SESSION] => THROUGH_SESSION,
        _ => "",
    }
}

/// The searches that lead back to a record, by what it is known by.
fn searches(kind: RecordKind, known: &Names) -> Vec<Search> {
    let names = &known.own;
    let field = |name: &str| json!({"terms": {name: names}});
    let marked = |mark: &str| names.iter().map(|name| format!("{mark}:{name}")).collect::<Vec<_>>();
    // An alert from before references were stored has the record in its key.
    // Two stores can use the same id, a file's checksum, for their records.
    let raised = |store: &str, prefixes: &[&str]| {
        let keys: Vec<String> = prefixes.iter().flat_map(|prefix| names.iter().map(move |name| format!("{prefix}{name}"))).collect();
        alerts(json!({"bool": {"should": [{"bool": {"filter": [field("Refs.records.id"), {"term": {"Refs.records.store": store}}]}}, {"ids": {"values": keys}}], "minimum_should_match": 1}}))
    };
    match kind {
        RecordKind::LlmAnalysis => vec![raised("llm-analysis", &["llm-analysis:flagged:"])],
        RecordKind::MlAnomaly => vec![raised("ml-anomalies", &[])],
        RecordKind::Detection => vec![raised("detections", &[])],
        RecordKind::AgentCampaign => vec![raised("agent-campaigns", &[])],
        RecordKind::Attacker => vec![raised("attackers", &[])],
        RecordKind::Campaign => vec![raised("campaigns", &["campaign:"])],
        RecordKind::File => vec![
            alerts(json!({"bool": {"should": [
                field("Refs.files.sha256"), field("Refs.files.md5"),
                {"ids": {"values": names.iter().flat_map(|name| ["yara:", "ghidra:flagged:", "ghidra:error:", "github-analysis:verdict:", "llm-analysis:flagged:"].map(|prefix| format!("{prefix}{name}"))).collect::<Vec<_>>()}}
            ], "minimum_should_match": 1}})),
            analyses(field("payload_sha256")),
            attackers(exact("payloads", names)),
        ],
        RecordKind::Session => vec![
            alerts(field("Refs.sessions")),
            detections({
                let ids: Vec<&String> = names.iter().chain(known.flows.iter().filter(|flow| !names.contains(flow))).collect();
                let mut filter = vec![json!({"terms": {"session.id": ids}})];
                filter.extend(known.span.as_ref().map(|(first, last)| between(first, last)));
                json!({"bool": {"filter": filter}})
            }),
            analyses(field("session_id")),
            agent_campaigns(exact("correlation_identifiers", &marked("session"))),
        ],
        RecordKind::Event => vec![
            alerts(named_or_through(field("Refs.events.id"), json!({"terms": {"Refs.sessions": known.session}}))),
            analyses(named_or_through(json!({"match_none": {}}), json!({"terms": {"session_id": known.session}}))),
            detections(field("event.id")),
            anomalies(field("source_event_id")),
            agent_campaigns(exact("events.event_id", names)),
        ],
        RecordKind::Source => {
            let networks: Vec<String> = names.iter().filter_map(|ip| crate::correlator::campaign_cidr(ip)).collect();
            vec![
                alerts(field("Refs.sources")),
                detections(field("source.ip")),
                analyses(field("src_ip")),
                anomalies(field("src_ip")),
                agent_campaigns(exact("correlation_identifiers", &marked("ip"))),
                campaigns(json!({"ids": {"values": networks}})),
                attackers(exact("ips", names)),
            ]
        }
    }
}

/// The findings that name the record, and a reason for each part that could
/// not be read.
async fn back(state: &AppState, kind: RecordKind, names: &Names) -> (Value, Vec<Value>) {
    let answers = join_all(searches(kind, names).into_iter().map(|search| async move {
        let body = json!({
            "size": ROWS, "timeout": "5s", "track_total_hits": 10_000, "query": search.query,
            "sort": [{search.time: {"order": "desc", "unmapped_type": "date"}}],
            "_source": {"excludes": ["Refs", "events", "evidence", "excerpt", "detection"]},
        });
        (search.part, search.row, state.es.search_index(&[search.index], body).await)
    }))
    .await;
    let (mut found, mut unread) = (json!({}), Vec::new());
    for (part, row, answer) in answers {
        match answer {
            Ok(answer) if crate::es::shards_failed(&answer) == 0 && answer["timed_out"] != json!(true) => {
                let hits = answer["hits"]["hits"].as_array().cloned().unwrap_or_default();
                found[part] = json!({
                    "count": answer["hits"]["total"]["value"].as_u64().unwrap_or(0),
                    "more": answer["hits"]["total"]["relation"] == json!("gte"),
                    "rows": hits.iter().map(|hit| {
                        let mut row = row(text(&hit["_id"]), &hit["_source"]);
                        row["through"] = json!(through(hit));
                        row
                    }).collect::<Vec<_>>(),
                });
            }
            other => {
                if let Err(error) = other {
                    tracing::warn!(%error, part, "the way back of a trail could not be read");
                }
                unread.push(json!(Missing { what: part.into(), why: "This could not be read just now.".into() }));
            }
        }
    }
    (found, unread)
}

#[cfg(test)]
#[path = "trail_tests.rs"]
mod tests;
