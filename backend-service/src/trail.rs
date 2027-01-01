//! `/api/v1/trail/{kind}/{id}`: from any finding to its events, sensor,
//! session, address and file, and from each of those back to every finding
//! that names it (APIARY#5328).
//!
//! Forward, a record is read once and turned into a [`Finding`]; `found_by`
//! is the way back. One call makes at most fourteen searches, each for an exact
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
use crate::correlator::{campaign_window_query, HONEYPOT_INDEX_PATTERN};
use crate::events::{attacker_ip, suricata_noise_exclusion};
use crate::finding::{is_sha256, moment, page, shorten, EventFilter, EventRef, Finding, Missing, Part, RecordKind};
use crate::session_scope::{self, SessionScope};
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
    description = "The fields of GET /api/v1/alerts/{key} (without those of an alert's state), plus `id` and `found_by: {alerts, detections, analyses, anomalies, agent_campaigns, campaigns, attackers}`. Each part of `found_by` that applies to the kind is `{count, more, rows: [{id, title, severity, at, href, through}]}`, newest first, at most 20 rows; `more` says that there are more than `count`, and `through` how a row is related when it does not name the record itself: `through its session`, `through one of its sessions`, `through its file`, `through its network flow` or `through its network`. A session id that stands for several sessions says so in `title` and `reason`, and each entry of `sessions` then also has `sensor`, `ip`, `first`, `last` and `events`. `severity` is empty where a record has none. A part that could not be read is left out and named in `missing`.",
    params(
        ("kind" = inline(String), Path, description = "llm-analysis, ml-anomaly, detection, agent-campaign, campaign, attacker, file, session, event, source or sensor. An alert has its own route."),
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
    let (kind, id) = asked_for(&kind, &id)?;
    let (record, names) = forward(&state, kind, &id).await.map_err(bad_gateway)?;
    let Some(record) = record else { return Err((StatusCode::NOT_FOUND, "no such record".into())) };
    let subject = verified.as_ref().map(|Extension(actor)| actor.subject.as_str());
    let (stored, (found_by, mut unread), time) =
        tokio::join!(stored_events(&state, &record), back(&state, kind, &names), crate::preferences::time_display(&state, subject, zone.tz.as_deref()));
    let record = match &stored {
        Some(stored) => with_event_details(record, stored.values()),
        None => record,
    };
    let record = at_its_time(&state, record).await;
    let mut body = described(&explained(record), stored, &time);
    body["id"] = json!(id);
    if names.several {
        body["sessions"] = json!(names.sessions);
        body["counts"]["sessions"] = json!({"count": names.session_count, "more": names.session_count > names.sessions.len() as u64});
    }
    body["found_by"] = found_by;
    if let Some(missing) = body["missing"].as_array_mut() {
        missing.append(&mut unread);
    }
    Ok(Json(body))
}

/// The kind and id of an address, or why it cannot be one.
fn asked_for(kind: &str, id: &str) -> Result<(RecordKind, String), Failed> {
    let Some(kind) = RecordKind::of_name(kind) else { return Err((StatusCode::NOT_FOUND, "no such kind".into())) };
    let id = id.trim();
    // The stores write checksums in lower case.
    let id = if kind == RecordKind::File { id.to_ascii_lowercase() } else { id.to_string() };
    let fits = match kind {
        RecordKind::Source => id.parse::<std::net::IpAddr>().is_ok(),
        RecordKind::File => is_sha256(&id) || (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())),
        RecordKind::Sensor => !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        _ => !id.is_empty() && id.len() <= 512,
    };
    if !fits {
        return Err((StatusCode::BAD_REQUEST, "the id cannot be one of this kind".into()));
    }
    Ok((kind, id))
}

/// How many rows one page of a part holds.
const PAGE: u64 = 50;

#[derive(serde::Deserialize, Default)]
pub struct Older {
    pub after: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/trail/{kind}/{id}/{part}",
    summary = "Every finding of one part of `found_by`, a page at a time.",
    description = "`{count, more, rows, next}`: the rows as in `found_by` of GET /api/v1/trail/{kind}/{id}, newest first, 50 a page. `next` is the cursor of the older rows, or null when there are none; send it as `after`.",
    params(
        ("kind" = inline(String), Path, description = "As for the trail."),
        ("id" = inline(String), Path, description = "As for the trail."),
        ("part" = inline(String), Path, description = "A key of `found_by`, such as alerts."),
        ("after" = inline(Option<String>), Query, description = "The `next` cursor of the page before. A cursor older than two minutes is answered 410."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "The id cannot be one of this kind, or the cursor is not one of this list.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such kind, record or part.", body = String, content_type = "text/plain"),
        (status = 410, description = "The cursor's snapshot has expired; start the list again.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn older(State(state): State<AppState>, Path((kind, id, part)): Path<(String, String, String)>, Query(older): Query<Older>) -> Result<Json<Value>, Failed> {
    let (kind, id) = asked_for(&kind, &id)?;
    let after = older.after.as_deref().filter(|cursor| !cursor.is_empty());
    if let Some(cursor) = after {
        crate::store_window::check_cursor_shape(cursor).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    }
    let (record, names) = forward(&state, kind, &id).await.map_err(bad_gateway)?;
    if record.is_none() {
        return Err((StatusCode::NOT_FOUND, "no such record".into()));
    }
    let Some(search) = searches(kind, &names).into_iter().find(|search| search.part == part) else {
        return Err((StatusCode::NOT_FOUND, "no such part for this kind".into()));
    };
    let page = state.es.search_cursor(&[search.index], found_body(&search), PAGE, after).await.map_err(crate::stores::store_error)?;
    Ok(Json(json!({
        "count": page.total,
        "more": page.total >= 10_000,
        "rows": rows(&page.hits, search.row),
        "next": page.next,
    })))
}

/// What a record is known by in the other stores.
#[derive(Default)]
struct Names {
    /// The record's own names.
    own: Vec<String>,
    /// The session that is asked for, or that of an event. Without an `id`
    /// there is none.
    session: SessionScope,
    /// The names of the file an event delivered.
    file: Vec<String>,
}

impl std::ops::Deref for Names {
    type Target = SessionScope;
    fn deref(&self) -> &SessionScope {
        &self.session
    }
}

impl Names {
    /// What a finding calls the session: its sensor's id and the id asked for.
    fn of_session(&self) -> Vec<&String> {
        let several = self.session.several;
        let mut names: Vec<&String> = [&self.session.id].into_iter().chain(self.session.own.iter().filter(|_| !several)).collect();
        names.sort();
        names.dedup();
        names
    }

    /// Names that say less: the flows of the session, or the sessions below
    /// the id.
    fn beside(&self) -> (&'static str, Vec<&String>) {
        let own = self.of_session();
        let (mark, names): (_, Vec<&String>) = if self.session.several {
            (THROUGH_ONE, self.session.own.iter().chain(self.session.sessions.iter().map(|session| &session.id)).collect())
        } else {
            (THROUGH_FLOW, self.session.flows.iter().collect())
        };
        let mut names: Vec<&String> = names.into_iter().filter(|name| !own.contains(name)).collect();
        names.sort();
        names.dedup();
        (mark, names)
    }
}

/// How a finding is related to a record that it does not name itself.
const THROUGH_SESSION: &str = "through its session";
const THROUGH_ONE: &str = "through one of its sessions";
const THROUGH_FLOW: &str = "through its network flow";
const THROUGH_FILE: &str = "through its file";
const THROUGH_NETWORK: &str = "through its network";
const THROUGH: &[&str] = &[THROUGH_SESSION, THROUGH_ONE, THROUGH_FILE, THROUGH_FLOW, THROUGH_NETWORK];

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
            match campaign_events(state, id, text(&source["first"]), text(&source["last"])).await {
                Ok(answer) => {
                    for hit in answer["hits"]["hits"].as_array().into_iter().flatten() {
                        record = record.event(EventRef::from_hit(hit));
                    }
                    for ip in findings::bucket_keys(&answer, "sources") {
                        record = record.source(&ip);
                    }
                    record = findings::with_total(record, Part::Sources, &answer);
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
            let answer = events(findings::delivery_body(&names.all, None)).await?;
            let sha256 = names.all.iter().find(|name| is_sha256(name)).map_or("", String::as_str);
            let record = Finding::new(kind, id)
                .says("A captured file", "This is where the file came from and what the analyses say about it.")
                .link(if sha256.is_empty() { String::new() } else { page::file(sha256) })
                .file(sha256, "")
                .missing_unless_set(Part::Files, NO_SHA256);
            (Some(findings::with_delivery(record, &names, &answer)), Names { own: names.all, ..Default::default() })
        }
        RecordKind::Session => {
            let scope = session_scope::resolve(state, id).await?;
            if !scope.known {
                return Ok((None, own));
            }
            let answer = state.es.search(findings::session_events_body(scope.clause())).await?;
            whole(&answer)?;
            let (title, why) = match (scope.several, scope.note) {
                (true, note) => ("Several sessions with one id", note),
                (false, "") => ("A recorded session", "Everything one connection did, from its first event to its last."),
                (false, note) => ("A recorded session", note),
            };
            let record = Finding::new(kind, id)
                .link(page::session(id))
                .session(scope.name())
                .filter(EventFilter { session: id.into(), ..Default::default() })
                .missing(Part::Sources, "The events of this session name no public address.");
            let record = findings::with_session_events(record, &answer).says(title, why);
            let count = record.event_count.unwrap_or(0);
            let record = record.counted(count, if scope.several { "events with this id" } else { "events of this session" });
            (Some(record), Names { session: scope, ..own })
        }
        RecordKind::Event => {
            let answer = state.es.search(json!({"size": 1, "timeout": "5s", "query": {"ids": {"values": [id]}}})).await?;
            let Some(hit) = answer["hits"]["hits"].get(0) else { return Ok((None, own)) };
            let source = &hit["_source"];
            let (session, checksum) = (session_scope::session_of(source), text(&source["honeypot"]["canonical_shasum"]));
            let (session, file) = tokio::join!(session_at(state, session, text(&source["@timestamp"])), names_of_file(state, checksum));
            let mut record = event(id, hit);
            if !session.id.is_empty() {
                record = record.session(session.name());
            }
            if !checksum.is_empty() {
                let of_length = |length: usize| file.iter().find(|name| name.len() == length).map_or("", String::as_str);
                record = record.file(of_length(64), of_length(32)).missing_unless_set(Part::Files, NO_SHA256);
            }
            (Some(record), Names { session, file, ..own })
        }
        RecordKind::Source => {
            let answer = events_of(state, id).await?;
            (Some(source(id, &answer)), own)
        }
        RecordKind::Sensor => {
            let record = Finding::new(kind, id)
                .says(format!("The sensor {id}"), "The findings that name this sensor.")
                .link(page::sensor(id))
                .sensor(id);
            (Some(record), own)
        }
    })
}

const NO_SHA256: &str = "The payload inventory does not know this file. Only the checksum in the event is known.";

fn whole(answer: &Value) -> anyhow::Result<()> {
    anyhow::ensure!(crate::es::shards_failed(answer) == 0 && answer["timed_out"] != json!(true), "the events were only partly read");
    Ok(())
}

/// The session of an event, by the name in it and its time. If the look-up
/// fails, the name alone.
async fn session_at(state: &AppState, name: &str, at: &str) -> SessionScope {
    if name.is_empty() {
        return SessionScope::default();
    }
    session_scope::resolve_at(state, name, at).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "the session of an event could not be looked up");
        SessionScope { id: name.into(), ..Default::default() }
    })
}

/// Every name of the file an event delivered, the event's own if the inventory
/// cannot be read.
async fn names_of_file(state: &AppState, checksum: &str) -> Vec<String> {
    if checksum.is_empty() {
        return Vec::new();
    }
    crate::entity_details::file_names(state, checksum).await.map(|names| names.all).unwrap_or_else(|error| {
        tracing::warn!(%error, "the file of an event could not be looked up");
        vec![checksum.into()]
    })
}

/// Rule matches and anomalies name the flow of their event. This names the
/// session that was going on when the event happened.
async fn at_its_time(state: &AppState, mut record: Record) -> Record {
    let (RecordKind::MlAnomaly | RecordKind::Detection, [named], Some(event)) = (record.kind, record.refs.sessions.as_slice(), record.refs.events.first()) else {
        return record;
    };
    let session = session_at(state, named, &event.at).await.name().to_string();
    record.refs.sessions = vec![session];
    record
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
    for ip in &addresses {
        record = record.source(ip);
    }
    for sensor in strings(&source["sensors"]) {
        record = record.sensor(sensor);
    }
    let files = strings(&source["payloads"]);
    for hash in &files {
        record = record.file(hash, "");
    }
    // The record names them all: a list that is cut can say how many.
    let public = addresses.iter().filter(|ip| !crate::events::is_fleet_address(ip)).count();
    for (part, all) in [(Part::Sources, public), (Part::Sensors, strings(&source["sensors"]).len()), (Part::Files, files.iter().filter(|hash| is_sha256(hash)).count())] {
        record = record.in_all(part, all as u64);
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
        .counted(1, "event")
}

/// The newest events of an address, or of a network in CIDR notation.
fn source_body(ip: &str) -> Value {
    let top = |field: &str, size: u64| json!({"terms": {"field": field, "size": size}});
    json!({
        "size": 10, "track_total_hits": true, "timeout": "5s", "sort": [{"@timestamp": {"order": "desc"}}], "_source": ["@timestamp", "event.sensor"],
        "query": {"bool": {"filter": [{"term": {"source.ip": ip}}], "must_not": suricata_noise_exclusion()}},
        "aggs": {"sensors": top("event.sensor", 10), "sensors_count": findings::count_of("event.sensor"),
                 "sources": top("source.ip", 20), "sources_count": findings::count_of("source.ip"),
                 "sessions": findings::own_sessions(), "flow_sessions": findings::flow_sessions(),
                 "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}
    })
}

async fn events_of(state: &AppState, ip: &str) -> anyhow::Result<Value> {
    let answer = state.es.search(source_body(ip)).await?;
    // Half an answer would show too few events as if they were all.
    whole(&answer)?;
    Ok(answer)
}

/// The newest events a campaign counted: those of the sensors, with the
/// correlator's own query.
async fn campaign_events(state: &AppState, cidr: &str, first: &str, last: &str) -> anyhow::Result<Value> {
    let (Some(first), Some(last)) = (moment(first), moment(last)) else { anyhow::bail!("the campaign has no first and last event") };
    let mut body = source_body(cidr);
    body["query"] = campaign_window_query(first, last, Some(json!({"term": {"source.ip": cidr}})));
    let answer = state.es.search_index(&[HONEYPOT_INDEX_PATTERN], body).await?;
    whole(&answer)?;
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
    record = findings::with_total(findings::with_sessions(record, &answer["aggregations"]), Part::Sensors, answer);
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
        let name = session_scope::session_of(source);
        // An event's session is already the one of its time.
        if !name.is_empty() && (record.kind != RecordKind::Event || record.refs.sessions.is_empty()) {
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

/// Findings of any of these queries. One with a mark says how the finding is
/// related; one without names the record itself.
fn any_related(queries: Vec<(&str, Value)>) -> Value {
    let marked: Vec<Value> = queries.into_iter().map(|(mark, query)| json!({"bool": {"filter": [query], "_name": mark}})).collect();
    json!({"bool": {"should": marked, "minimum_should_match": 1}})
}

/// How a hit is related to the record, if it does not name the record itself.
fn through(hit: &Value) -> &'static str {
    let names = strings(&hit["matched_queries"]);
    if names.contains(&ITSELF) { "" } else { THROUGH.iter().find(|mark| names.contains(mark)).unwrap_or(&"") }
}

const ITSELF: &str = "itself";

/// The alerts about a file with these names. One from before references were
/// stored has the checksum in its key.
pub(crate) fn file_alerts(names: &[String]) -> Value {
    let keys: Vec<String> = names.iter().flat_map(|name| ["yara:", "ghidra:flagged:", "ghidra:error:", "github-analysis:verdict:", "llm-analysis:flagged:"].map(|prefix| format!("{prefix}{name}"))).collect();
    json!({"bool": {"should": [{"terms": {"Refs.files.sha256": names}}, {"terms": {"Refs.files.md5": names}}, {"ids": {"values": keys}}], "minimum_should_match": 1}})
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
            alerts(file_alerts(names)),
            analyses(field("payload_sha256")),
            attackers(exact("payloads", names)),
        ],
        RecordKind::Session => {
            let (mark, others) = known.beside();
            let related = |field: &str| any_related(vec![(ITSELF, json!({"terms": {field: known.of_session()}})), (mark, json!({"terms": {field: others}}))]);
            let every: Vec<String> = known.of_session().into_iter().chain(others.clone()).map(|name| format!("session:{name}")).collect();
            vec![
                alerts(related("Refs.sessions")),
                detections(if known.several { related("session.id") } else { known.session.detections_clause() }),
                analyses(related("session_id")),
                agent_campaigns(exact("correlation_identifiers", &every)),
            ]
        }
        RecordKind::Event => {
            let mut about = vec![(ITSELF, field("Refs.events.id"))];
            let mut analysed = vec![(ITSELF, field("event_ids"))];
            let mut matched = vec![(ITSELF, field("event.id"))];
            if !known.session.id.is_empty() {
                about.push((THROUGH_SESSION, json!({"terms": {"Refs.sessions": known.of_session()}})));
                analysed.push((THROUGH_SESSION, json!({"terms": {"session_id": known.of_session()}})));
                // The matches of several sessions are not those of this event's.
                if !known.several {
                    matched.push((THROUGH_SESSION, known.session.detections_clause()));
                }
            }
            if !known.file.is_empty() {
                about.push((THROUGH_FILE, file_alerts(&known.file)));
                analysed.push((THROUGH_FILE, json!({"terms": {"payload_sha256": known.file}})));
            }
            vec![
                alerts(any_related(about)),
                analyses(any_related(analysed)),
                detections(any_related(matched)),
                anomalies(field("source_event_id")),
                agent_campaigns(exact("events.event_id", names)),
            ]
        }
        RecordKind::Source => {
            let networks: Vec<String> = names.iter().filter_map(|ip| crate::correlator::campaign_cidr(ip)).collect();
            vec![
                // A campaign counts its addresses and does not name them.
                alerts(any_related(vec![(ITSELF, field("Refs.sources")), (THROUGH_NETWORK, json!({"terms": {"Refs.networks": networks}}))])),
                detections(field("source.ip")),
                analyses(field("src_ip")),
                anomalies(field("src_ip")),
                agent_campaigns(exact("correlation_identifiers", &marked("ip"))),
                campaigns(json!({"ids": {"values": networks}})),
                attackers(exact("ips", names)),
            ]
        }
        // The events of an agent activity name no sensor.
        RecordKind::Sensor => vec![
            alerts(field("Refs.sensors")),
            detections(exact("event.sensor", names)),
            analyses(exact("sensor", names)),
            anomalies(exact("sensor", names)),
            campaigns(exact("sensors", names)),
            attackers(exact("sensors", names)),
        ],
    }
}

/// The search of one part, newest first.
fn found_body(search: &Search) -> Value {
    json!({
        "size": ROWS, "timeout": "5s", "track_total_hits": 10_000, "query": search.query,
        "sort": [{search.time: {"order": "desc", "unmapped_type": "date"}}],
        "_source": {"excludes": ["Refs", "events", "evidence", "excerpt", "detection"]},
    })
}

fn rows(hits: &[Value], row: fn(&str, &Value) -> Value) -> Vec<Value> {
    hits.iter()
        .map(|hit| {
            let mut answer = row(text(&hit["_id"]), &hit["_source"]);
            answer["through"] = json!(through(hit));
            answer
        })
        .collect()
}

/// The findings that name the record, and a reason for each part that could
/// not be read.
async fn back(state: &AppState, kind: RecordKind, names: &Names) -> (Value, Vec<Value>) {
    let answers = join_all(searches(kind, names).into_iter().map(|search| async move {
        let body = found_body(&search);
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
                    "rows": rows(&hits, row),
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
