//! Which events belong to a session: the one answer for every reader (#41).
//!
//! A session has two kinds of names. A sensor gives its own (`honeypot.session`
//! for Cowrie and multipot, `honeypot.session_id` for Conpot and Mailoney). The
//! ingest gives every record of one network flow on one UTC day the same
//! `session.id`, so that the network sensors' records can be joined to it.
//!
//! Neither is a session by itself. A flow is the pair of addresses and ports,
//! and it comes back when a scanner uses the same ports again: one flow id held
//! up to 30 Cowrie sessions. Mailoney counts its connections anew after every
//! restart. So an id is looked up first ([`resolve`]):
//!
//! - It names one session: that session's own events, and the records of its
//!   flows from a minute before its first event to a minute after its last. A
//!   record that carries another session's own id stays out.
//! - It names several: every event with the id, and a list of the sessions.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{json, Value};

use crate::events::{any_of, is_fleet_address, SESSION_FIELDS};
use crate::AppState;

/// Where a sensor writes its own id for a session.
const OWN_FIELDS: &[&str] = &["honeypot.session", "honeypot.session_id"];

/// Sensors whose own numbers come back: Mailoney counts its connections in a
/// database that is lost at every restart. Their connection is `session.id`.
pub const REUSED_IDS: &[&str] = &["mailoney"];

/// How far the network's records lie around a sensor's. On live data more than
/// 99.9 % were within it, and no two sessions of a flow were closer than 63 s.
const MARGIN_SECONDS: i64 = 60;

/// Sessions listed for one id, and flows followed from one session.
const LISTED: usize = 100;
const FLOWS: usize = 50;

const FLOW_CAME_BACK: &str = "This is the id of a network flow: two addresses and their ports. The same address used the same ports again later, so the id covers several sessions. Each one is listed with its own page.";
const NUMBER_CAME_BACK: &str = "The sensor gave this number to several connections, so these events do not belong together. Each connection is listed with its own page.";
const ONLY_A_FLOW: &str = "No sensor gave these events a lasting session id. They belong together by their network flow: the same two addresses and ports on one day.";
const NO_CONNECTION_ID: &str = "The sensor starts counting again after a restart, and these events carry no connection id. Events of another connection with the same number can be among them.";

/// One session, as a list names it.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Listed {
    pub id: String,
    /// The session's page; empty for events that only the asked id names.
    pub href: String,
    pub sensor: String,
    pub ip: String,
    pub first: String,
    pub last: String,
    pub events: u64,
}

/// What an id stands for.
#[derive(Clone, Debug, Default)]
pub struct SessionScope {
    /// As it was asked for.
    pub id: String,
    /// An event with this id is stored.
    pub known: bool,
    /// The session's names given by its sensor; none for one that only a flow
    /// id names. The names of all of them when the id stands for several.
    pub own: Vec<String>,
    /// The flow ids of the session's records.
    pub flows: Vec<String>,
    /// First and last event of the sensor, for a session with a name of its own.
    /// Events marked late are not its last (APIARY#4664).
    pub span: Option<(String, String)>,
    /// The sensor's newest event, late ones included, and the sensors its own
    /// events come from: the rule matches of a late event are still its own.
    pub newest: String,
    pub sensors: Vec<String>,
    /// The id stands for several sessions.
    pub several: bool,
    /// What a reader has to know about the id; empty for most.
    pub note: &'static str,
    /// The sessions, if there are several: newest first.
    pub sessions: Vec<Listed>,
    /// How many there are, listed or not.
    pub session_count: u64,
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn buckets(agg: &Value) -> &[Value] {
    agg["buckets"].as_array().map_or(&[], Vec::as_slice)
}

fn keys(agg: &Value) -> Vec<String> {
    buckets(agg).iter().filter_map(|bucket| bucket["key"].as_str().map(String::from)).collect()
}

/// The session an event names: by the sensor's own id where that lasts, else
/// by the flow's.
pub fn session_of(source: &Value) -> &str {
    let flow = text(&source["session"]["id"]);
    if !flow.is_empty() && REUSED_IDS.contains(&text(&source["event"]["sensor"])) {
        return flow;
    }
    [&source["honeypot"]["session"], &source["honeypot"]["session_id"], &source["session"]["id"]].into_iter().map(text).find(|id| !id.is_empty()).unwrap_or("")
}

fn moved(at: &str, seconds: i64) -> String {
    format!("{at}||{seconds:+}s")
}

/// The window around a session in which its flows' records are its own.
fn window(first: &str, last: &str) -> Value {
    json!({"range": {"@timestamp": {"gte": moved(first, -MARGIN_SECONDS), "lte": moved(last, MARGIN_SECONDS)}}})
}

fn names_a_session_of_its_own() -> Value {
    json!({"bool": {"should": OWN_FIELDS.iter().map(|field| json!({"exists": {"field": field}})).collect::<Vec<_>>(), "minimum_should_match": 1}})
}

impl SessionScope {
    /// The query for exactly the events of the session, or of every session
    /// the id stands for.
    pub fn clause(&self) -> Value {
        let (Some((first, last)), Some(own), false) = (&self.span, self.own.first(), self.several) else {
            return any_of(SESSION_FIELDS, &self.id);
        };
        json!({"bool": {"should": [
            any_of(OWN_FIELDS, own),
            {"bool": {"filter": [{"terms": {"session.id": self.flows}}, window(first, last)], "must_not": [names_a_session_of_its_own()]}}
        ], "minimum_should_match": 1}})
    }

    /// The name the session's page is best known by: the sensor's own, if the
    /// id stands for one session that has it.
    pub fn name(&self) -> &str {
        match self.own.as_slice() {
            [own] if !self.several => own,
            _ => &self.id,
        }
    }

    /// The query for the rule matches of the session: they carry the flow id,
    /// or the sensor's where the event had no flow.
    pub fn detections_clause(&self) -> Value {
        let mut ids: Vec<&String> = Vec::new();
        for id in [&self.id].into_iter().chain(&self.own).chain(&self.flows) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        let named = json!({"terms": {"session.id": ids}});
        match &self.span {
            Some((first, last)) if !self.several => {
                let mut times = vec![window(first, last)];
                if self.newest > *last {
                    // Only the sensor's own matches, not the network's.
                    times.push(json!({"bool": {"filter": [{"terms": {"event.sensor": self.sensors}}, window(first, &self.newest)]}}));
                }
                json!({"bool": {"filter": [named, {"bool": {"should": times, "minimum_should_match": 1}}]}})
            }
            _ => named,
        }
    }
}

/// The hints read the few matching records instead of loading every value of a
/// field: 0.35 s instead of 0.9 s over the live indices.
fn lookup_body(id: &str) -> Value {
    // A session ends with its last event that is not marked late: a download
    // that finished after the attacker left is reported with `late`.
    let end = || json!({"filter": {"bool": {"must_not": [{"term": {"honeypot.late": true}}]}}, "aggs": {"at": {"max": {"field": "@timestamp"}}}});
    let count = |field: &str| json!({"cardinality": {"field": field, "execution_hint": "direct"}});
    let times = json!({"first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}, "end": end(), "sensors": {"terms": {"field": "event.sensor", "size": 1, "execution_hint": "map"}}, "ips": {"terms": {"field": "source.ip", "size": 1}}});
    let listed = |field: &str| json!({"terms": {"field": field, "size": LISTED, "order": {"last": "desc"}, "execution_hint": "map"}, "aggs": times});
    json!({
        "size": 0,
        "timeout": "10s",
        "track_total_hits": 1,
        "query": any_of(SESSION_FIELDS, id),
        "aggs": {
            "own": {"filter": any_of(OWN_FIELDS, id), "aggs": {
                "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}, "end": end(),
                "sensors": {"terms": {"field": "event.sensor", "size": 5, "execution_hint": "map"}},
                "ips": {"terms": {"field": "source.ip", "size": 10}},
                "flows": listed("session.id"), "flow_count": count("session.id")
            }},
            // The sessions under a flow id. A number that comes back names none.
            "named": {"filter": {"bool": {"must_not": [{"terms": {"event.sensor": REUSED_IDS}}]}}, "aggs": {
                "session": listed("honeypot.session"), "session_count": count("honeypot.session"),
                "session_id": listed("honeypot.session_id"), "session_id_count": count("honeypot.session_id")
            }}
        }
    })
}

fn listed(asked: &str, bucket: &Value) -> Listed {
    let id = text(&bucket["key"]).to_string();
    let ip = text(&bucket["ips"]["buckets"][0]["key"]);
    Listed {
        href: if id == asked { String::new() } else { page(&id) },
        id,
        sensor: text(&bucket["sensors"]["buckets"][0]["key"]).into(),
        ip: if is_fleet_address(ip) { String::new() } else { ip.into() },
        first: text(&bucket["first"]["value_as_string"]).into(),
        last: ended(bucket).into(),
        events: bucket["doc_count"].as_u64().unwrap_or(0),
    }
}

/// When a session's events end: by those not marked late, else by all.
fn ended(times: &Value) -> &str {
    Some(text(&times["end"]["at"]["value_as_string"])).filter(|at| !at.is_empty()).unwrap_or_else(|| text(&times["last"]["value_as_string"]))
}

fn page(id: &str) -> String {
    format!("/sessions/{}", crate::services_control::urlencode(id))
}

fn newest_first(mut sessions: Vec<Listed>) -> Vec<Listed> {
    sessions.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.id.cmp(&b.id)));
    sessions.truncate(LISTED);
    sessions
}

/// The sessions named below a flow id, and how many there are.
fn named_below(asked: &str, named: &Value) -> (Vec<Listed>, u64) {
    let sessions: Vec<Listed> = ["session", "session_id"].iter().flat_map(|field| buckets(&named[*field])).map(|bucket| listed(asked, bucket)).collect();
    let counted = ["session_count", "session_id_count"].iter().filter_map(|name| named[*name]["value"].as_u64()).sum::<u64>();
    let count = counted.max(sessions.len() as u64);
    (newest_first(sessions), count)
}

/// What one look-up says about an id.
fn read(id: &str, answer: &Value) -> SessionScope {
    let mut scope = SessionScope { id: id.into(), known: answer["hits"]["total"]["value"].as_u64().unwrap_or(0) > 0, ..Default::default() };
    if !scope.known {
        return scope;
    }
    let own = &answer["aggregations"]["own"];
    if own["doc_count"].as_u64().unwrap_or(0) == 0 {
        // Only a flow has this name.
        let (sessions, count) = named_below(id, &answer["aggregations"]["named"]);
        scope.flows = vec![id.into()];
        scope.own = sessions.iter().map(|session| session.id.clone()).collect();
        scope.several = count > 1;
        match count {
            0 => scope.note = ONLY_A_FLOW,
            1 => {}
            _ => (scope.note, scope.sessions, scope.session_count) = (FLOW_CAME_BACK, sessions, count),
        }
        return scope;
    }
    scope.own = vec![id.into()];
    scope.flows = keys(&own["flows"]).into_iter().take(FLOWS).collect();
    scope.sensors = keys(&own["sensors"]);
    let reused = scope.sensors.iter().any(|sensor| REUSED_IDS.contains(&sensor.as_str()));
    let attackers = keys(&own["ips"]).iter().filter(|ip| !is_fleet_address(ip)).count();
    let flow_count = own["flow_count"]["value"].as_u64().unwrap_or(0).max(scope.flows.len() as u64);
    if (reused && flow_count > 1) || attackers > 1 {
        scope.several = true;
        scope.note = NUMBER_CAME_BACK;
        scope.sessions = newest_first(buckets(&own["flows"]).iter().map(|bucket| listed(id, bucket)).collect());
        scope.session_count = flow_count;
        return scope;
    }
    if reused && scope.flows.iter().all(|flow| flow == id) {
        scope.note = NO_CONNECTION_ID;
    }
    let at = |name: &str| text(&own[name]["value_as_string"]).to_string();
    scope.newest = at("last");
    scope.span = Some((at("first"), ended(own).to_string())).filter(|(first, last)| !first.is_empty() && !last.is_empty());
    scope
}

async fn look_up(state: &AppState, id: &str) -> anyhow::Result<SessionScope> {
    let answer = state.es.search_index(crate::es::EVENT_INDICES, lookup_body(id)).await?;
    // Half an answer would draw the session's limits in the wrong place.
    anyhow::ensure!(crate::es::shards_failed(&answer) == 0 && answer["timed_out"] != json!(true), "the session was only partly read");
    Ok(read(id, &answer))
}

/// What a session id stands for. A flow id with one session below it is
/// another name of that session.
pub async fn resolve(state: &AppState, id: &str) -> anyhow::Result<SessionScope> {
    let scope = look_up(state, id).await?;
    if scope.several || scope.span.is_some() || scope.own.len() != 1 {
        return Ok(scope);
    }
    let session = look_up(state, &scope.own[0]).await?;
    Ok(if session.several || !session.known { scope } else { SessionScope { id: id.into(), ..session } })
}

/// The session an event belongs to, by the id it names and its time: a flow id
/// alone can stand for several, of which one was going on then.
pub async fn resolve_at(state: &AppState, id: &str, at: &str) -> anyhow::Result<SessionScope> {
    let scope = resolve(state, id).await?;
    match going_on(&scope.sessions, at).as_slice() {
        [one] if scope.several && *one != id => resolve(state, one).await,
        _ => Ok(scope),
    }
}

fn going_on<'a>(sessions: &'a [Listed], at: &str) -> Vec<&'a str> {
    let time = |text: &str| DateTime::parse_from_rfc3339(text).ok().map(|time| time.with_timezone(&Utc));
    let margin = chrono::Duration::seconds(MARGIN_SECONDS);
    let Some(at) = time(at) else { return Vec::new() };
    let covers = |session: &&Listed| time(&session.first).zip(time(&session.last)).is_some_and(|(first, last)| first - margin <= at && at <= last + margin);
    sessions.iter().filter(covers).map(|session| session.id.as_str()).collect()
}

/// The other sessions on the same flows, and how many of the flows' events are
/// not this session's.
pub struct Others {
    pub events: u64,
    pub sessions: Vec<Listed>,
    pub session_count: u64,
}

pub async fn others(state: &AppState, scope: &SessionScope) -> anyhow::Result<Others> {
    if scope.several || scope.flows.is_empty() {
        return Ok(Others { events: 0, sessions: Vec::new(), session_count: 0 });
    }
    let mut body = lookup_body(&scope.id);
    body["track_total_hits"] = json!(true);
    body["query"] = json!({"bool": {"filter": [{"terms": {"session.id": scope.flows}}], "must_not": [scope.clause()]}});
    body["aggs"].as_object_mut().expect("aggs").remove("own");
    let answer = state.es.search_index(crate::es::EVENT_INDICES, body).await?;
    let (sessions, session_count) = named_below(&scope.id, &answer["aggregations"]["named"]);
    Ok(Others { events: answer["hits"]["total"]["value"].as_u64().unwrap_or(0), sessions, session_count })
}

#[cfg(test)]
#[path = "session_scope_tests.rs"]
mod tests;
