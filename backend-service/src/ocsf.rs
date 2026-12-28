//! The relay's connection records as OCSF 1.10.0 Network Activity events (class 4001), one JSON
//! object a line (APIARY#4481). A download only: nothing is sent anywhere.
//!
//! Every event is built field by field from the portbridge record, so payloads, commands,
//! credentials and unknown fields cannot come along. What the relay did not observe is left out:
//! the public address it was reached on is not in its record, its internal forwarding target is
//! never given as a destination, and no Community ID is written (it is an unkeyed hash over that
//! address). Records that cannot be mapped are counted by reason in `x-export-skipped`.
//!
//! One answer carries at most the export row cap, oldest first, from a snapshot; while there is
//! more, `x-export-state` is `limited` and `x-export-next` is what to send as `after`.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::AuditEvent;
use crate::events::{check_time_window, one_of, time_filters, EventsQuery};
use crate::exports::export_cap;
use crate::stores::store_error;
use crate::trust::VerifiedActor;
use crate::AppState;

pub const SCHEMA_VERSION: &str = "1.10.0";

/// The filters a relay record can answer. Anything else is refused: a filter that was silently
/// ignored would hand out more than was asked for.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkQuery {
    since: Option<String>,
    from: Option<String>,
    to: Option<String>,
    ip: Option<String>,
    port: Option<String>,
    proto: Option<String>,
    /// The `x-export-next` of the page before; the filters stay the same.
    after: Option<String>,
}

impl NetworkQuery {
    fn filters(&self) -> Result<Vec<Value>, String> {
        let window: EventsQuery =
            serde_json::from_value(json!({"since": self.since, "from": self.from, "to": self.to})).map_err(|error| error.to_string())?;
        check_time_window(&window)?;
        let mut filters = time_filters(&window);
        for (field, value) in [("portbridge.src_ip", &self.ip), ("portbridge.port", &self.port), ("portbridge.proto", &self.proto)] {
            filters.extend(value.as_deref().and_then(|value| one_of(field, value)));
        }
        Ok(filters)
    }

    /// The names of the filters in use, for the audit line (values are not written there).
    fn named(&self) -> Vec<String> {
        [("since", &self.since), ("from", &self.from), ("to", &self.to), ("ip", &self.ip), ("port", &self.port), ("proto", &self.proto)]
            .into_iter()
            .filter(|(_, value)| value.as_deref().is_some_and(|value| !value.is_empty()))
            .map(|(name, _)| name.to_string())
            .collect()
    }
}

/// Networks no visitor comes from: unspecified, loopback, private, shared and link-local ones.
const INSIDE: [&str; 11] = [
    "0.0.0.0/8", "::/128", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
];

/// Everything of ours, so that the file names visitors only. The search leaves it out too: an
/// address of ours gives the same answer as one that was never seen.
fn ours() -> Vec<String> {
    let mut networks = crate::dashboard::self_networks();
    networks.extend(INSIDE.map(String::from));
    networks
}

fn port(value: &Value) -> Option<u16> {
    value.as_u64().and_then(|port| u16::try_from(port).ok()).filter(|port| *port > 0)
}

/// Whether a record names a source of ours. The search leaves out those it can
/// see in `source.ip`; one that is written another way, or whose ingest step
/// failed, goes here, before anything is counted.
fn is_own_record(hit: &Value, ours: &[String]) -> bool {
    let source = hit["_source"]["portbridge"]["src_ip"].as_str().and_then(|text| text.trim().parse::<IpAddr>().ok());
    source.is_some_and(|ip| crate::dashboard::listed(ours, &ip.to_string()) || crate::own_addresses::is_ours(ip))
}

/// One search hit as one event, or why not.
fn observation(hit: &Value) -> Result<Value, &'static str> {
    let uid = hit["_id"].as_str().ok_or("no_event_id")?;
    let record = &hit["_source"]["portbridge"];
    // connect: the relay accepted a TCP connection, or saw the first datagram of a UDP session
    // (Open). refresh: that UDP session still carries datagrams (Traffic, never a second Open).
    let activity = match record["event"].as_str() {
        Some("connect") => 1,
        Some("refresh") => 6,
        _ => return Err("not_a_connection"),
    };
    let (protocol, number) = match record["proto"].as_str() {
        Some("tcp") => ("tcp", 6),
        Some("udp") => ("udp", 17),
        _ => return Err("unknown_protocol"),
    };
    let original = record["time"].as_str().ok_or("no_time")?;
    let time = chrono::DateTime::parse_from_rfc3339(original).map_err(|_| "no_time")?.timestamp_millis();
    let source = record["src_ip"].as_str().and_then(|text| text.parse::<IpAddr>().ok()).ok_or("no_source")?.to_canonical();
    let mut source_endpoint = json!({"ip": source.to_string()});
    if let Some(source_port) = port(&record["src_port"]) {
        source_endpoint["port"] = source_port.into();
    }
    let connection = json!({
        "direction_id": 1,
        "protocol_name": protocol,
        "protocol_num": number,
        "protocol_ver_id": if source.is_ipv4() { 4 } else { 6 },
    });
    let mut event = json!({
        "category_uid": 4,
        "class_uid": 4001,
        "activity_id": activity,
        "type_uid": 400_100 + activity,
        "severity_id": 1,
        "time": time,
        "initiator_id": 1,
        "src_endpoint": source_endpoint,
        "connection_info": connection,
        "metadata": {
            "version": SCHEMA_VERSION,
            "uid": uid,
            "log_name": "portbridge",
            "original_time": original,
            "product": {"name": "portbridge", "vendor_name": "APIARY"},
        },
    });
    // The port the client reached; the relay's own public address is not in its record.
    if let Some(listen) = port(&record["port"]) {
        event["dst_endpoint"] = json!({"name": "portbridge", "port": listen});
    }
    if protocol == "udp" {
        event["message"] = "UDP: the source address is the datagram's own claim, no handshake proves it".into();
    }
    Ok(event)
}

/// What a set of hits becomes: events in time and id order, and what was left out, by reason.
fn convert(hits: &[Value]) -> (Vec<Value>, BTreeMap<&'static str, usize>) {
    let mut events = Vec::with_capacity(hits.len());
    let mut skipped = BTreeMap::new();
    let mut seen = HashSet::new();
    for hit in hits {
        let record = &hit["_source"]["portbridge"];
        // A line shipped twice has two document ids but one content.
        let content = ["time", "event", "proto", "port", "src_ip", "src_port", "via_port"].map(|key| record[key].to_string()).join("|");
        match observation(hit) {
            Ok(_) if !seen.insert(content) => *skipped.entry("duplicate").or_default() += 1,
            Ok(event) => events.push(event),
            Err(reason) => *skipped.entry(reason).or_default() += 1,
        }
    }
    events.sort_by(|a, b| {
        (a["time"].as_i64(), a["metadata"]["uid"].as_str()).cmp(&(b["time"].as_i64(), b["metadata"]["uid"].as_str()))
    });
    (events, skipped)
}

#[utoipa::path(
    get,
    path = "/api/v1/export/network-activity.ocsf",
    summary = "The relay's connection records as OCSF 1.10.0 Network Activity events, one a line.",
    params(
        ("since" = inline(Option<String>), Query, description = "Go-style relative window (24h, 7d)."),
        ("from" = inline(Option<String>), Query, description = "Window start, RFC 3339. Replaces `since`."),
        ("to" = inline(Option<String>), Query, description = "Window end, RFC 3339. Replaces `since`."),
        ("ip" = inline(Option<String>), Query, description = "Source address, or several, comma-separated."),
        ("port" = inline(Option<String>), Query, description = "Port the client reached, or several."),
        ("proto" = inline(Option<String>), Query, description = "tcp or udp."),
        ("after" = inline(Option<String>), Query, description = "The x-export-next of the page before, with the same filters."),
    ),
    responses(
        (status = 200, description = "Newline-delimited JSON, oldest first. x-export-state is complete, or limited with x-export-next for the following page; x-export-read, x-export-rows and x-export-skipped count records read, events written and records left out by reason. The window and the paging go by the time a record was taken in, seconds after its own time, which the event carries.", body = String, content_type = "application/x-ndjson"),
        (status = 400, description = "Rejected: an unknown filter, a time that is not one, or a cursor of another list.", body = String, content_type = "text/plain"),
        (status = 410, description = "The snapshot behind `after` has expired: start again.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/export/network-activity.ocsf
pub async fn network_activity(
    State(state): State<AppState>,
    verified: Option<Extension<VerifiedActor>>,
    headers: HeaderMap,
    Query(q): Query<NetworkQuery>,
) -> Result<Response, (StatusCode, String)> {
    let filters = q.filters().map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    let cap = export_cap(&state).await;
    let audit = |counts: Vec<String>, result: &str| {
        state.audit.log(AuditEvent {
            actor_subject: verified.as_ref().map(|actor| actor.subject.clone()).unwrap_or_default(),
            actor_username: headers.get("x-actor-username").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string(),
            action: "export.network_activity".into(),
            fields: q.named().into_iter().chain(counts).collect(),
            result: result.into(),
            ..Default::default()
        });
    };
    // The paging sets size and snapshot; oldest first, so that a page follows the one before it.
    let body = json!({
        "sort": [{"@timestamp": {"order": "asc"}}],
        "_source": ["portbridge.time", "portbridge.event", "portbridge.proto", "portbridge.port", "portbridge.src_ip",
                    "portbridge.src_port", "portbridge.via_port"],
        "query": {"bool": {"filter": filters, "must_not": [{"terms": {"source.ip": ours()}}]}}
    });
    let after = q.after.as_deref().filter(|cursor| !cursor.is_empty());
    let page = match state.es.search_cursor_whole(&["portbridge-v2-*"], body, cap as u64, after).await {
        Ok(page) => page,
        Err(error) => {
            audit(Vec::new(), "error");
            return Err(store_error(error));
        }
    };
    let status = if page.next.is_some() { "limited" } else { "complete" };
    let ours = ours();
    let hits: Vec<Value> = page.hits.into_iter().filter(|hit| !is_own_record(hit, &ours)).collect();
    let (events, skipped) = convert(&hits);
    let skipped = skipped.iter().map(|(reason, count)| format!("{reason}={count}")).collect::<Vec<_>>().join(",");
    audit(vec![format!("read={}", hits.len()), format!("written={}", events.len()), format!("state={status}")], "success");

    let mut response = events.iter().map(|event| format!("{event}\n")).collect::<String>().into_response();
    let out = response.headers_mut();
    out.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ndjson"));
    out.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"network-activity.ocsf.ndjson\""));
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    out.insert("x-export-schema", HeaderValue::from_static("ocsf-1.10.0"));
    out.insert("x-export-state", HeaderValue::from_static(status));
    if let Some(next) = page.next.as_deref().and_then(|next| HeaderValue::from_str(next).ok()) {
        out.insert("x-export-next", next);
    }
    out.insert("x-export-read", hits.len().into());
    out.insert("x-export-rows", events.len().into());
    out.insert("x-export-limit", cap.into());
    out.insert("x-export-skipped", HeaderValue::from_str(&skipped).unwrap_or_else(|_| HeaderValue::from_static("unknown")));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(id: &str, record: Value) -> Value {
        json!({"_id": id, "_source": {"portbridge": record}})
    }

    fn record(event: &str, proto: &str, source: &str) -> Value {
        // Everything a record may carry, plus things that must never come out.
        json!({"time": "2026-12-01T10:00:00Z", "sensor": "portbridge", "event": event, "proto": proto, "port": 22,
               "src_ip": source, "src_port": 40000, "via_port": 51000, "target": "10.8.0.2:19022", "os": "Linux",
               "community_id": "1:SEEDED-FLOW=", "community_id_relayed": "1:SEEDED-FLOW=", "password": "SEEDED-SECRET", "payload": "SEEDED-SECRET"})
    }

    /// What OCSF 1.10.0 requires of a Network Activity event and of the objects used here
    /// (events/base_event.json, network.json, objects/metadata.json, network_connection_info.json,
    /// endpoint.json), written out: the schema files are not part of this repository.
    fn assert_required(event: &Value) {
        for key in ["activity_id", "category_uid", "class_uid", "severity_id", "time", "type_uid"] {
            assert!(event[key].is_i64(), "{key}: {event}");
        }
        assert_eq!(event["type_uid"], 4001 * 100 + event["activity_id"].as_i64().unwrap());
        assert_eq!(event["metadata"]["version"], SCHEMA_VERSION);
        assert!(event["metadata"]["product"]["name"].is_string());
        assert!(event["connection_info"]["direction_id"].is_i64());
        assert!(event["src_endpoint"]["ip"].is_string(), "network: a source or a destination");
        if let Some(destination) = event.get("dst_endpoint") {
            assert!(destination["name"].is_string(), "an endpoint needs more than a port");
        }
        let known = ["category_uid", "class_uid", "activity_id", "type_uid", "severity_id", "time", "initiator_id",
                     "src_endpoint", "dst_endpoint", "connection_info", "metadata", "message"];
        assert!(event.as_object().unwrap().keys().all(|key| known.contains(&key.as_str())), "{event}");
    }

    #[test]
    fn a_connection_a_session_and_its_refresh_are_open_open_and_traffic() {
        let (events, skipped) = convert(&[
            hit("a", record("connect", "tcp", "198.51.100.7")),
            hit("b", record("connect", "udp", "2001:db8::7")),
            hit("c", record("refresh", "udp", "198.51.100.8")),
        ]);
        assert!(skipped.is_empty(), "{skipped:?}");
        events.iter().for_each(assert_required);
        assert_eq!(events.iter().map(|e| e["activity_id"].as_i64().unwrap()).collect::<Vec<_>>(), [1, 1, 6]);
        assert_eq!(events[0]["connection_info"]["protocol_num"], 6);
        assert_eq!(events[0]["connection_info"]["protocol_ver_id"], 4);
        assert_eq!(events[1]["connection_info"]["protocol_ver_id"], 6);
        assert_eq!(events[0]["dst_endpoint"], json!({"name": "portbridge", "port": 22}));
        assert_eq!(events[0]["time"], 1_796_119_200_000_i64);
        assert!(events[0].get("message").is_none() && events[1]["message"].is_string());
        let all = serde_json::to_string(&events).unwrap();
        assert!(!all.contains("SEEDED") && !all.contains("10.8.0.2") && !all.contains("Linux"), "{all}");
    }

    #[test]
    fn what_cannot_be_mapped_is_counted_by_reason() {
        let _own = crate::dashboard::override_self_ips("203.0.113.7");
        let mut no_time = record("connect", "tcp", "198.51.100.7");
        no_time["time"] = json!("yesterday");
        let mut no_port = record("connect", "tcp", "198.51.100.9");
        no_port["port"] = json!(0);
        let hits = [
            hit("a", record("shed", "udp", "198.51.100.7")),
            hit("b", record("connect", "sctp", "198.51.100.7")),
            hit("c", no_time),
            hit("d", record("connect", "tcp", "10.8.0.1:x")),
            hit("e", record("connect", "tcp", "::ffff:203.0.113.7")),
            hit("f", record("connect", "tcp", "198.51.100.7")),
            hit("g", record("connect", "tcp", "198.51.100.7")),
            hit("h", no_port),
            hit("i", record("connect", "tcp", "10.8.0.2")),
            hit("j", record("connect", "tcp", "::ffff:192.168.1.9")),
            hit("k", record("connect", "tcp", "127.0.0.1")),
            hit("l", record("connect", "tcp", "fe80::1")),
            hit("m", record("connect", "tcp", "100.64.0.9")),
            hit("n", record("connect", "tcp", "0.0.0.0")),
            hit("o", record("connect", "tcp", "64:ff9b::cb00:7107")),
            hit("p", record("connect", "tcp", "2002:cb00:7107::1")),
        ];
        // Ours are gone before anything is counted.
        let hits: Vec<Value> = hits.into_iter().filter(|hit| !is_own_record(hit, &ours())).collect();
        assert_eq!(hits.len(), 7);
        let (events, skipped) = convert(&hits);
        assert_eq!(
            skipped,
            BTreeMap::from([("duplicate", 1), ("no_source", 1), ("no_time", 1), ("not_a_connection", 1), ("unknown_protocol", 1)])
        );
        events.iter().for_each(assert_required);
        assert_eq!(events.len(), 2);
        assert!(events[1].get("dst_endpoint").is_none(), "no destination is made up");
    }

    #[test]
    fn a_record_without_source_port_or_community_id_is_still_an_event() {
        let mut bare = record("connect", "tcp", "198.51.100.7");
        let fields = bare.as_object_mut().unwrap();
        ["src_port", "community_id", "via_port", "os"].iter().for_each(|key| {
            fields.remove(*key);
        });
        let (events, skipped) = convert(&[hit("a", bare)]);
        assert!(skipped.is_empty());
        assert_required(&events[0]);
        assert_eq!(events[0]["src_endpoint"], json!({"ip": "198.51.100.7"}));
    }

    #[test]
    fn the_same_hits_in_any_order_give_the_same_bytes() {
        let hits: Vec<Value> = (0..20).map(|n| hit(&format!("id{n:02}"), record("connect", "tcp", &format!("198.51.100.{n}")))).collect();
        let mut backwards = hits.clone();
        backwards.reverse();
        assert_eq!(json!(convert(&hits).0).to_string(), json!(convert(&backwards).0).to_string());
    }

    #[test]
    fn a_filter_the_record_cannot_answer_is_refused() {
        let parse = |query: &str| Query::<NetworkQuery>::try_from_uri(&format!("http://x/?{query}").parse().unwrap()).map(|q| q.0);
        assert!(parse("sensor=cowrie").is_err());
        let q = parse("since=7d&port=22,23&proto=tcp").unwrap();
        let filters = json!(q.filters().unwrap()).to_string();
        assert!(filters.contains("portbridge.port") && filters.contains("portbridge.proto"), "{filters}");
        assert_eq!(q.named(), ["since", "port", "proto"]);
        assert!(parse("from=noon").unwrap().filters().is_err());
    }

    /// A search that fails leaves no snapshot open behind it.
    #[tokio::test]
    async fn a_failed_page_closes_its_snapshot() {
        use axum::http::{Method, Uri};
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        let app = axum::Router::new().fallback(move |method: Method, uri: Uri, body: String| {
            seen.lock().unwrap().push(format!("{method} {} {body}", uri.path()));
            async move {
                match uri.path() {
                    "/_search" => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "made up"}))),
                    _ => (StatusCode::OK, axum::Json(json!({"id": "snapshot-1"}))),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = crate::page_rollup_tests::state_at(&format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        assert!(state.es.search_cursor_whole(&["portbridge-v2-*"], json!({"sort": []}), 5, None).await.is_err());
        let asked = asked.lock().unwrap();
        assert!(asked.last().unwrap().starts_with("DELETE /_pit") && asked.last().unwrap().contains("snapshot-1"), "{asked:?}");
    }
}
