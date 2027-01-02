//! What a view-only account is not shown, in one place (#76, #90).
//!
//! Xore's decisions of 2026-12-26 to 2027-01-01: a viewer reads what a visitor
//! sent (bodies, mail text, commands). Withheld are
//!
//! - passwords, and captured keys, tokens, cookies and secrets: by the name of
//!   the field ([`by_name`]), and where they stand in a text (`typed_password`);
//! - the text of messages, where a sensor's description says so
//!   (`sensor_catalog::MessagePorts`), also in what the network sensor recorded
//!   of the same port ([`withhold_captured`]);
//! - our own addresses: [`OURS`] stands in their place (`own_addresses::Ours`).
//!
//! The reader always sees that something is there. An administrator reads
//! everything. `credential_view` applies the rule to every answer and
//! `viewer_search` to every search, so a route has nothing to call. What a route
//! compares or counts itself it withholds first, with the functions here. A new
//! name belongs into the lists here and nowhere else.

use serde_json::{json, Map, Value};

use crate::own_addresses::Ours;
use crate::secrets_boundary::REDACT_MARKER;
use crate::sensor_catalog::MessagePorts;
use crate::typed_password;

/// Stands in the place of an address of ours.
pub(crate) const OURS: &str = "our sensor";

/// Why a field's value is withheld.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Withheld {
    Password,
    /// A captured access key, token, cookie or the like (#90).
    Access,
    /// What a visitor wrote into a message. Only in a sensor's record: an
    /// answer's own `content` is not one.
    Message,
}

/// Endings of the names of a password, each a word of its own, and those that
/// say it without one (`userpassword`).
pub(crate) const PASSWORD_WORDS: &[&str] = &["pass", "passwd", "pwd"];
pub(crate) const PASSWORD_ENDINGS: &[&str] = &["password", "passwords"];

/// Names under which a sensor keeps a captured access key, token, cookie or the
/// like, and their coded forms (`*_b64`). Matched as a whole name or its ending:
/// `x-api-key`, `session_token`, `accessToken`, not `token_type`.
pub(crate) const ACCESS_NAMES: &[&str] =
    &["api_key", "apikey", "token", "secret", "secret_key", "access_key", "authorization", "cookie", "cookies", "private_key", "passphrase", "jwt", "bearer"];

/// Names under which a sensor keeps what a visitor wrote into a message.
pub(crate) const MESSAGE_NAMES: &[&str] = &["content", "sip_message", "payload"];

/// A name has fewer blanks than this; more is a sentence.
const BLANKS: usize = 4;

/// A name as its words, in small letters with `_` between them: `accessToken`,
/// `Access-Token`, `access token`, `c2.access_token`. `viewer_search` has the
/// same in its script.
pub(crate) fn words(name: &str) -> String {
    let mut words = String::with_capacity(name.len() + 4);
    let mut before = ' ';
    let mut rest = name.chars().peekable();
    while let Some(c) = rest.next() {
        let starts = c.is_ascii_uppercase()
            && (before.is_ascii_lowercase() || before.is_ascii_digit() || (before.is_ascii_uppercase() && rest.peek().is_some_and(char::is_ascii_lowercase)));
        if starts {
            words.push('_');
        }
        words.push(if c.is_ascii() && !c.is_ascii_alphanumeric() { '_' } else { c.to_ascii_lowercase() });
        before = c;
    }
    words
}

fn ends_with_word(name: &str, word: &str) -> bool {
    name.strip_suffix(word).is_some_and(|rest| rest.is_empty() || rest.ends_with('_'))
}

fn named(name: &str, is: impl Fn(&str) -> bool) -> bool {
    if name.bytes().filter(|byte| *byte == b' ').count() >= BLANKS {
        return false;
    }
    // `APIkey` is one word to some and two to others.
    let plain: String = name.chars().map(|c| if c.is_ascii() && !c.is_ascii_alphanumeric() { '_' } else { c.to_ascii_lowercase() }).collect();
    let ends = |name: &str| {
        let name = name.trim_end_matches('_');
        is(name.strip_suffix("_b64").unwrap_or(name))
    };
    ends(&plain) || ends(&words(name))
}

/// Whether a field name holds a password: `password`, `smtp pass`, `user.pwd`,
/// `canonical_pass`, `dbPasswd`. Not `bypass` or `compass`.
pub fn is_secret_key(name: &str) -> bool {
    named(name, |name| PASSWORD_ENDINGS.iter().any(|end| name.ends_with(end)) || PASSWORD_WORDS.iter().any(|word| ends_with_word(name, word)))
}

pub(crate) fn is_access_name(name: &str) -> bool {
    named(name, |name| ACCESS_NAMES.iter().any(|known| ends_with_word(name, known)))
}

/// Whether a sensor's field of this name holds a message. `web` is for a sensor
/// that speaks nothing but the web (`sensor_catalog::web_sensors`).
pub(crate) fn is_message_of(name: &str, web: bool) -> bool {
    is_message_name(name) && !(web && name.eq_ignore_ascii_case("payload"))
}

pub(crate) fn is_message_name(name: &str) -> bool {
    MESSAGE_NAMES.iter().any(|known| name.eq_ignore_ascii_case(known))
}

/// Whether, and why, the value under this name is withheld. One name, not a
/// path; but a name may have blanks or dots in it.
pub(crate) fn by_name(name: &str) -> Option<Withheld> {
    if is_secret_key(name) {
        Some(Withheld::Password)
    } else if is_access_name(name) {
        Some(Withheld::Access)
    } else if is_message_name(name) {
        Some(Withheld::Message)
    } else {
        None
    }
}

/// The member that holds a value whose name stands beside it
/// (`{"name": "Authorization", "value": "..."}`), when that name's value is
/// withheld.
pub(crate) fn withheld_pair(map: &Map<String, Value>) -> bool {
    map.contains_key("value") && ["name", "key", "header", "field"].iter().any(|member| map.get(*member).and_then(Value::as_str).is_some_and(|name| is_secret_key(name) || is_access_name(name)))
}

/// Takes the passwords and access values out of a record another program wrote
/// (an extracted configuration, a network record), at any depth, by their names
/// and out of its texts. The fields stay. Says whether anything was withheld:
/// what was cannot be compared with another record.
pub(crate) fn withhold(record: &mut Value) -> bool {
    match record {
        Value::Object(map) => {
            let pair = withheld_pair(map);
            let mut any = false;
            for (name, value) in map.iter_mut() {
                any |= if is_secret_key(name) || is_access_name(name) || (pair && name == "value") { hide(value) } else { withhold(value) };
            }
            any
        }
        Value::Array(items) => items.iter_mut().filter_map(|item| withhold(item).then_some(())).count() > 0,
        Value::String(text) => match typed_password::without(text) {
            Some(clean) => {
                *text = clean;
                true
            }
            None => false,
        },
        _ => false,
    }
}

/// What a viewer reads as it is stored in a network record of a port that
/// messages arrive on: who, when, how much and which rule. Every other text in
/// it is, or can be, the message. `viewer_search` looks only here, too.
pub(crate) const KEPT_OF_A_CAPTURE: &[&str] = &[
    "@timestamp", "@version", "_id", "_index", "agent", "destination", "ecs", "event", "host.name", "log", "logset", "network", "observer", "pipeline", "related.ip", "rule", "source",
    "suricata.eve.alert", "suricata.eve.anomaly", "suricata.eve.app_proto", "suricata.eve.app_proto_orig", "suricata.eve.app_proto_tc", "suricata.eve.app_proto_ts",
    "suricata.eve.capture_file", "suricata.eve.community_id", "suricata.eve.dest_ip", "suricata.eve.dest_port", "suricata.eve.direction", "suricata.eve.event_type", "suricata.eve.flow",
    "suricata.eve.flow_id", "suricata.eve.host", "suricata.eve.in_iface", "suricata.eve.packet_info", "suricata.eve.pkt_src", "suricata.eve.proto", "suricata.eve.src_ip",
    "suricata.eve.src_port", "suricata.eve.tc_progress", "suricata.eve.timestamp", "suricata.eve.traffic", "suricata.eve.ts_progress", "tags", "threat", "zeek._path", "zeek.conn_state",
    "zeek.history", "zeek.id", "zeek.id.orig_h", "zeek.id.resp_h", "zeek.local_orig", "zeek.local_resp", "zeek.proto", "zeek.service", "zeek.ts", "zeek.uid", "zeek_log", "_zeek_suffix",
];
/// Below those, and the visitor's words all the same.
const NOT_KEPT: &[&str] = &["event.original", "event.reason", "destination.domain", "source.domain", "suricata.eve.alert.context"];

/// Whose records they are.
pub(crate) const NETWORK_SENSORS: &[&str] = &["suricata", "zeek", "zeek-proxy"];
/// Where such a record has its ports.
pub(crate) const PORT_FIELDS: &[&str] = &["destination.port", "source.port", "suricata.eve.dest_port", "suricata.eve.src_port"];
const PROTOCOL_FIELDS: &[&str] = &["network.transport", "suricata.eve.proto"];

fn below(path: &str, parents: &[&str]) -> bool {
    parents.iter().any(|parent| path.strip_prefix(parent).is_some_and(|rest| rest.is_empty() || rest.starts_with('.')))
}

pub(crate) fn is_kept_of_a_capture(path: &str) -> bool {
    below(path, KEPT_OF_A_CAPTURE) && !below(path, NOT_KEPT)
}

/// The value at a path, whether its parts are objects or one name with dots.
fn at<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    let map = doc.as_object()?;
    map.get(path).or_else(|| path.match_indices('.').find_map(|(dot, _)| at(map.get(&path[..dot])?, &path[dot + 1..])))
}

fn is_network_record(doc: &Value) -> bool {
    let sensor = |path: &str| at(doc, path).and_then(Value::as_str).is_some_and(|name| NETWORK_SENSORS.contains(&name));
    sensor("event.sensor") || (!doc["honeypot"].is_object() && (at(doc, "suricata.eve").is_some() || doc["zeek"].is_object()))
}

/// Takes what the network sensor recorded of a message out of a stored
/// document, whole or some of its fields, in place. A decoy's own record of the
/// same message loses it by the field's name; this is the second copy of it.
pub(crate) fn withhold_captured(doc: &mut Value, ports: &MessagePorts) {
    if !doc.is_object() || !is_network_record(doc) {
        return;
    }
    let stated: Vec<u64> = PORT_FIELDS.iter().filter_map(|path| at(doc, path).and_then(Value::as_u64)).collect();
    let is_one = match ports {
        MessagePorts::NotRead => true,
        MessagePorts::Known(known) if known.is_empty() => false,
        // Fields without the port: it cannot be told, unless there is none.
        MessagePorts::Known(_) if stated.is_empty() => !PROTOCOL_FIELDS
            .iter()
            .any(|path| at(doc, path).and_then(Value::as_str).is_some_and(|proto| proto.to_ascii_lowercase().contains("icmp"))),
        MessagePorts::Known(known) => stated.iter().any(|port| u16::try_from(*port).is_ok_and(|port| known.contains(&port))),
    };
    if is_one {
        note_texts(doc, &mut String::new(), false);
    }
}

fn note_texts(value: &mut Value, path: &mut String, coded: bool) {
    match value {
        Value::Object(map) => {
            for (name, child) in map.iter_mut() {
                let before = path.len();
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(name);
                note_texts(child, path, matches!(name.as_str(), "payload" | "packet"));
                path.truncate(before);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| note_texts(item, path, coded)),
        Value::String(text) if !is_kept_of_a_capture(path) => {
            // A word of a protocol says what was done, not what was sent.
            let word = path.rsplit('.').next().unwrap_or("");
            if !(text.len() <= 16 && matches!(word, "method" | "http_method" | "protocol" | "version" | "type")) {
                crate::credential_view::note_message(text, coded);
            }
        }
        _ => {}
    }
}

/// Every stored document in an answer of Elasticsearch, where a viewer's
/// request reads it.
pub(crate) fn withhold_from_hits(answer: &mut Value) {
    let ports = crate::sensor_catalog::current_message_ports();
    fn walk(value: &mut Value, ports: &MessagePorts) {
        match value {
            Value::Object(map) => {
                for (name, child) in map.iter_mut() {
                    if name == "_source" { withhold_captured(child, ports) } else { walk(child, ports) }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|item| walk(item, ports)),
            _ => {}
        }
    }
    walk(answer, &ports);
}

/// The documents [`withhold_captured`] changes, as a clause; none when there
/// are no such ports.
pub(crate) fn captures() -> Option<Value> {
    let sensors = json!({"terms": {"event.sensor": NETWORK_SENSORS}});
    match crate::sensor_catalog::current_message_ports() {
        MessagePorts::NotRead => Some(sensors),
        MessagePorts::Known(ports) if ports.is_empty() => None,
        MessagePorts::Known(ports) => {
            let mut on: Vec<Value> = PORT_FIELDS.iter().map(|field| json!({"terms": {*field: &ports}})).collect();
            // As in `withhold_captured`: no port stated, and not for want of one.
            let states_one = PORT_FIELDS.iter().map(|field| json!({"exists": {"field": field}}));
            let has_none = PROTOCOL_FIELDS.iter().map(|field| json!({"terms": {*field: ["icmp", "ICMP", "icmp6", "ICMP6", "ipv6-icmp", "IPv6-ICMP"]}}));
            on.push(json!({"bool": {"must_not": states_one.chain(has_none).collect::<Vec<_>>()}}));
            Some(json!({"bool": {"filter": [sensors, {"bool": {"should": on, "minimum_should_match": 1}}]}}))
        }
    }
}

/// Puts [`OURS`] in the place of our addresses, in every text and every name of
/// an answer, whatever field it is.
pub(crate) fn hide_ours(value: &mut Value, ours: &Ours) {
    match value {
        Value::String(text) => {
            if let Some(clean) = ours.replaced(text, OURS) {
                *text = clean;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| hide_ours(item, ours)),
        Value::Object(map) => {
            for (name, child) in map.iter_mut() {
                if let Value::String(text) = child {
                    if is_link(name, text) && !ours.find(text).is_empty() {
                        // There is nothing to open behind it.
                        text.clear();
                    } else if let Some(clean) = crate::credential_view::is_coded_name(name).then(|| blank_coded(text, name == "packet", ours)).flatten() {
                        *text = clean;
                    }
                }
                hide_ours(child, ours);
            }
            rename(map, |name| ours.replaced(name, OURS));
        }
        _ => {}
    }
}

/// A link to one of our own pages.
fn is_link(name: &str, text: &str) -> bool {
    let name = name.to_ascii_lowercase();
    text.starts_with('/') && ["href", "link"].iter().any(|end| name.ends_with(end))
}

fn blank_coded(text: &str, packet: bool, ours: &Ours) -> Option<String> {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;
    if text.len() < 8 {
        return None;
    }
    let mut bytes = engine.decode(text).ok()?;
    ours.blank(&mut bytes, packet).then(|| engine.encode(bytes))
}

/// Gives the members of an object other names. Two that are the same afterwards
/// are one to a viewer: their counts are added.
pub(crate) fn rename(map: &mut Map<String, Value>, to: impl Fn(&str) -> Option<String>) {
    if !map.keys().any(|name| to(name).is_some()) {
        return;
    }
    for (name, value) in std::mem::take(map) {
        let name = to(&name).unwrap_or(name);
        match map.get_mut(&name) {
            Some(known) => {
                if let (Some(one), Some(two)) = (known.as_u64(), value.as_u64()) {
                    *known = Value::from(one.saturating_add(two));
                }
            }
            None => {
                map.insert(name, value);
            }
        }
    }
}

/// Puts the marker in the place of a value. Nothing is there to hide in an
/// empty one, and hiding it would say that there was something.
pub(crate) fn hide(value: &mut Value) -> bool {
    let empty = match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        _ => false,
    };
    if !empty {
        *value = Value::String(REDACT_MARKER.to_string());
    }
    !empty
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_known_however_it_is_written() {
        for name in ["password", "Password", "smtp pass", "SMTP Password", "user.pwd", "canonical_pass", "dbPasswd", "bait_passwords", "password_b64", "Password:"] {
            assert_eq!(by_name(name), Some(Withheld::Password), "{name}");
        }
        for name in ["api key", "API-Key", "APIKey", "APIkey", "X-Api-Key", "accessToken", "c2.token", "Bot Token", "AWSSecretKey", "JWTToken", "private key", "Set-Cookie", "secret_b64"] {
            assert_eq!(by_name(name), Some(Withheld::Access), "{name}");
        }
        for name in ["content", "Payload", "sip_message"] {
            assert_eq!(by_name(name), Some(Withheld::Message), "{name}");
        }
        for name in ["bypass", "compass", "pass_rate", "token_type", "tokenType", "tokenizer", "user name", "payload_len", "cookies are set by this page and the token", "key", ""] {
            assert_eq!(by_name(name), None, "{name}");
        }
    }

    #[test]
    fn a_configuration_keeps_its_fields_and_says_that_something_was_withheld() {
        let mut config = json!([{"Family": {"C2": ["192.0.2.7:443"], "Bot Token": "hush-a", "smtp.pass": ["hush-b"], "options": {"api key": {"v": "hush-c"}, "Cookie": ""},
            "mail": "ftp://marigold:hush-d@h1.example/", "headers": [{"name": "Authorization", "value": "hush-e"}, {"name": "Accept", "value": "text/plain"}]}}]);
        assert!(withhold(&mut config));
        assert!(!config.to_string().contains("hush"), "{config}");
        let family = &config[0]["Family"];
        assert_eq!((&family["C2"][0], &family["Bot Token"], &family["smtp.pass"], &family["options"]["Cookie"]), (&json!("192.0.2.7:443"), &json!("[redacted]"), &json!("[redacted]"), &json!("")));
        assert_eq!((&family["headers"][0]["name"], &family["headers"][1]["value"]), (&json!("Authorization"), &json!("text/plain")));
        let mut plain = json!({"Family": {"C2": ["192.0.2.7:443"], "sleep": 60}});
        let before = plain.clone();
        assert!(!withhold(&mut plain));
        assert_eq!(plain, before);
    }

    #[test]
    fn a_network_record_of_a_message_port_keeps_who_when_and_which_rule() {
        let ports = MessagePorts::Known([514].into());
        let doc = |port: u16| json!({
            "@timestamp": "2026-12-01T10:00:00Z", "event": {"sensor": "suricata", "original": "hush-a"}, "source": {"ip": "192.0.2.9", "port": 40000}, "destination": {"port": port},
            "url": {"path": "/hush-b"}, "message": "hush-c",
            "suricata": {"eve": {"event_type": "alert", "proto": "UDP", "dest_port": port, "alert": {"signature": "a rule", "severity": 2}, "payload": "aHVzaC1k", "payload_printable": "hush-e",
                "http": {"http_method": "GET", "url": "/hush-f", "length": 7}, "files": [{"filename": "hush-g", "size": 3}], "new_protocol": {"said": ["hush-h"]}}},
        });
        let mut message = doc(514);
        withhold_captured(&mut message, &ports);
        let text = message.to_string();
        assert!(!text.contains("hush") && !text.contains("aHVz"), "{text}");
        let eve = &message["suricata"]["eve"];
        assert_eq!((&eve["alert"]["signature"], &eve["http"]["http_method"], &eve["http"]["length"], &message["source"]["ip"]), (&json!("a rule"), &json!("GET"), &json!(7), &json!("192.0.2.9")));
        assert_eq!((&eve["payload"], &eve["payload_printable"]), (&json!("[message of 6 bytes, administrators only]"), &json!("[message of 6 bytes, administrators only]")));
        let once = message.clone();
        withhold_captured(&mut message, &ports);
        assert_eq!(message, once);

        for same in [doc(80), json!({"honeypot": {"sensor": "syslog", "dst_port": 514}, "message": "kept"})] {
            let mut read = same.clone();
            withhold_captured(&mut read, &ports);
            assert_eq!(read, same);
        }
        // Which ports there are, or which one it was, is not known: withheld.
        let mut early = doc(80);
        withhold_captured(&mut early, &MessagePorts::NotRead);
        let mut part = json!({"event.sensor": "suricata", "suricata.eve.payload_printable": "hush"});
        withhold_captured(&mut part, &ports);
        assert!(!early.to_string().contains("hush") && !part.to_string().contains("hush"));
        let ping = json!({"suricata": {"eve": {"proto": "ICMP", "payload_printable": "marigold"}}});
        let mut read = ping.clone();
        withhold_captured(&mut read, &ports);
        assert_eq!(read, ping);
    }

    #[test]
    fn our_address_is_a_note_in_texts_names_links_and_packets() {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::STANDARD;
        let ours = Ours::new(&["203.0.113.7".into(), "203.0.113.9".into()]);
        let packet = engine.encode([&[0x45, 0][..], &[203, 0, 113, 7], b"GET http://203.0.113.9/"].concat());
        let mut answer = json!({
            "destination": {"ip": "203.0.113.7"}, "text": "to ::ffff:203.0.113.9 from 192.0.2.9", "by_address": {"203.0.113.7": 2, "203.0.113.9": 3, "192.0.2.9": 1},
            "href": "/sources/203.0.113.7", "sourceHref": "/sources/192.0.2.9", "packet": packet, "payload": engine.encode("Host: 203.0.113.7"),
        });
        hide_ours(&mut answer, &ours);
        assert_eq!((&answer["destination"]["ip"], &answer["text"]), (&json!("our sensor"), &json!("to our sensor from 192.0.2.9")));
        assert_eq!(answer["by_address"], json!({"our sensor": 5, "192.0.2.9": 1}));
        assert_eq!((&answer["href"], &answer["sourceHref"]), (&json!(""), &json!("/sources/192.0.2.9")));
        assert_eq!(engine.decode(answer["packet"].as_str().unwrap()).unwrap(), [&[0x45, 0, 0, 0, 0, 0][..], b"GET http://xxxxxxxxxxx/"].concat());
        assert_eq!(answer["payload"], json!(engine.encode("Host: xxxxxxxxxxx")));
    }
}
