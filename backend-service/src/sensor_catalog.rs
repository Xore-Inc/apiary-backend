//! What each sensor is and how to read its own fields (#4112).
//!
//! The rows come from the sensor add-on manifests, which live with the sensors.
//! `contracts/sensors/sensor-catalog.json` is a pinned copy of the list made
//! from them (`scripts/contracts.py`).
//!
//! An installation that runs add-ons from an additional source (APIARY
//! `docs/MODULES.md`) holds their rows itself, one document per sensor in
//! `dashboard-sensor-catalog-v1`. They are read at start and every minute, and
//! never replace a row of the pinned list.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::es::Coverage;

static CATALOG: LazyLock<HashMap<String, Value>> = LazyLock::new(|| {
    let doc: Value =
        serde_json::from_str(include_str!("../contracts/sensors/sensor-catalog.json")).expect("the generated catalog is valid JSON");
    let mut rows: HashMap<String, Value> = doc["sensors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| Some((row["id"].as_str()?.to_string(), row.clone())))
        .collect();
    // Not a sensor add-on, but its events open on the same page.
    rows.insert(
        "suricata".into(),
        json!({
            "kind": "Suricata IDS",
            "what": "Network IDS on the edge: signature alerts over the traffic the portbridge forwards",
            "protocols": ["tcp", "udp"], "ports": [], "ingress": ["direct"],
            "columns": [
                {"header": "signature", "field": "alert.signature"},
                {"header": "category", "field": "alert.category", "badge": "warning"},
                {"header": "protocol", "field": "app_proto", "badge": "info"},
            ],
            "artefacts": [{"label": "Alert", "field": "alert"}],
        }),
    );
    rows
});

const ADDITIONS_INDEX: &str = "dashboard-sensor-catalog-v1";
const ADDITIONS_EVERY: Duration = Duration::from_secs(60);
static ADDITIONS: LazyLock<RwLock<HashMap<String, Value>>> = LazyLock::new(Default::default);
/// The ports of the stored rows that [`MessagePorts`] is about; none before the
/// rows were read.
static STORED_MESSAGE_PORTS: RwLock<Option<Arc<BTreeSet<u16>>>> = RwLock::new(None);
static PINNED_MESSAGE_PORTS: LazyLock<BTreeSet<u16>> = LazyLock::new(|| CATALOG.values().flat_map(message_ports).collect());

/// The public ports of the sensors whose description names a field with a
/// message in it (`viewer_rule::MESSAGE_NAMES`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum MessagePorts {
    Known(BTreeSet<u16>),
    /// The installation's own rows were not read yet: any port can be one.
    NotRead,
}

pub(crate) fn current_message_ports() -> MessagePorts {
    let stored = STORED_MESSAGE_PORTS.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
    match stored {
        Some(stored) => MessagePorts::Known(PINNED_MESSAGE_PORTS.union(&stored).copied().collect()),
        None if cfg!(test) => MessagePorts::Known(PINNED_MESSAGE_PORTS.clone()),
        None => MessagePorts::NotRead,
    }
}

/// Whether a sensor speaks nothing but the web. What it keeps as a `payload` is
/// a request's body, which every account reads, and not a message.
fn is_web(row: &Value) -> bool {
    row["protocols"].as_array().is_some_and(|all| !all.is_empty() && all.iter().all(|one| matches!(one.as_str(), Some("http" | "https"))))
}

/// The sensors of the catalog that do. One that is not in it is none: its
/// `payload` is taken for a message.
pub(crate) fn web_sensors() -> &'static [String] {
    static WEB: LazyLock<Vec<String>> = LazyLock::new(|| CATALOG.iter().filter(|(_, row)| is_web(row)).map(|(id, _)| id.clone()).collect());
    &WEB
}

fn message_ports(row: &Value) -> Vec<u16> {
    let web = is_web(row);
    let fields = ["columns", "artefacts"].iter().filter_map(|part| row[*part].as_array()).flatten().map(|one| &one["field"]);
    let names = fields.flat_map(|field| field.as_array().map_or_else(|| vec![field], |all| all.iter().collect())).filter_map(Value::as_str);
    if !names.into_iter().any(|name| name.rsplit('.').next().is_some_and(|name| crate::viewer_rule::is_message_of(name, web))) {
        return Vec::new();
    }
    row["ports"].as_array().into_iter().flatten().filter_map(|port| u16::try_from(port["port"].as_u64()?).ok()).collect()
}

/// What the pages use of a stored row. Any other key is dropped, and a row
/// with another shape is not taken.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Addition {
    #[serde(skip_serializing)]
    id: String,
    kind: String,
    what: String,
    #[serde(default)]
    protocols: Vec<String>,
    #[serde(default)]
    ports: Vec<Port>,
    #[serde(default)]
    ingress: Vec<String>,
    #[serde(default)]
    columns: Vec<Column>,
    #[serde(default)]
    artefacts: Vec<Artefact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name_label: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Port {
    port: std::num::NonZeroU16,
    proto: Proto,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Proto {
    Tcp,
    Udp,
}

/// One name, or several of which the first present counts.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Field {
    One(String),
    Several(Vec<String>),
}

#[derive(Deserialize, Serialize)]
struct Column {
    header: String,
    field: Field,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    badge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mono: Option<bool>,
}

#[derive(Deserialize, Serialize)]
struct Artefact {
    label: String,
    field: Field,
}

/// A stored row, if it is one the pages can read and no pinned sensor's.
fn addition(row: &Value) -> Option<(String, Value)> {
    let row = Addition::deserialize(row).ok()?;
    let name = |text: &String| (1..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b));
    // A field ends up in the query's `_source` list.
    let readable = |field: &Field| match field {
        Field::One(one) => name(one),
        Field::Several(all) => (1..=16).contains(&all.len()) && all.iter().all(name),
    };
    let words = |text: &str, most: usize| !text.trim().is_empty() && text.len() <= most && !text.chars().any(char::is_control);
    let good = name(&row.id)
        && !CATALOG.contains_key(&row.id)
        && words(&row.kind, 100)
        && words(&row.what, 1000)
        && row.name_label.as_ref().is_none_or(|label| words(label, 100))
        && row.protocols.len() <= 16
        && row.protocols.iter().all(|text| words(text, 40))
        && row.ingress.len() <= 16
        && row.ingress.iter().all(name)
        && row.ports.len() <= 64
        && row.columns.len() <= 16
        && row.columns.iter().all(|c| words(&c.header, 100) && readable(&c.field) && c.badge.as_ref().is_none_or(name))
        && row.artefacts.len() <= 16
        && row.artefacts.iter().all(|a| words(&a.label, 100) && readable(&a.field));
    good.then_some(())?;
    Some((row.id.clone(), serde_json::to_value(&row).ok()?))
}

fn replace_additions(rows: &[Value]) {
    let taken: HashMap<String, Value> = rows.iter().filter_map(addition).collect();
    if taken.len() < rows.len() {
        tracing::debug!(stored = rows.len(), taken = taken.len(), "some stored sensor rows are not usable");
    }
    let ports = taken.values().flat_map(message_ports).collect();
    *ADDITIONS.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = taken;
    *STORED_MESSAGE_PORTS.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(ports));
}

/// More rows than this are not read: the list then counts as unreadable.
const ADDITIONS_MOST: usize = 10_000;
const ADDITIONS_PAGE: u64 = 200;

/// When the rows in use were read, and whether the newest attempt failed.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct LastRead {
    at: Option<DateTime<Utc>>,
    failed: bool,
}

static LAST_READ: RwLock<LastRead> = RwLock::new(LastRead { at: None, failed: false });

/// How current the descriptions of additional sensors are.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Additional {
    #[serde(flatten)]
    pub coverage: Coverage,
    /// When the descriptions in use were read. Absent before the first time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
}

pub(crate) fn additional() -> Additional {
    additional_at(*LAST_READ.read().unwrap_or_else(|poisoned| poisoned.into_inner()), Utc::now())
}

fn additional_at(last: LastRead, now: DateTime<Utc>) -> Additional {
    let coverage = match last {
        LastRead { at: Some(_), failed: false } => Coverage::complete(),
        LastRead { at: Some(at), failed: true } => {
            let minutes = (now - at).num_minutes().max(0);
            let age = if minutes == 1 { "1 minute".to_string() } else { format!("{minutes} minutes") };
            Coverage::unavailable(format!("The list of additional sensors could not be read. The one in use is {age} old."))
        }
        LastRead { at: None, .. } => Coverage::unavailable("The list of additional sensors was not read yet.".into()),
    };
    Additional { coverage, as_of: last.at.map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true)) }
}

/// Takes over what was read. Only a whole list replaces the one in use, and with
/// it the ports whose messages are withheld; a failed read changes neither.
fn take(read: anyhow::Result<Vec<Value>>, now: DateTime<Utc>) {
    let mut last = LAST_READ.write().unwrap_or_else(|poisoned| poisoned.into_inner());
    match read {
        Ok(rows) => {
            replace_additions(&rows);
            *last = LastRead { at: Some(now), failed: false };
        }
        Err(error) => {
            if !last.failed {
                tracing::warn!(%error, as_of = ?last.at, "additional sensor rows not read, the former ones stay");
            }
            last.failed = true;
        }
    }
}

/// Keep the installation's own rows current. Without the index there are none;
/// a failed read keeps what was read before.
pub fn spawn_additions(state: crate::AppState) {
    tokio::spawn(async move {
        loop {
            take(read_additions(&state.es).await, Utc::now());
            tokio::time::sleep(ADDITIONS_EVERY).await;
        }
    });
}

/// Every stored row, or an error.
pub(crate) async fn read_additions(es: &crate::es::Es) -> anyhow::Result<Vec<Value>> {
    // None of the index's fields is indexed, so the order is that of the shard.
    let body = json!({"query": {"match_all": {}}, "sort": [{"_shard_doc": "asc"}]});
    let rows = es.every_row(&[ADDITIONS_INDEX], body, ADDITIONS_PAGE, ADDITIONS_MOST).await?;
    Ok(rows.into_iter().map(|mut hit| hit["_source"].take()).collect())
}

fn row(sensor: &str) -> Option<Value> {
    CATALOG.get(sensor).cloned().or_else(|| ADDITIONS.read().unwrap_or_else(|poisoned| poisoned.into_inner()).get(sensor).cloned())
}

fn pick(sensor: &str, keys: &[&str]) -> Value {
    let row = row(sensor);
    keys.iter()
        .map(|key| {
            let empty = if matches!(*key, "kind" | "what") { json!("") } else { json!([]) };
            (key.to_string(), row.as_ref().map_or(empty, |row| row[*key].clone()))
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// What the sensor is: `{kind, what, protocols, ports, ingress}`, each empty
/// for a sensor no manifest describes.
pub fn about(sensor: &str) -> Value {
    pick(sensor, &["kind", "what", "protocols", "ports", "ingress"])
}

/// How to read its events: `{what, nameLabel?, columns, artefacts}`. A column's
/// `field` is a path under `honeypot`, or several names of which the first
/// present counts. `nameLabel` is there when the recorded name is not a login's.
pub fn reading(sensor: &str) -> Value {
    let mut reading = pick(sensor, &["what", "columns", "artefacts"]);
    if let Some(label) = row(sensor).as_ref().and_then(|row| row.get("nameLabel")) {
        reading["nameLabel"] = label.clone();
    }
    reading
}

/// A log the enrichment worker reads because the add-on's manifest says so.
#[derive(Clone, Debug, PartialEq)]
pub struct Watched {
    pub sensor: String,
    pub dir: String,
    pub file: String,
}

/// The pinned add-ons whose log goes through the generic enrichment. Only the
/// pinned list decides which files are read, never a stored row.
pub fn watched() -> Vec<Watched> {
    let mut all: Vec<Watched> = CATALOG.iter().filter_map(|(sensor, row)| watched_in(sensor, row)).collect();
    all.sort_by(|a, b| a.sensor.cmp(&b.sensor));
    all
}

fn watched_in(sensor: &str, row: &Value) -> Option<Watched> {
    let plain = |name: &str| !name.is_empty() && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    let how = &row["enrichment"];
    let (dir, file) = (how["dir"].as_str()?, how["file"].as_str()?);
    (how["roster"] == "enrich_line" && row["active"] == true && [sensor, dir, file].into_iter().all(plain))
        .then(|| Watched { sensor: sensor.into(), dir: dir.into(), file: file.into() })
}

/// The transport and homeserver port the relay dials for the port a
/// generically enriched sensor names in its line, when exactly one of its
/// manifest's ports fits.
pub fn dialled(sensor: &str, logged_port: i64) -> Option<(String, i64)> {
    dialled_in(CATALOG.get(sensor)?, logged_port)
}

fn dialled_in(row: &Value, logged_port: i64) -> Option<(String, i64)> {
    if row["enrichment"]["roster"] != "enrich_line" {
        return None;
    }
    let mut fits = row["enrichment"]["dials"].as_array()?.iter().filter(|dial| dial["port"].as_i64() == Some(logged_port));
    let only = fits.next().filter(|_| fits.next().is_none())?;
    Some((only["proto"].as_str()?.to_string(), only["host"].as_i64()?))
}

/// The active add-ons with a public port whose visitor only the relay's own
/// log names.
#[cfg(test)]
pub fn joined_through_the_relay() -> Vec<String> {
    let joined = |row: &Value| row["active"] == true && row["attribution"].as_array().is_some_and(|all| all.iter().any(|how| how == "tunnel-join"));
    CATALOG.iter().filter(|(_, row)| joined(row)).map(|(sensor, _)| sensor.clone()).collect()
}

/// The document fields the event table needs: every column and the first
/// artefact, the one the table shows.
pub fn table_fields(sensor: &str) -> Vec<String> {
    let Some(row) = row(sensor) else { return Vec::new() };
    let columns = row["columns"].as_array().into_iter().flatten();
    let artefact = row["artefacts"].as_array().and_then(|all| all.first());
    columns
        .chain(artefact)
        .flat_map(|item| match &item["field"] {
            Value::Array(names) => names.clone(),
            name => vec![name.clone()],
        })
        .filter_map(|name| Some(format!("honeypot.{}", name.as_str()?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_manifest_sensor_can_be_read() {
        assert!(CATALOG.len() > 25);
        for sensor in CATALOG.keys() {
            let reading = reading(sensor);
            assert_ne!(reading["what"], "", "{sensor}");
            assert!(!reading["columns"].as_array().unwrap().is_empty(), "{sensor}");
            assert_ne!(about(sensor)["kind"], "", "{sensor}");
        }
    }

    /// apiary-dashboard#573: the RDP sensor closes before any authentication,
    /// so nothing in its description may read as a login.
    #[test]
    fn rdp_speaks_of_a_claimed_name_not_of_credentials() {
        let rdp = reading("rdp-honeypot");
        assert_eq!(rdp["nameLabel"], "Claimed name");
        assert!(rdp["what"].as_str().unwrap().contains("claimed in its mstshash cookie"));
        let all = CATALOG["rdp-honeypot"].to_string().to_lowercase();
        for word in ["credential", "password", "login"] {
            assert!(!all.contains(word), "{word}");
        }
        let cowrie = reading("cowrie");
        assert!(cowrie["what"].as_str().unwrap().contains("credentials tried"));
        assert!(cowrie.get("nameLabel").is_none());
    }

    /// For the tests that change the list in use.
    static LIST_IN_USE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn a_failed_read_keeps_the_list_and_the_ports_and_says_how_old_they_are() {
        let _alone = LIST_IN_USE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let ports = || STORED_MESSAGE_PORTS.read().unwrap().clone().map(|ports| ports.iter().copied().collect::<Vec<_>>());
        let now = Utc::now();
        *STORED_MESSAGE_PORTS.write().unwrap() = None;
        take(Err(anyhow::anyhow!("in part")), now);
        assert_eq!(ports(), None, "not read is not the same as none");
        assert_eq!(additional().coverage.state, crate::es::answer::State::Unavailable);

        // A port the pinned list has too, so that other tests see no change.
        let row = json!({"id": "example-notes", "kind": "Notes", "what": "Notes", "ports": [{"port": 5070, "proto": "tcp"}],
            "columns": [{"header": "text", "field": "content"}]});
        take(Ok(vec![row]), now);
        assert_eq!((about("example-notes")["kind"].clone(), ports()), (json!("Notes"), Some(vec![5070])));
        assert_eq!(serde_json::to_value(additional()).unwrap(), json!({"state": "complete", "comparable": true, "as_of": now.to_rfc3339_opts(SecondsFormat::Secs, true)}));

        take(Err(anyhow::anyhow!("in part")), now + chrono::Duration::minutes(5));
        assert_eq!((about("example-notes")["kind"].clone(), ports()), (json!("Notes"), Some(vec![5070])));
        let last = *LAST_READ.read().unwrap();
        let said = serde_json::to_value(additional_at(last, now + chrono::Duration::minutes(12))).unwrap();
        assert_eq!((&said["state"], &said["as_of"]), (&json!("unavailable"), &json!(now.to_rfc3339_opts(SecondsFormat::Secs, true))));
        assert!(said["reasons"][0]["text"].as_str().unwrap().contains("12 minutes old"), "{said}");

        // A whole list without rows is one: the sensors were removed.
        take(Ok(Vec::new()), now);
        assert_eq!((about("example-notes")["kind"].clone(), ports()), (json!(""), Some(Vec::new())));
    }

    #[test]
    fn a_stored_row_describes_a_sensor_of_an_additional_source() {
        let _alone = LIST_IN_USE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        replace_additions(&[
            json!({"id": "example-banner", "kind": "Banner", "what": "A banner", "columns": [{"header": "event", "field": "event"}]}),
            json!({"id": "cowrie", "kind": "not this one", "what": "not this one"}),
            json!({"id": "half", "kind": "Half"}),
            json!({"id": "odd", "kind": "Odd", "what": "Odd", "columns": [{"field": "a,b*"}]}),
        ]);
        assert_eq!(about("example-banner")["kind"], "Banner");
        assert_eq!(about("example-banner")["ports"], json!([]));
        assert_eq!(table_fields("example-banner"), ["honeypot.event"]);
        assert_ne!(about("cowrie")["kind"], "not this one");
        assert_eq!(about("half")["kind"], "");
        assert_eq!(about("odd")["kind"], "");
        replace_additions(&[]);
        assert_eq!(about("example-banner")["kind"], "");
    }

    #[test]
    fn a_stored_row_keeps_only_the_known_keys_in_their_known_shapes() {
        let good = json!({
            "id": "example", "kind": "Banner", "what": "A banner", "protocols": ["tcp"], "ingress": ["portbridge"],
            "ports": [{"port": 99, "proto": "tcp"}], "nameLabel": "Claimed name",
            "columns": [{"header": "event", "field": ["event", "type"], "badge": "info"}, {"header": "path", "field": "path", "mono": true}],
            "artefacts": [{"label": "Request", "field": "request"}],
        });
        let mut extra = good.clone();
        extra["link"] = json!("javascript:alert(1)");
        extra["columns"][0]["href"] = json!("javascript:alert(1)");
        extra["ports"][0]["note"] = json!("x");
        let mut expected = good.clone();
        expected.as_object_mut().unwrap().remove("id");
        assert_eq!(addition(&extra), Some(("example".into(), expected)));

        for (key, value) in [
            ("id", json!("a/b")),
            ("id", json!(1)),
            ("kind", json!("")),
            ("kind", json!({"a": 1})),
            ("what", json!("two\nlines")),
            ("what", json!("x".repeat(1001))),
            ("protocols", json!("tcp")),
            ("protocols", json!([1])),
            ("ingress", json!(["a b"])),
            ("ports", json!([99])),
            ("ports", json!([{"port": 0, "proto": "tcp"}])),
            ("ports", json!([{"port": 70000, "proto": "tcp"}])),
            ("ports", json!([{"port": 99, "proto": "icmp"}])),
            ("columns", json!([{"header": "event"}])),
            ("columns", json!([{"header": "event", "field": []}])),
            ("columns", json!([{"header": "event", "field": "a,b*"}])),
            ("columns", json!([{"header": "event", "field": "event", "badge": "a b"}])),
            ("artefacts", json!([{"label": {"a": 1}, "field": "event"}])),
            ("nameLabel", json!(["x"])),
        ] {
            let mut row = good.clone();
            row[key] = value.clone();
            assert_eq!(addition(&row), None, "{key}: {value}");
        }
    }

    /// The pinned rows come from the same generator as an additional source's:
    /// one under another name must be taken and read the same.
    #[test]
    fn every_pinned_row_would_be_taken_as_a_stored_one() {
        for (id, pinned) in CATALOG.iter() {
            let mut row = pinned.clone();
            row["id"] = json!("example");
            let (_, taken) = addition(&row).unwrap_or_else(|| panic!("{id}"));
            for (key, value) in taken.as_object().unwrap() {
                assert_eq!(value, &pinned[key], "{id} {key}");
            }
        }
    }

    #[test]
    fn a_manifest_names_the_log_to_enrich_and_the_ports_the_relay_dials() {
        let row = json!({"active": true, "enrichment": {"roster": "enrich_line", "dir": "example", "file": "example.json", "dials": [
            {"proto": "udp", "port": 99, "host": 19099},
            {"proto": "tcp", "port": 98, "host": 19098}, {"proto": "udp", "port": 98, "host": 19198},
        ]}});
        let watched = watched_in("example", &row).unwrap();
        assert_eq!((watched.dir.as_str(), watched.file.as_str()), ("example", "example.json"));
        assert_eq!(dialled_in(&row, 99), Some(("udp".into(), 19099)));
        assert_eq!(dialled_in(&row, 98), None, "two ports fit, the line has to say which");
        assert_eq!(dialled_in(&row, 19099), None, "the host port is not a logged port");
        assert_eq!(dialled_in(&json!({}), 99), None);
        let mut own_way = row.clone();
        own_way["enrichment"]["roster"] = json!("enrich_other_line");
        assert_eq!(dialled_in(&own_way, 99), None, "it joins its own way");

        for (key, value) in [
            ("roster", json!("none")),
            ("roster", json!("enrich_other_line")),
            ("dir", json!("../secrets")),
            ("dir", json!("")),
            ("file", json!("a/b.json")),
            ("file", json!("..")),
            ("file", Value::Null),
        ] {
            let mut bad = row.clone();
            bad["enrichment"][key] = value.clone();
            assert_eq!(watched_in("example", &bad), None, "{key}: {value}");
        }
        let mut off = row.clone();
        off["active"] = json!(false);
        assert_eq!(watched_in("example", &off), None);
        assert_eq!(watched_in("example", &json!({"active": true})), None);
    }

    #[test]
    fn an_unknown_sensor_reads_as_empty() {
        assert_eq!(reading("new-sensor"), json!({"what": "", "columns": [], "artefacts": []}));
        assert_eq!(about("new-sensor")["ports"], json!([]));
        assert!(table_fields("new-sensor").is_empty());
    }

    #[test]
    fn the_table_asks_for_every_name_of_a_column_and_the_first_artefact() {
        let fields = table_fields("hellpot");
        for name in ["honeypot.path", "honeypot.URL", "honeypot.USERAGENT", "honeypot.message"] {
            assert!(fields.iter().any(|f| f == name), "{name}: {fields:?}");
        }
    }

    #[test]
    fn a_description_says_on_which_ports_messages_arrive() {
        let row = |field: Value| json!({"ports": [{"proto": "tcp", "port": 11211}, {"proto": "udp", "port": 514}], "columns": [{"header": "x", "field": field}]});
        assert_eq!(message_ports(&row(json!("content"))), [11211, 514]);
        assert_eq!(message_ports(&row(json!(["size", "parts.content"]))), [11211, 514]);
        assert!(message_ports(&row(json!("content_bytes"))).is_empty());
        // The pinned list: the SIP decoy names its message, the SSH one none.
        assert!(PINNED_MESSAGE_PORTS.contains(&5070) && !PINNED_MESSAGE_PORTS.contains(&22));
    }
}
