//! What each sensor is and how to read its own fields (#4112).
//!
//! The rows come from the sensor add-on manifests, which live with the sensors.
//! `contracts/sensors/sensor-catalog.json` is a pinned copy of the list made
//! from them (`scripts/contracts.py`).
//!
//! An installation that runs add-ons from an additional source (APIARY
//! `docs/MODULES.md`) holds their rows itself, one document per sensor in
//! `dashboard-sensor-catalog`. They are read at start and every minute, and
//! never replace a row of the pinned list.

use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};
use std::time::Duration;

use serde_json::{json, Value};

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

const ADDITIONS_INDEX: &str = "dashboard-sensor-catalog";
const ADDITIONS_EVERY: Duration = Duration::from_secs(60);
static ADDITIONS: LazyLock<RwLock<HashMap<String, Value>>> = LazyLock::new(Default::default);

/// A stored row, if it is one the pages can read and no pinned sensor's.
fn addition(row: &Value) -> Option<(String, Value)> {
    let name = |text: &str| !text.is_empty() && text.len() <= 64 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b));
    let id = row["id"].as_str().filter(|id| name(id) && !CATALOG.contains_key(*id))?;
    ["kind", "what"].iter().all(|key| row[*key].as_str().is_some_and(|text| !text.is_empty())).then_some(())?;
    let mut row = row.clone();
    for key in ["protocols", "ports", "ingress", "columns", "artefacts"] {
        if !row[key].is_array() {
            row[key] = json!([]);
        }
    }
    // A column's field ends up in the query's `_source` list.
    let readable = |item: &Value| match &item["field"] {
        Value::Array(names) => names.iter().all(|n| n.as_str().is_some_and(name)),
        field => field.as_str().is_some_and(name),
    };
    ["columns", "artefacts"].iter().all(|key| row[*key].as_array().is_some_and(|items| items.iter().all(readable))).then_some(())?;
    Some((id.to_string(), row))
}

fn replace_additions(rows: &[Value]) {
    let rows = rows.iter().filter_map(addition).collect();
    *ADDITIONS.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = rows;
}

/// Keep the installation's own rows current. Without the index there are none;
/// a failed read keeps what was read before.
pub fn spawn_additions(state: crate::AppState) {
    tokio::spawn(async move {
        loop {
            match state.es.search_index(&[ADDITIONS_INDEX], json!({"size": 200, "query": {"match_all": {}}})).await {
                Ok(found) => {
                    let rows: Vec<Value> = found["hits"]["hits"].as_array().into_iter().flatten().map(|hit| hit["_source"].clone()).collect();
                    replace_additions(&rows);
                }
                Err(error) => tracing::debug!(%error, "no additional sensor rows read"),
            }
            tokio::time::sleep(ADDITIONS_EVERY).await;
        }
    });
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

    #[test]
    fn a_stored_row_describes_a_sensor_of_an_additional_source() {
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
}
