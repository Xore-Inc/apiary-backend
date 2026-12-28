//! A run's techniques as an ATT&CK Navigator layer (APIARY#4711): its own
//! download, and `report/attack-layer.json` in the run archive.
//!
//! Ids only, checked against one Enterprise ATT&CK release (`attack-ids.json`,
//! written by `scripts/update-attack-ids.py`). Nothing the run or the sample
//! wrote as text gets in: no names, evidence, signatures, addresses or links.
//! Whatever the release does not list is left out and said so: an id by name,
//! anything that is not an id by count.
//!
//! A technique is `observed` or `inferred` where the producer recorded which
//! (its `basis`); otherwise the layer says that it is not recorded. Nothing
//! here guesses it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde::Deserialize;
use serde_json::{json, Value};

use super::{ExportFile, Facts};
use crate::run_viewer::{list, text};

/// The layer format and the Navigator release it is written for.
const LAYER: &str = "4.5";
const NAVIGATOR: &str = "5.3.2";
/// As much of an observation as the Windows exporter keeps when it copies one
/// from the behaviour's list into the run's own.
const OBSERVATION: usize = 256;

#[derive(Deserialize)]
struct Release {
    version: String,
    current: BTreeSet<String>,
    retired: BTreeSet<String>,
    other_domains: BTreeSet<String>,
}

static RELEASE: LazyLock<Release> =
    LazyLock::new(|| serde_json::from_str(include_str!("attack-ids.json")).expect("attack-ids.json is built in and tested"));

/// What a record holds for one technique.
#[derive(Default)]
struct Support {
    /// Its distinct observations.
    seen: BTreeSet<String>,
    observed: bool,
    inferred: bool,
}

impl Support {
    /// What the layer calls it, and the colour of its entry.
    fn basis(&self) -> (&'static str, &'static str) {
        match (self.observed, self.inferred) {
            (true, true) => ("observed and inferred", OBSERVED.1),
            (true, false) => OBSERVED,
            (false, true) => INFERRED,
            (false, false) => UNRECORDED,
        }
    }
}

const OBSERVED: (&str, &str) = ("observed", "#74add1");
const INFERRED: (&str, &str) = ("inferred", "#fdae61");
const UNRECORDED: (&str, &str) = ("not recorded", "#cccccc");

/// The techniques a record names, each with its observations, before
/// anything is folded together.
fn support(kind: &str, record: &Value) -> BTreeMap<String, Support> {
    let mut found: BTreeMap<String, Support> = BTreeMap::new();
    let mut add = |id: &str, observation: &str, basis: &str| {
        if id.is_empty() {
            return;
        }
        let support = found.entry(id.to_owned()).or_default();
        support.seen.insert(observation.chars().take(OBSERVATION).collect());
        support.observed |= basis == OBSERVED.0;
        support.inferred |= basis == INFERRED.0;
    };
    if kind == "cape" {
        for signature in list(&record["cape"]["report"], "ttps") {
            for id in list(signature, "ttps") {
                add(id.as_str().unwrap_or(""), text(signature, "signature"), "");
            }
        }
    } else {
        let sandbox = &record["sandbox"];
        for entry in list(sandbox, "techniques").iter().chain(list(&sandbox["behaviour"], "techniques")) {
            let id = entry.as_str().unwrap_or_else(|| text(entry, "id"));
            add(id, text(entry, "evidence"), text(entry, "basis"));
        }
    }
    found
}

fn entry(name: &str, value: impl Into<String>) -> Value {
    json!({"name": name, "value": value.into()})
}

fn named(ids: &[&str]) -> String {
    if ids.is_empty() { "none".into() } else { ids.join(", ") }
}

fn layer(facts: &Facts, support: &BTreeMap<String, Support>) -> Value {
    let release = &*RELEASE;
    let mut techniques = Vec::new();
    let (mut retired, mut other, mut unlisted) = (Vec::new(), Vec::new(), Vec::new());
    let mut unreadable = 0usize;
    for (id, support) in support {
        if release.current.contains(id) {
            let (basis, colour) = support.basis();
            let observations = support.seen.len();
            techniques.push(json!({
                "techniqueID": id,
                "score": observations,
                "color": colour,
                "enabled": true,
                "metadata": [entry("basis", basis), entry("observations in this run", observations.to_string())],
            }));
        } else if release.retired.contains(id) {
            retired.push(id.as_str());
        } else if release.other_domains.contains(id) {
            other.push(id.as_str());
        } else if super::handoff::technique(id) {
            unlisted.push(id.as_str());
        } else {
            // Text, not an id: it is never written out.
            unreadable += 1;
        }
    }

    let sample = super::handoff::hash(facts.sha256.clone(), 64);
    let platform = facts.platform.to_ascii_lowercase();
    let mut metadata = vec![
        entry("ATT&CK release", format!("Enterprise {}", release.version)),
        entry("left out: retired in this release", named(&retired)),
        entry("left out: of another ATT&CK domain", named(&other)),
        entry("left out: not in this release", named(&unlisted)),
        entry("left out: not an ATT&CK technique id", unreadable.to_string()),
    ];
    if super::handoff::PLATFORMS.contains(&platform.as_str()) {
        metadata.push(entry("platform", platform));
    }
    for (name, value) in [("sample SHA-256", &sample), ("verdict", &facts.verdict), ("score", &facts.score), ("run started", &facts.started), ("run ended", &facts.ended)] {
        if !value.is_empty() {
            metadata.push(entry(name, value.as_str()));
        }
    }

    let legend = |(_, colour): (&str, &str), label: &str| json!({"label": label, "color": colour});
    json!({
        "name": sample.get(..12).map_or_else(|| "APIARY run".into(), |short| format!("APIARY run, sample {short}")),
        "versions": {
            "attack": release.version.split('.').next().unwrap_or(""),
            "navigator": NAVIGATOR,
            "layer": LAYER,
        },
        "domain": "enterprise-attack",
        "description": format!(
            "The ATT&CK techniques one {} run named. This is one run's activity, not detection coverage: nothing here says a technique would be detected, or that no other was used. A score is the number of distinct observations in this run.",
            facts.engine()
        ),
        "layout": {"layout": "side", "expandedSubtechniques": "annotated"},
        "techniques": techniques,
        "legendItems": [
            legend(OBSERVED, "Observed while the sample ran"),
            legend(INFERRED, "Inferred from the sample itself, not seen happening"),
            legend(UNRECORDED, "The run record does not say which"),
        ],
        "metadata": metadata,
    })
}

/// The layer of a record, `kind` as for [`super::build`].
pub fn file(kind: &str, id: &str, record: &Value) -> ExportFile {
    let mut record = record.clone();
    crate::exports::mask_own_in(&mut record);
    let facts = if kind == "cape" { super::cape_facts(id, &record) } else { super::sandbox_facts(id, &record) };
    ExportFile {
        path: "report/attack-layer.json",
        bytes: format!("{:#}\n", layer(&facts, &support(kind, &record))).into_bytes(),
        what: "an ATT&CK Navigator layer of the techniques the run named",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(kind: &str, record: &Value) -> Value {
        serde_json::from_slice(&file(kind, &"a".repeat(64), record).bytes).expect("JSON")
    }

    /// (id, basis, observations) of every entry.
    fn entries(layer: &Value) -> Vec<(String, String, u64)> {
        list(layer, "techniques")
            .iter()
            .map(|t| (text(t, "techniqueID").to_owned(), text(&t["metadata"][0], "value").to_owned(), t["score"].as_u64().unwrap()))
            .collect()
    }

    fn told<'a>(layer: &'a Value, name: &str) -> &'a str {
        list(layer, "metadata").iter().find(|m| m["name"] == name).map_or("", |m| text(m, "value"))
    }

    #[test]
    fn each_observation_counts_once_and_a_copy_does_not() {
        let long = "x".repeat(400);
        let record = json!({"sandbox": {
            "techniques": [
                {"id": "T1547.001", "evidence": "autoruns diff shows a change"},
                // The Windows exporter's copy of the behaviour's entry, cut short.
                {"id": "T1490", "evidence": long[..OBSERVATION]},
            ],
            "behaviour": {"techniques": [
                {"id": "T1547.001", "evidence": "a Run key was written"},
                {"id": "T1490", "evidence": long},
            ]},
        }});
        let found: Vec<_> = entries(&rendered("sandbox", &record)).into_iter().map(|(id, _, count)| (id, count)).collect();
        assert_eq!(found, vec![("T1490".to_owned(), 1), ("T1547.001".to_owned(), 2)]);

        let cape = json!({"cape": {"report": {"ttps": [
            {"signature": "persistence_autorun", "ttps": ["T1547.001"]},
            {"signature": "persistence_task", "ttps": ["T1547.001", "T1547.001"]},
        ]}}});
        assert_eq!(entries(&rendered("cape", &cape)), vec![("T1547.001".to_owned(), "not recorded".to_owned(), 2)]);
    }

    #[test]
    fn the_basis_is_what_the_producer_recorded_and_nothing_else() {
        let record = json!({"sandbox": {"techniques": [
            {"id": "T1059", "evidence": "execve/execveat observed", "basis": "observed"},
            {"id": "T1106", "evidence": "PE imports process-execution APIs", "basis": "inferred"},
            // Evidence that reads like an import is not classified by its words.
            {"id": "T1055", "evidence": "PE imports process-injection APIs"},
            {"id": "T1105", "evidence": "a", "basis": "observed"},
            {"id": "T1112", "evidence": "b", "basis": "surely"},
        ], "behaviour": {"techniques": [{"id": "T1105", "evidence": "c", "basis": "inferred"}]}}});
        let found: Vec<_> = entries(&rendered("sandbox", &record)).into_iter().map(|(id, basis, _)| (id, basis)).collect();
        let want = [("T1055", "not recorded"), ("T1059", "observed"), ("T1105", "observed and inferred"), ("T1106", "inferred"), ("T1112", "not recorded")];
        assert_eq!(found, want.map(|(id, basis)| (id.to_owned(), basis.to_owned())).to_vec());
    }

    #[test]
    fn ids_the_release_does_not_list_are_left_out_and_said_so() {
        let record = json!({"sandbox": {"techniques": ["T1059", "T1070.001", "T0886", "T9999", "T1059 said by the sample"]}});
        let layer = rendered("sandbox", &record);
        assert_eq!(entries(&layer).len(), 1);
        assert_eq!(told(&layer, "left out: retired in this release"), "T1070.001");
        assert_eq!(told(&layer, "left out: of another ATT&CK domain"), "T0886");
        assert_eq!(told(&layer, "left out: not in this release"), "T9999");
        assert_eq!(told(&layer, "left out: not an ATT&CK technique id"), "1");
        assert!(!layer.to_string().contains("said by the sample"), "{layer}");
    }

    #[test]
    fn nothing_the_run_or_the_sample_wrote_gets_in() {
        let _own = crate::dashboard::override_self_ips("203.0.113.7");
        let record = json!({"sandbox": {
            "capture_name": "zz-name.exe", "job": "zz-job", "platform": "zz-platform",
            "target": {"url": "http://zz-target.example/a"},
            "iocs": {"remote_ips": ["198.51.100.9"], "dns_domains": ["zz-domain.example"]},
            "ids": {"signatures": [{"signature": "zz-signature", "category": "zz-category", "severity": 1}]},
            "techniques": [{"id": "T1059", "name": "zz-technique-name", "evidence": "zz-evidence 203.0.113.7"}],
        }});
        let layer = rendered("sandbox", &record).to_string();
        for never in ["zz-", "198.51.100.9", "203.0.113.7", "http"] {
            assert!(!layer.contains(never), "{never} in {layer}");
        }
    }

    #[test]
    fn a_run_that_named_nothing_still_gives_a_layer() {
        for kind in ["sandbox", "cape"] {
            let layer = rendered(kind, &json!({}));
            assert_eq!(layer["techniques"], json!([]), "{kind}");
            assert_eq!(layer["name"], if kind == "cape" { json!("APIARY run, sample aaaaaaaaaaaa") } else { json!("APIARY run") });
            assert_eq!(layer["versions"], json!({"attack": "20", "navigator": NAVIGATOR, "layer": LAYER}));
        }
    }

    /// The layer and the other exports name the same techniques.
    #[test]
    fn the_layer_accounts_for_every_technique_of_the_other_exports() {
        for (kind, raw) in [
            ("sandbox", include_str!("../run_exports_golden/sandbox.record.json")),
            ("cape", include_str!("../run_exports_golden/cape.record.json")),
        ] {
            let record: Value = serde_json::from_str(raw).expect("fixture");
            let facts = if kind == "cape" { super::super::cape_facts("x", &record) } else { super::super::sandbox_facts("x", &record) };
            let ids: BTreeSet<String> = support(kind, &record).into_keys().collect();
            assert_eq!(ids, facts.techniques.into_iter().collect(), "{kind}");
        }
    }

    #[test]
    fn the_built_in_release_reads() {
        assert!(RELEASE.current.contains("T1059.001") && RELEASE.retired.contains("T1070.001"));
        assert!(RELEASE.current.is_disjoint(&RELEASE.retired) && RELEASE.current.is_disjoint(&RELEASE.other_domains));
    }
}
