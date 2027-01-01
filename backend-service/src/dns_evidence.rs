//! What a run's record proves about a DNS name (APIARY#4734). A question is
//! no answer, and an answer from the sandbox's own fake internet says nothing
//! about the real one. Nothing is asked here, and nothing is concluded from
//! connections made at about the same time.
//!
//! What the records hold today: the Linux and Windows sandboxes keep the names
//! only (`network_summary.dns_queries`, `iocs.dns_domains`); CAPE keeps each
//! request with its answers (`network.dns`).

use serde_json::Value;

use crate::run_viewer::{list, text};

/// Who answers a guest's questions in a run's network mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolver {
    Real,
    Simulated,
    Unknown,
}

/// `record` is the `sandbox` or `cape` object of a stored run.
pub(crate) fn resolver(record: &Value) -> Resolver {
    let mode = [text(&record["netgw"], "mode"), text(record, "network"), text(record, "network_mode")].into_iter().find(|mode| !mode.is_empty());
    match mode {
        Some("isolated" | "fakenet" | "mitm") => Resolver::Simulated,
        Some("guarded" | "tor" | "proxy") => Resolver::Real,
        _ => Resolver::Unknown,
    }
}

/// From the weakest to the strongest: of several observations of one name the
/// strongest names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Seen {
    Asked,
    NoSuchName,
    Simulated,
    Answered,
    Resolved,
}

impl Seen {
    pub(crate) fn context(self) -> &'static str {
        match self {
            Seen::Asked => "asked",
            Seen::NoSuchName => "no-such-name",
            Seen::Simulated => "simulated",
            Seen::Answered => "answered",
            Seen::Resolved => "resolved",
        }
    }
}

/// CAPE's names with what became of each, the strongest first.
pub(crate) fn cape_names(cape: &Value) -> Vec<(&str, Seen)> {
    let network = &cape["report"]["network"];
    let who = resolver(cape);
    let mut names: Vec<(&str, Seen)> = list(network, "dns").iter().map(|row| (text(row, "request"), answer(row, who))).collect();
    // An address beside a name in this list can be CAPE's own later lookup, so
    // it is no answer the run got.
    names.extend(list(network, "domains").iter().map(|row| (text(row, "domain"), Seen::Asked)));
    names.retain(|(name, _)| !name.is_empty());
    names.sort_by_key(|(_, seen)| std::cmp::Reverse(*seen));
    names
}

fn answer(row: &Value, who: Resolver) -> Seen {
    let answers = list(row, "answers");
    if answers.iter().any(|a| !text(a, "data").trim().is_empty() && text(a, "type") != "NXDOMAIN") {
        return match who {
            Resolver::Real => Seen::Resolved,
            Resolver::Simulated => Seen::Simulated,
            Resolver::Unknown => Seen::Answered,
        };
    }
    // The fake internet's "no such name" is as made up as its addresses.
    match answers.iter().any(|a| text(a, "type") == "NXDOMAIN") {
        true if who == Resolver::Simulated => Seen::Simulated,
        true => Seen::NoSuchName,
        false => Seen::Asked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cape(mode: Value, dns: Value) -> Value {
        json!({"netgw": {"mode": mode}, "report": {"network": {"dns": dns, "domains": [{"domain": "listed.example", "ip": "192.0.2.8"}]}}})
    }

    #[test]
    fn a_question_a_refusal_and_an_answer_are_three_things() {
        let rows = json!([
            {"request": "quiet.example"},
            {"request": "empty.example", "answers": []},
            {"request": "gone.example", "answers": [{"type": "NXDOMAIN", "data": ""}]},
            {"request": "alias.example", "answers": [{"type": "CNAME", "data": "host.example"}, {"type": "A", "data": "192.0.2.7"}, {"type": "A", "data": "192.0.2.9"}]},
            {"request": "quiet.example", "answers": [{"type": "A", "data": "192.0.2.1"}]}
        ]);
        let of = |mode: Value| {
            let cape = cape(mode, rows.clone());
            let mut best = std::collections::BTreeMap::new();
            for (name, seen) in cape_names(&cape) {
                best.entry(name.to_string()).or_insert(seen.context());
            }
            best.into_values().collect::<Vec<_>>()
        };
        // alias, empty, gone, listed, quiet
        assert_eq!(of(json!("guarded")), ["resolved", "asked", "no-such-name", "asked", "resolved"]);
        assert_eq!(of(json!("fakenet")), ["simulated", "asked", "simulated", "asked", "simulated"]);
        assert_eq!(of(Value::Null), ["answered", "asked", "no-such-name", "asked", "answered"]);
    }

    #[test]
    fn the_mode_is_read_where_each_record_has_it() {
        assert_eq!(resolver(&json!({"network": "isolated"})), Resolver::Simulated);
        assert_eq!(resolver(&json!({"network": "tor", "netgw": null})), Resolver::Real);
        assert_eq!(resolver(&json!({"network": "windows"})), Resolver::Unknown);
        assert_eq!(resolver(&json!({})), Resolver::Unknown);
    }
}
