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
    /// The words a history and a DNS table show for it (APIARY#4734).
    pub(crate) fn origin(self) -> (&'static str, &'static str) {
        match self {
            Seen::Asked => ("query-only", "Query only"),
            Seen::NoSuchName => ("negative", "No such name"),
            Seen::Resolved => ("recorded", "Recorded answer"),
            Seen::Simulated => ("synthetic", "Synthetic answer"),
            Seen::Answered => ("unknown-origin", "Answer of unknown origin"),
        }
    }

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

/// The answers of a request that carry data.
fn given(row: &Value) -> impl Iterator<Item = &Value> {
    list(row, "answers").iter().filter(|a| !text(a, "data").trim().is_empty() && text(a, "type") != "NXDOMAIN")
}

fn with_data(who: Resolver) -> Seen {
    match who {
        Resolver::Real => Seen::Resolved,
        Resolver::Simulated => Seen::Simulated,
        Resolver::Unknown => Seen::Answered,
    }
}

fn answer(row: &Value, who: Resolver) -> Seen {
    if given(row).next().is_some() {
        return with_data(who);
    }
    // The fake internet's "no such name" is as made up as its addresses.
    match list(row, "answers").iter().any(|a| text(a, "type") == "NXDOMAIN") {
        true if who == Resolver::Simulated => Seen::Simulated,
        true => Seen::NoSuchName,
        false => Seen::Asked,
    }
}

/// One thing a record says about a name: the question, its answer or the
/// refusal, each on its own. An alias step and an address are two.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Observation {
    /// As recorded.
    pub(crate) name: String,
    /// The answer's record type, or the question's; empty where none is kept.
    pub(crate) rtype: String,
    pub(crate) data: String,
    pub(crate) seen: Seen,
    /// When, RFC 3339; empty when the record keeps no time.
    pub(crate) at: String,
}

fn first_text<'a>(record: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter().map(|key| text(record, key)).find(|value| !value.is_empty()).unwrap_or("")
}

/// When a CAPE request was first seen, as the record writes it (seconds).
pub(crate) fn asked_at(row: &Value) -> Option<String> {
    let seconds = row["first_seen"].as_f64().filter(|at| at.is_finite() && *at > 0.0)?;
    chrono::DateTime::from_timestamp_millis((seconds * 1000.0) as i64).map(|at| at.to_rfc3339())
}

/// The DNS tab of a CAPE run, one row a request, written out for display: each
/// answer with its own type, so an alias step does not pass for an address, and
/// where the answers came from.
pub(crate) fn cape_tab(cape: &Value) -> Vec<Value> {
    let who = resolver(cape);
    let started = crate::run_viewer::parse_time(text(cape, "started_at"));
    // Written as the other tabs of the report write a time into the run.
    let offset = |row: &Value| {
        let seen = asked_at(row).and_then(|seen| crate::run_viewer::parse_time(&seen));
        seen.zip(started).map_or_else(|| "—".to_string(), |(seen, started)| format!("{:+.2} s", (seen - started).num_milliseconds() as f64 / 1000.0))
    };
    list(&cape["report"]["network"], "dns")
        .iter()
        .enumerate()
        .map(|(at, row)| {
            let answers = given(row).map(|a| format!("{} {}", first_text(a, &["type"]), text(a, "data")).trim().to_string()).collect::<Vec<_>>().join("; ");
            let (origin, label) = answer(row, who).origin();
            let dash = |value: &str| if value.is_empty() { "—".to_string() } else { value.to_string() };
            serde_json::json!({
                "id": format!("dns-{at}"),
                "offset": offset(row),
                "query": text(row, "request"),
                "type": dash(text(row, "type")),
                "answers": dash(&answers),
                "origin": origin,
                "origin_label": label,
            })
        })
        .collect()
}

/// The Linux and Windows sandboxes keep the names asked for and no answers.
pub(crate) fn sandbox_observations(sandbox: &Value) -> Vec<Observation> {
    let at = first_text(sandbox, &["started_at", "completed_at"]);
    list(&sandbox["network_summary"], "dns_queries")
        .iter()
        .filter_map(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .map(|name| Observation { name: name.into(), rtype: String::new(), data: String::new(), seen: Seen::Asked, at: at.into() })
        .collect()
}

pub(crate) fn cape_observations(cape: &Value) -> Vec<Observation> {
    let network = &cape["report"]["network"];
    let who = resolver(cape);
    let record_at = first_text(cape, &["started_at", "completed_at"]);
    let mut out = Vec::new();
    for row in list(network, "dns") {
        let name = text(row, "request");
        if name.trim().is_empty() {
            continue;
        }
        let at = asked_at(row).unwrap_or_else(|| record_at.into());
        let one = |rtype: &str, data: &str, seen| Observation { name: name.into(), rtype: rtype.into(), data: data.into(), seen, at: at.clone() };
        let before = out.len();
        out.extend(given(row).map(|a| one(first_text(a, &["type"]), text(a, "data"), with_data(who))));
        if out.len() == before {
            out.push(one(text(row, "type"), "", answer(row, who)));
        }
    }
    // The names CAPE lists beside the requests: a name only there was asked.
    for row in list(network, "domains") {
        let name = text(row, "domain");
        if !name.trim().is_empty() && !out.iter().any(|seen| seen.name.eq_ignore_ascii_case(name)) {
            out.push(Observation { name: name.into(), rtype: String::new(), data: String::new(), seen: Seen::Asked, at: record_at.into() });
        }
    }
    out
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
    fn every_answer_and_refusal_is_an_observation_of_its_own() {
        let rows = json!([
            {"request": "quiet.example", "type": "A", "first_seen": 1_796_508_000.0},
            {"request": "gone.example", "type": "AAAA", "answers": [{"type": "NXDOMAIN", "data": ""}]},
            {"request": "alias.example", "type": "A", "answers": [{"type": "CNAME", "data": "host.example"}, {"type": "A", "data": "192.0.2.7"}, {"type": "A", "data": "192.0.2.9"}]},
        ]);
        let of = |mode: Value| {
            cape_observations(&cape(mode, rows.clone())).into_iter().map(|one| (one.name, one.rtype, one.data, one.seen.origin().0)).collect::<Vec<_>>()
        };
        let row = |name: &str, rtype: &str, data: &str, origin: &'static str| (name.to_string(), rtype.to_string(), data.to_string(), origin);
        assert_eq!(of(json!("guarded")), [
            row("quiet.example", "A", "", "query-only"),
            row("gone.example", "AAAA", "", "negative"),
            row("alias.example", "CNAME", "host.example", "recorded"),
            row("alias.example", "A", "192.0.2.7", "recorded"),
            row("alias.example", "A", "192.0.2.9", "recorded"),
            row("listed.example", "", "", "query-only"),
        ]);
        assert!(of(json!("isolated")).iter().skip(1).take(4).all(|one| one.3 == "synthetic"));
        assert_eq!(of(Value::Null)[3].3, "unknown-origin");
        assert_eq!(cape_observations(&cape(json!("tor"), rows.clone()))[0].at, "2026-12-05T22:00:00+00:00");
        let sandbox = json!({"started_at": "2026-12-20T10:00:00Z", "network_summary": {"dns_queries": ["a.example", ""]}});
        assert_eq!(sandbox_observations(&sandbox), [Observation { name: "a.example".into(), rtype: String::new(), data: String::new(), seen: Seen::Asked, at: "2026-12-20T10:00:00Z".into() }]);
    }

    #[test]
    fn the_dns_tab_says_where_each_answer_came_from() {
        let rows = json!([{"request": "alias.example", "type": "A", "first_seen": 1_796_508_005.0, "answers": [{"type": "CNAME", "data": "host.example"}, {"type": "A", "data": "192.0.2.7"}]}, {"request": "quiet.example"}]);
        let mut record = cape(json!("fakenet"), rows);
        record["started_at"] = json!("2026-12-05T22:00:00Z");
        let tab = cape_tab(&record);
        assert_eq!((&tab[0]["answers"], &tab[0]["origin_label"], &tab[0]["type"]), (&json!("CNAME host.example; A 192.0.2.7"), &json!("Synthetic answer"), &json!("A")));
        assert_eq!(tab[0]["offset"], "+5.00 s");
        assert_eq!((&tab[1]["answers"], &tab[1]["origin"], &tab[1]["offset"]), (&json!("—"), &json!("query-only"), &json!("—")));
    }

    #[test]
    fn the_mode_is_read_where_each_record_has_it() {
        assert_eq!(resolver(&json!({"network": "isolated"})), Resolver::Simulated);
        assert_eq!(resolver(&json!({"network": "tor", "netgw": null})), Resolver::Real);
        assert_eq!(resolver(&json!({"network": "windows"})), Resolver::Unknown);
        assert_eq!(resolver(&json!({})), Resolver::Unknown);
    }
}
