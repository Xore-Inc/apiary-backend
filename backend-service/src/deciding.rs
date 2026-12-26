//! Which recorded lines an analysis's verdict turns on, as far as the stored
//! record says (APIARY#5328). The language model does not name the lines it
//! rests on yet (apiary-analysis#69), so nothing here claims that it does: a
//! line is marked when it holds one of the indicators the analysis lists, and
//! failing that, when it fetches something and the fixed rules of the analysis
//! saw an outbound transfer.

use serde_json::{json, Value};

use crate::finding::Fact;

/// The most lines that are set apart.
pub const MOST: usize = 5;

fn listed<'a>(facts: &'a [Fact], label: &'a str) -> impl Iterator<Item = &'a str> {
    facts.iter().filter(move |fact| fact.label == label).flat_map(|fact| fact.value.split(", ")).map(str::trim).filter(|item| !item.is_empty())
}

/// What to look for in a line: each indicator, and of an address with a scheme
/// also its host and port, which a command may write without one.
pub fn indicators(facts: &[Fact]) -> Vec<String> {
    let mut needles = Vec::new();
    for indicator in listed(facts, "Indicators") {
        let parts = match indicator.split_once("://") {
            Some((_, rest)) => {
                let authority = rest.split('/').next().unwrap_or("");
                vec![indicator, authority, authority.rsplit_once(':').map_or(authority, |(host, _)| host)]
            }
            None => vec![indicator],
        };
        // A bare word such as `wget` would be in every line of its kind.
        needles.extend(parts.into_iter().filter(|part| part.len() >= 7 && part.contains(['.', '/']) || part.len() >= 32).map(str::to_string));
    }
    needles.dedup();
    needles
}

/// The line holds one of them as a whole: `1.2.3.4` is not in `91.2.3.40`.
pub fn named(line: &str, needles: &[String]) -> bool {
    needles.iter().any(|needle| {
        line.match_indices(needle.as_str()).any(|(at, found)| {
            let before = line[..at].chars().next_back();
            let after = line[at + found.len()..].chars().next();
            // A host name or an address goes on with a letter, a digit, or a dot followed by one.
            let goes_on = |next: Option<char>, then: Option<char>| match next {
                Some('.') => then.is_some_and(|c| c.is_ascii_alphanumeric()),
                next => next.is_some_and(|c| c.is_ascii_alphanumeric()),
            };
            !goes_on(before, line[..at].chars().rev().nth(1)) && !goes_on(after, line[at + found.len()..].chars().nth(1))
        })
    })
}

fn fetches(row: &Value) -> bool {
    row["reading"]["clauses"].as_array().into_iter().flatten().any(|clause| clause["rule"] == "shell.fetch")
}

/// The rows to set apart, each with `mark`, and what the marks mean. The rows
/// stay as they are and in their place in the list too.
pub fn marked(facts: &[Fact], rows: &[Value]) -> (Vec<Value>, &'static str) {
    let needles = indicators(facts);
    let transfer = listed(facts, "Decided by rules").any(|flag| flag == "outbound_transfer");
    // Only an analysis has either of the two.
    if needles.is_empty() && !transfer {
        return (Vec::new(), "");
    }
    let set_apart = |row: &Value, mark: &str| {
        let mut row = row.clone();
        row["mark"] = json!(mark);
        row
    };
    let mut marked: Vec<Value> = rows
        .iter()
        .filter_map(|row| {
            let line = row["pivots"]["command"].as_str().filter(|command| !command.is_empty()).or(row["detail"].as_str())?;
            named(line, &needles).then(|| set_apart(row, "Names an indicator the analysis lists"))
        })
        .take(MOST)
        .collect();
    if marked.is_empty() && transfer {
        marked = rows.iter().filter(|row| fetches(row)).map(|row| set_apart(row, "Fetches something; the analysis saw an outbound transfer")).take(MOST).collect();
    }
    let why = if marked.is_empty() {
        "The model does not say which lines it rests on, and none of the lines listed here holds one of its indicators."
    } else {
        "The model does not say which lines it rests on. These are picked by what the analysis lists."
    };
    (marked, why)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(label: &str, value: &str) -> Fact {
        Fact { label: label.into(), value: value.into(), time: false }
    }
    fn command(id: &str, line: &str) -> Value {
        json!({"id": id, "detail": format!("cmd: {line}"), "pivots": {"command": line}})
    }
    fn ids(rows: &[Value]) -> Vec<&str> {
        rows.iter().map(|row| row["id"].as_str().unwrap()).collect()
    }

    #[test]
    fn a_line_with_an_indicator_is_marked() {
        let rows = [command("1", "enable"), command("2", "wget http://192.0.2.9:8/i -O x"), command("3", "tftp -g -r i 192.0.2.9")];
        let (marked, why) = marked(&[fact("Indicators", "http://192.0.2.9:8/i")], &rows);
        assert_eq!(ids(&marked), ["2", "3"]);
        assert_eq!(marked[0]["mark"], "Names an indicator the analysis lists");
        assert!(why.starts_with("The model does not say"), "{why}");
        assert!(rows[1]["mark"].is_null(), "the list keeps its own rows");
    }

    #[test]
    fn a_fetch_is_marked_only_where_no_indicator_matches_and_a_transfer_was_seen() {
        let fetch = json!({"id": "f", "detail": "cmd: curl x", "reading": {"clauses": [{"rule": "shell.fetch"}]}});
        let rows = [command("1", "enable"), fetch];
        let transfer = fact("Decided by rules", "outbound_transfer");
        assert_eq!(ids(&marked(std::slice::from_ref(&transfer), &rows).0), ["f"]);
        assert_eq!(ids(&marked(&[transfer, fact("Indicators", "http://192.0.2.9/i")], &rows).0), ["f"]);
        let (none, why) = marked(&[fact("Indicators", "http://192.0.2.9/i")], &rows);
        assert!(none.is_empty() && why.contains("none of the lines"), "{why}");
    }

    #[test]
    fn an_address_inside_a_longer_one_is_not_named() {
        let needles = indicators(&[fact("Indicators", "http://192.0.2.9/i")]);
        for other in ["ping 192.0.2.90", "ping 1192.0.2.9", "get 192.0.2.9.example.net", "ping x192.0.2.9"] {
            assert!(!named(other, &needles), "{other}");
        }
        for same in ["ping 192.0.2.9", "nc 192.0.2.9 80", "curl tcp://192.0.2.9:80/", "ping 192.0.2.9."] {
            assert!(named(same, &needles), "{same}");
        }
    }

    /// The labels are those `llm_flagged` writes: a change there fails here.
    #[test]
    fn what_an_analysis_lists_reaches_the_marks() {
        let analysis = json!({"analysis_id": "a", "session_id": "s", "severity": "high", "iocs": ["wget", "http://192.0.2.9/i"], "deterministic_flags": ["outbound_transfer"]});
        let finding = crate::alert_findings::llm_flagged(&analysis);
        assert_eq!(indicators(&finding.refs.facts), ["http://192.0.2.9/i", "192.0.2.9"]);
        let fetch = json!({"id": "f", "detail": "cmd: curl x", "reading": {"clauses": [{"rule": "shell.fetch"}]}});
        assert_eq!(ids(&marked(&finding.refs.facts, std::slice::from_ref(&fetch)).0), ["f"]);
    }

    #[test]
    fn a_bare_word_and_a_finding_without_an_analysis_mark_nothing() {
        assert!(indicators(&[fact("Indicators", "wget, curl")]).is_empty());
        assert_eq!(marked(&[fact("Family", "x")], &[command("1", "wget http://192.0.2.9/i")]), (Vec::new(), ""));
    }
}
