//! What a request to the printer decoy came to (APIARY#4469).
//!
//! HTTP success is not the operation's success: the sensor records both
//! statuses, and only the IPP status says how the operation ended. A request
//! and its reply are one record, so nothing is paired by request id, which a
//! client may repeat.

use serde_json::{json, Value};

/// `event.sensor` of the printer decoy.
pub const SENSOR: &str = "ipp-printer";

/// The outcome classes, and what a count of each is called. Every request is
/// in exactly one of them.
pub const OUTCOMES: [(&str, &str); 4] = [
    ("success", "succeeded"),
    ("qualified", "succeeded with ignored attributes"),
    ("error", "answered with an error"),
    ("unknown", "no reply, outcome unknown"),
];

/// The records that are a request: one asked of IPP, or one refused or cut off
/// before it could be read. A connection that asked for nothing, or for
/// something that is not IPP, is none.
fn request() -> Value {
    json!({"bool": {"minimum_should_match": 1, "should": [
        {"terms": {"honeypot.event": ["ipp_request", "ipp_malformed", "aborted", "handler_panic"]}},
        // A refusal for size answers over HTTP; a refused connection answers nothing and was no request.
        {"bool": {"filter": [{"term": {"honeypot.event": "rejected"}}, {"exists": {"field": "honeypot.http_status"}}]}}
    ]}})
}

/// The records of one outcome class. The counts and the event filter both use
/// it, so a count and the events behind its link always agree. An unknown
/// class matches nothing.
pub fn outcome(class: &str) -> Value {
    let status = |value: &str| json!({"term": {"honeypot.ipp_status": value}});
    let prefix = |value: &str| json!({"prefix": {"honeypot.ipp_status": value}});
    let no_status = json!({"exists": {"field": "honeypot.ipp_status"}});
    let rejected = json!({"term": {"honeypot.event": "rejected"}});
    let of_class = match class {
        "success" => status("successful-ok"),
        "qualified" => status("successful-ok-ignored-or-substituted-attributes"),
        "error" => json!({"bool": {"minimum_should_match": 1, "should": [
            prefix("client-error-"),
            prefix("server-error-"),
            {"bool": {"filter": [rejected], "must_not": [no_status]}}
        ]}}),
        "unknown" => json!({"bool": {"must_not": [no_status, rejected]}}),
        _ => json!({"match_none": {}}),
    };
    json!({"bool": {"filter": [{"term": {"event.sensor": SENSOR}}, request(), of_class]}})
}

/// The `filters` aggregation that counts every class at once.
pub fn outcome_aggregation() -> Value {
    let filters: serde_json::Map<String, Value> = OUTCOMES
        .iter()
        .map(|(class, _)| (class.to_string(), outcome(class)))
        .collect();
    json!({"filters": {"filters": filters}})
}

/// The count of each class in the aggregation's answer, in [`OUTCOMES`] order.
pub fn counts(node: &Value) -> [u64; 4] {
    OUTCOMES.map(|(class, _)| node["buckets"][class]["doc_count"].as_u64().unwrap_or(0))
}

/// `part` of `whole` as a whole percentage, for a label.
fn percent(part: u64, whole: u64) -> u64 {
    (part * 100 + whole / 2).checked_div(whole).unwrap_or(0)
}

/// What the sensor's page shows: how many requests there were, how many got a
/// reply, and each class with the events behind it. `(label, count, note,
/// link)`; nothing when there was no request.
pub fn outcome_rows(
    counts: [u64; 4],
    since: &str,
) -> Vec<(&'static str, u64, String, Option<String>)> {
    let requests: u64 = counts.iter().sum();
    if requests == 0 {
        return Vec::new();
    }
    let replied = requests - counts[3];
    let link = |class: &str| {
        Some(format!(
            "/events?sensor={SENSOR}&outcome={class}&since={since}"
        ))
    };
    let mut rows = vec![(
        "requests",
        requests,
        format!("{}% got a reply", percent(replied, requests)),
        None,
    )];
    rows.extend(OUTCOMES.iter().zip(counts).map(|((class, label), count)| {
        (
            *label,
            count,
            format!("{}% of the requests", percent(count, requests)),
            link(class),
        )
    }));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_names_the_sensor_and_an_unknown_name_matches_nothing() {
        for (class, _) in OUTCOMES {
            let clause = outcome(class).to_string();
            assert!(
                clause.contains(SENSOR) && !clause.contains("match_none"),
                "{class}"
            );
            // Transport success is never an outcome.
            assert!(!clause.contains("\"honeypot.http_status\":"), "{class}");
        }
        assert!(outcome("nonsense").to_string().contains("match_none"));
    }

    #[test]
    fn counts_are_read_by_class_and_shared_out_over_the_requests() {
        let node = json!({"buckets": {"success": {"doc_count": 2}, "qualified": {"doc_count": 1}, "error": {"doc_count": 1}, "unknown": {"doc_count": 1}}});
        let counts = counts(&node);
        assert_eq!(counts, [2, 1, 1, 1]);
        let rows = outcome_rows(counts, "7d");
        assert_eq!(
            rows[0],
            ("requests", 5, "80% got a reply".to_string(), None)
        );
        assert_eq!(rows[1].1, 2);
        assert_eq!(
            rows[4].3.as_deref(),
            Some("/events?sensor=ipp-printer&outcome=unknown&since=7d")
        );
        assert!(outcome_rows([0; 4], "7d").is_empty());
    }
}
