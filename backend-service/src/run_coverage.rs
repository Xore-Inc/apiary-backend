//! What a sandbox run's record proves, apart from its verdict (APIARY#4723).
//!
//! A run can complete and carry a score without anyone having seen the
//! submitted target start. Each line here answers one question from the stored
//! record: `confirmed`, `partial`, `unavailable` or `not_applicable`, with the
//! evidence it rests on. The start of the run stands in for a missing payload
//! start elsewhere (`run_viewer::payload_start`); here it never counts as one.
//! A quiet network says nothing about the instruments and is not read.
//!
//! The viewer and the exports take their answer from this one place.

use serde_json::{json, Value};

use crate::run_viewer::{list, parse_time, text};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Confirmed,
    Partial,
    Unavailable,
    NotApplicable,
}

impl State {
    fn names(self) -> (&'static str, &'static str) {
        match self {
            State::Confirmed => ("confirmed", "Confirmed"),
            State::Partial => ("partial", "Partly"),
            State::Unavailable => ("unavailable", "Not known"),
            State::NotApplicable => ("not_applicable", "Does not apply"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Evidence {
    pub(crate) id: &'static str,
    pub(crate) label: &'static str,
    pub(crate) state: State,
    pub(crate) detail: String,
    /// The record's field the answer was read from; empty when there is none.
    pub(crate) source: &'static str,
    /// The recorded time of what was seen, never the run's own start.
    pub(crate) at: String,
}

impl Evidence {
    pub(crate) fn json(&self) -> Value {
        let (state, state_label) = self.state.names();
        json!({"id": self.id, "label": self.label, "state": state, "state_label": state_label, "detail": self.detail, "source": self.source, "at": self.at})
    }

    pub(crate) fn line(&self) -> String {
        format!("{}: {}. {}", self.label, self.state.names().1, self.detail)
    }
}

/// `webpages` is the run's page report, where the caller has read it.
pub(crate) fn coverage(sandbox: Option<&Value>, url_run: bool, webpages: Option<&Value>) -> Vec<Evidence> {
    let Some(sandbox) = sandbox else {
        let waiting = |id, label| Evidence { id, label, state: State::Unavailable, detail: "The run's record is not stored yet.".into(), source: "", at: String::new() };
        return vec![
            waiting("target", TARGET),
            waiting("navigation", NAVIGATION),
            waiting("telemetry", TELEMETRY),
            waiting("interval", INTERVAL),
            waiting("record", RECORD),
        ];
    };
    vec![target(sandbox, url_run), navigation(sandbox, url_run, webpages), telemetry(sandbox), interval(sandbox), record(sandbox)]
}

const TARGET: &str = "The submitted file was seen starting";
const NAVIGATION: &str = "The browser was seen opening a page";
const TELEMETRY: &str = "Processes in the guest were recorded";
const INTERVAL: &str = "Start and end of the run were recorded";
const RECORD: &str = "The run's record is complete";

fn sample_start(sandbox: &Value) -> Option<&str> {
    list(sandbox, "process_tree")
        .iter()
        .filter(|process| text(process, "origin") == "sample")
        .map(|process| text(process, "started_at"))
        .filter_map(|at| Some((parse_time(at)?, at)))
        .min()
        .map(|(_, at)| at)
}

fn target(sandbox: &Value, url_run: bool) -> Evidence {
    let row = |state, detail: &str, source, at: &str| Evidence { id: "target", label: TARGET, state, detail: detail.into(), source, at: at.into() };
    if url_run {
        return row(State::NotApplicable, "The run opened a web address.", "", "");
    }
    if let Some(at) = sample_start(sandbox) {
        return row(State::Confirmed, "A process of the file was recorded.", "process_tree", at);
    }
    let launched = text(sandbox, "payload_started_at");
    if parse_time(launched).is_some() {
        return row(State::Partial, "The sandbox launched it. No process of it was recorded.", "payload_started_at", launched);
    }
    if sandbox["sample_process_found"] == true {
        return row(State::Partial, "A process with the file's name was recorded, not told apart from others.", "sample_process_found", "");
    }
    if sandbox["sample_process_found"] == false {
        return row(State::Unavailable, "Processes were read, and none belonged to the file.", "sample_process_found", "");
    }
    row(State::Unavailable, "The record does not say whether it started.", "", "")
}

fn navigation(sandbox: &Value, url_run: bool, webpages: Option<&Value>) -> Evidence {
    let row = |state, detail: &str, source| Evidence { id: "navigation", label: NAVIGATION, state, detail: detail.into(), source, at: String::new() };
    if !url_run {
        return row(State::NotApplicable, "The run started a file.", "");
    }
    // A page nobody saw is listed too, by the address that was asked for; it has no time.
    if webpages.is_some_and(|w| list(w, "pages").iter().any(|page| page["first_seen"].as_f64().is_some_and(|at| at > 0.0))) {
        return row(State::Confirmed, "A page was recorded with the time it was opened.", "webpages");
    }
    if webpages.is_none() && sandbox["webpages"]["pages"].as_u64().unwrap_or(0) > 0 {
        return row(State::Partial, "The run has a page report. It says which pages were seen.", "webpages");
    }
    row(State::Unavailable, "No page was recorded with a time.", "")
}

fn telemetry(sandbox: &Value) -> Evidence {
    let row = |state, detail: &str, source| Evidence { id: "telemetry", label: TELEMETRY, state, detail: detail.into(), source, at: String::new() };
    if sandbox["behaviour"]["scoped"] == true {
        return row(State::Confirmed, "The guest's event log was read and each process assigned.", "behaviour");
    }
    let tree = list(sandbox, "process_tree");
    if tree.is_empty() {
        return row(State::Unavailable, "No process list was kept. A quiet run and a missing collector look the same.", "");
    }
    if text(sandbox, "guest_image") == "android14" {
        return row(State::Partial, "Processes come from repeated listings; short ones can be missing.", "process_tree");
    }
    if tree.iter().any(|process| text(process, "origin") == "sample") {
        return row(State::Confirmed, "The file's own processes were traced.", "process_tree");
    }
    row(State::Partial, "Processes were recorded but not assigned to the file.", "process_tree")
}

fn interval(sandbox: &Value) -> Evidence {
    let known = |key: &str| parse_time(text(sandbox, key)).is_some();
    let (state, detail) = match (known("started_at"), known("completed_at")) {
        (true, true) => (State::Confirmed, "Both times are in the record."),
        (true, false) => (State::Partial, "Only the start is in the record."),
        (false, true) => (State::Partial, "Only the end is in the record."),
        (false, false) => (State::Unavailable, "Neither time is in the record."),
    };
    Evidence { id: "interval", label: INTERVAL, state, detail: detail.into(), source: if state == State::Unavailable { "" } else { "started_at, completed_at" }, at: String::new() }
}

fn record(sandbox: &Value) -> Evidence {
    let row = |state, detail: String, source| Evidence { id: "record", label: RECORD, state, detail, source, at: String::new() };
    match text(sandbox, "run_status") {
        "completed" => row(State::Confirmed, "The sandbox finished the run and stored it.".into(), "run_status"),
        "" => row(State::Unavailable, "An older record, which does not say how the run ended.".into(), ""),
        status => row(State::Partial, format!("The run ended as {status}; what it recorded until then is stored."), "run_status"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states(sandbox: &Value, url_run: bool, webpages: Option<&Value>) -> Vec<(&'static str, &'static str)> {
        coverage(Some(sandbox), url_run, webpages).iter().map(|row| (row.id, row.state.names().0)).collect()
    }
    fn one(sandbox: &Value, id: &str) -> Evidence {
        coverage(Some(sandbox), false, None).into_iter().find(|row| row.id == id).unwrap()
    }

    /// The same score and the same times; only one run saw its file start.
    #[test]
    fn the_start_of_the_run_never_counts_as_the_start_of_the_file() {
        let at = "2026-12-20T10:00:00Z";
        let quiet = json!({"run_status": "completed", "risk_score": 80, "started_at": at, "completed_at": "2026-12-20T10:05:00Z",
            "sample_process_found": false, "behaviour": {"scoped": true}, "process_tree": [{"pid": 4, "origin": "system", "started_at": at}]});
        let mut seen = quiet.clone();
        seen["process_tree"][0]["origin"] = json!("sample");
        assert_eq!(crate::run_viewer::payload_start(&quiet), crate::run_viewer::payload_start(&seen), "the time alone does not tell them apart");
        let rest = [("navigation", "not_applicable"), ("telemetry", "confirmed"), ("interval", "confirmed"), ("record", "confirmed")];
        assert_eq!(states(&seen, false, None), [&[("target", "confirmed")][..], &rest].concat());
        assert_eq!(states(&quiet, false, None), [&[("target", "unavailable")][..], &rest].concat());
        assert_eq!(one(&seen, "target").at, at);
        assert_eq!(one(&quiet, "target").at, "");
    }

    #[test]
    fn a_launch_or_a_name_is_only_part_of_the_proof() {
        let launched = json!({"started_at": "2026-12-20T10:00:00Z", "payload_started_at": "2026-12-20T10:00:20Z"});
        assert_eq!((one(&launched, "target").state, one(&launched, "target").at.as_str()), (State::Partial, "2026-12-20T10:00:20Z"));
        assert_eq!(one(&json!({"payload_started_at": ""}), "target").state, State::Unavailable);
        assert_eq!(one(&json!({"sample_process_found": true, "process_tree": [{"pid": 1}]}), "target").state, State::Partial);
        // A process of the file without a time that can be read is no confirmation.
        assert_eq!(one(&json!({"process_tree": [{"origin": "sample", "started_at": "soon"}]}), "target").state, State::Unavailable);
    }

    #[test]
    fn a_web_address_is_judged_by_its_pages() {
        let run = json!({"webpages": {"pages": 1, "requests": 0}});
        let page = |first_seen: Value| json!({"pages": [{"url": "https://example.test/", "first_seen": first_seen}]});
        let of = |webpages: Option<&Value>| states(&run, true, webpages)[..2].to_vec();
        assert_eq!(of(Some(&page(json!(1766224800.5)))), [("target", "not_applicable"), ("navigation", "confirmed")]);
        assert_eq!(of(Some(&page(Value::Null)))[1].1, "unavailable", "the address that was asked for is not a visit");
        assert_eq!(of(None)[1].1, "partial");
    }

    #[test]
    fn interrupted_old_and_missing_records_stay_unknown() {
        let stopped = json!({"run_status": "failed", "started_at": "2026-12-20T10:00:00Z"});
        assert_eq!((one(&stopped, "record").state, one(&stopped, "interval").state, one(&stopped, "telemetry").state), (State::Partial, State::Partial, State::Unavailable));
        assert!(coverage(Some(&json!({})), false, None).iter().filter(|row| row.id != "navigation").all(|row| row.state == State::Unavailable));
        let missing = coverage(None, false, None);
        assert_eq!(missing.len(), 5);
        assert!(missing.iter().all(|row| row.state == State::Unavailable));
        let listed = json!({"guest_image": "android14", "process_tree": [{"origin": "sample", "started_at": "2026-12-20T10:00:00Z"}]});
        assert_eq!((one(&listed, "target").state, one(&listed, "telemetry").state), (State::Confirmed, State::Partial));
    }
}
