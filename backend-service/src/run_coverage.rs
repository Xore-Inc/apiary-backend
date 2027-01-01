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

/// The same five questions for a CAPE run, from CAPE's own report. Its process
/// times are the guest's clock without a zone, so none is given as a time.
pub(crate) fn cape(report: &Value) -> Vec<Evidence> {
    let row = |id, label, state, detail: String, source| Evidence { id, label, state, detail, source, at: String::new() };
    let info = &report["info"];
    if !info.is_object() {
        let none = |id, label| row(id, label, State::Unavailable, "CAPE's report is not stored.".into(), "");
        return vec![none("target", TARGET), none("navigation", NAVIGATION), none("telemetry", TELEMETRY), none("interval", INTERVAL), none("record", RECORD)];
    }
    let url_run = text(&report["target"], "category") == "url";
    let processes = list(&report["behavior"], "processes");
    let target = if url_run {
        (State::NotApplicable, "The run opened a web address.".into(), "")
    } else {
        cape_target(text(&report["target"]["file"], "name"), processes)
    };
    let navigation = if url_run {
        (State::Unavailable, "CAPE keeps no record of the pages a browser opened.", "")
    } else {
        (State::NotApplicable, "The run started a file.", "")
    };
    let telemetry = if processes.is_empty() {
        (State::Unavailable, "No process was recorded. A quiet run and a monitor that did not start look the same.", "")
    } else {
        // CAPE lists the processes its monitor was loaded into, no others.
        (State::Confirmed, "CAPE's monitor ran in the processes it lists; others are not in the record.", "behavior.processes")
    };
    let (started, ended) = (!text(info, "started").is_empty(), !text(info, "ended").is_empty());
    let interval = match (started, ended) {
        (true, true) if info["timeout"] == true => (State::Confirmed, "Both times are in the record. The run was stopped at its time limit."),
        (true, true) => (State::Confirmed, "Both times are in the record."),
        (true, false) => (State::Partial, "Only the start is in the record."),
        (false, true) => (State::Partial, "Only the end is in the record."),
        (false, false) => (State::Unavailable, "Neither time is in the record."),
    };
    let record = match list(&report["debug"], "errors").len() {
        _ if !ended => (State::Partial, "CAPE's report names no end of the run.".into(), ""),
        0 => (State::Confirmed, "CAPE finished its report and names no error.".into(), "debug.errors"),
        errors => (State::Partial, format!("CAPE finished its report and names {errors} error{}.", if errors == 1 { "" } else { "s" }), "debug.errors"),
    };
    vec![
        row("target", TARGET, target.0, target.1, target.2),
        row("navigation", NAVIGATION, navigation.0, navigation.1.into(), navigation.2),
        row("telemetry", TELEMETRY, telemetry.0, telemetry.1.into(), telemetry.2),
        row("interval", INTERVAL, interval.0, interval.1.into(), if interval.0 == State::Unavailable { "" } else { "info.started, info.ended" }),
        row("record", RECORD, record.0, record.1, record.2),
    ]
}

/// A process of the file itself, or only a program that was told to open it.
fn cape_target(name: &str, processes: &[Value]) -> (State, String, &'static str) {
    const SOURCE: &str = "behavior.processes";
    if processes.is_empty() {
        return (State::Unavailable, "No process was recorded.".into(), "");
    }
    let name = name.to_lowercase();
    if name.is_empty() {
        return (State::Unavailable, "The record does not name the file, so no process can be told to be its own.".into(), "");
    }
    // CAPE adds an ending to a file that has none.
    let own = |process: &Value| {
        let path = text(process, "module_path").to_lowercase();
        let program = path.rsplit(['\\', '/']).next().unwrap_or("");
        program == name || (!name.contains('.') && program.rsplit_once('.').is_some_and(|(stem, _)| stem == name))
    };
    if processes.iter().any(own) {
        return (State::Confirmed, "A process of the file was recorded.".into(), SOURCE);
    }
    match processes.iter().find(|process| text(&process["environ"], "CommandLine").to_lowercase().contains(&name)) {
        Some(process) => {
            // The guest wrote this name, and the text export prints it as it is.
            let program: String = text(process, "process_name").chars().filter(|c| !c.is_control()).take(120).collect();
            let program = if program.is_empty() { "a program" } else { program.as_str() };
            (State::Partial, format!("{program} was started to open it. That the file itself ran was not recorded."), SOURCE)
        }
        None => (State::Unavailable, "Processes were recorded, and none belonged to the file.".into(), SOURCE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cape_run(name: &str, processes: Value) -> Value {
        json!({"info": {"started": "2026-12-22 16:29:21", "ended": "2026-12-22 16:30:40", "timeout": false}, "target": {"category": "file", "file": {"name": name}},
            "behavior": {"processes": processes}, "debug": {"errors": []}, "malscore": 9.0})
    }
    fn process(name: &str, path: &str, command: &str) -> Value {
        json!({"process_name": name, "module_path": path, "first_seen": "2026-12-22 17:29:33,702", "environ": {"CommandLine": command}})
    }
    fn cape_row(report: &Value, id: &str) -> (&'static str, String) {
        let row = cape(report).into_iter().find(|row| row.id == id).unwrap();
        assert_eq!(row.at, "", "the guest's clock has no zone");
        (row.state.names().0, row.detail)
    }

    /// Two CAPE runs with the same score and times; only one saw its file run.
    #[test]
    fn cape_tells_the_file_from_the_program_that_opens_it() {
        let own = cape_run("sample", json!([process("sample.exe", "C:\\Temp\\SAMPLE.exe", "\"C:\\Temp\\sample.exe\"")]));
        let host = cape_run("sample.dll", json!([process("rundll32.exe", "C:\\Windows\\rundll32.exe", "rundll32.exe C:\\Temp\\sample.dll,#1")]));
        assert_eq!(cape_row(&own, "target").0, "confirmed");
        let (state, detail) = cape_row(&host, "target");
        assert_eq!(state, "partial");
        assert!(detail.starts_with("rundll32.exe was started to open it."), "{detail}");
        let other = cape_run("sample.dll", json!([process("svchost.exe", "C:\\Windows\\svchost.exe", "svchost.exe -k")]));
        assert_eq!(cape_row(&other, "target").0, "unavailable");
        // A name that only ends like the file's is another file.
        let longer = cape_run("ample.exe", json!([process("sample.exe", "C:\\Temp\\sample.exe", "")]));
        assert_eq!(cape_row(&longer, "target").0, "unavailable");
    }

    #[test]
    fn a_process_name_stays_one_short_line() {
        let detail = |name: &str| cape_row(&cape_run("sample.dll", json!([process(name, "C:\\x.exe", "x.exe sample.dll")])), "target").1;
        let forged = detail("x.exe\r\nThe run's record is complete: Confirmed.");
        assert!(!forged.contains(['\r', '\n']), "{forged:?}");
        assert!(detail(&"a".repeat(5000)).starts_with(&format!("{} was started", "a".repeat(120))));
        assert!(detail("\n").starts_with("a program was started"));
    }

    #[test]
    fn a_cape_run_without_processes_proves_nothing_of_the_file() {
        let quiet = cape_run("sample.exe", json!([]));
        for id in ["target", "telemetry"] {
            assert_eq!(cape_row(&quiet, id).0, "unavailable", "{id}");
        }
        assert_eq!(cape_row(&quiet, "interval").0, "confirmed");
        assert!(cape(&Value::Null).iter().all(|row| row.state == State::Unavailable));
    }

    #[test]
    fn a_cape_web_run_and_one_with_errors() {
        let mut run = cape_run("", json!([process("chrome.exe", "C:\\chrome.exe", "")]));
        run["target"] = json!({"category": "url", "url": "http://a.example/"});
        run["info"]["timeout"] = json!(true);
        run["debug"]["errors"] = json!(["one"]);
        assert_eq!(cape_row(&run, "target").0, "not_applicable");
        assert_eq!(cape_row(&run, "navigation").0, "unavailable");
        assert!(cape_row(&run, "interval").1.contains("time limit"));
        assert_eq!(cape_row(&run, "record"), ("partial", "CAPE finished its report and names 1 error.".into()));
        run["info"]["ended"] = Value::Null;
        assert_eq!(cape_row(&run, "record").0, "partial");
    }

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
