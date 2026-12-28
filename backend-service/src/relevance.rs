//! Whether a warning about an indicator still matters now (APIARY#4706).
//!
//! The verdict stays what the source said. Beside it stands an assessment,
//! worked out on every read and stored nowhere: a kept report keeps its words,
//! and a changed setting holds from the next read on.
//!
//! | state | when |
//! |---|---|
//! | active | a warning was backed by a sighting inside the review window, a maintained list has the indicator now, or the kind has no window |
//! | review_due | the last sighting is older than the window, or every warning is past its recheck |
//! | expired | nobody warns any more and a maintained list took the indicator off |
//! | unknown | nobody says when it was last seen, or a store that could change the answer was not readable |
//!
//! Four times are kept apart, and only the first renews anything:
//!
//! * seen: the source itself, or one of our own sensors, saw it at work;
//! * published: a report about it came out (a copy of an old report is new too);
//! * looked up / loaded: when we asked. A new answer is not a new sighting;
//! * withdrawn: a maintained list took it off. Lists that drop their entries by
//!   age withdraw nothing.
//!
//! The end of a cached answer means that we have to ask again, not that the
//! warning is over. No provider sends an end of its own today.

use std::collections::BTreeMap;
use std::net::IpAddr;

use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{json, Value};

use crate::display::TimeDisplay;
use crate::reputation::{rank, Kind, Rep};
use crate::AppState;

/// What maintained lists took off, written by the feed load.
pub const ENDED_INDEX: &str = "apiary-knowledge-ioc-ended-v1";
/// Changes with the rules in this file, so that two assessments can be compared.
const RULES: u32 = 1;
/// The longest window the settings take, in days.
pub const MAX_DAYS: i64 = 3650;

/// The times a stored row carries. Never part of an answer or a report by itself.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Dates {
    pub seen: Option<DateTime<Utc>>,
    pub published: Option<DateTime<Utc>>,
    /// The list takes an entry off when it is no longer true.
    pub maintained: bool,
}

/// A source's own time. The feeds write RFC 3339, `2026-12-20 10:00:00`,
/// with or without ` UTC`, or a day.
fn time(value: &Value) -> Option<DateTime<Utc>> {
    let text = value.as_str()?.trim().trim_end_matches("UTC").trim_end();
    DateTime::parse_from_rfc3339(text)
        .map(|at| at.with_timezone(&Utc))
        .ok()
        .or_else(|| NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").ok().map(|at| at.and_utc()))
        .or_else(|| NaiveDate::parse_from_str(text, "%Y-%m-%d").ok().and_then(|day| day.and_hms_opt(0, 0, 0)).map(|at| at.and_utc()))
}

pub fn lookup_dates(row: &Value) -> Dates {
    Dates { seen: time(&row["seen_at"]), published: time(&row["published_at"]), maintained: false }
}

/// A list row's first sighting never moves, so it counts as one. A row that
/// comes from an event (a pulse) carries the event's day: a publication.
pub fn feed_dates(row: &Value) -> Dates {
    let first = time(&row["first_seen"]);
    let event = row["pulse_id"].as_str().is_some_and(|id| !id.is_empty());
    Dates {
        seen: time(&row["last_seen"]).or(if event { None } else { first }),
        published: if event { first } else { None },
        maintained: row["maintained"] == true,
    }
}

/// Days without a new sighting after which a warning is due for review; None: never.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    address: Option<i64>,
    domain: Option<i64>,
    checksum: Option<i64>,
    settings: u64,
}

impl Policy {
    /// From the dashboard configuration; a field nobody set has its default.
    pub fn from_config(doc: &Value) -> Self {
        let days = |key: &str, default: i64| {
            let days = doc["payload"]["behavior"][key].as_i64().filter(|days| (0..=MAX_DAYS).contains(days)).unwrap_or(default);
            Some(days).filter(|days| *days > 0)
        };
        Policy {
            address: days("review_address_days", 30),
            domain: days("review_domain_days", 90),
            checksum: days("review_checksum_days", 0),
            settings: doc["revision"].as_u64().unwrap_or(0),
        }
    }

    fn window(&self, kind: Kind) -> Option<i64> {
        match kind {
            Kind::Ip => self.address,
            Kind::Domain | Kind::Url => self.domain,
            Kind::Sha256 => self.checksum,
            // Only maintained lists know networks.
            Kind::Asn => None,
        }
    }

    fn revision(&self) -> String {
        format!("{RULES}.{}", self.settings)
    }
}

/// What is known beside the sources' answers. None: that store was not readable.
#[derive(Debug, Clone, Default)]
pub struct Beside {
    /// The newest event of our own sensors, per indicator.
    pub own: Option<BTreeMap<String, DateTime<Utc>>>,
    /// Rows maintained lists took off.
    pub ended: Option<Vec<Value>>,
    /// Whether the sources' own rows were read in full.
    pub sources: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Reason {
    pub code: &'static str,
    pub text: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Evidence {
    pub source: String,
    pub seen_at: String,
    pub published_at: String,
    pub looked_up_at: String,
    pub recheck_at: String,
    pub withdrawn_at: String,
    /// The same in one sentence.
    pub text: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Relevance {
    /// active, review_due, expired or unknown.
    pub state: &'static str,
    pub label: &'static str,
    pub reasons: Vec<Reason>,
    /// The last sighting that counts, and who made it (`own` for our sensors).
    pub seen_at: String,
    pub seen_by: String,
    /// When this state changes if nothing new is seen; empty: not by itself.
    pub next_review_at: String,
    pub next_review: String,
    /// The version of the rules and of the settings this was worked out with.
    pub policy: String,
    pub window_days: Option<i64>,
    pub evidence: Vec<Evidence>,
}

fn iso(at: Option<DateTime<Utc>>) -> String {
    at.map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true)).unwrap_or_default()
}

fn names(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [most @ .., last] => format!("{} and {last}", most.join(", ")),
    }
}

/// The assessment for one indicator; None when no source warns and none did.
pub fn assess(kind: Kind, value: &str, rep: &Rep, beside: &Beside, policy: &Policy, now: DateTime<Utc>, clock: &TimeDisplay) -> Option<Relevance> {
    let when = |at: DateTime<Utc>| clock.absolute(&iso(Some(at)));
    // A time ahead of ours is a source's mistake, not a sighting.
    let past = |at: &DateTime<Utc>| *at <= now + Duration::hours(1);
    let warnings: Vec<_> = rep.sources.iter().filter(|source| rank(&source.verdict) >= 2).collect();
    // A row that is listed again is not withdrawn.
    let ended: Vec<(String, DateTime<Utc>)> = beside
        .ended
        .iter()
        .flatten()
        .filter(|row| matches(kind, value, row))
        .filter_map(|row| Some((row["source"].as_str()?.to_string(), time(&row["ended_at"])?)))
        .filter(|(source, _)| !rep.sources.iter().any(|s| s.kind == "feed" && s.source == *source))
        .fold(BTreeMap::new(), |mut last: BTreeMap<String, DateTime<Utc>>, (source, at)| {
            last.entry(source).and_modify(|kept| *kept = (*kept).max(at)).or_insert(at);
            last
        })
        .into_iter()
        .collect();
    let unread = beside.own.is_none() || beside.ended.is_none() || !beside.sources;
    if warnings.is_empty() && ended.is_empty() {
        return None;
    }

    let own = beside.own.as_ref().and_then(|own| own.get(value)).copied().filter(past);
    let sighting = warnings
        .iter()
        .filter_map(|source| source.dates.seen.filter(past).map(|at| (at, source.source.clone())))
        .chain(own.map(|at| (at, "own".to_string())))
        .max();
    let window = policy.window(kind);
    let window_end = |days: i64| sighting.as_ref().map(|(at, _)| *at + Duration::days(days));
    let withdrawn: Vec<Reason> = ended
        .iter()
        .map(|(source, at)| Reason { code: "withdrawn", text: format!("{source} took it off its list on {}.", when(*at)) })
        .collect();
    let seen_text = sighting.as_ref().map(|(at, by)| if by == "own" { format!("Our sensors last saw it on {}", when(*at)) } else { format!("{by} last saw it on {}", when(*at)) });
    let listed: Vec<String> = warnings.iter().filter(|source| source.dates.maintained).map(|source| source.source.clone()).collect();
    // The last recheck that is still ahead; None as soon as one warning needs none.
    let recheck = warnings.iter().map(|source| time(&json!(source.expires_at))).collect::<Option<Vec<_>>>().and_then(|ends| ends.into_iter().max());

    let mut reasons = Vec::new();
    let mut next = None;
    let mut say = |code: &'static str, text: String| reasons.push(Reason { code, text });
    let mut state = if warnings.is_empty() {
        match (&sighting, ended.iter().map(|(_, at)| *at).max()) {
            (Some((at, _)), Some(end)) if *at > end => {
                say("seen_since", format!("{}, after the withdrawal. No source warns about it now.", seen_text.clone().unwrap_or_default()));
                "review_due"
            }
            _ => {
                say("no_warning_left", "No source warns about it any more.".into());
                "expired"
            }
        }
    } else if warnings.iter().all(|source| source.state == "outdated") {
        say("recheck_due", "Every answer that warns about it is past its recheck date. The warning still counts until the source has been asked again.".into());
        "review_due"
    } else if !listed.is_empty() {
        say("listed_now", format!("{} {} it now and takes entries off when they are no longer true.", names(&listed), if listed.len() == 1 { "lists" } else { "list" }));
        "active"
    } else {
        match (window, window.and_then(window_end)) {
            (None, _) => {
                say("no_window", if kind == Kind::Sha256 { "A checksum always names the same file, so the warning does not age.".into() } else { "Warnings of this kind have no review window in the settings.".into() });
                next = recheck;
                "active"
            }
            (Some(_), None) => {
                say("no_sighting_date", "No source says when it was last seen, and our sensors have no event about it on record.".into());
                "unknown"
            }
            (Some(days), Some(end)) if end > now => {
                say("seen_in_window", format!("{}, inside the review window of {}.", seen_text.clone().unwrap_or_default(), days_text(days)));
                next = Some(recheck.map_or(end, |at| at.min(end)));
                "active"
            }
            (Some(days), Some(_)) => {
                say("window_passed", format!("{}, longer ago than the review window of {}.", seen_text.clone().unwrap_or_default(), days_text(days)));
                "review_due"
            }
        }
    };
    // What was not read could only add a warning or a sighting: it cannot undo "active".
    if unread && state != "active" {
        state = "unknown";
        say("not_readable", "Part of the stored evidence could not be read, so this is not a final answer.".into());
    }
    reasons.extend(withdrawn);
    // Said, not weighed: the verdicts stay the sources' own.
    let against: Vec<_> = rep.sources.iter().filter(|source| source.verdict == "benign" && source.state == "found").collect();
    if !warnings.is_empty() && !against.is_empty() {
        let sources: Vec<String> = against.iter().map(|source| source.source.clone()).collect();
        reasons.push(Reason { code: "opposed", text: format!("{} {} it clean.", names(&sources), if sources.len() == 1 { "calls" } else { "call" }) });
    }

    let mut evidence: Vec<Evidence> = warnings
        .iter()
        .chain(if warnings.is_empty() { &[] } else { against.as_slice() })
        .map(|source| {
            let mut facts = Vec::new();
            if source.verdict == "benign" {
                facts.push("calls it clean".to_string());
            }
            if let Some(at) = source.dates.seen {
                facts.push(format!("seen {}", when(at)));
            }
            if let Some(at) = source.dates.published {
                facts.push(format!("published {}", when(at)));
            }
            if source.dates.seen.is_none() && source.dates.published.is_none() {
                facts.push("gives no date".into());
            }
            if let Some(at) = time(&json!(source.looked_up_at)) {
                facts.push(format!("asked {}", when(at)));
            }
            if let Some(at) = time(&json!(source.expires_at)) {
                facts.push(format!("{} {}", if at <= now { "recheck due since" } else { "recheck" }, when(at)));
            }
            Evidence {
                source: source.source.clone(),
                seen_at: iso(source.dates.seen),
                published_at: iso(source.dates.published),
                looked_up_at: source.looked_up_at.clone(),
                recheck_at: source.expires_at.clone(),
                withdrawn_at: String::new(),
                text: facts.join(", "),
            }
        })
        .collect();
    evidence.extend(ended.iter().map(|(source, at)| Evidence {
        source: source.clone(),
        seen_at: String::new(),
        published_at: String::new(),
        looked_up_at: String::new(),
        recheck_at: String::new(),
        withdrawn_at: iso(Some(*at)),
        text: format!("taken off the list {}", when(*at)),
    }));

    Some(Relevance {
        state,
        label: match state {
            "active" => "Warning is current",
            "review_due" => "Warning due for review",
            "expired" => "Warning withdrawn",
            _ => "Not clear whether the warning is current",
        },
        reasons,
        seen_at: iso(sighting.as_ref().map(|(at, _)| *at)),
        seen_by: sighting.map(|(_, by)| by).unwrap_or_default(),
        next_review_at: iso(next),
        next_review: next.map(|at| format!("Review due from {}, unless something new comes in before.", when(at))).unwrap_or_default(),
        policy: policy.revision(),
        window_days: window,
        evidence,
    })
}

/// The values a maintained list took off.
pub fn withdrawn(kind: Kind, values: &[String], beside: &Beside) -> Vec<String> {
    let rows = beside.ended.as_deref().unwrap_or_default();
    values.iter().filter(|value| rows.iter().any(|row| matches(kind, value, row))).cloned().collect()
}

fn days_text(days: i64) -> String {
    if days == 1 { "1 day".into() } else { format!("{days} days") }
}

/// Whether a list row is about `value`, by the rules `reputation::assemble` matches with.
fn matches(kind: Kind, value: &str, row: &Value) -> bool {
    let field = |name: &str| row[name].as_str().unwrap_or("");
    match kind {
        Kind::Ip => {
            let network = if field("network").is_empty() { field("value") } else { field("network") };
            value.parse::<IpAddr>().is_ok_and(|ip| crate::reputation::contains(network, &ip))
        }
        Kind::Sha256 => field("sha256") == value,
        Kind::Domain => field("domain") == value,
        Kind::Url => field("type") == "url" && field("value") == value,
        Kind::Asn => field("type") == "asn" && field("value") == value,
    }
}

/// The newest own event of each value: one search for the whole request.
fn own_body(kind: Kind, values: &[String]) -> Option<Value> {
    let (field, clause) = crate::entity_details::own_events_of(kind, values)?;
    Some(json!({
        "size": 0,
        "query": crate::entity_details::own_events_scope(clause),
        "aggs": {"value": {
            "terms": {"field": field, "size": values.len(), "include": values},
            "aggs": {"last": {"max": {"field": "@timestamp"}}}
        }}
    }))
}

fn own_last(result: &Value) -> BTreeMap<String, DateTime<Utc>> {
    result["aggregations"]["value"]["buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|bucket| Some((bucket["key"].as_str()?.to_string(), DateTime::from_timestamp_millis(bucket["last"]["value"].as_f64()? as i64)?)))
        .collect()
}

/// Reads what is known beside the sources' answers about `values`.
pub async fn beside(state: &AppState, kind: Kind, values: &[String], sources: bool) -> Beside {
    let own = async {
        match own_body(kind, values) {
            None => Some(BTreeMap::new()),
            Some(body) => state.es.complete_aggregation(body).await.map(|found| own_last(&found)).map_err(|error| tracing::warn!(%error, "relevance: own events unreadable")).ok(),
        }
    };
    let ended = async {
        let found = state.es.search_complete(&[ENDED_INDEX], crate::reputation::bodies(kind, values).1).await;
        found.map(|found| crate::reputation::hits(&found)).map_err(|error| tracing::warn!(%error, "relevance: ended listings unreadable")).ok()
    };
    let (own, ended) = futures::join!(own, ended);
    Beside { own, ended, sources }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reputation::{assemble, REPUTATION_INDEX, IOC_INDEX};

    const IP: &str = "203.0.113.7";
    const SHA: &str = "ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354";

    fn at(text: &str) -> DateTime<Utc> {
        time(&json!(text)).unwrap()
    }

    fn now() -> DateTime<Utc> {
        at("2026-12-28T12:00:00Z")
    }

    /// A lookup answer that warns.
    fn answer(source: &str, seen: &str, recheck: &str) -> Value {
        json!({"source": source, "indicator": IP, "found": true, "verdict": "malicious", "score": 90.0, "summary": "s",
               "looked_up_at": "2026-12-27T00:00:00Z", "expires_at": recheck, "seen_at": seen, "published_at": ""})
    }

    fn listed(source: &str, more: Value) -> Value {
        let mut row = json!({"source": source, "type": "cidr", "value": "203.0.113.0/24", "network": "203.0.113.0/24", "verdict": "malicious", "ioc_version": "v1"});
        row.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        row
    }

    fn known() -> Beside {
        Beside { own: Some(BTreeMap::new()), ended: Some(vec![]), sources: true }
    }

    fn seen_here(when: &str) -> Beside {
        Beside { own: Some([(IP.to_string(), at(when))].into()), ..known() }
    }

    fn policy() -> Policy {
        Policy::from_config(&Value::Null)
    }

    /// The assessment of the address at `now`; the state the rows have there is
    /// set by hand, because `assemble` compares with the real clock.
    fn judge(lookups: &[Value], lists: &[Value], beside: &Beside, policy: &Policy, now: DateTime<Utc>) -> Option<Relevance> {
        let mut found = assemble(Kind::Ip, &[IP.to_string()], lookups, lists);
        let mut rep = found.remove(IP).unwrap_or(Rep { level: "unknown".into(), flagged: 0, outdated: false, sources: vec![], not_looked_up: vec![] });
        for source in &mut rep.sources {
            let over = time(&json!(source.expires_at)).is_some_and(|end| end <= now);
            source.state = if over { "outdated" } else { "found" }.into();
        }
        assess(Kind::Ip, IP, &rep, beside, policy, now, &TimeDisplay::absolute_utc())
    }

    fn codes(relevance: &Relevance) -> (&'static str, Vec<&'static str>) {
        (relevance.state, relevance.reasons.iter().map(|reason| reason.code).collect())
    }

    #[test]
    fn a_warning_is_active_until_its_window_ends_and_says_when_that_is() {
        let rows = [answer("abuseipdb", "2026-12-20T00:00:00Z", "2027-02-01T00:00:00Z")];
        let fresh = judge(&rows, &[], &known(), &policy(), now()).unwrap();
        assert_eq!(codes(&fresh), ("active", vec!["seen_in_window"]));
        assert_eq!((fresh.seen_at.as_str(), fresh.seen_by.as_str()), ("2026-12-20T00:00:00Z", "abuseipdb"));
        assert_eq!(fresh.next_review_at, "2027-01-19T00:00:00Z", "30 days after the sighting");
        let end = at(&fresh.next_review_at);
        assert_eq!(judge(&rows, &[], &known(), &policy(), end - Duration::seconds(1)).unwrap().state, "active");
        assert_eq!(codes(&judge(&rows, &[], &known(), &policy(), end).unwrap()), ("review_due", vec!["window_passed"]));
    }

    #[test]
    fn the_end_of_a_cached_answer_asks_for_a_review_and_never_ends_the_warning() {
        let rows = [answer("abuseipdb", "2026-12-20T00:00:00Z", "2026-12-28T11:59:59Z")];
        let out = judge(&rows, &[], &seen_here("2026-12-28T11:00:00Z"), &policy(), now()).unwrap();
        assert_eq!(codes(&out), ("review_due", vec!["recheck_due"]));
        assert!(out.evidence[0].text.contains("recheck due since"), "{}", out.evidence[0].text);
        // Long after: still not expired.
        assert_eq!(judge(&rows, &[], &known(), &policy(), at("2028-01-01T00:00:00Z")).unwrap().state, "review_due");
    }

    #[test]
    fn two_sources_end_at_different_times_and_the_withdrawal_of_one_is_named() {
        let rows = [answer("abuseipdb", "2026-12-20T00:00:00Z", "2026-12-30T00:00:00Z"), answer("crowdsec", "2026-12-10T00:00:00Z", "2027-01-05T00:00:00Z")];
        let gone = Beside { ended: Some(vec![listed("spamhaus-drop", json!({"ended_at": "2026-12-26T08:00:00Z"}))]), ..known() };
        let out = judge(&rows, &[], &gone, &policy(), now()).unwrap();
        assert_eq!(codes(&out), ("active", vec!["seen_in_window", "withdrawn"]));
        assert!(out.reasons[1].text.starts_with("spamhaus-drop took it off its list on 26 Dec"), "{}", out.reasons[1].text);
        assert_eq!(out.next_review_at, "2027-01-05T00:00:00Z", "the last answer's recheck comes before the window ends");
        // Nobody else warns: it is over, and the page can say why.
        let out = judge(&[], &[], &gone, &policy(), now()).unwrap();
        assert_eq!(codes(&out), ("expired", vec!["no_warning_left", "withdrawn"]));
        assert_eq!(out.evidence[0].withdrawn_at, "2026-12-26T08:00:00Z");
        // Our sensors saw it after that: a person looks again, the warning does not come back.
        let back = Beside { ended: gone.ended.clone(), ..seen_here("2026-12-27T00:00:00Z") };
        assert_eq!(codes(&judge(&[], &[], &back, &policy(), now()).unwrap()), ("review_due", vec!["seen_since", "withdrawn"]));
    }

    #[test]
    fn a_list_that_has_it_again_wins_over_its_own_withdrawal() {
        let row = listed("spamhaus-drop", json!({"maintained": true}));
        let gone = Beside { ended: Some(vec![listed("spamhaus-drop", json!({"ended_at": "2026-12-26T08:00:00Z"}))]), ..known() };
        let out = judge(&[], &[row], &gone, &policy(), now()).unwrap();
        assert_eq!(codes(&out), ("active", vec!["listed_now"]));
    }

    #[test]
    fn a_new_copy_or_a_new_load_renews_nothing() {
        let old = answer("abuseipdb", "2026-10-01T00:00:00Z", "2027-01-05T00:00:00Z");
        let before = judge(std::slice::from_ref(&old), &[], &known(), &policy(), now()).unwrap();
        assert_eq!(before.state, "review_due");
        // Asked again today, copied by an undated list, and published once more in an event.
        let mut again = old.clone();
        again["looked_up_at"] = json!("2026-12-28T11:00:00Z");
        let mut pulse = answer("otx", "", "2027-01-05T00:00:00Z");
        pulse["published_at"] = json!("2026-12-28T00:00:00Z");
        let event = listed("misp-circl", json!({"pulse_id": "e1", "first_seen": "2026-12-28"}));
        let copy = listed("blocklist-de", json!({"ioc_version": "2026-12-28T1100Z"}));
        let after = judge(&[again, pulse], &[event, copy], &known(), &policy(), now()).unwrap();
        assert_eq!(codes(&after), codes(&before));
        assert_eq!((&after.seen_at, &after.seen_by), (&before.seen_at, &before.seen_by));
        // An own sighting does.
        assert_eq!(judge(&[old], &[], &seen_here("2026-12-27T00:00:00Z"), &policy(), now()).unwrap().seen_by, "own");
    }

    #[test]
    fn a_current_clean_answer_is_named_beside_the_warning_and_changes_nothing() {
        let warning = answer("abuseipdb", "2026-10-01T00:00:00Z", "2027-01-05T00:00:00Z");
        let clean = |recheck: &str| {
            let mut row = answer("greynoise", "2026-12-27T00:00:00Z", recheck);
            row["verdict"] = json!("benign");
            row
        };
        let out = judge(&[warning.clone(), clean("2027-01-05T00:00:00Z")], &[], &known(), &policy(), now()).unwrap();
        assert_eq!(codes(&out), ("review_due", vec!["window_passed", "opposed"]));
        assert_eq!(out.reasons[1].text, "greynoise calls it clean.");
        assert_eq!(out.seen_by, "abuseipdb", "a clean answer's sighting renews no warning");
        assert!(out.evidence.iter().any(|item| item.source == "greynoise" && item.text.starts_with("calls it clean, seen")));
        // An outdated clean answer says nothing any more.
        let old = judge(&[warning, clean("2026-12-01T00:00:00Z")], &[], &known(), &policy(), now()).unwrap();
        assert_eq!(codes(&old), ("review_due", vec!["window_passed"]));
    }

    #[test]
    fn a_missing_or_impossible_date_is_said_and_not_guessed() {
        for bad in ["", "soon", "2031-01-01T00:00:00Z"] {
            let out = judge(&[answer("otx", bad, "2027-01-05T00:00:00Z")], &[], &known(), &policy(), now()).unwrap();
            assert_eq!(codes(&out), ("unknown", vec!["no_sighting_date"]), "{bad}");
        }
        assert_eq!(time(&json!("2026-12-20 10:00:00 UTC")), time(&json!("2026-12-20T10:00:00Z")));
        assert_eq!(time(&json!("2026-12-20")), time(&json!("2026-12-20T00:00:00Z")));
    }

    #[test]
    fn what_could_not_be_read_makes_the_answer_unknown_unless_it_is_active_anyway() {
        let old = [answer("abuseipdb", "2026-10-01T00:00:00Z", "2027-01-05T00:00:00Z")];
        let fresh = [answer("abuseipdb", "2026-12-20T00:00:00Z", "2027-01-05T00:00:00Z")];
        for unread in [Beside { own: None, ..known() }, Beside { ended: None, ..known() }, Beside { sources: false, ..known() }] {
            assert_eq!(codes(&judge(&old, &[], &unread, &policy(), now()).unwrap()), ("unknown", vec!["window_passed", "not_readable"]));
            assert_eq!(judge(&fresh, &[], &unread, &policy(), now()).unwrap().state, "active");
        }
    }

    #[test]
    fn the_windows_are_settings_per_kind_and_the_assessment_names_their_version() {
        let rows = [answer("abuseipdb", "2026-12-20T00:00:00Z", "2027-02-01T00:00:00Z")];
        let set = |days: i64| Policy::from_config(&json!({"revision": 7, "payload": {"behavior": {"review_address_days": days}}}));
        let short = judge(&rows, &[], &known(), &set(5), now()).unwrap();
        assert_eq!((short.state, short.policy.as_str(), short.window_days), ("review_due", "1.7", Some(5)));
        let never = judge(&rows, &[], &known(), &set(0), now()).unwrap();
        assert_eq!((codes(&never), never.window_days), (("active", vec!["no_window"]), None));
        let default = policy();
        assert_eq!((default.window(Kind::Ip), default.window(Kind::Domain), default.window(Kind::Url), default.window(Kind::Sha256)), (Some(30), Some(90), Some(90), None));
        assert_eq!(set(-1).window(Kind::Ip), Some(30));
    }

    #[test]
    fn a_checksum_does_not_age_and_an_indicator_nobody_warned_about_has_no_assessment() {
        let row = json!({"source": "malwarebazaar", "type": "sha256", "value": SHA, "sha256": SHA, "verdict": "malicious", "first_seen": "2019-01-01 00:00:00"});
        let rep = assemble(Kind::Sha256, &[SHA.to_string()], &[], &[row]).remove(SHA).unwrap();
        let out = assess(Kind::Sha256, SHA, &rep, &known(), &policy(), now(), &TimeDisplay::absolute_utc()).unwrap();
        assert_eq!((codes(&out), out.next_review_at.as_str()), (("active", vec!["no_window"]), ""));
        let mut clean = answer("greynoise", "2026-12-20T00:00:00Z", "2027-01-05T00:00:00Z");
        clean["verdict"] = json!("benign");
        assert_eq!(judge(&[clean], &[], &seen_here("2026-12-28T00:00:00Z"), &policy(), now()), None);
    }

    #[tokio::test]
    async fn the_answer_carries_it_beside_the_unchanged_verdict() {
        let now = Utc::now();
        let ago = |days: i64| iso(Some(now - Duration::days(days)));
        let mut asked = answer("abuseipdb", &ago(200), &iso(Some(now + Duration::days(3))));
        asked["looked_up_at"] = json!(ago(1));
        let event = |ip: &str, more: Value| {
            let mut honeypot = json!({});
            honeypot.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            json!({"@timestamp": ago(2), "source": {"ip": ip}, "event": {"sensor": "cowrie"}, "honeypot": honeypot})
        };
        let gone = "198.51.100.9";
        let ended = json!({"source": "spamhaus-drop", "type": "cidr", "value": "198.51.100.0/24", "network": gone, "verdict": "malicious", "ended_at": ago(5)});
        let docs = |own: Value| {
            vec![
                (REPUTATION_INDEX, "abuseipdb:1", asked.clone()),
                (IOC_INDEX, "none", json!({"source": "x", "value": "x"})),
                (ENDED_INDEX, "1", ended.clone()),
                ("honeypot-v2-2026.12.28", "1", own),
                ("dashboard-config-v1", "dashboard", json!({"revision": 3, "payload": {"behavior": {"review_address_days": 14}}})),
            ]
        };
        let ask = |docs| async {
            let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
            let query = crate::reputation::ReputationQuery { ips: Some(format!("{IP},{gone}")), ..Default::default() };
            crate::reputation::reputation(axum::extract::State(state), None, axum::extract::Query(query)).await.unwrap().0
        };
        let out = ask(docs(event(IP, json!({})))).await;
        let row = &out["rows"][IP];
        assert_eq!((&row["level"], &row["relevance"]["state"], &row["relevance"]["seen_by"]), (&json!("malicious"), &json!("active"), &json!("own")), "{out}");
        assert_eq!(row["relevance"]["window_days"], 14);
        assert!(row["sources"][0].get("dates").is_none());
        assert_eq!(out["rows"][gone]["relevance"]["state"], "expired", "{out}");
        assert_eq!(out["rows"][gone]["level"], "unknown", "a withdrawn row is no verdict");
        for (kind, name, value) in [(Kind::Sha256, "honeypot.canonical_shasum", SHA), (Kind::Domain, "honeypot.query", "evil.example"), (Kind::Url, "honeypot.url", "http://evil.example/a")] {
            let body = own_body(kind, &[value.to_string()]).unwrap();
            assert_eq!(body["aggs"]["value"]["terms"]["field"], name);
        }
        assert_eq!(own_body(Kind::Asn, &["64500".into()]), None);
        // Our own check of the sensor is not a sighting.
        let out = ask(docs(event(IP, json!({"internal_probe": true})))).await;
        assert_eq!(out["rows"][IP]["relevance"]["state"], "review_due", "{out}");
        assert_eq!(out["rows"][IP]["level"], "malicious", "the verdict does not fade");
    }
}
