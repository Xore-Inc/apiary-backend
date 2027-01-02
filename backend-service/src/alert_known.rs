//! apiary-backend#283: what an alert was about when it was resolved, and what
//! is new against that.
//!
//! A resolved alert stays quiet until there is new evidence. What that is
//! differs by kind, and [`by`] says it for every one: other events, a later
//! record, other things affected, or clearly more of them. The comparison is
//! always with the moment of the decision ([`Known`], stored with it), never
//! with the last pass: so neither a restart nor slow growth hides anything, and
//! each decision is followed by one opening at most.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::display::count;
use crate::finding::{moment, shorten, AlertKind, Finding, MAX_EVENTS};

/// How many names of affected things are kept.
const MOST_NAMES: usize = 200;
const NAMES_TOLD: usize = 3;
/// A missing download that has no checksum goes by its address' hash, which
/// says nothing to a reader.
pub const UNNAMED: &str = "url:";

/// Which of the affected things `Affected::names` holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Listed {
    #[default]
    All,
    /// The first ones in the order of their names.
    First,
    /// The newest ones; the names begin with a time.
    Newest,
}

/// What a check found affected.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Affected {
    pub names: Vec<String>,
    /// Affected so little that they are no news by themselves, and known if
    /// they come to more.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub minor: Vec<String>,
    pub listed: Listed,
    pub count: Option<u64>,
}

impl Affected {
    /// The form that is stored: in order, checksums shortened, and bounded.
    pub fn kept(&self) -> Affected {
        let in_order = |names: &[String]| names.iter().map(|name| short(name)).collect::<std::collections::BTreeSet<_>>();
        let mut names: Vec<String> = in_order(&self.names).into_iter().collect();
        let mut listed = self.listed;
        if names.len() > MOST_NAMES {
            if listed == Listed::Newest {
                names.drain(..names.len() - MOST_NAMES);
            } else {
                names.truncate(MOST_NAMES);
                listed = Listed::First;
            }
        }
        Affected { names, minor: in_order(&self.minor).into_iter().take(MOST_NAMES).collect(), listed, count: self.count }
    }

    /// Whether `name` was certainly not affected. A list that is not whole
    /// says so only for the part it covers.
    fn lacks(&self, name: &String) -> bool {
        let covered = match self.listed {
            Listed::All => true,
            Listed::First => self.names.last().is_some_and(|last| name < last),
            Listed::Newest => self.names.first().is_some_and(|first| name > first),
        };
        covered && !self.names.contains(name) && !self.minor.contains(name)
    }

    /// Whether the names are all there is, so that the count says nothing more.
    fn whole(&self) -> bool {
        self.listed == Listed::All && self.count.is_none_or(|count| count <= (self.names.len() + self.minor.len()) as u64)
    }
}

/// A name with every checksum in it in sixteen characters.
fn short(name: &str) -> String {
    let mut kept = String::new();
    for part in name.split_inclusive(|c: char| !c.is_ascii_hexdigit()) {
        let digits = part.trim_end_matches(|c: char| !c.is_ascii_hexdigit());
        if digits.len() >= 32 {
            kept.push_str(&crate::payload_seen::seen_id(digits)[..16]);
        } else {
            kept.push_str(digits);
        }
        kept.push_str(&part[digits.len()..]);
    }
    shorten(&kept, 120)
}

#[derive(Clone, Copy)]
enum Unit {
    Number(&'static str, &'static str),
    Bytes,
    Seconds,
}

impl Unit {
    fn says(self, amount: u64) -> String {
        match self {
            Unit::Number(one, many) => format!("{} {}", count(amount), if amount == 1 { one } else { many }),
            Unit::Bytes => self.bare(amount),
            Unit::Seconds => format!("a delay of {}", self.bare(amount)),
        }
    }

    fn bare(self, amount: u64) -> String {
        match self {
            Unit::Number(..) => count(amount),
            Unit::Bytes => crate::worker::human_bytes(amount),
            Unit::Seconds => crate::alert_findings::span(amount),
        }
    }
}

/// An amount, and the least it has to grow to be news.
#[derive(Clone, Copy)]
struct Amount {
    unit: Unit,
    least: u64,
}

impl Amount {
    /// Clearly more: half as much again as at the decision, and no less than
    /// `least`. Less than that stays quiet, and so does an equal number of
    /// others, which a mere count cannot tell.
    fn risen(self, then: u64, now: u64) -> bool {
        now >= then.saturating_add(self.least.max(then.div_ceil(2)))
    }
}

/// What tells new evidence from old, for a kind of alert.
enum By {
    /// The events themselves, by their ids.
    Events,
    /// The time of the record the alert is built on; `news` is what a later one is.
    Record { news: &'static str },
    /// The things affected: one that was not (`others`, in the singular and the
    /// plural), or clearly more (`amount`).
    Things { others: Option<(&'static str, &'static str)>, amount: Option<Amount> },
    /// It is so or it is not. Only its return after an hour's absence is news.
    State,
}

fn by(kind: AlertKind) -> By {
    let number = |one, many, least| Some(Amount { unit: Unit::Number(one, many), least });
    match kind {
        AlertKind::OtCommand => By::Events,
        AlertKind::Campaign => By::Record { news: "later events" },
        AlertKind::SensorStale => By::Record { news: "the sensor sent events and is silent again" },
        AlertKind::Yara => By::Record { news: "a newer scan" },
        AlertKind::SandboxRisk => By::Record { news: "a newer run" },
        AlertKind::LlmFlagged | AlertKind::GhidraError | AlertKind::GhidraFlagged | AlertKind::GithubVerdict => By::Record { news: "a newer analysis" },
        AlertKind::PayloadCapture => {
            By::Things { others: Some(("other download is missing", "other downloads are missing")), amount: number("missing download", "missing downloads", 1) }
        }
        AlertKind::SandboxFailed => By::Things { others: Some(("other job has failed", "other jobs have failed")), amount: number("failed job", "failed jobs", 1) },
        AlertKind::GhidraFailed | AlertKind::CapeFailed | AlertKind::GithubFailed => By::Things { others: None, amount: number("failed job", "failed jobs", 1) },
        AlertKind::SandboxHandoff | AlertKind::GithubHandoff => By::Things { others: None, amount: number("waiting request", "waiting requests", 1) },
        AlertKind::DeadLetters => By::Things { others: None, amount: number("rejected event", "rejected events", 10) },
        AlertKind::FilebeatLoss => {
            By::Things { others: Some(("other kind of loss", "other kinds of loss")), amount: number("failed or dropped event", "failed or dropped events", 10) }
        }
        AlertKind::IngestLag => By::Things { others: Some(("other index has stopped or slowed down", "other indices have stopped or slowed down")), amount: None },
        AlertKind::SandboxWorker => By::Things { others: Some(("other sandbox has stopped", "other sandboxes have stopped")), amount: None },
        AlertKind::ActivitySpike => {
            By::Things { others: Some(("other sensor has a large part in the peak", "other sensors have a large part in the peak")), amount: number("event in 24 hours", "events in 24 hours", 1) }
        }
        AlertKind::LogStreamSize => By::Things { others: None, amount: Some(Amount { unit: Unit::Bytes, least: 1 }) },
        AlertKind::DeliveryLag => By::Things { others: None, amount: Some(Amount { unit: Unit::Seconds, least: 30 * 60 }) },
        AlertKind::SandboxValidator | AlertKind::GhidraWorker | AlertKind::CapeWorker | AlertKind::GithubWorker | AlertKind::Ingestion => By::State,
    }
}

/// What an alert said at the moment it was resolved.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Known {
    /// None: the alert did not say (it was written by an earlier version).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected: Option<Affected>,
    /// The ids of its events, for a kind that is compared by them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<String>>,
    /// Set when the alert named as many events as it can: the time of the
    /// oldest. Whether an older one was known cannot be told.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_from: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_count: Option<u64>,
    /// The times its record had, by their label.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub times: BTreeMap<String, DateTime<Utc>>,
}

/// The times of a finding's record that move on with new evidence.
fn times(finding: &Finding) -> BTreeMap<String, DateTime<Utc>> {
    let facts = finding.refs.facts.iter().filter(|fact| fact.time && !fact.label.starts_with("First"));
    let facts = facts.filter_map(|fact| Some((fact.label.clone(), moment(&fact.value)?)));
    let made = finding.refs.made_by.iter().filter_map(|made| Some((format!("made by {}", made.what), moment(&made.at)?)));
    facts.chain(made).collect()
}

impl Known {
    pub fn of(record: &Value) -> Known {
        let Some(finding) = Finding::from_stored(record) else { return Known::default() };
        let mut known = Known { affected: finding.affected.clone(), ..Known::default() };
        match by(finding.kind) {
            By::Events => {
                let events = &finding.refs.events;
                known.events = Some(events.iter().map(|event| event.id.clone()).collect());
                known.events_from = if events.len() >= MAX_EVENTS { events.iter().filter_map(|event| moment(&event.at)).min() } else { None };
            }
            By::Record { .. } => {
                known.times = times(&finding);
                known.event_count = finding.event_count.filter(|_| finding.kind == AlertKind::Campaign);
            }
            By::Things { .. } | By::State => {}
        }
        known
    }

    /// What the decision covers, in words; empty when there is no number to it.
    pub fn covers(&self, kind: AlertKind) -> String {
        match (by(kind), self.affected.as_ref().and_then(|affected| affected.count)) {
            (By::Things { amount: Some(amount), .. }, Some(then)) => format!("It was resolved with {}.", amount.unit.says(then)),
            _ => String::new(),
        }
    }

    /// What `seen` has that was not on the alert when it was resolved, as a
    /// sentence of numbers and names of our own. None when it is the same, or
    /// a part of it.
    pub fn news(&self, seen: &Finding, decided: DateTime<Utc>) -> Option<String> {
        let found = match by(seen.kind) {
            By::Events => self.other_events(seen, decided),
            By::Record { news } => self.later_record(seen, decided, news),
            By::Things { others, amount } => self.other_things(seen, others, amount),
            By::State => None,
        };
        found.map(|found| format!("New since it was resolved: {found}."))
    }

    /// No event says when it was stored, so one that was not on the alert is
    /// new whatever its time: nobody could see it there.
    fn other_events(&self, seen: &Finding, decided: DateTime<Utc>) -> Option<String> {
        let (mut later, mut earlier) = (0u64, 0u64);
        for event in &seen.refs.events {
            let at = moment(&event.at);
            let told = self.events_from.is_none_or(|from| at.is_some_and(|at| at > from));
            if at.is_some_and(|at| at > decided) {
                later += 1;
            } else if told && self.events.as_ref().is_some_and(|known| !known.contains(&event.id)) {
                earlier += 1;
            }
        }
        let all = later + earlier;
        let commands = Unit::Number("control command", "control commands").says(all);
        Some(match (all, earlier) {
            (0, _) => return None,
            (_, 0) => commands,
            (1, _) => format!("{commands} from before the decision, which was stored too late to be on the alert"),
            _ if earlier == all => format!("{commands} from before the decision, which were stored too late to be on the alert"),
            _ => format!("{commands}, {} of them from before the decision and stored too late to be on the alert", count(earlier)),
        })
    }

    fn later_record(&self, seen: &Finding, decided: DateTime<Utc>, news: &str) -> Option<String> {
        let later = times(seen).iter().any(|(label, at)| *at > decided || self.times.get(label).is_some_and(|known| at > known));
        let (then, now) = (self.event_count, seen.event_count.filter(|_| self.event_count.is_some()));
        // Without a later one: events that were stored late.
        let more = now > then;
        let numbers = then.zip(now).filter(|_| more).map(|(then, now)| format!("{} now, {} then", Unit::Number("event", "events").says(now), count(then)));
        match (later, numbers) {
            (true, Some(numbers)) => Some(format!("{news} ({numbers})")),
            (true, None) => Some(news.to_string()),
            (false, Some(numbers)) => Some(format!("events that were stored late ({numbers})")),
            (false, None) => None,
        }
    }

    fn other_things(&self, seen: &Finding, others: Option<(&'static str, &'static str)>, amount: Option<Amount>) -> Option<String> {
        let (known, now) = (self.affected.as_ref()?, seen.affected.as_ref()?);
        let numbers = amount.zip(known.count).zip(now.count).map(|((amount, then), now)| (amount, then, now));
        let other: Vec<&String> = now.names.iter().filter(|name| others.is_some() && known.lacks(&short(name))).collect();
        if let Some((one, many)) = others.filter(|_| !other.is_empty()) {
            let named: Vec<String> = other.iter().filter(|name| !name.starts_with(UNNAMED)).take(NAMES_TOLD).map(|name| shorten(name, 100)).collect();
            let names = if named.is_empty() { String::new() } else { format!(", {} {}", if named.len() < other.len() { "among them" } else { "namely" }, named.join(", ")) };
            let total = numbers.map(|(amount, then, now)| format!("; {} now, {} then", amount.unit.says(now), amount.unit.bare(then))).unwrap_or_default();
            return Some(format!("{}{names}{total}", Unit::Number(one, many).says(other.len() as u64)));
        }
        let (amount, then, now_there) = numbers.filter(|(amount, then, now)| amount.risen(*then, *now))?;
        if others.is_some() && known.whole() && now.whole() {
            return None;
        }
        Some(format!("{} now, {} then", amount.unit.says(now_there), amount.unit.bare(then)))
    }
}

#[cfg(test)]
#[path = "alert_known_tests.rs"]
mod tests;
