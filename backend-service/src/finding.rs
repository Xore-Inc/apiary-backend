//! What an alert is about, as data (APIARY#5328).
//!
//! An alert used to be a sentence, a link and a counter of worker passes. The
//! event, session, address and file behind it were known where the alert was
//! raised and dropped there, and readers guessed them back out of the
//! sentence: an analysis id has the shape of a SHA-256, so it was shown as a
//! file checksum.
//!
//! A [`Finding`] carries the references under the name of what they are. Every
//! kind says which ones it must have ([`Spec::needs`]); one that is empty has
//! to say why ([`Missing`]). [`Finding::problems`] checks that, and the tests
//! walk every kind through it.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::services_control::urlencode;

/// Raised when stored references have to be built again.
pub const REFS_VERSION: u64 = 2;

const MAX_EVENTS: usize = 20;
const MAX_FEW: usize = 10;
const MAX_MANY: usize = 20;
const MAX_FACTS: usize = 12;
const MAX_FACT_CHARS: usize = 300;
const MAX_TITLE_CHARS: usize = 160;
const MAX_REASON_CHARS: usize = 600;

/// Every kind of alert the worker raises. A new one does not compile without
/// its line in [`AlertKind::spec`] and its example in the tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertKind {
    Campaign,
    SensorStale,
    ActivitySpike,
    DeadLetters,
    Yara,
    SandboxRisk,
    LlmFlagged,
    OtCommand,
    LogStreamSize,
    SandboxValidator,
    SandboxHandoff,
    SandboxWorker,
    SandboxFailed,
    PayloadCapture,
    GhidraWorker,
    GhidraFailed,
    GhidraError,
    GhidraFlagged,
    CapeWorker,
    CapeFailed,
    GithubHandoff,
    GithubWorker,
    GithubFailed,
    GithubVerdict,
    Ingestion,
    FilebeatLoss,
    IngestLag,
    DeliveryLag,
}

/// One sort of reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Events,
    Sensors,
    Sessions,
    Sources,
    Networks,
    Files,
    Records,
    Facts,
}

impl Part {
    pub const ALL: &'static [Part] =
        &[Part::Events, Part::Sensors, Part::Sessions, Part::Sources, Part::Networks, Part::Files, Part::Records, Part::Facts];

    pub fn name(self) -> &'static str {
        match self {
            Part::Events => "events",
            Part::Sensors => "sensors",
            Part::Sessions => "sessions",
            Part::Sources => "sources",
            Part::Networks => "networks",
            Part::Files => "files",
            Part::Records => "records",
            Part::Facts => "facts",
        }
    }
}

pub struct Spec {
    /// The kind's name in the stored alert and the API.
    pub name: &'static str,
    /// The kind in words.
    pub label: &'static str,
    /// The start of the alert's key; what follows names the subject. A key
    /// without a trailing `:` is the whole key.
    pub key: &'static str,
    /// The severity of an alert whose finding has none of its own.
    pub severity: &'static str,
    /// What an alert of this kind has to name, or explain.
    pub needs: &'static [Part],
}

/// What a finding is one of: a kind of alert, or a kind of record.
pub trait Kind: Copy {
    fn name(self) -> &'static str;
    fn label(self) -> &'static str;
    /// The severity of a finding that has none of its own.
    /// Empty for a kind of record: one without a level of its own has none.
    fn severity(self) -> &'static str;
    /// The finding is about one captured file, and its events delivered it.
    fn is_about_a_file(self) -> bool;
    fn needs(self) -> &'static [Part];
}

impl Kind for AlertKind {
    fn name(self) -> &'static str {
        self.spec().name
    }
    fn label(self) -> &'static str {
        self.spec().label
    }
    fn severity(self) -> &'static str {
        self.spec().severity
    }
    fn is_about_a_file(self) -> bool {
        matches!(
            self,
            AlertKind::Yara | AlertKind::SandboxRisk | AlertKind::LlmFlagged | AlertKind::GhidraError | AlertKind::GhidraFlagged | AlertKind::GithubVerdict
        )
    }
    fn needs(self) -> &'static [Part] {
        self.spec().needs
    }
}

/// The records a trail can start from (`trail.rs`), beside an alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    LlmAnalysis,
    MlAnomaly,
    Detection,
    AgentCampaign,
    Campaign,
    Attacker,
    File,
    Session,
    Event,
    Source,
}

impl RecordKind {
    pub const ALL: &'static [RecordKind] = &[
        RecordKind::LlmAnalysis,
        RecordKind::MlAnomaly,
        RecordKind::Detection,
        RecordKind::AgentCampaign,
        RecordKind::Campaign,
        RecordKind::Attacker,
        RecordKind::File,
        RecordKind::Session,
        RecordKind::Event,
        RecordKind::Source,
    ];

    pub fn of_name(name: &str) -> Option<RecordKind> {
        Self::ALL.iter().copied().find(|kind| kind.name() == name)
    }
}

impl Kind for RecordKind {
    fn name(self) -> &'static str {
        match self {
            RecordKind::LlmAnalysis => "llm-analysis",
            RecordKind::MlAnomaly => "ml-anomaly",
            RecordKind::Detection => "detection",
            RecordKind::AgentCampaign => "agent-campaign",
            RecordKind::Campaign => "campaign",
            RecordKind::Attacker => "attacker",
            RecordKind::File => "file",
            RecordKind::Session => "session",
            RecordKind::Event => "event",
            RecordKind::Source => "source",
        }
    }
    fn label(self) -> &'static str {
        match self {
            RecordKind::LlmAnalysis => "Analysis of the language model",
            RecordKind::MlAnomaly => "Statistical anomaly",
            RecordKind::Detection => "Rule match",
            RecordKind::AgentCampaign => "Agent activity",
            RecordKind::Campaign => "Attack campaign",
            RecordKind::Attacker => "Attacker",
            RecordKind::File => "File",
            RecordKind::Session => "Session",
            RecordKind::Event => "Event",
            RecordKind::Source => "Source address",
        }
    }
    fn severity(self) -> &'static str {
        ""
    }
    fn is_about_a_file(self) -> bool {
        matches!(self, RecordKind::File | RecordKind::LlmAnalysis)
    }
    fn needs(self) -> &'static [Part] {
        match self {
            RecordKind::LlmAnalysis | RecordKind::MlAnomaly | RecordKind::Detection | RecordKind::AgentCampaign => {
                &[Part::Events, Part::Sensors, Part::Sessions, Part::Sources, Part::Facts]
            }
            RecordKind::Campaign => &[Part::Networks, Part::Events, Part::Sensors, Part::Sources, Part::Facts],
            RecordKind::Attacker | RecordKind::Session | RecordKind::Source => &[Part::Events, Part::Sensors, Part::Sources, Part::Facts],
            RecordKind::File => &[Part::Files, Part::Events, Part::Sensors, Part::Sources],
            RecordKind::Event => &[Part::Events, Part::Sensors, Part::Sessions, Part::Sources],
        }
    }
}

const FILE: &[Part] = &[Part::Files, Part::Records, Part::Events];
const PLATFORM: &[Part] = &[Part::Facts, Part::Events];

impl AlertKind {
    pub const ALL: &'static [AlertKind] = &[
        AlertKind::Campaign,
        AlertKind::SensorStale,
        AlertKind::ActivitySpike,
        AlertKind::DeadLetters,
        AlertKind::Yara,
        AlertKind::SandboxRisk,
        AlertKind::LlmFlagged,
        AlertKind::OtCommand,
        AlertKind::LogStreamSize,
        AlertKind::SandboxValidator,
        AlertKind::SandboxHandoff,
        AlertKind::SandboxWorker,
        AlertKind::SandboxFailed,
        AlertKind::PayloadCapture,
        AlertKind::GhidraWorker,
        AlertKind::GhidraFailed,
        AlertKind::GhidraError,
        AlertKind::GhidraFlagged,
        AlertKind::CapeWorker,
        AlertKind::CapeFailed,
        AlertKind::GithubHandoff,
        AlertKind::GithubWorker,
        AlertKind::GithubFailed,
        AlertKind::GithubVerdict,
        AlertKind::Ingestion,
        AlertKind::FilebeatLoss,
        AlertKind::IngestLag,
        AlertKind::DeliveryLag,
    ];

    pub fn spec(self) -> Spec {
        let spec = |name, label, key, severity, needs| Spec { name, label, key, severity, needs };
        match self {
            AlertKind::Campaign => {
                spec("campaign", "Attack campaign", "campaign:", "high", &[Part::Networks, Part::Sensors, Part::Sources, Part::Events, Part::Facts])
            }
            AlertKind::SensorStale => spec("sensor.stale", "Silent sensor", "stale:", "medium", &[Part::Sensors, Part::Events, Part::Facts]),
            AlertKind::ActivitySpike => spec("activity.spike", "Activity peak", "activity:spike", "low", &[Part::Sensors, Part::Events, Part::Facts]),
            AlertKind::DeadLetters => spec("pipeline.dead-letters", "Rejected events", "pipeline:dead-letters", "low", PLATFORM),
            AlertKind::Yara => spec("file.yara", "YARA match", "yara:", "medium", FILE),
            AlertKind::SandboxRisk => spec("file.sandbox-risk", "Dangerous behaviour in the sandbox", "sandbox:risk:", "high", FILE),
            // Sessions and sources as well, or the reason why there are none:
            // an analysed file has no session of its own.
            AlertKind::LlmFlagged => spec(
                "llm-analysis.flagged",
                "Flagged by the language model",
                "llm-analysis:flagged:",
                "medium",
                &[Part::Records, Part::Sensors, Part::Sessions, Part::Sources, Part::Events, Part::Facts],
            ),
            AlertKind::OtCommand => {
                spec("ot.command", "Control command", "ot-command:", "high", &[Part::Events, Part::Sensors, Part::Sessions, Part::Sources])
            }
            AlertKind::LogStreamSize => spec("pipeline.log-size", "Log near its limit", "log-stream-size:", "low", PLATFORM),
            AlertKind::SandboxValidator => spec("sandbox.validator", "Sandbox requests not checked", "sandbox:windows-validator", "medium", PLATFORM),
            AlertKind::SandboxHandoff => spec("sandbox.handoff", "Sandbox requests not picked up", "sandbox:handoff", "medium", PLATFORM),
            AlertKind::SandboxWorker => spec("sandbox.worker", "Sandbox stopped", "sandbox:worker", "medium", PLATFORM),
            AlertKind::SandboxFailed => spec("sandbox.failed", "Failed sandbox jobs", "sandbox:failed", "low", PLATFORM),
            AlertKind::PayloadCapture => {
                spec("file.not-captured", "Downloads not captured", "payload-capture:", "low", &[Part::Sensors, Part::Files, Part::Events, Part::Facts])
            }
            AlertKind::GhidraWorker => spec("ghidra.worker", "Ghidra stopped", "ghidra:worker", "medium", PLATFORM),
            AlertKind::GhidraFailed => spec("ghidra.failed", "Failed Ghidra jobs", "ghidra:failed", "low", PLATFORM),
            AlertKind::GhidraError => spec("file.ghidra-error", "Ghidra analysis failed", "ghidra:error:", "low", FILE),
            AlertKind::GhidraFlagged => spec("file.ghidra-risk", "Flagged by Ghidra", "ghidra:flagged:", "medium", FILE),
            AlertKind::CapeWorker => spec("cape.worker", "CAPE stopped", "cape:worker", "medium", PLATFORM),
            AlertKind::CapeFailed => spec("cape.failed", "Failed CAPE jobs", "cape:failed", "low", PLATFORM),
            AlertKind::GithubHandoff => spec("github-analysis.handoff", "GitHub analysis requests not picked up", "github-analysis:handoff", "medium", PLATFORM),
            AlertKind::GithubWorker => spec("github-analysis.worker", "GitHub analysis stopped", "github-analysis:worker", "medium", PLATFORM),
            AlertKind::GithubFailed => spec("github-analysis.failed", "Failed GitHub analysis jobs", "github-analysis:failed", "low", PLATFORM),
            AlertKind::GithubVerdict => spec("file.github-verdict", "Called malicious by scanners", "github-analysis:verdict:", "high", FILE),
            AlertKind::Ingestion => spec("pipeline.ingestion", "Filebeat not reachable", "pipeline:ingestion", "high", PLATFORM),
            AlertKind::FilebeatLoss => spec("pipeline.filebeat-loss", "Lost deliveries", "pipeline:filebeat-loss", "medium", PLATFORM),
            AlertKind::IngestLag => spec("pipeline.ingest-lag", "Feed stopped", "pipeline:ingest-lag:", "high", PLATFORM),
            AlertKind::DeliveryLag => spec("pipeline.delivery-lag", "Events arrive late", "pipeline:delivery-lag", "high", PLATFORM),
        }
    }

    /// The alert stands for something that happened, so what its earlier
    /// observations found stays. Other kinds describe the present state.
    pub fn keeps_evidence(self) -> bool {
        self.is_about_a_file() || self == AlertKind::OtCommand
    }

    /// The kind and the subject an alert key names.
    pub fn of_key(key: &str) -> Option<(AlertKind, &str)> {
        Self::ALL.iter().find_map(|kind| {
            let prefix = kind.spec().key;
            let subject = key.strip_prefix(prefix)?;
            (prefix.ends_with(':') != subject.is_empty()).then_some((*kind, subject))
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EventRef {
    pub id: String,
    /// The index the event was in when it was read.
    pub index: String,
    pub at: String,
    pub sensor: String,
}

impl EventRef {
    pub fn from_hit(hit: &Value) -> EventRef {
        let text = |value: &Value| value.as_str().unwrap_or("").to_string();
        let source = &hit["_source"];
        EventRef { id: text(&hit["_id"]), index: text(&hit["_index"]), at: text(&source["@timestamp"]), sensor: text(&source["event"]["sensor"]) }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileRef {
    pub sha256: String,
    /// The name Dionaea's events give the same file. Empty when unknown.
    #[serde(default)]
    pub md5: String,
}

/// A record of ours the alert is built on: an analysis, a run, a campaign.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecordRef {
    pub store: String,
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Fact {
    pub label: String,
    pub value: String,
    /// The value is a time, to be written in the reader's own zone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub time: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Missing {
    pub what: String,
    pub why: String,
}

/// The filter that returns every event behind the alert; empty when none does.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EventFilter {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cidr: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sensor: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub to: String,
}

impl EventFilter {
    pub fn is_empty(&self) -> bool {
        *self == EventFilter::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Refs {
    pub events: Vec<EventRef>,
    pub sensors: Vec<String>,
    pub sessions: Vec<String>,
    pub sources: Vec<String>,
    pub networks: Vec<String>,
    pub files: Vec<FileRef>,
    pub records: Vec<RecordRef>,
    pub rules: Vec<String>,
    pub query: EventFilter,
    pub facts: Vec<Fact>,
    pub missing: Vec<Missing>,
}

#[derive(Clone, Debug)]
pub struct Finding<K = AlertKind> {
    pub kind: K,
    /// What follows the kind's key; empty for a kind with one alert.
    pub subject: String,
    pub title: String,
    pub reason: String,
    pub severity: String,
    pub severity_from: String,
    /// The dashboard page of the finding; empty when there is none.
    pub link: String,
    pub event_count: Option<u64>,
    /// What `event_count` counted, to follow the number.
    pub event_count_of: String,
    pub refs: Refs,
    /// The version of the source record, for a kind whose events are looked
    /// up: a stored alert looked up for this version is not looked up again.
    pub looked_up_for: String,
    /// Whether the look-up has been made.
    pub looked_up: bool,
    /// Whether title and reason change from pass to pass, so that they are
    /// written anew when the looked-up references stay.
    pub text_moves: bool,
}

pub const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "info"];

pub fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `text` in at most `max` characters, on one line.
pub fn shorten(text: &str, max: usize) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= max {
        return line;
    }
    let cut: String = line.chars().take(max.saturating_sub(1)).collect();
    format!("{}…", cut.trim_end())
}

fn push<T: PartialEq>(list: &mut Vec<T>, item: T, max: usize) {
    if list.len() < max && !list.contains(&item) {
        list.push(item);
    }
}

const FIXED: &str = "Fixed for this kind";

impl<K: Kind> Finding<K> {
    pub fn new(kind: K, subject: &str) -> Self {
        Finding {
            kind,
            subject: subject.to_string(),
            title: String::new(),
            reason: String::new(),
            severity: kind.severity().to_string(),
            severity_from: if kind.severity().is_empty() { String::new() } else { FIXED.into() },
            link: String::new(),
            event_count: None,
            event_count_of: String::new(),
            refs: Refs::default(),
            looked_up_for: String::new(),
            looked_up: false,
            text_moves: false,
        }
    }

    /// The same finding as one of another kind.
    pub fn as_kind<L: Kind>(self, kind: L) -> Finding<L> {
        let own = Finding::new(kind, "");
        let (severity, severity_from) = if self.severity_from == FIXED { (own.severity, own.severity_from) } else { (self.severity, self.severity_from) };
        Finding {
            kind,
            subject: self.subject,
            title: self.title,
            reason: self.reason,
            severity,
            severity_from,
            link: self.link,
            event_count: self.event_count,
            event_count_of: self.event_count_of,
            refs: self.refs,
            looked_up_for: self.looked_up_for,
            looked_up: self.looked_up,
            text_moves: self.text_moves,
        }
    }

    pub fn says(mut self, title: impl AsRef<str>, reason: impl AsRef<str>) -> Self {
        self.title = shorten(title.as_ref(), MAX_TITLE_CHARS);
        self.reason = shorten(reason.as_ref(), MAX_REASON_CHARS);
        self
    }

    /// The finding's own severity. A word outside the scale is no severity.
    pub fn severity(mut self, severity: &str, from: impl Into<String>) -> Self {
        let severity = match severity.trim().to_lowercase().as_str() {
            "informational" => "info".to_string(),
            other => other.to_string(),
        };
        if SEVERITIES.contains(&severity.as_str()) {
            self.severity = severity;
            self.severity_from = from.into();
        }
        self
    }

    pub fn link(mut self, link: impl Into<String>) -> Self {
        self.link = link.into();
        self
    }

    pub fn counted(mut self, count: u64, of: &str) -> Self {
        self.event_count = Some(count);
        self.event_count_of = of.to_string();
        self
    }

    pub fn event(mut self, event: EventRef) -> Self {
        if !event.id.is_empty() && !self.refs.events.iter().any(|known| known.id == event.id) {
            push(&mut self.refs.events, event, MAX_EVENTS);
        }
        self
    }

    pub fn sensor(mut self, sensor: &str) -> Self {
        if !sensor.is_empty() {
            push(&mut self.refs.sensors, sensor.to_string(), MAX_FEW);
        }
        self
    }

    pub fn session(mut self, session: &str) -> Self {
        if !session.is_empty() {
            push(&mut self.refs.sessions, session.to_string(), MAX_FEW);
        }
        self
    }

    /// An attacker's address. One of the fleet's own is not a source.
    pub fn source(mut self, ip: &str) -> Self {
        if ip.parse::<std::net::IpAddr>().is_ok() && !crate::events::is_fleet_address(ip) {
            push(&mut self.refs.sources, ip.to_string(), MAX_MANY);
        }
        self
    }

    pub fn network(mut self, cidr: &str) -> Self {
        if !cidr.is_empty() {
            push(&mut self.refs.networks, cidr.to_string(), MAX_FEW);
        }
        self
    }

    /// A file by its SHA-256. Anything else is not taken for one.
    pub fn file(mut self, sha256: &str, md5: &str) -> Self {
        if is_sha256(sha256) {
            push(&mut self.refs.files, FileRef { sha256: sha256.to_lowercase(), md5: md5.to_lowercase() }, MAX_FEW);
        }
        self
    }

    pub fn record(mut self, store: &str, id: &str) -> Self {
        if !id.is_empty() {
            push(&mut self.refs.records, RecordRef { store: store.into(), id: id.into() }, MAX_FEW);
        }
        self
    }

    pub fn rule(mut self, rule: &str) -> Self {
        if !rule.is_empty() {
            push(&mut self.refs.rules, rule.to_string(), MAX_MANY);
        }
        self
    }

    pub fn filter(mut self, filter: EventFilter) -> Self {
        self.refs.query = filter;
        self
    }

    pub fn fact(mut self, label: &str, value: impl std::fmt::Display) -> Self {
        let value = shorten(&value.to_string(), MAX_FACT_CHARS);
        if !value.is_empty() {
            push(&mut self.refs.facts, Fact { label: label.into(), value, time: false }, MAX_FACTS);
        }
        self
    }

    /// A fact that is a time, as the record holds it (RFC 3339).
    pub fn fact_at(mut self, label: &str, at: &str) -> Self {
        if !at.is_empty() {
            push(&mut self.refs.facts, Fact { label: label.into(), value: at.into(), time: true }, MAX_FACTS);
        }
        self
    }

    /// Asks for a look-up, once for each `version` of what the finding is
    /// built on.
    pub fn to_look_up(mut self, version: &str) -> Self {
        self.looked_up_for = format!("{REFS_VERSION} {version}");
        self
    }

    /// Takes back what was said to be missing.
    pub fn found(mut self, part: Part) -> Self {
        self.refs.missing.retain(|missing| missing.what != part.name());
        self
    }

    pub fn missing(mut self, part: Part, why: &str) -> Self {
        self.refs.missing.retain(|missing| missing.what != part.name());
        self.refs.missing.push(Missing { what: part.name().into(), why: why.into() });
        self
    }

    /// [`Finding::missing`], unless the finding has that reference.
    pub fn missing_unless_set(self, part: Part, why: &str) -> Self {
        if self.has(part) { self } else { self.missing(part, why) }
    }

    pub fn has(&self, part: Part) -> bool {
        let refs = &self.refs;
        match part {
            Part::Events => !refs.events.is_empty() || !refs.query.is_empty(),
            Part::Sensors => !refs.sensors.is_empty(),
            Part::Sessions => !refs.sessions.is_empty(),
            Part::Sources => !refs.sources.is_empty(),
            Part::Networks => !refs.networks.is_empty(),
            Part::Files => !refs.files.is_empty(),
            Part::Records => !refs.records.is_empty(),
            Part::Facts => !refs.facts.is_empty(),
        }
    }

    /// This finding with what `old`, the stored one of the same alert, knows
    /// beyond it. Events expire and a check sees only its last minutes: what an
    /// alert once named stays named, and its count never falls.
    pub fn keeping(mut self, old: &Self) -> Self {
        let shrunk = self.event_count < old.event_count;
        if shrunk {
            self.event_count = old.event_count;
            self.event_count_of = old.event_count_of.clone();
        }
        for event in &old.refs.events {
            self = self.event(event.clone());
        }
        for sensor in &old.refs.sensors {
            self = self.sensor(sensor);
        }
        for session in &old.refs.sessions {
            self = self.session(session);
        }
        for ip in &old.refs.sources {
            self = self.source(ip);
        }
        for file in &mut self.refs.files {
            if let Some(known) = old.refs.files.iter().find(|known| known.sha256 == file.sha256).filter(|_| file.md5.is_empty()) {
                file.md5 = known.md5.clone();
            }
        }
        for fact in &old.refs.facts {
            match self.refs.facts.iter_mut().find(|known| known.label == fact.label) {
                None => push(&mut self.refs.facts, fact.clone(), MAX_FACTS),
                Some(known) if fact.time && fact.label.starts_with("First") => known.value = fact.value.clone().min(known.value.clone()),
                Some(known) if fact.time && fact.label.starts_with("Last") => known.value = fact.value.clone().max(known.value.clone()),
                Some(known) if shrunk && fact.label == "Commands" => *known = fact.clone(),
                Some(_) => {}
            }
        }
        let kept: Vec<Missing> = std::mem::take(&mut self.refs.missing);
        let old_reasons = old.refs.missing.iter().filter(|missing| !kept.iter().any(|known| known.what == missing.what)).cloned().collect::<Vec<_>>();
        self.refs.missing = kept.into_iter().chain(old_reasons).filter(|missing| !Part::ALL.iter().any(|part| part.name() == missing.what && self.has(*part))).collect();
        self.sensor_in_title()
    }

    /// Names the sensor in the title of a session's finding.
    pub fn sensor_in_title(mut self) -> Self {
        if let [sensor] = self.refs.sensors.as_slice() {
            self.title = self.title.replacen(" in a session", &format!(" in a {sensor} session"), 1);
        }
        self
    }

    /// Title and reason in one text, for the webhook. The stored `Message` is
    /// the title alone: a page that searches it for addresses must not find
    /// those a summary mentions.
    pub fn message(&self) -> String {
        match (self.title.is_empty(), self.reason.is_empty()) {
            (false, false) => format!("{}. {}", self.title.trim_end_matches('.'), self.reason),
            (false, true) => self.title.clone(),
            _ => self.reason.clone(),
        }
    }

    /// What is wrong with the finding; empty when a reader can follow it.
    pub fn problems(&self) -> Vec<String> {
        let mut found = Vec::new();
        for part in self.kind.needs() {
            let explained = self.refs.missing.iter().any(|missing| missing.what == part.name() && !missing.why.trim().is_empty());
            if !self.has(*part) && !explained {
                found.push(format!("{} are neither named nor explained", part.name()));
            }
        }
        if self.title.trim().is_empty() || self.reason.trim().is_empty() {
            found.push("title or reason is empty".into());
        }
        if has_internal_id(&self.title) {
            found.push(format!("the title holds an internal id: {}", self.title));
        }
        let none = self.severity.is_empty() && self.severity_from.is_empty() && self.kind.severity().is_empty();
        if !none && (!SEVERITIES.contains(&self.severity.as_str()) || self.severity_from.is_empty()) {
            found.push("the severity has no value or no origin".into());
        }
        if self.event_count.is_some() && self.event_count_of.is_empty() {
            found.push("the event count does not say what it counted".into());
        }
        if !self.link.is_empty() && !names_one_thing(&self.link) {
            found.push(format!("the link ends in a general list: {}", self.link));
        }
        for file in &self.refs.files {
            if self.refs.records.iter().any(|record| record.store == "llm-analysis" && record.id == file.sha256) {
                // An analysed file's analysis carries the file's checksum as
                // its id; a session's is a number of ours.
                if self.refs.sessions.iter().any(|session| !session.is_empty()) {
                    found.push("an analysis id is named as a file".into());
                }
            }
        }
        found
    }
}

impl Finding {
    pub fn key(&self) -> String {
        format!("{}{}", self.kind.spec().key, self.subject)
    }

    /// The fields the stored alert gets beside the ones it always had.
    pub fn stored(&self) -> Value {
        json!({
            "Kind": self.kind.spec().name,
            "Title": self.title,
            "Reason": self.reason,
            "Severity": self.severity,
            "SeverityFrom": self.severity_from,
            "EventCount": self.event_count,
            "EventCountOf": self.event_count_of,
            "Refs": self.refs,
            "RefsVersion": REFS_VERSION,
            // Null: nothing to look up. Empty: not looked up yet.
            "LookedUpFor": (!self.looked_up_for.is_empty()).then_some(if self.looked_up { self.looked_up_for.as_str() } else { "" }),
        })
    }

    /// The finding a stored alert holds; None for one without references.
    pub fn from_stored(record: &Value) -> Option<Finding> {
        record["RefsVersion"].as_u64()?;
        let (kind, subject) = AlertKind::of_key(record["Key"].as_str()?)?;
        let text = |name: &str| record[name].as_str().unwrap_or("").to_string();
        Some(Finding {
            kind,
            subject: subject.to_string(),
            title: text("Title"),
            reason: text("Reason"),
            severity: text("Severity"),
            severity_from: text("SeverityFrom"),
            link: text("Link"),
            event_count: record["EventCount"].as_u64(),
            event_count_of: text("EventCountOf"),
            refs: serde_json::from_value(record["Refs"].clone()).ok()?,
            looked_up_for: text("LookedUpFor"),
            looked_up: !text("LookedUpFor").is_empty(),
            text_moves: false,
        })
    }
}

/// A run of 24 or more hexadecimal characters: a checksum or an id of ours.
fn has_internal_id(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_hexdigit()).any(|run| run.len() >= 24)
}

/// Pages that are one thing by themselves.
const WHOLE_PAGES: &[&str] = &["/source-health", "/dead-letters"];

/// Whether a dashboard path names a record, or a filter with a value.
pub fn names_one_thing(link: &str) -> bool {
    let (path, query) = link.split_once('?').unwrap_or((link, ""));
    let named = path.trim_matches('/').split('/').filter(|part| !part.is_empty()).count() >= 2;
    let filtered = query.split('&').any(|pair| pair.split_once('=').is_some_and(|(name, value)| name != "since" && !value.is_empty()));
    WHOLE_PAGES.contains(&path) || (path.starts_with('/') && (named || filtered))
}

/// The dashboard pages. Kept here so that a link is written in one place.
pub mod page {
    use super::urlencode;

    pub fn alert(key: &str) -> String {
        format!("/alerts/{}", urlencode(key))
    }
    pub fn event(id: &str) -> String {
        format!("/events/{}", urlencode(id))
    }
    pub fn session(id: &str) -> String {
        format!("/sessions/{}", urlencode(id))
    }
    pub fn sensor(name: &str) -> String {
        format!("/sensors/{}", urlencode(name))
    }
    pub fn source(ip: &str) -> String {
        format!("/sources/{}", urlencode(ip))
    }
    pub fn network(cidr: &str) -> String {
        format!("/networks/{}", urlencode(cidr))
    }
    pub fn file(sha256: &str) -> String {
        format!("/payloads/{sha256}")
    }
    /// A record of ours; None for a store without a page of its own.
    pub fn record(store: &str, id: &str) -> Option<String> {
        let id = urlencode(id);
        Some(match store {
            "llm-analysis" => format!("/llm-analysis/{id}"),
            "ml-anomalies" => format!("/ml-anomalies/{id}"),
            "agent-campaigns" => format!("/agent-campaigns/{id}"),
            "attackers" => format!("/identities/{id}"),
            "campaigns" => format!("/campaigns/{id}"),
            "yara" => format!("/payload-analysis/{id}"),
            "ghidra" => format!("/payloads/{id}/ghidra"),
            "github-analysis" => format!("/github-analysis/{id}"),
            _ => return None,
        })
    }
}

/// The new fields of the alert store. The index template lives in another
/// repository, so the worker adds them itself; adding is repeatable.
pub fn alert_mapping() -> Value {
    let keyword = json!({"type": "keyword", "ignore_above": 1024});
    let stored_only = json!({"type": "object", "enabled": false});
    json!({"properties": {
        "Kind": keyword,
        "Title": {"type": "text"},
        "Reason": {"type": "text"},
        "Severity": keyword,
        "SeverityFrom": {"type": "keyword", "index": false, "doc_values": false},
        "EventCount": {"type": "long"},
        "EventCountOf": {"type": "keyword", "index": false, "doc_values": false},
        "RefsVersion": {"type": "integer"},
        "LookedUpFor": keyword,
        "LinkBefore": {"type": "keyword", "index": false},
        "Refs": {"properties": {
            "events": {"properties": {"id": keyword, "index": keyword, "at": {"type": "date"}, "sensor": keyword}},
            "sensors": keyword,
            "sessions": keyword,
            "sources": {"type": "ip", "ignore_malformed": true},
            "networks": keyword,
            "files": {"properties": {"sha256": keyword, "md5": keyword}},
            "records": {"properties": {"store": keyword, "id": keyword}},
            "rules": keyword,
            "query": stored_only,
            "facts": stored_only,
            "missing": stored_only
        }}
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_gives_its_kind_and_subject_back() {
        for kind in AlertKind::ALL {
            let prefix = kind.spec().key;
            let subject = if prefix.ends_with(':') { "x/1" } else { "" };
            assert_eq!(AlertKind::of_key(&Finding::new(*kind, subject).key()), Some((*kind, subject)), "{prefix}");
        }
        assert_eq!(AlertKind::of_key("sandbox:risk:"), None);
        assert_eq!(AlertKind::of_key("unknown:1"), None);
    }

    #[test]
    fn every_kind_has_a_name_of_its_own() {
        let mut names: Vec<&str> = AlertKind::ALL.iter().map(|kind| kind.spec().name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), AlertKind::ALL.len());
    }

    #[test]
    fn a_bare_list_is_not_a_link() {
        for bare in ["/llm-analysis", "/events", "/events?since=24h", "/events?ip=", "https://example.test/a/b"] {
            assert!(!names_one_thing(bare), "{bare}");
        }
        for one in ["/llm-analysis/abc", "/events?ip=192.0.2.1", "/source-health", "/campaigns/192.0.2.0%2F24"] {
            assert!(names_one_thing(one), "{one}");
        }
    }

    #[test]
    fn only_what_it_is_goes_into_a_reference() {
        let finding = Finding::new(AlertKind::Yara, "x")
            .file("not-a-checksum", "")
            .source("10.8.0.1")
            .source("nonsense")
            .source("192.0.2.1")
            .severity("extreme", "somebody");
        assert!(finding.refs.files.is_empty());
        assert_eq!(finding.refs.sources, ["192.0.2.1"]);
        assert_eq!(finding.severity, "medium");
    }

    #[test]
    fn lists_and_texts_are_bounded() {
        let mut finding = Finding::new(AlertKind::Yara, "x").says("t ".repeat(500), "r ".repeat(5000));
        for n in 0..500 {
            finding = finding
                .event(EventRef { id: n.to_string(), index: "honeypot-v2".into(), ..Default::default() })
                .rule(&format!("rule-{n}"))
                .sensor(&format!("sensor-{n}"))
                .fact("label", format!("{n} {}", "é".repeat(5000)));
        }
        assert!(serde_json::to_string(&finding.stored()).unwrap().len() < 12_000);
        assert_eq!(finding.refs.events.len(), MAX_EVENTS);
    }
}
