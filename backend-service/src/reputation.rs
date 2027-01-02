//! Reputation of indicators (#4339 feeds-2): what the upstream feeds and the
//! lookup services say about an IP address, a payload SHA-256 or a domain.
//!
//! Two stores, both written by `scripts/upstream-reputation-feeds.py load`:
//!
//! * `apiary-knowledge-ioc-v1`: one row per feed (Feodo Tracker, SSLBL,
//!   Spamhaus DROP, FireHOL level1, ET compromised, blocklist.de, CINS Army,
//!   Tor exit list, DShield, OpenPhish, CIRCL and Botvrij.eu MISP, abuse.ch
//!   URLhaus / ThreatFox / MalwareBazaar) and indicator. A source address is
//!   matched against `network` (an `ip_range`), so a blocklist CIDR covers
//!   every address inside it; a MISP row carries the event it came from as its
//!   "pulse".
//! * `apiary-knowledge-reputation-v1`: one row per lookup service (AbuseIPDB,
//!   OTX, CrowdSec, GreyNoise, VirusTotal, Hybrid Analysis, MalShare,
//!   Pulsedive, URLScan, Shodan InternetDB) and indicator, with the verdict,
//!   the provider's own words, the OTX pulses and when it was looked up.
//!
//! Every entry names its source and version (the feed's upstream version or
//! the provider's API version). Read-only here: nothing in this module sends
//! anything to a provider.
//!
//! Three things that are not an answer stay apart (APIARY#4541):
//!
//! * no result: the service was asked and knows nothing (`state: no_result`);
//! * outdated: the answer is past its expiry (`state: outdated`). A warning
//!   still counts towards the level, so it never fades by age; an outdated
//!   "benign" counts for nothing. `outdated` on the indicator says that no
//!   current answer is at that level or above;
//! * not looked up: a lookup service that handles this kind has no row for the
//!   indicator (`not_looked_up`). Which services handle which kind comes from
//!   their rows in `apiary-knowledge-meta-v1`. An indicator the lookup step no
//!   longer keeps (30 days past expiry) is back in this list.
//!
//! `GET /api/v1/reputation?ips=&hashes=&domains=` answers per indicator; the
//! source and indicator lists carry the same answer as a compact `rep` badge
//! (level, number of sources that flagged it, their names).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use axum::{extract::{Query, State}, http::StatusCode, Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::dns_name::{classify, Name};
use crate::relevance::{self, Dates};
use crate::trust::VerifiedActor;
use crate::AppState;

pub const REPUTATION_INDEX: &str = "apiary-knowledge-reputation-v1";
pub const IOC_INDEX: &str = "apiary-knowledge-ioc-v1";
/// Freshness rows of every upstream source; a lookup service's row names the kinds it handles.
const META_INDEX: &str = "apiary-knowledge-meta-v1";
/// Indicators per kind one request may name.
pub const MAX_VALUES: usize = 100;
/// The most rows of a list a badge is computed for (the busiest ones).
pub const LIST_CAP: usize = 300;
const HIT_CAP: u64 = 4000;

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct Pulse {
    pub id: String,
    pub name: String,
    pub url: String,
}

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct RepSource {
    pub source: String,
    /// feed or lookup.
    pub kind: String,
    /// malicious, suspicious, benign or unknown.
    pub verdict: String,
    pub score: Option<f64>,
    pub summary: String,
    /// The feed's upstream version, or the provider's API version.
    pub version: String,
    pub looked_up_at: String,
    /// found, no_result or outdated.
    pub state: String,
    /// When a lookup answer stops being current; empty for a feed.
    pub expires_at: String,
    pub reference: String,
    pub malware: Vec<String>,
    pub tags: Vec<String>,
    pub pulses: Vec<Pulse>,
    pub ports: Vec<u64>,
    pub cves: Vec<String>,
    pub details: Value,
    /// References of the source's other rows about the same indicator.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_references: Vec<String>,
    /// For the relevance assessment only (APIARY#4706).
    #[serde(skip)]
    pub dates: Dates,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Rep {
    /// The worst verdict any source gave: malicious, suspicious, benign or unknown.
    pub level: String,
    /// Sources that flagged it malicious or suspicious.
    pub flagged: usize,
    /// Only outdated answers carry `level`.
    pub outdated: bool,
    pub sources: Vec<RepSource>,
    /// Lookup services that handle this kind and have no answer for it.
    pub not_looked_up: Vec<String>,
}

/// The compact form lists carry.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Badge {
    pub level: String,
    pub flagged: usize,
    pub outdated: bool,
    pub names: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Ip,
    Sha256,
    Domain,
    /// A captured URL, matched exactly: only the downloaded lists know URLs.
    Url,
    /// A network, by its AS number: only the downloaded lists know networks.
    Asn,
}

/// The longest URL asked about; a longer one is no list entry.
const URL_MAX: usize = 2048;

pub(crate) fn rank(verdict: &str) -> u8 {
    match verdict {
        "malicious" => 3,
        "suspicious" => 2,
        "benign" => 1,
        _ => 0,
    }
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::Array(items) => items.iter().filter_map(|x| x.as_str()).filter(|s| !s.is_empty()).map(String::from).collect(),
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        _ => vec![],
    }
}

/// Whether `ip` lies inside the CIDR (or equals the single address) `network`.
pub fn contains(network: &str, ip: &IpAddr) -> bool {
    let (addr, bits) = match network.split_once('/') {
        Some((a, b)) => match (a.parse::<IpAddr>(), b.parse::<u32>()) {
            (Ok(a), Ok(b)) => (a, b),
            _ => return false,
        },
        None => match network.parse::<IpAddr>() {
            Ok(a) => (a, if a.is_ipv4() { 32 } else { 128 }),
            Err(_) => return false,
        },
    };
    match (addr, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) if bits <= 32 => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(n) & mask == u32::from(*i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) if bits <= 128 => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(n) & mask == u128::from(*i) & mask
        }
        _ => false,
    }
}

/// The two searches (reputation rows, indicator catalog rows) for `values`.
pub fn bodies(kind: Kind, values: &[String]) -> (Value, Value) {
    let rep = json!({"size": HIT_CAP, "query": {"terms": {"indicator": values}}});
    let field = match kind {
        Kind::Ip => "network",
        Kind::Sha256 => "sha256",
        Kind::Domain => "domain",
        Kind::Url | Kind::Asn => "value",
    };
    let mut query = json!({"terms": {field: values}});
    if let Some(row_type) = match kind {
        Kind::Url => Some("url"),
        Kind::Asn => Some("asn"),
        _ => None,
    } {
        // `value` also holds the addresses and names of other rows.
        query = json!({"bool": {"filter": [{"term": {"type": row_type}}, query]}});
    }
    let ioc = json!({
        "size": HIT_CAP,
        "query": query,
        "_source": ["source", "type", "value", "network", "verdict", "threat", "malware", "tags", "confidence", "reference", "ioc_version", "first_seen", "last_seen",
                    "pulse_id", "pulse_name", "pulse_url", "pulse_author", "maintained", "sha256", "domain", "ended_at"],
    });
    (rep, ioc)
}

pub(crate) fn hits(result: &Value) -> Vec<Value> {
    result["hits"]["hits"].as_array().cloned().unwrap_or_default().into_iter().map(|h| h["_source"].clone()).collect()
}

fn feed_entry(doc: &Value) -> RepSource {
    let mut pulses = vec![];
    if let Some(id) = doc["pulse_id"].as_str().filter(|s| !s.is_empty()) {
        pulses.push(Pulse { id: id.into(), name: text(&doc["pulse_name"]), url: text(&doc["pulse_url"]) });
    }
    let first = text(&doc["first_seen"]);
    let last = text(&doc["last_seen"]);
    RepSource {
        source: text(&doc["source"]),
        kind: "feed".into(),
        verdict: Some(text(&doc["verdict"])).filter(|v| !v.is_empty()).unwrap_or_else(|| "malicious".into()),
        score: doc["confidence"].as_f64(),
        summary: [text(&doc["threat"]), if first.is_empty() { String::new() } else { format!("first seen {first}") }, if last.is_empty() { String::new() } else { format!("last seen {last}") }]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        version: text(&doc["ioc_version"]),
        looked_up_at: String::new(),
        state: "found".into(),
        reference: text(&doc["reference"]),
        malware: strings(&doc["malware"]),
        tags: strings(&doc["tags"]),
        pulses,
        dates: relevance::feed_dates(doc),
        ..RepSource::default()
    }
}

/// What a stored lookup answer is worth at `now`. A row without an expiry is current.
fn state_of(doc: &Value, now: DateTime<Utc>) -> &'static str {
    let expired = doc["expires_at"].as_str().and_then(|at| DateTime::parse_from_rfc3339(at).ok()).is_some_and(|at| at <= now);
    match (expired, doc["found"].as_bool()) {
        (true, _) => "outdated",
        (false, Some(false)) => "no_result",
        (false, _) => "found",
    }
}

fn lookup_entry(doc: &Value) -> RepSource {
    let pulses = doc["pulses"]
        .as_array()
        .map(|items| items.iter().map(|p| Pulse { id: text(&p["id"]), name: text(&p["name"]), url: text(&p["url"]) }).collect())
        .unwrap_or_default();
    RepSource {
        source: text(&doc["source"]),
        kind: "lookup".into(),
        verdict: Some(text(&doc["verdict"])).filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into()),
        score: doc["score"].as_f64(),
        summary: text(&doc["summary"]),
        version: text(&doc["source_version"]),
        looked_up_at: text(&doc["looked_up_at"]),
        state: state_of(doc, Utc::now()).into(),
        expires_at: text(&doc["expires_at"]),
        reference: text(&doc["reference"]),
        malware: strings(&doc["malware"]),
        tags: strings(&doc["tags"]),
        pulses,
        ports: doc["ports"].as_array().map(|p| p.iter().filter_map(Value::as_u64).collect()).unwrap_or_default(),
        cves: strings(&doc["cves"]),
        details: doc["details"].clone(),
        other_references: vec![],
        dates: relevance::lookup_dates(doc),
    }
}

/// Folds a second row of the same source into the first (a MISP feed lists an
/// indicator once per event: the events become the entry's pulses). The entry
/// is the row with the worse verdict, then the higher score, then the later
/// version and reference, whichever came first: its verdict, score, summary,
/// version and reference belong together (#131).
fn merge(into: &mut RepSource, mut other: RepSource) {
    let weight = |row: &RepSource| (rank(&row.verdict), row.score.unwrap_or(-1.0));
    let words = |row: &RepSource| (row.version.clone(), row.reference.clone(), row.summary.clone());
    let (mine, theirs) = (weight(into), weight(&other));
    if theirs.partial_cmp(&mine).unwrap_or(std::cmp::Ordering::Equal).then_with(|| words(&other).cmp(&words(into))).is_gt() {
        std::mem::swap(into, &mut other);
    }
    // A row that does not warn says nothing about when a warning was last true.
    if (rank(&other.verdict) >= 2) == (rank(&into.verdict) >= 2) {
        into.dates.seen = into.dates.seen.max(other.dates.seen);
        into.dates.published = into.dates.published.max(other.dates.published);
        into.dates.maintained |= other.dates.maintained;
    }
    for pulse in other.pulses {
        if !into.pulses.iter().any(|p| p.id == pulse.id) {
            into.pulses.push(pulse);
        }
    }
    for m in other.malware {
        if !into.malware.contains(&m) {
            into.malware.push(m);
        }
    }
    for t in other.tags {
        if !into.tags.contains(&t) {
            into.tags.push(t);
        }
    }
    for reference in std::iter::once(other.reference).chain(other.other_references) {
        if !reference.is_empty() && reference != into.reference && !into.other_references.contains(&reference) {
            into.other_references.push(reference);
        }
    }
    // The order of the rows is the store's, not part of the answer.
    into.pulses.sort_by(|a, b| a.id.cmp(&b.id));
    into.malware.sort();
    into.tags.sort();
    into.other_references.sort();
}

/// Per indicator: every source's entry and the worst verdict. Indicators with
/// no entry at all are absent. Pure, so the matching rules are testable.
pub fn assemble(kind: Kind, values: &[String], rep_rows: &[Value], ioc_rows: &[Value]) -> BTreeMap<String, Rep> {
    let mut per: BTreeMap<String, BTreeMap<(String, String), RepSource>> = BTreeMap::new();
    let parsed: Vec<(String, Option<IpAddr>)> = values.iter().map(|v| (v.clone(), v.parse::<IpAddr>().ok())).collect();
    let mut add = |value: &str, entry: RepSource| {
        let slot = per.entry(value.to_string()).or_default();
        match slot.get_mut(&(entry.kind.clone(), entry.source.clone())) {
            Some(existing) => merge(existing, entry),
            None => {
                slot.insert((entry.kind.clone(), entry.source.clone()), entry);
            }
        }
    };
    for row in rep_rows {
        let indicator = text(&row["indicator"]);
        if values.contains(&indicator) {
            add(&indicator, lookup_entry(row));
        }
    }
    for row in ioc_rows {
        match kind {
            Kind::Ip => {
                let network = Some(text(&row["network"])).filter(|n| !n.is_empty()).unwrap_or_else(|| text(&row["value"]));
                for (value, ip) in &parsed {
                    if ip.as_ref().is_some_and(|ip| contains(&network, ip)) {
                        add(value, feed_entry(row));
                    }
                }
            }
            Kind::Sha256 | Kind::Domain => {
                let key = text(&row[if kind == Kind::Sha256 { "sha256" } else { "domain" }]);
                let key = if key.is_empty() { text(&row["value"]).to_lowercase() } else { key };
                if values.contains(&key) {
                    add(&key, feed_entry(row));
                }
            }
            // A path's case is part of the address.
            Kind::Url | Kind::Asn => {
                let key = text(&row["value"]);
                if values.contains(&key) {
                    add(&key, feed_entry(row));
                }
            }
        }
    }
    per.into_iter()
        .map(|(value, entries)| {
            let mut sources: Vec<RepSource> = entries.into_values().collect();
            sources.sort_by(|a, b| rank(&b.verdict).cmp(&rank(&a.verdict)).then(a.kind.cmp(&b.kind)).then(a.source.cmp(&b.source)));
            // An outdated warning still counts; an outdated "clean" says nothing any more.
            let level = sources.iter().filter(|s| s.state != "outdated" || rank(&s.verdict) >= 2).map(|s| s.verdict.as_str()).max_by_key(|v| rank(v)).unwrap_or("unknown").to_string();
            let flagged = sources.iter().filter(|s| rank(&s.verdict) >= 2).count();
            let outdated = sources.iter().filter(|s| rank(&s.verdict) >= rank(&level)).all(|s| s.state == "outdated");
            (value, Rep { level, flagged, outdated, sources, not_looked_up: vec![] })
        })
        .collect()
}

pub fn badge(rep: &Rep) -> Option<Badge> {
    if rank(&rep.level) == 0 {
        return None;
    }
    let names: BTreeSet<String> = rep.sources.iter().filter(|s| rank(&s.verdict) >= 2).map(|s| s.source.clone()).collect();
    Some(Badge { level: rep.level.clone(), flagged: rep.flagged, outdated: rep.outdated, names: names.into_iter().collect() })
}

/// Reputation of `values` (already validated): two searches, one assembly.
/// Best effort: an unreadable index answers as "nothing known".
pub async fn lookup(state: &AppState, kind: Kind, values: &[String]) -> BTreeMap<String, Rep> {
    read(state, kind, values).await.rows
}

/// Whether a search answered in full: only then does a missing row mean that there is none.
fn complete(result: &Value) -> bool {
    result["timed_out"] == false && result["_shards"]["failed"] == 0
}

struct Read {
    rows: BTreeMap<String, Rep>,
    /// The lookup rows were read in full.
    answered: bool,
    /// The lookup rows and the lists were.
    whole: bool,
}

/// `lookup`, and what of it was read in full.
async fn read(state: &AppState, kind: Kind, values: &[String]) -> Read {
    if values.is_empty() {
        return Read { rows: BTreeMap::new(), answered: true, whole: true };
    }
    let (rep_body, ioc_body) = bodies(kind, values);
    let (rep, ioc) = futures::join!(state.es.search_index(&[REPUTATION_INDEX], rep_body), state.es.search_index(&[IOC_INDEX], ioc_body));
    let answered = rep.as_ref().is_ok_and(complete);
    let whole = answered && ioc.as_ref().is_ok_and(complete);
    let rep_rows = rep.map(|r| hits(&r)).unwrap_or_else(|error| {
        tracing::debug!(%error, "reputation rows unreadable");
        vec![]
    });
    let ioc_rows = ioc.map(|r| hits(&r)).unwrap_or_else(|error| {
        tracing::debug!(%error, "indicator catalog unreadable");
        vec![]
    });
    Read { rows: assemble(kind, values, &rep_rows, &ioc_rows), answered, whole }
}

/// The lookup services that handle `kind`, from their freshness rows. A
/// service that is switched off does not count: nothing is waiting for it.
pub fn providers(kind: Kind, meta_rows: &[Value]) -> BTreeSet<String> {
    let name = match kind {
        Kind::Ip => "ip",
        Kind::Sha256 => "sha256",
        Kind::Domain => "domain",
        Kind::Url => "url",
        Kind::Asn => "asn",
    };
    meta_rows
        .iter()
        .filter(|row| row["status"] != "disabled" && strings(&row["types"]).iter().any(|t| t == name))
        .map(|row| text(&row["source"]))
        .collect()
}

fn nothing_known() -> Rep {
    Rep { level: "unknown".into(), flagged: 0, outdated: false, sources: vec![], not_looked_up: vec![] }
}

/// Names, per value, the services that have no answer for it, and gives a value
/// without any entry a row of its own. A private or otherwise unroutable
/// address is never looked up and is left alone.
pub fn mark_not_looked_up(kind: Kind, values: &[String], providers: &BTreeSet<String>, rows: &mut BTreeMap<String, Rep>) {
    if providers.is_empty() {
        return;
    }
    for value in values {
        if kind == Kind::Ip && !value.parse::<IpAddr>().is_ok_and(|ip| crate::correlator::is_routable(&ip)) {
            continue;
        }
        let rep = rows.entry(value.clone()).or_insert_with(nothing_known);
        rep.not_looked_up = providers.iter().filter(|p| !rep.sources.iter().any(|s| s.kind == "lookup" && s.source == **p)).cloned().collect();
    }
}

pub async fn badges(state: &AppState, kind: Kind, values: &[String]) -> BTreeMap<String, Badge> {
    lookup(state, kind, values).await.into_iter().filter_map(|(v, rep)| badge(&rep).map(|b| (v, b))).collect()
}

fn dedupe(values: impl Iterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    values.filter(|v| seen.insert(v.clone())).collect()
}

/// IPv4/IPv6 addresses in canonical spelling, a SHA-256 in lower case, a domain
/// in lower case; anything else is a 400.
pub fn parse_list(kind: Kind, raw: &str) -> Result<Vec<String>, String> {
    // A URL may hold a comma, so it is one value, never a list.
    if kind == Kind::Url {
        return match raw.len() {
            0 => Ok(vec![]),
            1..=URL_MAX => Ok(vec![raw.to_string()]),
            _ => Err("url: too long".into()),
        };
    }
    let entries: Vec<&str> = raw.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if entries.len() > MAX_VALUES {
        return Err(format!("at most {MAX_VALUES} values per kind"));
    }
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let value = match kind {
            Kind::Url => return Err("url: not a list".into()),
            Kind::Asn => entry.parse::<u32>().map(|n| n.to_string()).map_err(|_| "asns: not an AS number".to_string())?,
            Kind::Ip => entry.parse::<IpAddr>().map(|ip| ip.to_string()).map_err(|_| "ips: not an IP address".to_string())?,
            Kind::Sha256 => {
                let v = entry.to_lowercase();
                if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) { v } else { return Err("hashes: not a SHA-256".into()) }
            }
            Kind::Domain => {
                let Name::Host(key) = classify(entry) else { return Err("domains: not a domain name".into()) };
                key
            }
        };
        out.push(value);
    }
    Ok(dedupe(out.into_iter()))
}

/// A value of the list no source is asked about, and why.
#[derive(Serialize, Debug, PartialEq)]
pub struct NotAsked {
    pub value: String,
    /// `dns_name`, `address` or `malformed`.
    pub kind: &'static str,
    pub reason: &'static str,
}

/// The hosts of a list and what else was in it.
#[derive(Default)]
struct Domains {
    hosts: Vec<String>,
    /// A spelling that was sent and is not the host's own, with that host: the
    /// answer stands under both, so a page finds it by what it recorded.
    spelled: Vec<(String, String)>,
    not_asked: Vec<NotAsked>,
}

/// Names a run recorded come as they are, and one that is no host must not cost
/// its neighbours the answer (APIARY#4735).
fn parse_domains(raw: &str) -> Result<Domains, String> {
    let entries: Vec<&str> = raw.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if entries.len() > MAX_VALUES {
        return Err(format!("at most {MAX_VALUES} values per kind"));
    }
    let mut out = Domains::default();
    for entry in entries {
        let (kind, reason) = match classify(entry) {
            Name::Host(key) => {
                if key != entry {
                    out.spelled.push((entry.to_string(), key.clone()));
                }
                out.hosts.push(key);
                continue;
            }
            Name::Owner(_, reason) => ("dns_name", reason),
            Name::Address(_) => ("address", "an address, not a domain name"),
            Name::Malformed(reason) => ("malformed", reason),
        };
        out.not_asked.push(NotAsked { value: entry.chars().take(300).collect(), kind, reason });
    }
    out.hosts = dedupe(out.hosts.into_iter());
    Ok(out)
}

#[derive(Deserialize, Default)]
pub struct ReputationQuery {
    pub ips: Option<String>,
    pub hashes: Option<String>,
    pub domains: Option<String>,
    pub url: Option<String>,
    pub asns: Option<String>,
    pub tz: Option<String>,
}

/// What the answers of one request share: the services there are, the review
/// windows and the reader's clock.
pub(crate) struct Assessor {
    meta_rows: Vec<Value>,
    policy: relevance::Policy,
    now: DateTime<Utc>,
    pub(crate) clock: crate::display::TimeDisplay,
}

impl Assessor {
    pub(crate) async fn load(state: &AppState, subject: Option<&str>, tz: Option<&str>) -> Self {
        let (meta, config, clock) = futures::join!(
            state.es.search_index(&[META_INDEX], json!({"size": 100, "_source": ["source", "types", "status"]})),
            crate::config::load_config(state),
            crate::preferences::time_display(state, subject, tz)
        );
        let config = config.unwrap_or_else(|error| {
            tracing::warn!(%error, "reputation: dashboard configuration unreadable, using the default review windows");
            None
        });
        let meta_rows = meta.map(|r| hits(&r)).unwrap_or_else(|error| {
            tracing::debug!(%error, "source freshness rows unreadable");
            vec![]
        });
        Self { meta_rows, policy: relevance::Policy::from_config(&config.unwrap_or(Value::Null)), now: Utc::now(), clock }
    }

    /// The row of each value some source knows, and whether every source was read in full.
    pub(crate) async fn rows(&self, state: &AppState, kind: Kind, values: &[String]) -> (serde_json::Map<String, Value>, bool) {
        let Read { rows: mut found, answered, whole } = read(state, kind, values).await;
        let beside = relevance::beside(state, kind, values, whole).await;
        // A withdrawn indicator may have no row left.
        for value in relevance::withdrawn(kind, values, &beside) {
            found.entry(value).or_insert_with(nothing_known);
        }
        if answered {
            mark_not_looked_up(kind, values, &providers(kind, &self.meta_rows), &mut found);
        }
        let rows = found
            .into_iter()
            .map(|(value, rep)| {
                let relevance = relevance::assess(kind, &value, &rep, &beside, &self.policy, self.now, &self.clock);
                let mut row = serde_json::to_value(rep).unwrap_or(Value::Null);
                row["relevance"] = json!(relevance);
                (value, row)
            })
            .collect();
        (rows, whole)
    }
}

#[utoipa::path(get, path = "/api/v1/reputation", summary = "Reputation of IP addresses, payload SHA-256 hashes, domains, captured URLs and networks: every upstream feed and lookup service that knows them (#4339).",
    params(
        ("ips" = inline(Option<String>), Query, description = "Comma-separated IP addresses, at most 100."),
        ("hashes" = inline(Option<String>), Query, description = "Comma-separated SHA-256 hashes, at most 100."),
        ("domains" = inline(Option<String>), Query, description = "Comma-separated domain names, at most 100. One that is no host name, or is written outside ASCII, is not looked up and is named in `not_asked`; the others are answered."),
        ("url" = inline(Option<String>), Query, description = "One captured URL, matched exactly against the downloaded URL lists."),
        ("asns" = inline(Option<String>), Query, description = "Comma-separated AS numbers (digits only), at most 100."),
        ("tz" = inline(Option<String>), Query, description = "The browser's time zone, for the times in the texts; a zone set in the preferences wins.")
    ),
    responses(
        (status = 200, description = "{checked_at, rows: {<indicator>: {level (malicious|suspicious|benign|unknown), flagged, sources: [{source, kind (feed|lookup), verdict, score, summary, version, looked_up_at, reference, malware, tags, pulses: [{id, name, url}], ports, cves, details, other_references?}], relevance: null or {state (active|review_due|expired|unknown), label, reasons: [{code, text}], seen_at, seen_by, next_review_at, next_review, policy, window_days, evidence: [{source, seen_at, published_at, looked_up_at, recheck_at, withdrawn_at, text}]}}}}. The verdicts are the sources' own; relevance says whether a warning still matters now and is null when no source warns or warned (APIARY#4706). An indicator no source knows is absent. A domain sent in another spelling than its own (capitals, a root dot) is answered under the spelling that was sent too. not_asked: [{value, kind (dns_name|address|malformed), reason}] are the domains that were not looked up (APIARY#4735).", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "A value is not an address, hash or AS number, or a list or the URL is too long.", body = String),
    ), security(("serviceToken" = [])))]
pub async fn reputation(State(state): State<AppState>, verified: Option<Extension<VerifiedActor>>, Query(query): Query<ReputationQuery>) -> Result<Json<Value>, (StatusCode, String)> {
    let subject = verified.as_ref().map(|Extension(actor)| actor.subject.as_str());
    let assessor = Assessor::load(&state, subject, query.tz.as_deref()).await;
    let mut rows = serde_json::Map::new();
    let mut domains = Domains::default();
    for (kind, raw) in [(Kind::Ip, &query.ips), (Kind::Sha256, &query.hashes), (Kind::Domain, &query.domains), (Kind::Url, &query.url), (Kind::Asn, &query.asns)] {
        let raw = raw.as_deref().unwrap_or("");
        let values = if kind == Kind::Domain {
            parse_domains(raw).map(|found| {
                domains = found;
                domains.hosts.clone()
            })
        } else {
            parse_list(kind, raw)
        };
        let values = values.map_err(|message| (StatusCode::BAD_REQUEST, message))?;
        if values.is_empty() {
            continue;
        }
        rows.extend(assessor.rows(&state, kind, &values).await.0);
    }
    for (spelling, host) in domains.spelled {
        if let Some(row) = rows.get(&host).cloned() {
            rows.entry(spelling).or_insert(row);
        }
    }
    Ok(Json(json!({"checked_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true), "rows": rows, "not_asked": domains.not_asked})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(source: &str, network: &str, verdict: &str) -> Value {
        json!({"source": source, "type": "cidr", "value": network, "network": network, "verdict": verdict, "ioc_version": "2026-12-05T0500Z", "threat": "attacks"})
    }

    #[test]
    fn a_blocklist_cidr_covers_every_address_inside_it() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(contains("5.6.7.0/24", &ip("5.6.7.8")));
        assert!(!contains("5.6.7.0/24", &ip("5.6.8.8")));
        assert!(contains("5.6.7.8/32", &ip("5.6.7.8")));
        assert!(contains("5.6.7.8", &ip("5.6.7.8")));
        assert!(contains("2001:db8::/32", &ip("2001:db8:1::5")));
        assert!(!contains("2001:db8::/32", &ip("5.6.7.8")));
        assert!(!contains("nonsense", &ip("5.6.7.8")));
        assert!(contains("0.0.0.0/0", &ip("9.9.9.9")));
    }

    #[test]
    fn feeds_and_lookups_combine_per_indicator_with_the_worst_verdict() {
        let values = vec!["5.6.7.8".to_string(), "9.9.9.9".to_string()];
        let rep = vec![
            json!({"source": "otx", "indicator": "5.6.7.8", "verdict": "suspicious", "score": 20.0, "summary": "member of 2 OTX pulse(s)", "source_version": "v1", "looked_up_at": "2026-12-05T01:00:00Z",
                   "pulses": [{"id": "p1", "name": "Campaign", "url": "https://otx.example/pulse/p1"}]}),
            json!({"source": "greynoise", "indicator": "9.9.9.9", "verdict": "benign", "summary": "RIOT", "source_version": "v3"}),
            json!({"source": "abuseipdb", "indicator": "1.1.1.1", "verdict": "malicious"}),
        ];
        let ioc = vec![feed("cins-army", "5.6.7.0/24", "suspicious"), feed("feodo-tracker", "5.6.7.8/32", "malicious"), feed("cins-army", "7.7.0.0/16", "suspicious")];
        let out = assemble(Kind::Ip, &values, &rep, &ioc);
        let hit = &out["5.6.7.8"];
        assert_eq!((hit.level.as_str(), hit.flagged), ("malicious", 3));
        assert_eq!(hit.sources[0].source, "feodo-tracker", "worst verdict first");
        let otx = hit.sources.iter().find(|s| s.source == "otx").unwrap();
        assert_eq!((otx.kind.as_str(), otx.version.as_str(), otx.pulses[0].id.as_str()), ("lookup", "v1", "p1"));
        let cins = hit.sources.iter().find(|s| s.source == "cins-army").unwrap();
        assert_eq!((cins.kind.as_str(), cins.version.as_str()), ("feed", "2026-12-05T0500Z"));
        assert_eq!(out["9.9.9.9"].level, "benign");
        assert!(!out.contains_key("1.1.1.1"), "rows of indicators nobody asked about are ignored");
        let b = badge(hit).unwrap();
        assert_eq!((b.level.as_str(), b.flagged, b.names.clone()), ("malicious", 3, vec!["cins-army".to_string(), "feodo-tracker".to_string(), "otx".to_string()]));
        assert!(badge(&out["9.9.9.9"]).is_some(), "a clean verdict is still shown");
    }

    #[test]
    fn hashes_and_domains_match_their_typed_keys_and_misp_events_become_pulses() {
        let sha = "ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354".to_string();
        let ioc = vec![
            json!({"source": "misp-circl", "type": "sha256", "value": sha, "sha256": sha, "verdict": "suspicious", "pulse_id": "e1", "pulse_name": "WannaCry", "pulse_url": "https://circl.example/e1.json", "ioc_version": "v9"}),
            json!({"source": "misp-circl", "type": "sha256", "value": sha, "sha256": sha, "verdict": "suspicious", "pulse_id": "e2", "pulse_name": "Other", "ioc_version": "v9"}),
            json!({"source": "malwarebazaar", "type": "sha256", "value": sha, "sha256": sha, "verdict": "malicious", "malware": "WannaCry", "ioc_version": "v3"}),
        ];
        let out = assemble(Kind::Sha256, std::slice::from_ref(&sha), &[], &ioc);
        let rep = &out[&sha];
        assert_eq!(rep.level, "malicious");
        let misp = rep.sources.iter().find(|s| s.source == "misp-circl").unwrap();
        assert_eq!(misp.pulses.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), vec!["e1", "e2"]);
        let domains = assemble(Kind::Domain, &["evil.example.net".to_string()], &[], &[json!({"source": "openphish", "type": "domain", "value": "evil.example.net", "domain": "evil.example.net", "verdict": "malicious"})]);
        assert_eq!(domains["evil.example.net"].sources[0].source, "openphish");
    }

    #[test]
    fn two_rows_of_one_source_give_the_same_entry_in_both_orders() {
        let row = |network: &str, verdict: &str, score: f64, version: &str, seen: &str| {
            json!({"source": "firehol-level1", "network": network, "verdict": verdict, "confidence": score, "threat": verdict, "ioc_version": version,
                   "reference": format!("https://list.example/{version}"), "last_seen": seen, "tags": [version]})
        };
        let weak = row("5.6.7.0/24", "suspicious", 90.0, "v1", "2026-12-01");
        let strong = row("5.6.7.8/32", "malicious", 40.0, "v2", "2026-11-01");
        let entry = |rows: &[Value]| assemble(Kind::Ip, &["5.6.7.8".to_string()], &[], rows).remove("5.6.7.8").unwrap();
        let (one, two) = (entry(&[weak.clone(), strong.clone()]), entry(&[strong, weak]));
        assert_eq!(one, two);
        assert_eq!((one.sources.len(), one.flagged), (1, 1), "one source, counted once");
        let kept = &one.sources[0];
        assert_eq!((kept.verdict.as_str(), kept.score, kept.version.as_str(), kept.reference.as_str()), ("malicious", Some(40.0), "v2", "https://list.example/v2"));
        assert_eq!(kept.summary, "malicious, last seen 2026-11-01");
        assert_eq!(kept.other_references, vec!["https://list.example/v1"]);
    }

    #[test]
    fn unknown_only_answers_have_no_badge() {
        let rep = vec![json!({"source": "greynoise", "indicator": "5.6.7.8", "verdict": "unknown", "summary": "not observed"})];
        let out = assemble(Kind::Ip, &["5.6.7.8".to_string()], &rep, &[]);
        assert_eq!(out["5.6.7.8"].level, "unknown");
        assert!(badge(&out["5.6.7.8"]).is_none());
    }

    #[test]
    fn queries_match_the_typed_fields_and_lists_are_validated() {
        let (rep, ioc) = bodies(Kind::Ip, &["5.6.7.8".to_string()]);
        assert_eq!(rep["query"]["terms"]["indicator"][0], "5.6.7.8");
        assert_eq!(ioc["query"]["terms"]["network"][0], "5.6.7.8");
        assert!(bodies(Kind::Sha256, &["a".into()]).1["query"]["terms"].get("sha256").is_some());
        assert!(bodies(Kind::Domain, &["a.b".into()]).1["query"]["terms"].get("domain").is_some());
        assert_eq!(parse_list(Kind::Ip, "8.8.8.8, 2001:DB8::1 ,8.8.8.8").unwrap(), vec!["8.8.8.8", "2001:db8::1"]);
        assert!(parse_list(Kind::Ip, "8.8.8.8,nope").is_err());
        assert!(parse_list(Kind::Sha256, "abc").is_err());
        assert!(parse_list(Kind::Sha256, &"A".repeat(64)).unwrap()[0].chars().all(|c| c == 'a'));
        assert!(parse_list(Kind::Domain, "Evil.Example.NET.").unwrap() == vec!["evil.example.net"]);
        assert!(parse_list(Kind::Domain, "bad domain.com").is_err());
        let many = (0..=MAX_VALUES).map(|i| format!("10.0.0.{i}")).collect::<Vec<_>>().join(",");
        assert!(parse_list(Kind::Ip, &many).is_err());
    }

    #[tokio::test]
    async fn a_recorded_name_that_is_no_host_does_not_cost_the_others_their_answer() {
        let docs = vec![(IOC_INDEX, "1", json!({"source": "urlhaus", "type": "domain", "value": "bad.example.org", "domain": "bad.example.org", "verdict": "malicious"}))];
        let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
        let query = ReputationQuery { domains: Some("_service._tcp.example.org,Bad.example.org.,bad.example.org,bad.example.org..,192.0.2.1".into()), ..Default::default() };
        let Json(out) = reputation(State(state), None, axum::extract::Query(query)).await.unwrap();
        // One lookup; the answer stands under the host and under the spelling sent.
        assert_eq!(out["rows"].as_object().unwrap().keys().collect::<Vec<_>>(), ["Bad.example.org.", "bad.example.org"]);
        assert_eq!(out["rows"]["Bad.example.org."], out["rows"]["bad.example.org"]);
        let rest: Vec<_> = out["not_asked"].as_array().unwrap().iter().map(|one| (one["value"].as_str().unwrap(), one["kind"].as_str().unwrap())).collect();
        assert_eq!(rest, [("_service._tcp.example.org", "dns_name"), ("bad.example.org..", "malformed"), ("192.0.2.1", "address")]);
        assert!(parse_domains(&vec!["a.example"; MAX_VALUES + 1].join(",")).is_err());
    }

    #[test]
    fn the_lookup_asks_for_the_hosts_of_the_shared_cases_only() {
        for case in crate::dns_name::tests::vectors() {
            let input = case["input"].as_str().unwrap();
            // A list is split at commas and trimmed: an empty entry is no entry.
            if input.trim().is_empty() {
                continue;
            }
            let found = parse_domains(input).unwrap();
            if case["kind"] == "host" {
                assert_eq!(found.hosts, [case["key"].as_str().unwrap()], "{input:?}");
                assert!(found.not_asked.is_empty(), "{input:?}");
            } else {
                assert!(found.hosts.is_empty(), "{input:?}");
                assert_eq!((found.not_asked[0].kind, found.not_asked[0].reason), (case["kind"].as_str().unwrap(), case["reason"].as_str().unwrap()), "{input:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_captured_download_address_is_looked_up_in_the_url_lists() {
        let url = "http://192.0.2.9/Bin/x.sh?a=1,2";
        let docs = vec![
            (IOC_INDEX, "1", json!({"source": "urlhaus", "type": "url", "value": url, "domain": "192.0.2.9", "verdict": "malicious", "threat": "malware_download", "ioc_version": "v1"})),
            // Another path on the same server is not this address.
            (IOC_INDEX, "2", json!({"source": "openphish", "type": "url", "value": "http://192.0.2.9/bin/x.sh?a=1,2", "domain": "192.0.2.9", "verdict": "malicious"})),
        ];
        let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
        let query = axum::extract::Query::try_from_uri(&format!("/api/v1/reputation?url={}", crate::services_control::urlencode(url)).parse().unwrap()).unwrap();
        let Json(out) = reputation(State(state), None, query).await.unwrap();
        let row = &out["rows"][url];
        assert_eq!(row["level"], "malicious", "{out}");
        let sources: Vec<&str> = row["sources"].as_array().unwrap().iter().map(|s| s["source"].as_str().unwrap()).collect();
        assert_eq!(sources, vec!["urlhaus"]);
    }

    #[tokio::test]
    async fn a_listed_network_is_answered_by_its_number() {
        let docs = vec![
            (IOC_INDEX, "1", json!({"source": "spamhaus-asndrop", "type": "asn", "value": "64500", "verdict": "malicious", "threat": "network on Spamhaus ASN-DROP: EXAMPLE"})),
            // The same text in a row of another kind is not this network.
            (IOC_INDEX, "2", json!({"source": "other", "type": "domain", "value": "64501", "verdict": "malicious"})),
        ];
        let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
        let query = ReputationQuery { asns: Some("64500,64501".into()), ..Default::default() };
        let Json(out) = reputation(State(state), None, Query(query)).await.unwrap();
        assert_eq!(out["rows"]["64500"]["level"], "malicious", "{out}");
        assert_eq!(out["rows"]["64500"]["sources"][0]["source"], "spamhaus-asndrop");
        assert!(out["rows"].get("64501").is_none(), "{out}");
        assert!(parse_list(Kind::Asn, "AS64500").is_err());
    }

    #[tokio::test]
    async fn no_result_outdated_and_not_looked_up_are_three_states() {
        let answered = |source: &str, found: bool, expires: &str| {
            json!({"source": source, "indicator": "5.6.7.8", "found": found, "verdict": "unknown", "summary": "s", "looked_up_at": "1999-12-30T00:00:00Z", "expires_at": expires})
        };
        let provider = |source: &str| json!({"source": source, "types": ["ip"], "status": "ok"});
        let docs = vec![
            (REPUTATION_INDEX, "otx:5.6.7.8", answered("otx", false, "2999-01-01T00:00:00Z")),
            (REPUTATION_INDEX, "abuseipdb:5.6.7.8", answered("abuseipdb", true, "2000-01-01T00:00:00Z")),
            ("apiary-knowledge-meta-v1", "otx", provider("otx")),
            ("apiary-knowledge-meta-v1", "abuseipdb", provider("abuseipdb")),
            ("apiary-knowledge-meta-v1", "greynoise", provider("greynoise")),
        ];
        let state = crate::caller_limits_router_tests::state(&crate::test_store::serve(docs).await);
        let query = ReputationQuery { ips: Some("5.6.7.8,9.9.9.9".into()), ..Default::default() };
        let Json(out) = reputation(State(state), None, Query(query)).await.unwrap();
        let row = &out["rows"]["5.6.7.8"];
        let states: Vec<(&str, &str)> = row["sources"].as_array().unwrap().iter().map(|s| (s["source"].as_str().unwrap(), s["state"].as_str().unwrap_or(""))).collect();
        assert_eq!(states, vec![("abuseipdb", "outdated"), ("otx", "no_result")]);
        assert_eq!(row["sources"][0]["expires_at"], "2000-01-01T00:00:00Z");
        assert_eq!(row["not_looked_up"], json!(["greynoise"]));
        let never = &out["rows"]["9.9.9.9"];
        assert_eq!(never["not_looked_up"], json!(["abuseipdb", "greynoise", "otx"]), "an address nobody asked about yet is not a miss");
        assert_eq!(never["level"], "unknown");
    }

    #[test]
    fn an_outdated_clean_answer_does_not_make_an_indicator_clean() {
        let row = |source: &str, ip: &str, verdict: &str, expires: &str| json!({"source": source, "indicator": ip, "found": true, "verdict": verdict, "summary": "s", "expires_at": expires});
        let (old, new) = ("2000-01-01T00:00:00Z", "2999-01-01T00:00:00Z");
        let rows = [
            row("greynoise", "5.6.7.8", "benign", old),
            row("otx", "5.6.7.8", "unknown", new),
            row("greynoise", "9.9.9.9", "benign", old),
            row("greynoise", "1.2.3.4", "benign", new),
            row("abuseipdb", "4.3.2.1", "malicious", old),
            row("greynoise", "4.3.2.1", "benign", new),
        ];
        let values: Vec<String> = ["5.6.7.8", "9.9.9.9", "1.2.3.4", "4.3.2.1"].map(String::from).to_vec();
        let out = assemble(Kind::Ip, &values, &rows, &[]);
        let got = |ip: &str| (out[ip].level.as_str(), out[ip].outdated);
        assert_eq!(got("5.6.7.8"), ("unknown", false), "one answer is current");
        assert_eq!(got("9.9.9.9"), ("unknown", true));
        assert_eq!(got("1.2.3.4"), ("benign", false));
        assert_eq!(got("4.3.2.1"), ("malicious", true), "a warning does not fade by age");
        assert_eq!(out["9.9.9.9"].sources[0].verdict, "benign", "the row still says what was answered");
    }
}
