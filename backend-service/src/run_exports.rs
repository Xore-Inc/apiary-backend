//! A run's reports and exports, built here from its stored record
//! (APIARY#4560): the text report, the JSON summary, the IOC list (JSON and
//! CSV), a STIX 2.1 bundle and a MISP event. The run archive
//! (`run_zip`) carries them under `report/`.
//!
//! Every output is a pure function of the record: its ids are UUID v5 of
//! the run's key and the generator version, and its times are the run's own,
//! so the same record always gives the same bytes. A format that does not
//! carry something the record has says so itself; the CSV has no place for
//! that, and the IOC list in JSON holds the counts. The STIX bundle and the
//! MISP event are validated against the OASIS STIX 2.1 validator and PyMISP's
//! strict event schema in CI (`scripts/validate-run-exports.py`) on the golden
//! files in `src/run_exports_golden/`, which a test here keeps equal to what
//! this code renders.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};

use crate::run_viewer::{list, text};

/// The smaller bundle for an internal handoff (APIARY#4700).
pub mod handoff;
pub mod navigator;

/// Names the code that rendered an export; part of every id it mints.
pub const GENERATOR: &str = "apiary-backend run-exports 1";

/// The UUID v5 namespace of every id these exports mint.
const NAMESPACE: [u8; 16] = [
    0x6f, 0x1e, 0x0c, 0x2a, 0x6b, 0x1d, 0x4b, 0x7e, 0x9a, 0x51, 0x3c, 0x0f, 0x8d, 0x2e, 0x7a, 0x44,
];

/// The APIARY identity every STIX object is created by: one id and one time
/// for every bundle.
const IDENTITY_CREATED: &str = "2026-12-13T00:00:00.000Z";

/// When a record carries no time at all, so the outputs stay reproducible.
const NO_TIME: &str = "1970-01-01T00:00:00.000Z";

/// One file of the exports.
pub struct ExportFile {
    pub path: &'static str,
    pub bytes: Vec<u8>,
    pub what: &'static str,
}

/// Every export of a run, `kind` and `id` as for the run archive: `sandbox`
/// and its record, or `cape` and CAPE's stored analysis.
pub fn build(kind: &str, id: &str, record: &Value) -> Vec<ExportFile> {
    build_with(kind, id, record, None)
}

fn build_with(kind: &str, id: &str, record: &Value, webpages: Option<&Value>) -> Vec<ExportFile> {
    // These leave the service as downloads, so our own addresses are masked.
    let mut record = record.clone();
    crate::exports::mask_own_in(&mut record);
    let record = &record;
    let mut facts = if kind == "cape" { cape_facts(id, record) } else { sandbox_facts(id, record) };
    if kind != "cape" && webpages.is_some() {
        let sandbox = &record["sandbox"];
        let url_run = !first(&[text(&sandbox["target"], "url"), text(&record["target"], "url")]).is_empty();
        facts.coverage = crate::run_coverage::coverage(Some(sandbox), url_run, webpages);
    }
    render(&facts)
}

/// What a run's single downloads and its archive carry: [`build`]'s files and
/// the Navigator layer. The reduced handoff renders without the layer.
/// `webpages` is a web page run's page report, where the caller could read it:
/// it says which pages were seen (APIARY#4723).
pub fn downloads(kind: &str, id: &str, record: &Value, webpages: Option<&Value>) -> Vec<ExportFile> {
    let mut files = build_with(kind, id, record, webpages);
    files.push(navigator::file(kind, id, record));
    files
}

/// The files of a set of facts.
fn render(facts: &Facts) -> Vec<ExportFile> {
    let pretty = |v: Value| format!("{}\n", serde_json::to_string_pretty(&v).unwrap_or_default()).into_bytes();
    vec![
        ExportFile { path: "report/report.txt", bytes: text_report(facts).into_bytes(), what: "the text report" },
        ExportFile { path: "report/summary.json", bytes: pretty(summary(facts)), what: "the JSON summary" },
        ExportFile { path: "report/iocs.json", bytes: pretty(iocs_json(facts)), what: "the indicators of compromise, JSON" },
        ExportFile { path: "report/iocs.csv", bytes: iocs_csv(facts).into_bytes(), what: "the indicators of compromise, CSV" },
        ExportFile { path: "report/stix-2.1.json", bytes: pretty(stix_bundle(facts)), what: "a STIX 2.1 bundle" },
        ExportFile { path: "report/misp-event.json", bytes: pretty(misp_event(facts)), what: "a MISP event" },
    ]
}

/// The indicators of a record, `kind` as for [`build`].
pub(crate) fn iocs(kind: &str, id: &str, record: &Value) -> Vec<Ioc> {
    if kind == "cape" { cape_facts(id, record).iocs } else { sandbox_facts(id, record).iocs }
}

// ---------------------------------------------------------------------------
// What a record says.

#[derive(Default)]
struct Facts {
    kind: String,
    /// What the collector turned down or merged; `None` for a reduced profile,
    /// which says itself what it left out.
    tally: Option<Tally>,
    id: String,
    name: String,
    sha256: String,
    sha1: String,
    md5: String,
    file_type: String,
    platform: String,
    /// malicious, suspicious, clean or unknown.
    verdict: String,
    verdict_label: String,
    score: String,
    started: String,
    ended: String,
    techniques: Vec<String>,
    signatures: Vec<Signature>,
    iocs: Vec<Ioc>,
    /// What the record proves (`run_coverage`); empty where nothing says so.
    coverage: Vec<crate::run_coverage::Evidence>,
    /// The reduced profile these facts were cut to (`handoff`), or "" for all
    /// of them.
    profile: String,
}

struct Signature {
    name: String,
    description: String,
    severity: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum IocKind {
    Sha256,
    Sha1,
    Md5,
    Ipv4,
    Ipv6,
    Domain,
    Url,
    Mutex,
    RegistryKey,
    FilePath,
}

impl IocKind {
    fn name(self) -> &'static str {
        match self {
            IocKind::Sha256 => "sha256",
            IocKind::Sha1 => "sha1",
            IocKind::Md5 => "md5",
            IocKind::Ipv4 => "ipv4",
            IocKind::Ipv6 => "ipv6",
            IocKind::Domain => "domain",
            IocKind::Url => "url",
            IocKind::Mutex => "mutex",
            IocKind::RegistryKey => "registry-key",
            IocKind::FilePath => "file-path",
        }
    }
}

pub(crate) struct Ioc {
    pub(crate) kind: IocKind,
    pub(crate) value: String,
    /// Where the record saw it: sample, target, contacted, what became of a
    /// name (`dns_evidence::Seen`),
    /// requested, dropped, written, created or static (named by the static
    /// analysis only, never seen at run time).
    pub(crate) context: &'static str,
    /// Its other roles in the same run, weaker ones later: a sample that also
    /// dropped a copy of itself is both.
    pub(crate) also: Vec<&'static str>,
}

/// Every context, the one that says most first. It decides which role of a
/// value comes first, whatever order the record names them in.
const CONTEXTS: [&str; 13] =
    ["sample", "target", "contacted", "resolved", "answered", "simulated", "no-such-name", "asked", "requested", "dropped", "written", "created", "static"];
/// What became of a name: one outcome, not several roles.
const NAME_OUTCOMES: [&str; 5] = ["resolved", "answered", "simulated", "no-such-name", "asked"];

impl Ioc {
    /// Seen at run time, not only named by the static analysis.
    fn observed(&self) -> bool {
        self.context != "static"
    }

    /// Its roles as one word for a table: `sample+dropped`.
    fn roles(&self) -> String {
        std::iter::once(self.context).chain(self.also.iter().copied()).collect::<Vec<_>>().join("+")
    }
}

/// What the collector was given and what it kept, without any value
/// (APIARY#4729): two formats that agree say nothing about what was lost
/// before either was written.
#[derive(Default)]
struct Tally {
    submitted: usize,
    /// Repeats of a value that is already there.
    merged: usize,
    rejected: BTreeMap<(IocKind, &'static str), usize>,
}

/// Collects IOCs, each (kind, value) once with every role it had.
#[derive(Default)]
struct IocSet {
    found: BTreeMap<(IocKind, String), BTreeSet<usize>>,
    tally: Tally,
}

impl IocSet {
    fn add(&mut self, kind: IocKind, value: &str, context: &'static str) {
        let value = value.trim();
        // A field the record leaves empty is no value that was turned down.
        if value.is_empty() {
            return;
        }
        self.tally.submitted += 1;
        match accept(kind, value) {
            Ok((kind, value)) => self.push(kind, value, context),
            Err(reason) => *self.tally.rejected.entry((kind, reason)).or_default() += 1,
        }
    }

    fn push(&mut self, kind: IocKind, value: String, context: &'static str) {
        let rank = CONTEXTS.iter().position(|known| *known == context).unwrap_or(CONTEXTS.len() - 1);
        let roles = self.found.entry((kind, value)).or_default();
        self.tally.merged += usize::from(!roles.is_empty());
        roles.insert(rank);
    }

    fn add_all(&mut self, kind: IocKind, values: &[Value], context: &'static str) {
        for v in values {
            if let Some(s) = v.as_str() {
                self.add(kind, s, context);
            }
        }
    }

    fn done(self) -> Vec<Ioc> {
        self.found
            .into_iter()
            .map(|((kind, value), ranks)| {
                let mut outcome = false;
                let mut roles = ranks.into_iter().map(|rank| CONTEXTS[rank]).filter(|role| !NAME_OUTCOMES.contains(role) || !std::mem::replace(&mut outcome, true));
                Ioc { kind, value, context: roles.next().unwrap_or("static"), also: roles.collect() }
            })
            .collect()
    }
}

/// The value as the exports write it, or why it is none.
fn accept(kind: IocKind, value: &str) -> Result<(IocKind, String), &'static str> {
    match kind {
        IocKind::Sha256 | IocKind::Sha1 | IocKind::Md5 => {
            let want = match kind {
                IocKind::Sha256 => 64,
                IocKind::Sha1 => 40,
                _ => 32,
            };
            if value.len() != want || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("not-a-hash");
            }
            Ok((kind, value.to_ascii_lowercase()))
        }
        // What was recorded, a host or not; the lookup asks for hosts only.
        IocKind::Domain => crate::dns_name::classify(value).key().map(|name| (kind, name)).ok_or("not-a-domain-name"),
        IocKind::Ipv4 | IocKind::Ipv6 => match value.parse::<IpAddr>() {
            Ok(ip) if public(ip) => Ok((if ip.is_ipv4() { IocKind::Ipv4 } else { IocKind::Ipv6 }, ip.to_string())),
            Ok(_) => Err("not-a-public-address"),
            Err(_) => Err("not-an-address"),
        },
        _ if value.len() > 2048 => Err("too-long"),
        _ if value.chars().any(char::is_control) => Err("control-characters"),
        _ => Ok((kind, value.to_string())),
    }
}

/// An address someone else could act on: not private, loopback, link-local,
/// multicast, broadcast or the sandbox's own 198.18.0.0/15 gateway range.
pub(crate) fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (b == 18 || b == 19)))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80)
        }
    }
}

/// A record's time as STIX wants it (UTC, milliseconds), or "".
fn iso(raw: &str) -> String {
    let raw = raw.trim();
    let parsed = DateTime::parse_from_rfc3339(raw)
        .map(|t| t.with_timezone(&Utc))
        .ok()
        .or_else(|| DateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f%z").map(|t| t.with_timezone(&Utc)).ok())
        .or_else(|| NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f").map(|t| t.and_utc()).ok());
    parsed.map(|t| t.to_rfc3339_opts(SecondsFormat::Millis, true)).unwrap_or_default()
}

fn first<'a>(values: &[&'a str]) -> &'a str {
    values.iter().copied().find(|v| !v.trim().is_empty()).unwrap_or("")
}

fn sandbox_facts(id: &str, record: &Value) -> Facts {
    let s = &record["sandbox"];
    let hashes = &s["hashes"];
    let sha256 = first(&[text(hashes, "sha256"), text(s, "sha256"), text(&record["file"]["hash"], "sha256")]).to_ascii_lowercase();
    let target_url = first(&[text(&s["target"], "url"), text(&record["target"], "url")]);
    let verdict = crate::run_viewer::verdict(s, true);
    let mut iocs = IocSet::default();
    if target_url.is_empty() {
        iocs.add(IocKind::Sha256, &sha256, "sample");
        iocs.add(IocKind::Sha1, text(hashes, "sha1"), "sample");
        iocs.add(IocKind::Md5, text(hashes, "md5"), "sample");
    } else {
        iocs.add(IocKind::Url, target_url, "target");
    }
    let found = &s["iocs"];
    iocs.add_all(IocKind::Ipv4, list(found, "confirmed_remote_ips"), "contacted");
    iocs.add_all(IocKind::Ipv4, list(found, "remote_ips"), "contacted");
    // The record has the names only, never an answer (APIARY#4734).
    iocs.add_all(IocKind::Domain, list(found, "dns_domains"), "asked");
    iocs.add_all(IocKind::Url, list(found, "download_urls"), "requested");
    iocs.add_all(IocKind::Ipv4, list(found, "static_remote_ips"), "static");
    iocs.add_all(IocKind::Domain, list(found, "static_dns_domains"), "static");
    iocs.add_all(IocKind::Url, list(found, "static_download_urls"), "static");
    for f in list(s, "files_written") {
        iocs.add(IocKind::FilePath, text(f, "path"), "written");
    }
    Facts {
        kind: "sandbox".into(),
        tally: Some(std::mem::take(&mut iocs.tally)),
        id: id.into(),
        name: first(&[target_url, text(s, "capture_name"), text(&record["file"], "name"), &sha256]).into(),
        sha1: text(hashes, "sha1").to_ascii_lowercase(),
        md5: text(hashes, "md5").to_ascii_lowercase(),
        sha256,
        file_type: text(s, "file_type").into(),
        platform: text(s, "platform").into(),
        verdict: text(&verdict, "level").into(),
        verdict_label: text(&verdict, "label").into(),
        score: text(&verdict, "score").into(),
        started: iso(first(&[text(s, "payload_started_at"), text(s, "started_at")])),
        ended: iso(text(s, "completed_at")),
        techniques: crate::run_viewer::techniques(s),
        signatures: list(&s["ids"], "signatures")
            .iter()
            .map(|g| Signature {
                name: text(g, "signature").into(),
                description: text(g, "category").into(),
                severity: g["severity"].as_i64().unwrap_or(0),
            })
            .filter(|g| !g.name.is_empty())
            .collect(),
        iocs: iocs.done(),
        coverage: crate::run_coverage::coverage(Some(s), !target_url.is_empty(), None),
        profile: String::new(),
    }
}

fn cape_facts(id: &str, record: &Value) -> Facts {
    let c = &record["cape"];
    let r = &c["report"];
    let file = &r["target"]["file"];
    let sha256 = first(&[text(file, "sha256"), text(c, "sha256"), id]).to_ascii_lowercase();
    let target_url = if text(&r["target"], "category") == "url" { text(&r["target"], "url") } else { "" };
    let status = text(r, "malstatus").to_ascii_lowercase();
    let (verdict, label) = match status.as_str() {
        "malicious" => ("malicious", "Malicious activity"),
        "suspicious" => ("suspicious", "Suspicious activity"),
        "clean" | "benign" => ("clean", "No threats detected"),
        _ => ("unknown", "No verdict"),
    };
    let score = r["malscore"].as_f64().or_else(|| c["score"].as_f64());
    let net = &r["network"];
    let mut iocs = IocSet::default();
    if target_url.is_empty() {
        iocs.add(IocKind::Sha256, &sha256, "sample");
        iocs.add(IocKind::Sha1, text(file, "sha1"), "sample");
        iocs.add(IocKind::Md5, text(file, "md5"), "sample");
    } else {
        iocs.add(IocKind::Url, target_url, "target");
    }
    for host in list(net, "hosts") {
        iocs.add(IocKind::Ipv4, host.as_str().unwrap_or_else(|| text(host, "ip")), "contacted");
    }
    for flow in list(net, "tcp").iter().chain(list(net, "udp")) {
        iocs.add(IocKind::Ipv4, text(flow, "dst"), "contacted");
    }
    for (name, seen) in crate::dns_evidence::cape_names(c) {
        iocs.add(IocKind::Domain, name, seen.context());
    }
    for h in list(net, "http") {
        iocs.add(IocKind::Url, text(h, "uri"), "requested");
    }
    for d in list(r, "dropped") {
        iocs.add(IocKind::Sha256, text(d, "sha256"), "dropped");
        for p in list(d, "guest_paths") {
            iocs.add(IocKind::FilePath, p.as_str().unwrap_or(""), "dropped");
        }
    }
    let behaviour = &r["behavior"]["summary"];
    iocs.add_all(IocKind::Mutex, list(behaviour, "mutexes"), "created");
    iocs.add_all(IocKind::RegistryKey, list(behaviour, "write_keys"), "written");
    let mut techniques = BTreeSet::new();
    for t in list(r, "ttps") {
        for id in list(t, "ttps") {
            if let Some(id) = id.as_str().filter(|s| !s.is_empty()) {
                techniques.insert(id.to_string());
            }
        }
    }
    Facts {
        kind: "cape".into(),
        tally: Some(std::mem::take(&mut iocs.tally)),
        id: id.into(),
        name: first(&[target_url, text(file, "name"), &sha256]).into(),
        sha1: text(file, "sha1").to_ascii_lowercase(),
        md5: text(file, "md5").to_ascii_lowercase(),
        sha256,
        file_type: text(file, "type").into(),
        platform: text(&r["info"]["machine"], "platform").into(),
        verdict: verdict.into(),
        verdict_label: label.into(),
        score: score.map(|s| format!("Score {s:.1} / 10")).unwrap_or_default(),
        started: iso(first(&[text(&r["info"], "started"), text(c, "started_at")])),
        ended: iso(first(&[text(&r["info"], "ended"), text(c, "completed_at")])),
        techniques: techniques.into_iter().collect(),
        signatures: list(r, "signatures")
            .iter()
            .map(|g| Signature {
                name: text(g, "name").into(),
                description: text(g, "description").into(),
                severity: g["severity"].as_i64().unwrap_or(0),
            })
            .filter(|g| !g.name.is_empty())
            .collect(),
        iocs: iocs.done(),
        coverage: crate::run_coverage::cape(r),
        profile: String::new(),
    }
}

// ---------------------------------------------------------------------------
// Ids.

/// RFC 4122 UUID v5 (SHA-1, name-based) in `namespace`.
fn uuid_v5(namespace: &[u8; 16], name: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(namespace);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

impl Facts {
    /// A stable id for `what` of this run, under this generator.
    fn uuid(&self, what: &str) -> String {
        // A reduced export is another document: it gets ids of its own.
        let profile = if self.profile.is_empty() { String::new() } else { format!("{}:", self.profile) };
        uuid_v5(&NAMESPACE, &format!("{}:{}:{GENERATOR}:{profile}{what}", self.kind, self.id))
    }

    /// The time every export is stamped with: when the run ended (or started).
    fn time(&self) -> &str {
        first(&[&self.ended, &self.started, NO_TIME])
    }

    /// Whether a consumer should look for this value: only what a malicious run
    /// did itself. STIX and MISP both ask here, so neither turns context into
    /// a detection the other does not make.
    fn detects(&self, ioc: &Ioc) -> bool {
        self.verdict == "malicious" && ioc.observed() && ioc.kind != IocKind::FilePath
    }

    fn engine(&self) -> &'static str {
        if self.kind == "cape" { "CAPE sandbox" } else { "APIARY sandbox" }
    }
}

// ---------------------------------------------------------------------------
// The outputs.

fn summary(f: &Facts) -> Value {
    let mut counts = serde_json::Map::new();
    for ioc in &f.iocs {
        let n = counts.entry(ioc.kind.name()).or_insert(json!(0));
        *n = json!(n.as_u64().unwrap_or(0) + 1);
    }
    let mut out = json!({
        "schema": "apiary.run-summary/1",
        "id": f.uuid("summary"),
        "generator": GENERATOR,
        "run": {"kind": f.kind, "id": f.id, "engine": f.engine()},
        "sample": {"name": f.name, "sha256": f.sha256, "sha1": f.sha1, "md5": f.md5, "type": f.file_type},
        "platform": f.platform,
        "started": f.started,
        "ended": f.ended,
        "verdict": {"level": f.verdict, "label": f.verdict_label, "score": f.score},
        "techniques": f.techniques,
        "signatures": f.signatures.iter().map(|s| json!({"name": s.name, "description": s.description, "severity": s.severity})).collect::<Vec<_>>(),
        "ioc_counts": counts,
    });
    // The counts above are of what was kept.
    if f.tally.as_ref().is_some_and(|tally| !tally.rejected.is_empty()) {
        out["iocs_turned_down"] = rejected(f);
    }
    if !f.coverage.is_empty() {
        out["coverage"] = f.coverage.iter().map(crate::run_coverage::Evidence::json).collect();
    }
    if !f.profile.is_empty() {
        // Left out is not the same as none found.
        out["profile"] = json!(f.profile);
        if let Some(out) = out.as_object_mut() {
            out.remove("signatures");
        }
    }
    out
}

fn iocs_json(f: &Facts) -> Value {
    json!({
        "schema": "apiary.run-iocs/1",
        "id": f.uuid("iocs"),
        "generator": GENERATOR,
        "run": {"kind": f.kind, "id": f.id},
        "iocs": f.iocs.iter().map(|i| {
            let mut row = json!({"type": i.kind.name(), "value": i.value, "context": i.context});
            if !i.also.is_empty() {
                row["also"] = json!(i.also);
            }
            row
        }).collect::<Vec<_>>(),
        "accounting": accounting(f),
    })
}

/// How the indicators got into each format, in counts and reasons only.
/// `MAPPING` changes when a rule here or in the two writers does.
fn accounting(f: &Facts) -> Value {
    const MAPPING: u32 = 2;
    let omitted = stix_omitted(f);
    let detection = f.iocs.iter().filter(|ioc| f.detects(ioc)).count();
    let context = f.iocs.len() - detection;
    let left_out: usize = omitted.values().sum();
    let mut out = json!({
        "mapping": MAPPING,
        "kept": f.iocs.len(),
        "stix": {
            "detection": detection,
            "context": context - left_out,
            "omitted": omitted.iter().map(|(kind, count)| json!({"type": kind, "reason": "not-mapped-to-stix", "count": count})).collect::<Vec<_>>(),
        },
        "misp": {"detection": detection, "context": context, "omitted": []},
    });
    if let Some(tally) = &f.tally {
        out["submitted"] = json!(tally.submitted);
        out["merged"] = json!(tally.merged);
        out["rejected"] = rejected(f);
    }
    out
}

/// The indicators STIX has no form for, per type.
fn stix_omitted(f: &Facts) -> BTreeMap<&'static str, usize> {
    let mut omitted = BTreeMap::new();
    for ioc in f.iocs.iter().filter(|ioc| !f.detects(ioc) && stix_observable(ioc).is_none()) {
        *omitted.entry(ioc.kind.name()).or_default() += 1;
    }
    omitted
}

/// What the collector turned down before any export was written.
fn rejected(f: &Facts) -> Value {
    let rows = f.tally.iter().flat_map(|tally| &tally.rejected);
    rows.map(|((kind, reason), count)| json!({"type": kind.name(), "reason": reason, "count": count})).collect()
}

/// The formats that say for themselves what they do not carry.
#[derive(Clone, Copy, PartialEq)]
enum Format {
    Text,
    Stix,
    Misp,
}

/// One sentence about what this export of `format` does not carry, in counts
/// and reasons (APIARY#4729), or "" when it carries everything. A reduced
/// profile has its own list of what it left out.
fn left_out(f: &Facts, format: Format) -> String {
    if !f.profile.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    if format != Format::Text && !f.signatures.is_empty() {
        parts.push(format!("signatures: {} (not part of this format)", f.signatures.len()));
    }
    if format == Format::Stix {
        parts.extend(stix_omitted(f).iter().map(|(kind, count)| format!("{kind}: {count} (no STIX form)")));
    }
    for ((kind, reason), count) in f.tally.iter().flat_map(|tally| &tally.rejected) {
        parts.push(format!("{}: {count} ({reason})", kind.name()));
    }
    if parts.is_empty() {
        return String::new();
    }
    format!("Left out: {}.", parts.join("; "))
}

/// One CSV field: quoted when it needs to be, and never read as a formula
/// by a spreadsheet (a leading `=`, `+`, `-`, `@`, tab or CR gets a `'`).
fn csv_field(value: &str) -> String {
    let value = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{value}") } else { value.to_string() };
    if value.contains([',', '"', '\n', '\r']) || value.starts_with('\'') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value
    }
}

fn iocs_csv(f: &Facts) -> String {
    let mut out = String::from("type,value,context\n");
    for i in &f.iocs {
        out += &format!("{},{},{}\n", i.kind.name(), csv_field(&i.value), i.roles());
    }
    out
}

fn text_report(f: &Facts) -> String {
    let mut out = String::new();
    let line = |out: &mut String, label: &str, value: &str| {
        if !value.is_empty() {
            *out += &format!("{label:<12}{value}\n");
        }
    };
    out += &format!("APIARY run report: {}\n", f.name);
    out += &format!("{}\n\n", "=".repeat(19 + f.name.chars().count()));
    line(&mut out, "Run", &format!("{} {}", f.kind, f.id));
    line(&mut out, "Engine", f.engine());
    line(&mut out, "Profile", &f.profile);
    line(&mut out, "Verdict", &[f.verdict_label.as_str(), f.score.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(", "));
    line(&mut out, "Platform", &f.platform);
    line(&mut out, "File type", &f.file_type);
    line(&mut out, "SHA-256", &f.sha256);
    line(&mut out, "SHA-1", &f.sha1);
    line(&mut out, "MD5", &f.md5);
    line(&mut out, "Started", &f.started);
    line(&mut out, "Ended", &f.ended);
    if !f.coverage.is_empty() {
        out += "\nWhat the record proves\n";
    }
    for row in &f.coverage {
        out += &format!("  {}\n", row.line());
    }
    out += &format!("\nATT&CK techniques ({})\n", f.techniques.len());
    for t in &f.techniques {
        out += &format!("  {t}\n");
    }
    if f.profile.is_empty() {
        out += &format!("\nSignatures ({})\n", f.signatures.len());
    } else {
        out += "\nSignatures: left out by this profile\n";
    }
    for s in &f.signatures {
        let detail = if s.description.is_empty() { String::new() } else { format!(": {}", s.description) };
        out += &format!("  [severity {}] {}{detail}\n", s.severity, s.name);
    }
    out += &format!("\nIndicators of compromise ({})\n", f.iocs.len());
    for i in &f.iocs {
        out += &format!("  {:<12} {:<12} {}\n", i.kind.name(), i.roles(), i.value);
    }
    let missing = left_out(f, Format::Text);
    if !missing.is_empty() {
        out += &format!("\n{missing}\n");
    }
    out += &format!("\nGenerated by {GENERATOR}; id {}.\n", f.uuid("report"));
    out
}

/// What an IOC's context means, in words.
fn context_text(context: &str) -> &'static str {
    match context {
        "sample" => "the submitted sample",
        "target" => "the submitted URL",
        "contacted" => "an address the run contacted",
        "asked" => "a name the run asked for; no answer is recorded",
        "no-such-name" => "a name the run asked for; the answer was that it does not exist",
        "simulated" => "a name answered by the sandbox's simulated internet, not by the real one",
        "answered" => "a name that got an answer; the record does not say whether from the real internet",
        "resolved" => "a name the run asked for and got an answer to",
        "requested" => "a URL the run requested",
        "dropped" => "a file the run dropped",
        "written" => "a file the run wrote",
        "created" => "created during the run",
        "static" => "named by the static analysis only, not seen at run time",
        _ => "seen in the run",
    }
}

/// A string inside a STIX pattern literal.
fn stix_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

fn stix_pattern(ioc: &Ioc) -> Option<String> {
    let v = stix_quote(&ioc.value);
    Some(match ioc.kind {
        IocKind::Sha256 => format!("[file:hashes.'SHA-256' = '{v}']"),
        IocKind::Sha1 => format!("[file:hashes.'SHA-1' = '{v}']"),
        IocKind::Md5 => format!("[file:hashes.MD5 = '{v}']"),
        IocKind::Ipv4 => format!("[ipv4-addr:value = '{v}']"),
        IocKind::Ipv6 => format!("[ipv6-addr:value = '{v}']"),
        IocKind::Domain => format!("[domain-name:value = '{v}']"),
        IocKind::Url => format!("[url:value = '{v}']"),
        IocKind::Mutex => format!("[mutex:name = '{v}']"),
        IocKind::RegistryKey => format!("[windows-registry-key:key = '{v}']"),
        IocKind::FilePath => return None,
    })
}

/// STIX's own marking for TLP:AMBER, the restriction the MISP event is tagged
/// with. Its id and content are fixed by the standard.
const TLP_AMBER: &str = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82";
/// The namespace STIX 2.1 gives for the ids of observables.
const STIX_OBSERVABLES: [u8; 16] = [0x00, 0xab, 0xed, 0xb4, 0xaa, 0x42, 0x46, 0x6c, 0x9c, 0x01, 0xfe, 0xd2, 0x33, 0x15, 0xa9, 0xb7];

/// A value as a plain observable: it says what was there and asks nobody to
/// look for it.
fn stix_observable(ioc: &Ioc) -> Option<Value> {
    let hash = |name: &str| ("file", json!({"hashes": {name: ioc.value}}));
    let (kind, mut object) = match ioc.kind {
        IocKind::Sha256 => hash("SHA-256"),
        IocKind::Sha1 => hash("SHA-1"),
        IocKind::Md5 => hash("MD5"),
        IocKind::Ipv4 => ("ipv4-addr", json!({"value": ioc.value})),
        IocKind::Ipv6 => ("ipv6-addr", json!({"value": ioc.value})),
        IocKind::Domain => ("domain-name", json!({"value": ioc.value})),
        IocKind::Url => ("url", json!({"value": ioc.value})),
        IocKind::Mutex => ("mutex", json!({"name": ioc.value})),
        IocKind::RegistryKey => ("windows-registry-key", json!({"key": ioc.value})),
        IocKind::FilePath => return None,
    };
    let id = uuid_v5(&STIX_OBSERVABLES, &object.to_string());
    object["type"] = json!(kind);
    object["spec_version"] = json!("2.1");
    object["id"] = json!(format!("{kind}--{id}"));
    Some(object)
}

fn stix_bundle(f: &Facts) -> Value {
    let time = f.time().to_string();
    let identity = format!("identity--{}", uuid_v5(&NAMESPACE, "identity:APIARY"));
    let mut objects = vec![json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity,
        "created": IDENTITY_CREATED,
        "modified": IDENTITY_CREATED,
        "name": "APIARY",
        "identity_class": "system",
    })];
    let mut analysis = json!({
        "type": "malware-analysis",
        "spec_version": "2.1",
        "id": format!("malware-analysis--{}", f.uuid("malware-analysis")),
        "created": time,
        "modified": time,
        "created_by_ref": identity,
        "product": if f.kind == "cape" { "cape" } else { "apiary-sandbox" },
        "result": match f.verdict.as_str() { "malicious" => "malicious", "suspicious" => "suspicious", "clean" => "benign", _ => "unknown" },
    });
    if !f.started.is_empty() {
        analysis["analysis_started"] = json!(f.started);
    }
    if !f.ended.is_empty() {
        analysis["analysis_ended"] = json!(f.ended);
    }
    objects.push(analysis);
    for t in &f.techniques {
        let path = t.replace('.', "/");
        objects.push(json!({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": format!("attack-pattern--{}", uuid_v5(&NAMESPACE, &format!("attack-pattern:{t}"))),
            "created": time,
            "modified": time,
            "created_by_ref": identity,
            "name": t,
            "external_references": [{"source_name": "mitre-attack", "external_id": t, "url": format!("https://attack.mitre.org/techniques/{path}/")}],
        }));
    }
    // A STIX indicator is something to look for, and importers switch
    // detection on for it. The rest are observables, with a note per role.
    let mut roles: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for ioc in f.iocs.iter().filter(|ioc| !f.detects(ioc)) {
        let Some(observable) = stix_observable(ioc) else { continue };
        roles.entry(ioc.roles()).or_default().push(observable["id"].clone());
        objects.push(observable);
    }
    for (role, refs) in roles {
        let words: Vec<&str> = role.split('+').map(context_text).collect();
        objects.push(json!({
            "type": "note",
            "spec_version": "2.1",
            "id": format!("note--{}", f.uuid(&format!("note:{role}"))),
            "created": time,
            "modified": time,
            "created_by_ref": identity,
            "abstract": role,
            "content": format!("Context, not for detection: {}.", words.join("; also ")),
            "object_refs": refs,
        }));
    }
    for ioc in f.iocs.iter().filter(|ioc| f.detects(ioc)) {
        let Some(pattern) = stix_pattern(ioc) else { continue };
        let words: Vec<&str> = std::iter::once(ioc.context).chain(ioc.also.iter().copied()).map(context_text).collect();
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": format!("indicator--{}", f.uuid(&format!("indicator:{}:{}", ioc.kind.name(), ioc.value))),
            "created": time,
            "modified": time,
            "created_by_ref": identity,
            "name": format!("{} {} ({})", ioc.kind.name(), ioc.value, ioc.roles()),
            "description": format!("{} of {} by the {}: {}.", ioc.kind.name(), f.name, f.engine(), words.join("; also ")),
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": time,
        }));
    }
    let refs: Vec<Value> = objects.iter().map(|o| o["id"].clone()).collect();
    let mut description = format!("{} of {}. {}{}", f.engine(), f.name, f.verdict_label, if f.score.is_empty() { String::new() } else { format!(", {}", f.score) });
    let missing = left_out(f, Format::Stix);
    if !missing.is_empty() {
        description += &format!(". {missing}");
    }
    objects.push(json!({
        "type": "report",
        "spec_version": "2.1",
        "id": format!("report--{}", f.uuid("report")),
        "created": time,
        "modified": time,
        "created_by_ref": identity,
        "name": format!("{} run: {}", f.engine(), f.name),
        "description": description,
        "report_types": ["threat-report"],
        "published": time,
        "object_refs": refs,
    }));
    for object in &mut objects {
        object["object_marking_refs"] = json!([TLP_AMBER]);
    }
    objects.insert(
        0,
        json!({
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": TLP_AMBER,
            "created": "2017-01-20T00:00:00.000Z",
            "definition_type": "tlp",
            "name": "TLP:AMBER",
            "definition": {"tlp": "amber"},
        }),
    );
    json!({"type": "bundle", "id": format!("bundle--{}", f.uuid("bundle")), "objects": objects})
}

fn misp_event(f: &Facts) -> Value {
    let time = f.time();
    let stamp = DateTime::parse_from_rfc3339(time).map(|t| t.timestamp()).unwrap_or(0).to_string();
    let date = time.get(..10).unwrap_or("1970-01-01");
    let threat_level = match f.verdict.as_str() {
        "malicious" => "1",
        "suspicious" => "2",
        "clean" => "3",
        _ => "4",
    };
    let mut attributes: Vec<Value> = f
        .iocs
        .iter()
        .map(|i| {
            let (kind, category) = match (i.kind, i.context) {
                (IocKind::Sha256, "dropped") => ("sha256", "Artifacts dropped"),
                (IocKind::Sha256, _) => ("sha256", "Payload delivery"),
                (IocKind::Sha1, _) => ("sha1", "Payload delivery"),
                (IocKind::Md5, _) => ("md5", "Payload delivery"),
                (IocKind::Ipv4 | IocKind::Ipv6, _) => ("ip-dst", "Network activity"),
                (IocKind::Domain, _) => ("domain", "Network activity"),
                (IocKind::Url, _) => ("url", "Network activity"),
                (IocKind::Mutex, _) => ("mutex", "Artifacts dropped"),
                (IocKind::RegistryKey, _) => ("regkey", "Persistence mechanism"),
                (IocKind::FilePath, _) => ("filename", "Artifacts dropped"),
            };
            json!({
                "uuid": f.uuid(&format!("misp-attribute:{}:{}", i.kind.name(), i.value)),
                "type": kind,
                "category": category,
                "value": i.value,
                "to_ids": f.detects(i),
                "comment": i.roles(),
                "timestamp": stamp,
                "distribution": "5",
                "disable_correlation": false,
            })
        })
        .collect();
    // MISP's event has no field for free text, its attribute type "comment" is
    // the place. It is no indicator and correlates with nothing.
    let missing = left_out(f, Format::Misp);
    if !missing.is_empty() {
        attributes.push(json!({
            "uuid": f.uuid("misp-attribute:left-out"),
            "type": "comment",
            "category": "Other",
            "value": missing,
            "to_ids": false,
            "timestamp": stamp,
            "distribution": "5",
            "disable_correlation": true,
        }));
    }
    let mut tags = vec![json!({"name": "tlp:amber"})];
    tags.extend(f.techniques.iter().map(|t| json!({"name": format!("mitre-attack:{t}")})));
    json!({"Event": {
        "uuid": f.uuid("misp-event"),
        "info": format!("{} run: {} ({})", f.engine(), f.name, f.verdict_label),
        "date": date,
        "timestamp": stamp,
        "threat_level_id": threat_level,
        "analysis": "2",
        "distribution": "0",
        "published": false,
        // Who made it, as the STIX bundle says it.
        "Orgc": {"name": "APIARY", "uuid": uuid_v5(&NAMESPACE, "identity:APIARY")},
        "Attribute": attributes,
        "Tag": tags,
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// APIARY#4729: only the IOC list said what an export does not carry.
    #[test]
    fn each_format_says_what_it_does_not_carry_and_nothing_when_it_carries_all() {
        let said = |record: &Value| {
            let facts = cape_facts(&"a".repeat(64), record);
            let bundle = stix_bundle(&facts);
            let report = list(&bundle, "objects").iter().find(|o| o["type"] == "report").cloned().unwrap_or_default();
            let event = misp_event(&facts);
            let comment: Vec<Value> = list(&event["Event"], "Attribute").iter().filter(|a| a["type"] == "comment").cloned().collect();
            assert!(comment.iter().all(|a| a["to_ids"] == false && a["disable_correlation"] == true));
            let line = |text: &str| text.find("Left out: ").map(|at| text[at..].lines().next().unwrap_or_default().to_string()).unwrap_or_default();
            [
                line(&text_report(&facts)),
                line(report["description"].as_str().unwrap_or_default()),
                line(comment.first().and_then(|a| a["value"].as_str()).unwrap_or_default()),
                summary(&facts)["iocs_turned_down"].to_string(),
            ]
        };
        let record = json!({"cape": {"report": {
            "network": {"hosts": ["10.40.50.2"]},
            "dropped": [{"guest_paths": ["C:/x.exe"]}],
            "signatures": [{"name": "autorun", "severity": 3}],
        }}});
        assert_eq!(
            said(&record),
            [
                "Left out: ipv4: 1 (not-a-public-address).".to_string(),
                "Left out: signatures: 1 (not part of this format); file-path: 1 (no STIX form); ipv4: 1 (not-a-public-address).".to_string(),
                "Left out: signatures: 1 (not part of this format); ipv4: 1 (not-a-public-address).".to_string(),
                r#"[{"count":1,"reason":"not-a-public-address","type":"ipv4"}]"#.to_string(),
            ]
        );
        let whole = json!({"cape": {"report": {"network": {"hosts": ["203.0.113.9"]}}}});
        assert_eq!(said(&whole), ["", "", "", "null"]);
    }

    /// APIARY#4723: a web page run's exports answer from its page report, as the viewer does.
    #[test]
    fn a_web_page_runs_report_confirms_the_page_its_page_report_saw() {
        let record = json!({"sandbox": {"target": {"url": "https://example.test/"}, "webpages": {"pages": 1, "requests": 2}}});
        let pages = json!({"pages": [{"id": "1", "first_seen": 1796508152.5}]});
        let line = |webpages: Option<&Value>| {
            let files = downloads("sandbox", "w-1", &record, webpages);
            let report = String::from_utf8(files[0].bytes.clone()).unwrap();
            report.lines().find(|line| line.contains("The browser was seen opening a page")).unwrap().trim().to_string()
        };
        assert!(line(None).contains("Partly"), "{}", line(None));
        assert!(line(Some(&pages)).contains(": Confirmed. A page was recorded with the time it was opened."), "{}", line(Some(&pages)));
    }

    #[test]
    fn no_export_names_a_public_address_of_ours() {
        let _own = crate::dashboard::override_self_ips("203.0.113.7");
        let record = serde_json::json!({
            "sandbox": {"target": {"url": "http://203.0.113.7/x"}, "network": {"note": "peer:203.0.113.7:22"}},
        });
        let files = build("sandbox", "job-1", &record);
        let all: String = files.iter().map(|file| String::from_utf8_lossy(&file.bytes).into_owned()).collect();
        assert!(!all.contains("203.0.113.7"), "{all}");
        assert!(all.contains("[own address]"));
    }

    #[test]
    fn endpoint_candidates_do_not_become_process_claims_in_exports() {
        let mut doc = json!({"sandbox": {
            "network_summary": {"connections": [{"proto":"tcp", "dst":"203.0.113.9:443", "packets":4}]},
            "iocs": {"remote_ips":["203.0.113.9"]}
        }});
        let baseline = build("sandbox", "job", &doc);
        doc["sandbox"]["network_summary"]["events"] = json!([
            "Editor.exe tcp 203.0.113.9:443", "Reader.exe tcp 203.0.113.9:443"
        ]);
        // The archive's derived reports export observations, not endpoint owners.
        for (before, after) in baseline.iter().zip(build("sandbox", "job", &doc)) {
            assert_eq!(before.bytes, after.bytes, "{}", before.path);
        }
    }

    #[test]
    fn unscored_sandbox_exports_keep_observations_without_claiming_a_verdict() {
        let mut doc = json!({"sandbox":{"run_status":"completed","iocs":{"dns_domains":["example.org"]}}});
        let facts = sandbox_facts("job", &doc);
        assert_eq!(summary(&facts)["verdict"]["level"], "unknown");
        assert_eq!(summary(&facts)["verdict"]["score"], "no score");
        assert_eq!(summary(&facts)["run"]["engine"], "APIARY sandbox");
        let bundle = stix_bundle(&facts);
        assert!(list(&bundle, "objects").iter().any(|o| o["type"] == "malware-analysis" && o["result"] == "unknown"));
        assert!(list(&bundle, "objects").iter().any(|o| o["type"] == "domain-name" && o["value"] == "example.org"));
        let event = misp_event(&facts);
        assert_eq!(event["Event"]["threat_level_id"], "4");
        assert_eq!(event["Event"]["Attribute"][0]["value"], "example.org");
        assert_eq!(event["Event"]["Attribute"][0]["to_ids"], false);
        doc["sandbox"]["risk_score"] = json!(0);
        assert_eq!(summary(&sandbox_facts("job", &doc))["verdict"]["level"], "clean");
    }

    #[test]
    fn uuid_v5_matches_rfc_4122() {
        // The DNS namespace and "python.org": Python's uuid.uuid5 answer.
        let dns = [0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8];
        assert_eq!(uuid_v5(&dns, "python.org"), "886313e1-3b8a-5372-9b90-0c9aee199e5d");
    }

    #[test]
    fn only_addresses_others_can_act_on_are_indicators() {
        let mut set = IocSet::default();
        for ip in ["10.40.50.2", "198.18.0.1", "224.0.0.251", "127.0.0.1", "fe80::1", "203.0.113.7", "2001:db8::1"] {
            set.add(IocKind::Ipv4, ip, "contacted");
        }
        let got: Vec<(&str, String)> = set.done().into_iter().map(|i| (i.kind.name(), i.value)).collect();
        assert_eq!(got, vec![("ipv4", "203.0.113.7".to_string()), ("ipv6", "2001:db8::1".to_string())]);
    }

    /// APIARY#4729: the first role a record named hid every other one.
    #[test]
    fn every_role_of_a_value_is_kept_whatever_the_order() {
        let hash = "a".repeat(64);
        let of = |roles: &[&'static str]| {
            let mut set = IocSet::default();
            for role in roles {
                set.add(IocKind::Sha256, &hash, role);
            }
            let tally = std::mem::take(&mut set.tally);
            let list = set.done();
            assert_eq!((list.len(), tally.submitted, tally.merged), (1, roles.len(), roles.len() - 1));
            list[0].roles()
        };
        assert_eq!(of(&["sample", "dropped"]), "sample+dropped");
        assert_eq!(of(&["dropped", "sample", "dropped"]), "sample+dropped");
        // A name has one outcome, and still the role the static analysis gives it.
        assert_eq!(of(&["static", "asked", "resolved"]), "resolved+static");
    }

    #[test]
    fn the_exports_write_a_name_of_the_shared_cases_by_its_comparison_form() {
        for case in crate::dns_name::tests::vectors() {
            let input = case["input"].as_str().unwrap();
            let written = accept(IocKind::Domain, input).ok().map(|(_, name)| name);
            assert_eq!(written.as_deref(), case["key"].as_str(), "{input:?}");
        }
    }

    #[test]
    fn what_is_turned_down_is_counted_by_reason_and_adds_up() {
        let mut set = IocSet::default();
        for (kind, value) in [
            (IocKind::Sha256, "abc"),
            (IocKind::Ipv4, "10.0.0.1"),
            (IocKind::Ipv4, "somewhere"),
            (IocKind::Domain, "localhost"),
            (IocKind::Mutex, "a\u{1}b"),
            (IocKind::Mutex, "ok"),
            (IocKind::Mutex, "ok"),
            (IocKind::Md5, " "),
        ] {
            set.add(kind, value, "created");
        }
        let tally = std::mem::take(&mut set.tally);
        let list = set.done();
        let reasons: Vec<&str> = tally.rejected.keys().map(|(_, reason)| *reason).collect();
        assert_eq!(reasons, ["not-a-hash", "not-a-public-address", "not-an-address", "not-a-domain-name", "control-characters"]);
        assert_eq!(tally.submitted, list.len() + tally.merged + tally.rejected.values().sum::<usize>());
    }

    /// A STIX importer switches detection on for every indicator, so only what
    /// the MISP event marks for detection may be one.
    #[test]
    fn stix_asks_to_look_for_exactly_what_misp_does() {
        let mut record = json!({"sandbox": {"run_status": "completed", "risk_score": 90, "iocs": {
            "dns_domains": ["a.example.org"], "static_dns_domains": ["a.example.org", "b.example.org"]}}});
        let of = |record: &Value| {
            let facts = sandbox_facts("job", record);
            let bundle = stix_bundle(&facts);
            let objects = list(&bundle, "objects").to_vec();
            assert!(objects.iter().skip(1).all(|o| o["object_marking_refs"] == json!([TLP_AMBER])));
            let count = |kind: &str| objects.iter().filter(|o| o["type"] == kind).count();
            let event = misp_event(&facts);
            let detected = list(&event["Event"], "Attribute").iter().filter(|a| a["to_ids"] == true).count();
            assert_eq!(count("indicator"), detected);
            (count("indicator"), count("domain-name"), count("note"))
        };
        assert_eq!(of(&record), (1, 1, 1));
        record["sandbox"]["risk_score"] = json!(0);
        assert_eq!(of(&record), (0, 2, 2), "nothing of a clean run is something to look for");
    }

    #[test]
    fn a_csv_cell_never_starts_a_formula() {
        assert_eq!(csv_field("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("example.net"), "example.net");
    }

    /// APIARY#4734: every name was called resolved, also one nobody answered.
    #[test]
    fn a_name_is_called_resolved_only_after_a_real_answer() {
        let contexts = |kind: &str, record: &Value| iocs(kind, "x", record).into_iter().filter(|i| i.kind == IocKind::Domain).map(|i| (i.value, i.context)).collect::<Vec<_>>();
        let sandbox = json!({"sandbox": {"network": "guarded", "iocs": {"dns_domains": ["a.example.org"]}}});
        assert_eq!(contexts("sandbox", &sandbox), [("a.example.org".to_string(), "asked")]);
        let cape = |mode: &str| json!({"cape": {"netgw": {"mode": mode}, "report": {"network": {
            "domains": [{"domain": "a.example.org", "ip": "192.0.2.1"}],
            "dns": [{"request": "A.example.org."}, {"request": "a.example.org", "answers": [{"type": "A", "data": "192.0.2.1"}]}]
        }}}});
        assert_eq!(contexts("cape", &cape("tor")), [("a.example.org".to_string(), "resolved")]);
        assert_eq!(contexts("cape", &cape("isolated")), [("a.example.org".to_string(), "simulated")]);
    }

    #[test]
    fn a_service_name_stays_evidence_and_an_address_is_no_domain() {
        let mut iocs = IocSet::default();
        for name in ["_Service._tcp.example.org", "www.example.org.", "WWW.example.org", "192.0.2.1", "www.example.org.."] {
            iocs.add(IocKind::Domain, name, "resolved");
        }
        assert_eq!(iocs.done().into_iter().map(|ioc| ioc.value).collect::<Vec<_>>(), ["_service._tcp.example.org", "www.example.org"]);
    }

    #[test]
    fn a_pattern_literal_escapes_quotes_and_backslashes() {
        let ioc = Ioc { kind: IocKind::RegistryKey, value: "HKCU\\Run\\it's".into(), context: "written", also: Vec::new() };
        assert_eq!(stix_pattern(&ioc).unwrap(), "[windows-registry-key:key = 'HKCU\\\\Run\\\\it\\'s']");
    }

    /// The golden files are what this code renders for the two fixture
    /// records; CI validates them against STIX 2.1 and MISP. Re-render them
    /// with `UPDATE_RUN_EXPORTS_GOLDEN=1 cargo test run_exports`.
    #[test]
    fn golden_exports_are_what_the_code_renders() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/run_exports_golden");
        let update = std::env::var_os("UPDATE_RUN_EXPORTS_GOLDEN").is_some();
        let mut stale = Vec::new();
        for (fixture, kind, id) in [
            ("sandbox", "sandbox", "windows-20261213T010000Z-0123456789ab"),
            ("cape", "cape", "ab6c0e2b8f4ad1e1c3b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081920"),
            // Two roles, IPv6, quotes, a path and values that are turned down (APIARY#4729).
            ("exchange", "cape", "ef6c0e2b8f4ad1e1c3b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081922"),
        ] {
            let record: Value = serde_json::from_str(&std::fs::read_to_string(dir.join(format!("{fixture}.record.json"))).expect("fixture record")).expect("fixture JSON");
            for file in downloads(kind, id, &record, None) {
                let name = format!("{fixture}.{}", file.path.trim_start_matches("report/"));
                let path = dir.join(&name);
                if update {
                    std::fs::write(&path, &file.bytes).expect("write golden");
                } else if std::fs::read(&path).ok().as_deref() != Some(file.bytes.as_slice()) {
                    stale.push(name);
                }
            }
        }
        assert!(stale.is_empty(), "stale golden exports (re-render with UPDATE_RUN_EXPORTS_GOLDEN=1): {stale:?}");
    }
}
