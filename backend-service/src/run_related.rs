//! `GET /api/v1/workbench/runs/{id}/related` (APIARY#4704): the runs of other
//! samples that share exact evidence with this run, each with its reasons.
//!
//! The candidates are the runs the caller may open, chosen before anything is
//! read or counted, so a run outside that scope changes no number here. Their
//! records are grouped by the sample's checksum: six runs of one sample are
//! one row. Two samples are related only by a value both sides hold exactly:
//! the malware configuration, a file, a certificate, a URL, a mutex, a domain
//! or an address. File paths, registry keys, icons and fuzzy hashes are not
//! compared. The certificate is the one that signed the sample: a run's record
//! keeps none of the connections'.
//!
//! A value more than half of the samples have (and at least
//! `COMMON_SAMPLES`), or one a guest or its tools bring along, relates
//! nothing; the former are listed as `not_counted`. What a side's analyzers
//! never record is said, not read as a difference. A row says two runs have
//! something in common, never whose they are or that either is malicious.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::display::{count, TimeDisplay};
use crate::es::Es;
use crate::run_exports::{Ioc, IocKind};
use crate::run_viewer::{error, list, text, Failure};
use crate::trust::VerifiedActor;
use crate::workbench_domain::{WorkbenchRun, MAX_RUNS};
use crate::AppState;

/// Names the rules a ranking was made by; it changes when they do.
const RANKING: &str = "exact-evidence-1";
const PAGE_SIZE: usize = 20;
/// Shared values a row or `not_counted` writes out.
const SHOWN: usize = 20;
/// Records asked for in one search.
const BATCH: usize = 100;
/// Fewer samples than this never make a value common.
const COMMON_SAMPLES: usize = 5;
const EMPTY_FILE: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// What the guests' own systems contact, with everything below each name.
const GUEST_DOMAINS: &[&str] = &[
    "microsoft.com", "windows.com", "windows.net", "windowsupdate.com", "msftconnecttest.com", "msftncsi.com", "msedge.net", "bing.com", "live.com",
    "digicert.com", "ubuntu.com", "debian.org", "ntp.org", "gstatic.com", "googleapis.com", "in-addr.arpa", "ip6.arpa",
];
/// Public resolvers.
const RESOLVERS: &[&str] = &["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"];

const SANDBOX_FIELDS: &[&str] = &["sandbox.job", "sandbox.iocs", "sandbox.capture_name", "sandbox.target.url"];
const CAPE_FIELDS: &[&str] = &[
    "cape.sha256",
    "cape.report.target.category",
    "cape.report.target.url",
    "cape.report.target.file.name",
    "cape.report.CAPE.configs",
    "cape.report.CAPE.payloads.sha256",
    "cape.report.dropped.sha256",
    "cape.report.behavior.summary.mutexes",
    "cape.report.network.hosts",
    "cape.report.network.tcp.dst",
    "cape.report.network.udp.dst",
    "cape.report.network.domains.domain",
    "cape.report.network.dns.request",
    "cape.report.network.http.uri",
];
const SIGNATURES: &str = "ghidra.lief.authenticode.signatures";

/// The kinds of evidence, the most telling first: the order rows rank by.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Kind {
    Configuration,
    File,
    Certificate,
    Url,
    Mutex,
    Domain,
    Address,
}

impl Kind {
    const ALL: [Kind; 7] = [Kind::Configuration, Kind::File, Kind::Certificate, Kind::Url, Kind::Mutex, Kind::Domain, Kind::Address];

    /// Its id, its name and how a row says that both sides have it.
    fn words(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Kind::Configuration => ("configuration", "Malware configuration", "Same malware configuration"),
            Kind::File => ("file", "Files", "Same file"),
            Kind::Certificate => ("certificate", "Signing certificate", "Same signing certificate"),
            Kind::Url => ("url", "URLs", "Same URL"),
            Kind::Mutex => ("mutex", "Mutexes", "Same mutex"),
            Kind::Domain => ("domain", "Domains", "Same domain"),
            Kind::Address => ("address", "Addresses", "Same address"),
        }
    }
}

/// How one side has a value, and in which run.
#[derive(Clone)]
struct Seen {
    how: String,
    run_id: String,
}

/// What the runs of one sample hold.
#[derive(Default)]
struct Evidence {
    values: BTreeMap<(Kind, String), Seen>,
    /// The kinds an analyzer of these runs records at all.
    covered: BTreeSet<Kind>,
    name: String,
}

impl Evidence {
    /// The first (newest) run that has a value stays the one named.
    fn add(&mut self, kind: Kind, value: String, how: impl Into<String>, run_id: &str) {
        self.values.entry((kind, value)).or_insert_with(|| Seen { how: how.into(), run_id: run_id.to_string() });
    }

    fn of(&self, kind: Kind) -> impl Iterator<Item = &(Kind, String)> {
        self.values.keys().filter(move |(k, _)| *k == kind)
    }

    fn cover(&mut self, kinds: &[Kind]) {
        self.covered.extend(kinds);
    }
}

/// The stored records of the runs, by document id.
#[derive(Default)]
struct Records {
    sandbox: HashMap<String, Value>,
    cape: HashMap<String, Value>,
    signed: HashMap<String, Value>,
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The value without the order its writer happened to use.
fn canonical(value: &Value) -> String {
    match value {
        Value::Array(items) => {
            let mut items: Vec<String> = items.iter().map(canonical).collect();
            items.sort();
            format!("[{}]", items.join(","))
        }
        Value::Object(fields) => {
            let mut fields: Vec<String> = fields.iter().map(|(key, value)| format!("{}:{}", json!(key), canonical(value))).collect();
            fields.sort();
            format!("{{{}}}", fields.join(","))
        }
        other => other.to_string(),
    }
}

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.trim().is_empty(),
        Value::Array(items) => items.iter().all(is_blank),
        Value::Object(fields) => fields.values().all(is_blank),
        _ => false,
    }
}

/// Every whole configuration CAPE extracted: its fingerprint and how the row
/// names it. A family name without a setting is no configuration, and keys
/// starting with `_` are CAPE's bookkeeping.
fn configurations(report: &Value) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (family, body) in list(&report["CAPE"], "configs").iter().filter_map(Value::as_object).flatten() {
        if family.starts_with('_') || is_blank(body) {
            continue;
        }
        let digest = Sha256::digest(format!("{}\n{}", family.to_lowercase(), canonical(body)).as_bytes());
        let id: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
        let settings = body.as_object().map_or(1, |fields| fields.values().filter(|v| !is_blank(v)).count());
        let family: String = family.chars().filter(|c| !crate::run_notes::unseen(*c)).take(80).collect();
        let settings = if settings == 1 { "1 setting".to_string() } else { format!("{} settings", count(settings as u64)) };
        found.push((format!("{family}, {settings} (fingerprint {id})"), "extracted by CAPE".to_string()));
    }
    found
}

fn guests_own(name: &str) -> bool {
    GUEST_DOMAINS.iter().any(|own| name == *own || name.strip_suffix(own).is_some_and(|rest| rest.ends_with('.')))
}

/// One indicator of a record as evidence; `None` for what is not compared.
fn from_ioc(ioc: Ioc) -> Option<(Kind, String, &'static str)> {
    // One of our own addresses relates every sample that was run here.
    if matches!(crate::dashboard::mask_own_addresses(&ioc.value), std::borrow::Cow::Owned(_)) {
        return None;
    }
    let (kind, how) = match (ioc.kind, ioc.context) {
        (_, "static") => return None,
        (IocKind::Sha256, "sample") => (Kind::File, "the sample itself"),
        (IocKind::Sha256, _) => (Kind::File, "dropped by the sample"),
        (IocKind::Url, "target") => (Kind::Url, "opened as the run's target"),
        (IocKind::Url, _) => (Kind::Url, "requested"),
        (IocKind::Mutex, _) => (Kind::Mutex, "created"),
        (IocKind::Domain, _) => (Kind::Domain, "looked up"),
        (IocKind::Ipv4 | IocKind::Ipv6, _) => (Kind::Address, "contacted"),
        _ => return None,
    };
    let own = match kind {
        Kind::Domain => guests_own(&ioc.value),
        Kind::Address => RESOLVERS.contains(&ioc.value.as_str()),
        Kind::Url => url::Url::parse(&ioc.value).ok().and_then(|url| url.host_str().map(guests_own)).unwrap_or(false),
        _ => false,
    };
    (!own).then_some((kind, ioc.value, how))
}

/// What one sample's runs (newest first) hold in their records.
fn evidence(runs: &[&WorkbenchRun], records: &Records) -> Evidence {
    let mut out = Evidence::default();
    let mut brought: HashSet<String> = HashSet::from([EMPTY_FILE.to_string()]);
    for run in runs {
        brought.extend(run.tools.iter().map(|tool| tool.sha256.to_ascii_lowercase()));
        let sample = run.payload_sha256.to_ascii_lowercase();
        if run.url.is_none() && is_sha256(&sample) {
            out.add(Kind::File, sample.clone(), "the sample itself", &run.id);
        }
        if let Some(url) = &run.url {
            out.add(Kind::Url, url.url.clone(), "opened as the run's target", &run.id);
            out.name = url.url.clone();
        }
        for child in &run.children {
            let (kind, record) = if child.analyzer_id == "cape" {
                ("cape", records.cape.get(&format!("cape:{sample}")))
            } else {
                ("sandbox", records.sandbox.get(&format!("sandbox:{}", child.job)))
            };
            let Some(record) = record else { continue };
            let name;
            if kind == "cape" {
                let report = &record["cape"]["report"];
                name = text(&report["target"]["file"], "name");
                out.cover(&[Kind::Configuration, Kind::File, Kind::Url, Kind::Mutex, Kind::Domain, Kind::Address]);
                for (value, how) in configurations(report) {
                    out.add(Kind::Configuration, value, how, &run.id);
                }
                for payload in list(&report["CAPE"], "payloads") {
                    let sha256 = text(payload, "sha256").to_ascii_lowercase();
                    if is_sha256(&sha256) {
                        out.add(Kind::File, sha256, "unpacked from memory", &run.id);
                    }
                }
            } else {
                let sandbox = &record["sandbox"];
                name = text(sandbox, "capture_name");
                if sandbox["iocs"].is_object() {
                    out.cover(&[Kind::Url, Kind::Domain, Kind::Address]);
                }
            }
            if out.name.is_empty() {
                out.name = name.chars().filter(|c| !crate::run_notes::unseen(*c)).take(200).collect();
            }
            for (kind, value, how) in crate::run_exports::iocs(kind, &child.job, record).into_iter().filter_map(from_ioc) {
                out.add(kind, value, how, &run.id);
            }
        }
        if let Some(record) = records.signed.get(&sample) {
            out.cover(&[Kind::Certificate]);
            for signature in list(&record["ghidra"]["lief"]["authenticode"], "signatures") {
                let sha256 = text(&signature["signer"], "sha256").to_ascii_lowercase();
                // A signature that was made for another file says nothing
                // about who signed this one.
                if is_sha256(&sha256) && text(signature, "integrity") != "digest_mismatch" {
                    out.add(Kind::Certificate, sha256, "signed the sample", &run.id);
                }
            }
        }
    }
    out.values.retain(|(kind, value), _| *kind != Kind::File || !brought.contains(value));
    out
}

pub(crate) async fn fetch(es: &Es, index: &str, key: &str, ids: Vec<String>, fields: &[&str]) -> anyhow::Result<Vec<Value>> {
    let mut hits = Vec::new();
    for ids in ids.chunks(BATCH) {
        let query = if key == "_id" { json!({"ids": {"values": ids}}) } else { json!({"terms": {key: ids}}) };
        let mut result = es.search_index(&[index], json!({"size": ids.len(), "_source": fields, "query": query})).await?;
        if let Some(found) = result["hits"]["hits"].as_array_mut() {
            hits.append(found);
        }
    }
    Ok(hits)
}

/// The records of `runs`, and of no other run.
async fn read(es: &Es, runs: &[WorkbenchRun]) -> anyhow::Result<Records> {
    let (mut jobs, mut capes, mut samples) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for run in runs {
        let sample = run.payload_sha256.to_ascii_lowercase();
        if run.url.is_none() && is_sha256(&sample) {
            samples.insert(sample.clone());
        }
        for child in &run.children {
            if child.analyzer_id == "cape" {
                capes.insert(format!("cape:{sample}"));
            } else if !child.job.is_empty() && crate::payload_runs::SANDBOX_ANALYZERS.contains(&child.analyzer_id.as_str()) {
                jobs.insert(format!("sandbox:{}", child.job));
            }
        }
    }
    let (sandbox, cape, signed) = tokio::try_join!(
        fetch(es, "sandbox-analysis-v1", "_id", jobs.into_iter().collect(), SANDBOX_FIELDS),
        fetch(es, "cape-analysis-v1", "_id", capes.into_iter().collect(), CAPE_FIELDS),
        fetch(es, "ghidra-analysis-v1", "file.hash.sha256", samples.into_iter().collect(), &["file.hash.sha256", SIGNATURES]),
    )?;
    let by_id = |hits: Vec<Value>| hits.into_iter().map(|mut hit| (text(&hit, "_id").to_string(), hit["_source"].take())).collect();
    Ok(Records {
        sandbox: by_id(sandbox),
        cape: by_id(cape),
        signed: signed.into_iter().map(|mut hit| (text(&hit["_source"]["file"]["hash"], "sha256").to_ascii_lowercase(), hit["_source"].take())).collect(),
    })
}

/// How a run was set up: each sandbox with its guest and network.
fn setups(run: &WorkbenchRun) -> BTreeSet<String> {
    run.children
        .iter()
        .filter(|child| crate::payload_runs::SANDBOX_ANALYZERS.contains(&child.analyzer_id.as_str()))
        .map(|child| match &child.run_options {
            Some(options) => format!("{}, {}", crate::payload_runs::child_name(child), crate::payload_runs::network_label(options)),
            None => child.display_name.clone(),
        })
        .collect()
}

fn joined(names: &BTreeSet<String>) -> String {
    names.iter().cloned().collect::<Vec<_>>().join("; ")
}

fn samples_text(n: usize) -> String {
    if n == 1 { "1 other sample".into() } else { format!("{} other samples", count(n as u64)) }
}

/// The answer for `run` among `others` (runs of other samples, newest first).
fn answer(run: &WorkbenchRun, others: &[&WorkbenchRun], records: &Records, full: bool, page: usize, time: &TimeDisplay) -> Value {
    let this = evidence(&[run], records);
    let mut groups: Vec<(&str, Vec<&WorkbenchRun>)> = Vec::new();
    let mut place: HashMap<&str, usize> = HashMap::new();
    for other in others.iter().copied().filter(|other| other.payload_sha256 != run.payload_sha256) {
        let at = *place.entry(&other.payload_sha256).or_insert_with(|| {
            groups.push((&other.payload_sha256, Vec::new()));
            groups.len() - 1
        });
        groups[at].1.push(other);
    }
    let candidates: Vec<(&str, &[&WorkbenchRun], Evidence)> = groups.iter().map(|(sha256, runs)| (*sha256, runs.as_slice(), evidence(runs, records))).collect();

    let mut common = Vec::new();
    let mut telling: BTreeMap<&(Kind, String), &Seen> = BTreeMap::new();
    for (key, seen) in &this.values {
        let having = 1 + candidates.iter().filter(|(_, _, other)| other.values.contains_key(key)).count();
        let looked = 1 + candidates.iter().filter(|(_, _, other)| other.covered.contains(&key.0)).count();
        // One whole configuration in many samples is a campaign, not noise.
        if key.0 != Kind::Configuration && having >= COMMON_SAMPLES && having * 2 > looked {
            common.push((having, key));
        } else {
            telling.insert(key, seen);
        }
    }
    common.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));

    let setup = setups(run);
    let mut related: Vec<_> = candidates
        .iter()
        .enumerate()
        .filter_map(|(at, (sha256, runs, other))| {
            let shared: Vec<(&(Kind, String), &Seen, &Seen)> =
                telling.iter().filter_map(|(key, here)| other.values.get(*key).map(|there| (*key, *here, there))).collect();
            let kinds: BTreeSet<Kind> = shared.iter().map(|(key, _, _)| key.0).collect();
            let best = *kinds.first()?;
            // `at` last: the newest first among equals.
            Some(((best, usize::MAX - kinds.len(), usize::MAX - shared.len(), at), sha256, runs, other, shared, kinds))
        })
        .collect();
    related.sort_by_key(|(rank, ..)| *rank);

    let total = related.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = page.clamp(1, pages);
    let rows: Vec<Value> = related
        .iter()
        .skip((page - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .map(|(_, sha256, runs, other, shared, kinds)| {
            let named = &shared[0].2.run_id;
            let shown_run = runs.iter().find(|candidate| candidate.id == *named).unwrap_or(&runs[0]);
            let theirs = setups(shown_run);
            let alike = !setup.is_disjoint(&theirs);
            let mut differs = Vec::new();
            let mut not_recorded = Vec::new();
            for kind in Kind::ALL {
                let label = kind.words().1;
                let (ours, others) = (this.of(kind).count(), other.of(kind).count());
                match (this.covered.contains(&kind), other.covered.contains(&kind)) {
                    (true, true) => {
                        let both = this.of(kind).filter(|key| other.values.contains_key(*key)).count();
                        if ours + others > 2 * both {
                            differs.push(json!({"kind": kind.words().0, "label": label, "only_here": ours - both, "only_there": others - both,
                                "text": format!("{label}: {} only here, {} only there", count((ours - both) as u64), count((others - both) as u64))}));
                        }
                    }
                    (true, false) if ours > 0 => not_recorded.push(format!("{label}: the other sample's runs did not record this.")),
                    (false, true) if others > 0 => not_recorded.push(format!("{label}: this run did not record this.")),
                    _ => {}
                }
            }
            json!({
                "id": sha256,
                "sha256": sha256,
                "name": if other.name.is_empty() { sha256.chars().take(16).collect::<String>() } else { other.name.clone() },
                "run_id": shown_run.id,
                "href": format!("/payloads/{sha256}/runs?run={}", shown_run.id),
                "started": time.absolute(&shown_run.created_at),
                "runs": runs.len(),
                "runs_text": if runs.len() == 1 { "1 run".to_string() } else { format!("{} runs", count(runs.len() as u64)) },
                "reason": kinds.iter().map(|kind| kind.words().2).collect::<Vec<_>>().join(", ").replace(", Same", ", same"),
                "shared_text": if shared.len() == 1 { "1 shared value".to_string() } else { format!("{} shared values", count(shared.len() as u64)) },
                "evidence": shared.iter().take(SHOWN).enumerate().map(|(at, ((kind, value), here, there))| json!({
                    "id": at, "kind": kind.words().0, "label": kind.words().2, "value": value, "here": here.how, "there": there.how, "run_id": there.run_id,
                })).collect::<Vec<_>>(),
                "evidence_total": shared.len(),
                "evidence_note": if shared.len() > SHOWN { format!("The first {SHOWN} of {} shared values.", count(shared.len() as u64)) } else { String::new() },
                "differs": differs,
                "not_recorded": not_recorded,
                "setup": {
                    "comparable": alike,
                    "here": joined(&setup),
                    "there": joined(&theirs),
                    "text": if alike { "Both ran in the same guest and network." } else { "The runs used different guests or networks, so a difference can come from the set-up." },
                },
            })
        })
        .collect();

    let compared = candidates.iter().filter(|(_, _, other)| !other.covered.is_empty()).count();
    let read = !this.covered.is_empty();
    json!({
        "run_id": run.id,
        "sha256": run.payload_sha256,
        "ranking": RANKING,
        "basis": "Rows are ordered by their most telling shared evidence (configuration, file, certificate, URL, mutex, domain, address), then by how much is shared. Only exact matches count. A shared value is a lead: it does not say who made a sample or whether it is malicious.",
        "notice": if read { "" } else { "This run has no sandbox record to compare yet: it is written when the run ends." },
        "recorded": Kind::ALL.iter().map(|kind| {
            let n = this.of(*kind).count();
            let covered = this.covered.contains(kind);
            json!({"kind": kind.words().0, "label": kind.words().1, "count": n, "recorded": covered,
                "text": if !covered && n == 0 { "not recorded by this run".to_string() } else { count(n as u64) }})
        }).collect::<Vec<_>>(),
        "compared": {
            "samples": compared,
            "runs": others.len(),
            "text": format!("Compared with {} in the runs you may open{}.", samples_text(compared), if full { format!(" (the newest {} runs)", count(MAX_RUNS as u64)) } else { String::new() }),
        },
        "not_counted": common.iter().take(SHOWN).map(|(having, (kind, value))| json!({
            "kind": kind.words().0, "label": kind.words().1, "value": value, "samples": having,
            "text": format!("{} samples have it, so it relates none of them.", count(*having as u64)),
        })).collect::<Vec<_>>(),
        "not_counted_total": common.len(),
        "pager": {"page": page, "pages": pages, "total": total, "size": PAGE_SIZE},
        "empty_text": if read { "No other sample shares exact evidence with this run." } else { "" },
        "rows": rows,
    })
}

#[derive(Deserialize, Default, Debug)]
pub struct RelatedQuery {
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub tz: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/related",
    summary = "The runs of other samples that share exact evidence with this run, each with its reasons (APIARY#4704).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("page" = inline(Option<usize>), Query, description = "1-based page; 20 samples each."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{run_id, sha256, ranking, basis, notice, recorded: [{kind, label, count, recorded, text}], compared: {samples, runs, text}, not_counted: [{kind, label, value, samples, text}], not_counted_total, pager: {page, pages, total, size}, empty_text, rows: [{id, sha256, name, run_id, href, started, runs, runs_text, reason, shared_text, evidence: [{id, kind, label, value, here, there, run_id}], evidence_total, evidence_note, differs: [{kind, label, only_here, only_there, text}], not_recorded, setup: {comparable, here, there, text}}]}`. One row per sample. Only runs the caller may open are compared and counted.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed a read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn related(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
    Query(q): Query<RelatedQuery>,
) -> Result<Json<Value>, Failure> {
    let actor = crate::workbench_api::require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let scope = crate::workbench_api::run_list_scope(verified, &actor);
    let failed = |err: anyhow::Error| error(StatusCode::BAD_GATEWAY, err.to_string());
    let run = crate::workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(failed)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    let mut runs = crate::workbench_es::list_runs_in_scope(&state.es, scope, "", MAX_RUNS, None, crate::workbench_es::Archived::Include).await.map_err(failed)?;
    let full = runs.len() == MAX_RUNS;
    runs.retain(|other| other.payload_sha256 != run.payload_sha256);
    runs.push(run);
    let records = read(&state.es, &runs).await.map_err(failed)?;
    let (run, others) = runs.split_last().expect("the run itself");
    let time = crate::preferences::time_display(&state, verified.map(|v| v.subject.as_str()), q.tz.as_deref()).await;
    Ok(Json(answer(run, &others.iter().collect::<Vec<_>>(), &records, full, q.page.unwrap_or(1), &time)))
}

#[cfg(test)]
#[path = "run_related_tests.rs"]
mod tests;
