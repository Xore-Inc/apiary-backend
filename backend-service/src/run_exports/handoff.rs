//! The reduced report bundle for an internal handoff (APIARY#4700).
//!
//! `GET /api/v1/run-reports/{kind}/{id}/handoff` says what the bundle would
//! hold and what it leaves out, with the plan's id;
//! `…/handoff/zip?plan=<id>` gives exactly that plan, or 409 when the run or
//! the rules changed in between. Any signed-in reader of the run, read as the
//! single exports are. It is not a share link and it delivers nothing.
//!
//! Only what is listed here gets in, and only in the form listed: hashes,
//! public addresses, public domain names, ATT&CK technique ids, the verdict,
//! the run's times and the platform. The facts are cut down before they are
//! rendered, so nothing left out can come back in a report's text or a name.
//! The record, the sample, captures, the model's summary and detection rules
//! are not read at all. The full archive (`run_zip`) is never used instead.
//!
//! Our own addresses (`HONEYPOT_SELF_IPS`) and domain names
//! (`HONEYPOT_SELF_DOMAINS`, and every name under one) never get in. While one
//! of the two lists is not set, that kind of indicator is left out altogether.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{ExportFile, Facts, Ioc, IocKind};
use crate::canary_values::{self, Hidden};
use crate::AppState;

const PROFILE: &str = "internal-handoff";
/// Raise when what the profile lets in changes.
const REVISION: u32 = 1;
const SCHEMA: &str = "apiary.run-handoff/1";
const INTEGRITY: &str = "Each SHA-256 shows that a file is unchanged. It does not make the file confidential or say who may have it.";

pub(super) const PLATFORMS: [&str; 4] = ["windows", "linux", "android", "macos"];
/// Endings of names that only mean something inside one network.
const INTERNAL: [&str; 11] = [
    ".local", ".lan", ".internal", ".localdomain", ".home.arpa", ".intranet", ".corp", ".home", ".box", ".localnet", ".private",
];
/// Names that write an address the other way round. They name nobody's server.
const REVERSE: [&str; 2] = [".in-addr.arpa", ".ip6.arpa"];

/// ATT&CK's own id form: `T1547` or `T1547.001`.
pub(super) fn technique(id: &str) -> bool {
    let digits = |part: &str, n: usize| part.len() == n && part.bytes().all(|b| b.is_ascii_digit());
    id.strip_prefix('T').is_some_and(|rest| match rest.split_once('.') {
        Some((main, sub)) => digits(main, 4) && digits(sub, 3),
        None => digits(rest, 4),
    })
}

pub(super) fn hash(value: String, length: usize) -> String {
    if value.len() == length && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        value
    } else {
        String::new()
    }
}

/// What is ours, so that it is never passed on.
struct Own {
    /// Our domain names, lower case.
    domains: Vec<String>,
    /// Whether the address list names any public address of ours.
    addresses_listed: bool,
}

impl Own {
    fn configured() -> Self {
        let env = |name: &str| std::env::var(name).ok();
        let raw = crate::trust::secret(&env, &|path| std::fs::read_to_string(path), "HONEYPOT_SELF_DOMAINS");
        let addresses_listed = crate::dashboard::self_addresses()
            .iter()
            .any(|entry| entry.split('/').next().and_then(|address| address.parse().ok()).is_some_and(super::public));
        // A list that cannot be read, or not completely, is a list that is not set.
        let domains = names(&raw.ok().flatten().unwrap_or_default()).unwrap_or_else(|unusable| {
            tracing::warn!(unusable, "HONEYPOT_SELF_DOMAINS has entries that are no domain names: no domain name is passed on");
            Vec::new()
        });
        Own { domains, addresses_listed }
    }

    fn name(&self, domain: &str) -> bool {
        self.domains.iter().any(|own| domain.strip_suffix(own.as_str()).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')))
    }
}

/// Domain names separated by commas or whitespace, or how many entries are none:
/// one that is misspelled would match nothing and let the name through.
fn names(raw: &str) -> Result<Vec<String>, usize> {
    let label = |label: &str| !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let is_name = |name: &String| {
        let labels: Vec<&str> = name.split('.').collect();
        labels.len() > 1 && labels.iter().all(|l| label(l)) && labels.last().is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()))
    };
    let (good, bad): (Vec<String>, Vec<String>) = raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.trim_start_matches("*.").trim_matches('.').to_ascii_lowercase())
        .partition(is_name);
    if bad.is_empty() { Ok(good) } else { Err(bad.len()) }
}

/// The IPv4 addresses an IPv6 address carries (NAT64, 6to4, Teredo).
fn carried(address: Ipv6Addr) -> Vec<Ipv4Addr> {
    let s = address.segments();
    let pair = |a: u16, b: u16| Ipv4Addr::from((u32::from(a) << 16) | u32::from(b));
    match s {
        [0x64, 0xff9b, ..] | [0, 0, 0, 0, 0, 0, _, _] => vec![pair(s[6], s[7])],
        [0x2002, a, b, ..] => vec![pair(a, b)],
        [0x2001, 0, a, b, ..] => vec![pair(a, b), pair(!s[6], !s[7])],
        _ => Vec::new(),
    }
}

/// The addresses a name writes out, as providers name their lines: four numbers
/// in either order, eight hex digits, or an IPv6 address with dashes.
fn written_in(name: &str) -> Vec<IpAddr> {
    let mut found = Vec::new();
    let parts: Vec<&str> = name.split(['.', '-', '_']).collect();
    for four in parts.windows(4) {
        let numbers: Vec<u8> = four.iter().filter_map(|part| part.trim_start_matches(|c: char| c.is_ascii_alphabetic()).parse().ok()).collect();
        if let [a, b, c, d] = numbers[..] {
            found.extend([Ipv4Addr::new(a, b, c, d), Ipv4Addr::new(d, c, b, a)].map(IpAddr::V4));
        }
    }
    let hex = parts.iter().filter(|part| part.len() == 8).filter_map(|part| u32::from_str_radix(part, 16).ok());
    found.extend(hex.map(|number| IpAddr::V4(number.into())));
    found.extend(name.split('.').filter_map(|label| label.replace('-', ":").parse::<Ipv6Addr>().ok()).map(IpAddr::V6));
    found
}

/// Whether an address is ours, also as the IPv4 address inside an IPv6 one.
fn our_address(address: IpAddr) -> bool {
    let inside = match address { IpAddr::V6(v6) => carried(v6), IpAddr::V4(_) => Vec::new() };
    std::iter::once(address).chain(inside.into_iter().map(IpAddr::V4)).any(|ip| crate::dashboard::is_self_address(&ip.to_string()))
}

/// What happens to an indicator: its category, and why it is left out.
fn indicator(ioc: &Ioc, own: &Own) -> (&'static str, Option<(&'static str, &'static str)>) {
    let left = |state, reason| Some((state, reason));
    // Every kind is named: a new one does not compile until it is decided.
    match ioc.kind {
        IocKind::Sha256 | IocKind::Sha1 | IocKind::Md5 => ("indicator-hashes", None),
        IocKind::Ipv4 | IocKind::Ipv6 if !own.addresses_listed => ("indicator-addresses", left("review", "own-addresses-not-configured")),
        IocKind::Ipv4 | IocKind::Ipv6 if ioc.value.parse().map_or(true, our_address) => ("indicator-addresses", left("omitted", "own-address")),
        IocKind::Ipv4 | IocKind::Ipv6 => ("indicator-addresses", None),
        IocKind::Domain if own.domains.is_empty() => ("indicator-domains", left("review", "own-names-not-configured")),
        IocKind::Domain if own.name(&ioc.value) => ("indicator-domains", left("omitted", "own-name")),
        IocKind::Domain if REVERSE.iter().any(|end| ioc.value.ends_with(end)) => ("indicator-domains", left("omitted", "reverse-name-of-an-address")),
        IocKind::Domain if written_in(&ioc.value).into_iter().any(our_address) => ("indicator-domains", left("omitted", "own-address")),
        IocKind::Domain if !own.addresses_listed && !written_in(&ioc.value).is_empty() => {
            ("indicator-domains", left("review", "own-addresses-not-configured"))
        }
        IocKind::Domain if INTERNAL.iter().any(|end| ioc.value.ends_with(end)) => ("indicator-domains", left("review", "may-be-an-internal-name")),
        IocKind::Domain => ("indicator-domains", None),
        IocKind::Url => ("indicator-urls", Some(("omitted", "may-carry-credentials"))),
        IocKind::FilePath => ("indicator-file-paths", Some(("omitted", "may-name-the-analysis-environment"))),
        IocKind::RegistryKey => ("indicator-registry-keys", Some(("omitted", "may-name-the-analysis-environment"))),
        IocKind::Mutex => ("indicator-mutexes", Some(("omitted", "may-name-the-analysis-environment"))),
    }
}

/// The bundle one record gives.
struct Plan {
    id: String,
    files: Vec<ExportFile>,
    categories: Vec<Value>,
}

fn row(category: &str, state: &str, count: Option<usize>, reason: &str) -> Value {
    json!({"category": category, "state": state, "count": count, "reason": reason})
}

/// The facts of the profile, and what was left out of them. `hidden` is what
/// this installation never passes on: such a value is taken out before
/// anything is counted.
fn cut(full: Facts, hidden: &Hidden, own: &Own, revision: u32) -> (Facts, Vec<Value>) {
    let mut rows = Vec::new();
    let platform = full.platform.to_ascii_lowercase();
    let platform_listed = PLATFORMS.contains(&platform.as_str());
    let techniques: Vec<String> = full.techniques.iter().filter(|t| technique(t)).cloned().collect();
    let times = [&full.started, &full.ended].iter().filter(|t| !t.is_empty()).count();

    let mut counts = std::collections::BTreeMap::new();
    let mut iocs = Vec::new();
    for ioc in full.iocs {
        if hidden.mentioned(&ioc.value) {
            continue;
        }
        let (category, left_out) = indicator(&ioc, own);
        let (state, reason) = left_out.unwrap_or(("included", "listed"));
        *counts.entry((category, state, reason)).or_insert(0usize) += 1;
        if left_out.is_none() {
            iocs.push(ioc);
        }
    }

    rows.push(row("verdict", "included", Some(1), "listed"));
    rows.push(row("run-times", "included", Some(times), "listed"));
    if !full.platform.is_empty() {
        let (state, reason) = if platform_listed { ("included", "listed") } else { ("review", "not-a-listed-form") };
        rows.push(row("platform", state, Some(1), reason));
    }
    rows.push(row("attack-techniques", "included", Some(techniques.len()), "listed"));
    if full.techniques.len() > techniques.len() {
        rows.push(row("attack-techniques", "review", Some(full.techniques.len() - techniques.len()), "not-a-listed-form"));
    }
    rows.extend(counts.into_iter().map(|((category, state, reason), count)| row(category, state, Some(count), reason)));
    rows.push(row("signatures", "omitted", Some(full.signatures.len()), "free-text"));
    // The sample's own name is free text; its hash stands in for it.
    let named = !full.name.is_empty() && full.name != full.sha256;
    rows.push(row("sample-name", "omitted", Some(usize::from(named)), "free-text"));
    rows.push(row("file-type", "omitted", Some(usize::from(!full.file_type.is_empty())), "free-text"));
    for never in ["run-record", "sample-file", "captures", "model-summary", "detection-rules"] {
        rows.push(row(never, "omitted", None, "never-in-this-profile"));
    }

    let sha256 = hash(full.sha256, 64);
    let facts = Facts {
        name: sha256.get(..12).map_or_else(|| "name left out".into(), |short| format!("sample {short}")),
        sha1: hash(full.sha1, 40),
        md5: hash(full.md5, 32),
        sha256,
        platform: if platform_listed { platform } else { String::new() },
        techniques,
        iocs,
        profile: format!("{PROFILE} rev {revision}"),
        // Not listed: never carried over.
        file_type: String::new(),
        signatures: Vec::new(),
        // Written by this service from numbers and its own words, or checked.
        kind: full.kind,
        id: full.id,
        verdict: full.verdict,
        verdict_label: full.verdict_label,
        score: full.score,
        started: full.started,
        ended: full.ended,
    };
    (facts, rows)
}

fn plan(kind: &str, id: &str, record: &Value, hidden: &Hidden, own: &Own, revision: u32) -> Plan {
    let mut record = record.clone();
    crate::exports::mask_own_in(&mut record);
    let full = if kind == "cape" { super::cape_facts(id, &record) } else { super::sandbox_facts(id, &record) };
    let (facts, categories) = cut(full, hidden, own, revision);
    let files = super::render(&facts);
    let digests: Vec<Value> = files.iter().map(|file| json!({"path": file.path, "sha256": hex(&Sha256::digest(&file.bytes))})).collect();
    let id = hex(&Sha256::digest(json!([PROFILE, revision, SCHEMA, kind, id, digests, categories]).to_string().as_bytes()));
    Plan { id, files, categories }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn entries(plan: &Plan) -> Vec<Value> {
    plan.files
        .iter()
        .map(|file| json!({"path": file.path, "bytes": file.bytes.len(), "sha256": hex(&Sha256::digest(&file.bytes)), "what": file.what}))
        .collect()
}

fn described(kind: &str, id: &str, plan: &Plan) -> Value {
    json!({
        "schema": SCHEMA,
        "profile": PROFILE,
        "revision": REVISION,
        "plan": plan.id,
        "run": {"kind": kind, "id": id},
        "files": entries(plan),
        "categories": plan.categories,
        "integrity": INTEGRITY,
    })
}

fn archive(kind: &str, id: &str, plan: &Plan) -> Result<Vec<u8>, String> {
    let manifest = format!("{}\n", serde_json::to_string_pretty(&described(kind, id, plan)).map_err(|e| e.to_string())?);
    let mut readme = format!("APIARY internal handoff: {kind} {id}\nProfile {PROFILE}, revision {REVISION}.\n{INTEGRITY}\n\nThis is not the full run data. manifest.json says what was left out and why.\n\nContents:\n");
    for file in &plan.files {
        readme += &format!("  {}  ({})\n", file.path, file.what);
    }
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let own = [("manifest.json", manifest.as_bytes()), ("README.txt", readme.as_bytes())];
    for (name, body) in plan.files.iter().map(|file| (file.path, file.bytes.as_slice())).chain(own) {
        zip.start_file(name, options).map_err(|e| e.to_string())?;
        zip.write_all(body).map_err(|e| e.to_string())?;
    }
    zip.finish().map(std::io::Cursor::into_inner).map_err(|e| e.to_string())
}

/// The plan for one run as it is now, for a reader who may read it.
async fn current(
    state: &AppState,
    headers: HeaderMap,
    verified: Option<axum::Extension<crate::trust::VerifiedActor>>,
    kind: &str,
    id: &str,
) -> Result<Plan, (StatusCode, String)> {
    let record = crate::run_zip::read_record(state.clone(), headers, verified, kind, id).await?;
    // Without the list of what is never passed on, nothing is.
    let hidden = canary_values::current(state).await.map_err(|_| (StatusCode::BAD_GATEWAY, "the bundle could not be prepared".to_owned()))?;
    Ok(plan(kind, id, &record, &hidden, &Own::configured(), REVISION))
}

#[utoipa::path(
    get,
    path = "/api/v1/run-reports/{kind}/{id}/handoff",
    summary = "What the reduced bundle for an internal handoff would hold and leave out (APIARY#4700), with the plan's id. Any signed-in reader of the run. No file content is returned.",
    params(
        ("kind" = inline(String), Path, description = "sandbox (a sandbox job id) or cape (a CAPE SHA-256)."),
        ("id" = inline(String), Path, description = "The run's key."),
    ),
    responses(
        (status = 200, description = "The plan.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed a read.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<axum::Extension<crate::trust::VerifiedActor>>,
    Path((kind, id)): Path<(String, String)>,
) -> Response {
    match current(&state, headers, verified, &kind, &id).await {
        Ok(plan) => axum::Json(described(&kind, &id, &plan)).into_response(),
        Err(refused) => refused.into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct Approved {
    #[serde(default)]
    plan: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/run-reports/{kind}/{id}/handoff/zip",
    summary = "The reduced bundle of a previewed plan (APIARY#4700). The reader's permission is checked again; the download is written to the audit trail.",
    params(
        ("kind" = inline(String), Path, description = "sandbox (a sandbox job id) or cape (a CAPE SHA-256)."),
        ("id" = inline(String), Path, description = "The run's key."),
        ("plan" = inline(String), Query, description = "The plan id the preview gave."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "The zip.", body = Vec<u8>, content_type = "application/zip"),
        (status = 400, description = "No plan id, or no operator.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such run.", body = String, content_type = "text/plain"),
        (status = 409, description = "The run or the rules changed since the preview.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed a read.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn download(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<axum::Extension<crate::trust::VerifiedActor>>,
    Path((kind, id)): Path<(String, String)>,
    Query(approved): Query<Approved>,
) -> Response {
    let Ok(actor) = crate::workbench_api::require_actor(&headers) else {
        return (StatusCode::BAD_REQUEST, "the operator is not named").into_response();
    };
    if approved.plan.is_empty() {
        return (StatusCode::BAD_REQUEST, "preview the bundle first").into_response();
    }
    let subject = verified.as_ref().map(|v| v.0.subject.clone()).unwrap_or_default();
    let plan = match current(&state, headers, verified, &kind, &id).await {
        Ok(plan) => plan,
        Err(refused) => return refused.into_response(),
    };
    if approved.plan != plan.id {
        return (StatusCode::CONFLICT, "the run or the rules changed since the preview; preview the bundle again").into_response();
    }
    let zip = match archive(&kind, &id, &plan) {
        Ok(zip) => zip,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "the bundle could not be written").into_response(),
    };
    state.audit.log(crate::audit::AuditEvent {
        actor_subject: subject,
        actor_username: actor,
        action: "run.handoff_downloaded".into(),
        fields: vec![kind.clone(), id.clone(), plan.id.clone()],
        result: "success".into(),
        ..Default::default()
    });
    (
        [
            (header::CONTENT_TYPE, "application/zip".to_owned()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}-handoff.zip\"", crate::run_zip::safe_name(&id))),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        zip,
    )
        .into_response()
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod tests;
