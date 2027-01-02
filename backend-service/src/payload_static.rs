//! `GET /api/v1/payloads/{hash}/static` (apiary-dashboard#596): one payload's
//! whole static analysis, in one read, written out for the dashboard's
//! Static tab.
//!
//! The tab used to show the hex preview and two panels of the legacy
//! static-analysis document, which no longer exists, so it showed nothing of
//! what the analyzers found. This gathers every static record of the sample
//! and answers it as display regions (display_regions.rs):
//!
//! - the file: type, MIME, platform, size, SHA-256, and SHA-1 and MD5 over
//!   the mirrored bytes, the fuzzy hashes when Static tools or Ghidra ran,
//!   capture facts;
//! - the first 512 bytes as a hex dump;
//! - risk, entropy and packing (the newest deterministic Workbench run);
//! - its rule matches and indicators;
//! - YARA, each matched rule with its namespace, author, reference and
//!   licence, and the rule release it was scanned with;
//! - the printable strings (ASCII and UTF-16LE, six characters or more),
//!   a page at a time (`strings_page`);
//! - from the Ghidra / Static tools document: FLOSS, capa (capabilities,
//!   ATT&CK, MBC), LIEF structure and sections, embedded artifacts, crypto
//!   constants, the Ghidra run and the AI triage.
//!
//! A region with no record carries the sentence that says so. Nothing here
//! runs or unpacks the sample: it reads Elasticsearch, and the bytes from the
//! payload-bytes mirror (at most 32 MB, the mirror's own cap).

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Digest;

use crate::contract;
use crate::display::{self, TimeDisplay};
use crate::display_regions::{kept_note, Column, List, Pager, Region, Row, Table};
use crate::trust::VerifiedActor;
use crate::AppState;

/// Strings per page.
pub const STRINGS_PAGE: usize = 100;
/// The shortest run of printable characters that counts as a string.
const MIN_STRING: usize = 6;
/// Strings are read over at most this many bytes of the sample.
const STRINGS_SCAN_CAP: usize = 16 << 20;
/// Strings kept for paging; the total still counts every one.
const STRINGS_KEEP: usize = 100_000;
/// A string longer than this is shown cut, with its length.
const STRING_SHOWN: usize = 400;
/// Hex preview bytes.
const PREVIEW_BYTES: usize = crate::canary_values::DUMPED;
/// The Ghidra document's fields this page never shows (large and served by
/// the Ghidra tab): the function bodies, memory, types and globals.
const GHIDRA_EXCLUDES: [&str; 6] =
    ["ghidra.functions", "ghidra.memory_map", "ghidra.types", "ghidra.globals", "ghidra.annotations", "ghidra.revdeck*"];

#[derive(Deserialize, Default, Debug)]
pub struct StaticQuery {
    #[serde(default)]
    pub strings_page: Option<usize>,
    /// The IANA zone the browser reports, for the "browser" time-zone preference.
    #[serde(default)]
    pub tz: Option<String>,
}

/// Everything read for one payload; each part is absent when it has no record.
#[derive(Default, Debug)]
pub struct Sources {
    pub hash: String,
    pub inventory: Option<Value>,
    pub bytes: Option<Vec<u8>>,
    /// The size the mirror records (the file's size).
    pub size_bytes: u64,
    pub yara: Option<Value>,
    pub ghidra: Option<Value>,
    /// The newest result of a run of the static tools alone, laid out like a
    /// Ghidra document's static part (`standalone_result`).
    pub statictools: Option<Value>,
    /// The newest Workbench deterministic card (payload_detail.rs).
    pub workbench: Option<Value>,
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn or_dash(value: &str) -> String {
    if value.trim().is_empty() { display::UNKNOWN_TIME.to_string() } else { value.to_string() }
}

fn yes_no(value: &Value) -> String {
    match value.as_bool() {
        Some(true) => "Yes".into(),
        Some(false) => "No".into(),
        None => display::UNKNOWN_TIME.into(),
    }
}

fn strings_of(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn count_of(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

/// `0x10a0`.
fn hex_offset(offset: u64) -> String {
    format!("0x{offset:x}")
}

/// A string from the sample as a cell shows it: cut past STRING_SHOWN characters.
pub(crate) fn shown_string(value: &str) -> String {
    let value = crate::canary_values::blank_now(value);
    if value.chars().count() <= STRING_SHOWN {
        return value.into_owned();
    }
    let cut: String = value.chars().take(STRING_SHOWN).collect();
    format!("{cut}… ({} characters)", display::count(value.chars().count() as u64))
}

/// One printable string in the sample.
#[derive(Debug, Clone, PartialEq)]
pub struct FoundString {
    pub offset: u64,
    pub encoding: &'static str,
    pub value: String,
}

fn printable(byte: u8) -> bool {
    byte == b'\t' || (0x20..0x7f).contains(&byte)
}

/// The printable runs in `data`: ASCII, and UTF-16LE (a printable byte and a
/// zero, repeated), each at least MIN_STRING characters, in offset order. At
/// most STRINGS_KEEP are kept; the count is of all of them.
pub fn extract_strings(data: &[u8]) -> (Vec<FoundString>, usize) {
    let data = &data[..data.len().min(STRINGS_SCAN_CAP)];
    let mut found = Vec::new();
    let mut total = 0usize;
    let mut keep = |offset: usize, encoding: &'static str, value: String, found: &mut Vec<FoundString>| {
        total += 1;
        if found.len() < STRINGS_KEEP {
            found.push(FoundString { offset: offset as u64, encoding, value });
        }
    };
    // ASCII runs.
    let mut start = None;
    for (index, &byte) in data.iter().chain(std::iter::once(&0u8)).enumerate() {
        match (printable(byte) && index < data.len(), start) {
            (true, None) => start = Some(index),
            (false, Some(from)) => {
                if index - from >= MIN_STRING {
                    keep(from, "ASCII", String::from_utf8_lossy(&data[from..index]).into_owned(), &mut found);
                }
                start = None;
            }
            _ => {}
        }
    }
    // UTF-16LE runs, at either alignment.
    for parity in 0..2 {
        let mut run_start: Option<usize> = None;
        let mut chars = String::new();
        let mut index = parity;
        while index + 1 < data.len() + 2 {
            let pair = data.get(index).copied().zip(data.get(index + 1).copied());
            match pair {
                Some((low, 0)) if printable(low) => {
                    run_start.get_or_insert(index);
                    chars.push(low as char);
                }
                _ => {
                    if let Some(from) = run_start.take() {
                        if chars.chars().count() >= MIN_STRING {
                            keep(from, "UTF-16LE", std::mem::take(&mut chars), &mut found);
                        }
                    }
                    chars.clear();
                }
            }
            index += 2;
        }
    }
    found.sort_by_key(|s| (s.offset, s.encoding));
    (found, total)
}

fn file_region(src: &Sources, time: &TimeDisplay) -> Region {
    let mut region = Region::new("file", "File").description("What the file is, its hashes, and how it was captured.");
    let inv = src.inventory.as_ref();
    let field = |key: &str| inv.map(|v| text(&v[key]).to_string()).unwrap_or_default();
    let magic = src.workbench.as_ref().map(|w| text(&w["result"]["magic"]).to_string()).unwrap_or_default();
    region.fact("File type", or_dash(&if field("Kind").is_empty() { magic.clone() } else { field("Kind") }));
    if !magic.is_empty() {
        region.fact("Magic", magic);
    }
    region.fact("MIME", or_dash(&field("MIME")));
    region.fact("Platform", or_dash(&field("Platform")));
    let size = inv.and_then(|v| v["Size"].as_u64()).filter(|s| *s > 0).unwrap_or(src.size_bytes);
    region.fact(
        "Size",
        if size > 0 { format!("{} bytes ({})", display::count(size), display::bytes(size)) } else { display::UNKNOWN_TIME.into() },
    );
    region.code_fact("SHA-256", src.hash.clone());
    match &src.bytes {
        Some(bytes) if bytes.len() as u64 == src.size_bytes && !bytes.is_empty() => {
            region.code_fact("SHA-1", hex(&sha1::Sha1::digest(bytes)));
            region.code_fact("MD5", hex(&md5::Md5::digest(bytes)));
        }
        Some(bytes) => region.fact(
            "SHA-1 and MD5",
            format!("Not computed: the store mirrors {} of {} bytes", display::count(bytes.len() as u64), display::count(src.size_bytes)),
        ),
        None => region.fact("SHA-1 and MD5", "Not computed: the sample's bytes are not in the store"),
    }
    if let Some((_, g)) = static_tools(src) {
        let fuzzy = &g["ghidra"]["fuzzy_hashes"];
        for (label, key) in [("ssdeep", "ssdeep"), ("TLSH", "tlsh")] {
            let value = text(&fuzzy[key]);
            let error = text(&fuzzy[format!("{key}_error")]);
            if !value.is_empty() {
                region.code_fact(label, value);
            } else if !error.is_empty() {
                region.fact(label, format!("Not computed: {error}"));
            }
        }
    }
    if inv.is_some() {
        let sources = inv.map(|v| strings_of(&v["Sources"])).unwrap_or_default();
        region.fact("Captured by", or_dash(&sources.join(", ")));
        region.fact("First captured", time.absolute(&field("MtimeUTC")));
        region.fact("Copies", display::count(inv.map(|v| count_of(&v["Copies"])).unwrap_or(0)));
        region.fact("Analysis path", or_dash(&field("AnalysisPath")));
    } else {
        region.text.push("The captured file is not in the store; the analyses recorded for its hash are shown.".into());
    }
    region
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn preview_region(src: &Sources) -> Region {
    match &src.bytes {
        Some(bytes) if !bytes.is_empty() => {
            let shown = bytes.len().min(PREVIEW_BYTES);
            let mut region = Region::new("preview", format!("Hex / ASCII, first {} bytes", display::count(shown as u64)));
            region.code_block = crate::payload_detail::hexdump(&bytes[..shown]).join("\n");
            region
        }
        _ => Region::absent("preview", "Hex / ASCII", "The sample's bytes are not in the store, so there is no preview."),
    }
}

/// Rule names that name a packer, from the YARA matches.
fn packer_matches(yara: &[String]) -> Vec<String> {
    const PACKERS: [&str; 12] =
        ["pack", "upx", "aspack", "mpress", "themida", "vmprotect", "petite", "nspack", "enigma", "obsidium", "pecompact", "fsg"];
    yara.iter().filter(|name| PACKERS.iter().any(|p| name.to_lowercase().contains(p))).cloned().collect()
}

fn risk_region(src: &Sources, yara_names: &[String], time: &TimeDisplay) -> Region {
    let title = "Risk, entropy and packing";
    let Some(card) = &src.workbench else {
        return Region::absent("risk", title, "No deterministic analysis has run on this payload yet.");
    };
    let result = &card["result"];
    let mut region = Region::new("risk", title)
        .description("The newest deterministic Workbench run: hashes, type, entropy, IOC extraction, rules and YARA. The sample is never executed.");
    region.fact("Run", format!("{} · {} · {}", text(&card["run_id"]), or_dash(text(&card["state"])), time.absolute(text(&card["created_at"]))));
    if result.is_null() {
        region.text.push(format!("{}. This run was recorded before the full result was kept.", or_dash(text(&card["summary"]))));
        return region;
    }
    region.fact("Risk", format!("{} / 100 ({})", result["risk_score"].as_i64().unwrap_or(0), or_dash(text(&result["risk_level"]))));
    region.fact("Entropy", format!("{:.2} bits per byte", result["entropy"].as_f64().unwrap_or(0.0)));
    region.fact(
        "Packing",
        if result["packed_likely"].as_bool() == Some(true) {
            "Likely packed or encrypted (entropy 7.2 or more)".to_string()
        } else {
            "Not packed-like (entropy under 7.2)".to_string()
        },
    );
    let packers = packer_matches(yara_names);
    region.fact("Packer signatures", if packers.is_empty() { "None matched".into() } else { packers.join(", ") });
    region.fact("Unpacking", "Not recorded for this payload");
    region.fact(
        "Read",
        if result["truncated"].as_bool() == Some(true) { "The first 16 MB (the file is larger)".to_string() } else { "The whole file".to_string() },
    );
    region
}

fn rules_region(src: &Sources) -> Region {
    let title = "Rule matches";
    let Some(result) = src.workbench.as_ref().map(|w| &w["result"]).filter(|r| !r.is_null()) else {
        return Region::absent("rules", title, "No deterministic analysis result is kept for this payload.");
    };
    let rows: Vec<Row> = result["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, rule)| {
            Row::new(
                format!("{i}"),
                vec![
                    ("name", text(&rule["name"]).to_string()),
                    ("severity", or_dash(text(&rule["severity"]))),
                    ("description", text(&rule["description"]).to_string()),
                ],
            )
        })
        .collect();
    let mut region = Region::new("rules", format!("{title} ({})", rows.len()));
    region.tables.push(
        Table::new("rules", "", vec![Column::code("name", "Rule"), Column::narrow("severity", "Severity"), Column::text("description", "Description")], rows)
            .empty("No rule matched."),
    );
    region
}

fn indicators_region(src: &Sources) -> Region {
    let title = "Indicators";
    let Some(result) = src.workbench.as_ref().map(|w| &w["result"]).filter(|r| !r.is_null()) else {
        return Region::absent("indicators", title, "No deterministic analysis result is kept for this payload.");
    };
    let iocs = strings_of(&result["iocs"]);
    let mut region = Region::new("indicators", format!("{title} ({})", display::count(iocs.len() as u64)))
        .description("URLs, addresses and domains the deterministic analysis extracted from the bytes.");
    region.lists.push(List::new("iocs", "", iocs, true).empty("No indicators found."));
    region
}

/// The YARA match names: the scanner's document, else the deterministic run's.
fn yara_names(src: &Sources) -> Vec<String> {
    let from_doc = src.yara.as_ref().map(|d| strings_of(&d["yara"]["matches"])).unwrap_or_default();
    if !from_doc.is_empty() {
        return from_doc;
    }
    src.workbench.as_ref().map(|w| strings_of(&w["result"]["yara_matches"])).unwrap_or_default()
}

fn yara_region(src: &Sources, time: &TimeDisplay) -> Region {
    let title = "YARA";
    let names = yara_names(src);
    let Some(doc) = &src.yara else {
        if names.is_empty() {
            return Region::absent("yara", title, "No YARA scan is recorded for this payload.");
        }
        let mut region = Region::new("yara", format!("{title} ({})", names.len()));
        region.lists.push(List::new("matches", "Matched rules (from the deterministic run)", names, true));
        return region;
    };
    let details = doc["yara"]["match_details"].as_array().cloned().unwrap_or_default();
    let rows: Vec<Row> = if details.is_empty() {
        names.iter().enumerate().map(|(i, n)| Row::new(format!("{i}"), vec![("rule", n.clone())])).collect()
    } else {
        details
            .iter()
            .enumerate()
            .map(|(i, d)| {
                Row::new(
                    format!("{i}"),
                    vec![
                        ("rule", text(&d["rule"]).to_string()),
                        ("namespace", or_dash(text(&d["namespace"]))),
                        ("author", or_dash(text(&d["author"]))),
                        ("description", or_dash(text(&d["description"]))),
                        ("reference", or_dash(text(&d["reference"]))),
                        ("license", or_dash(text(&d["license"]))),
                    ],
                )
            })
            .collect()
    };
    let mut region = Region::new("yara", format!("{title} ({})", rows.len()));
    let report = &doc["report"];
    region.fact("Scanned", time.absolute(text(&doc["yara"]["scanned_at"])));
    region.fact("Rule release", or_dash(text(&report["rules_release_version"])));
    let active = report["rules_release"]["active_total"].as_u64();
    if let Some(active) = active {
        region.fact("Rules in the release", display::count(active));
    }
    region.fact("YARA version", or_dash(text(&report["rules_release"]["yara_version"])));
    let errors = strings_of(&report["errors"]);
    if !errors.is_empty() {
        region.lists.push(List::new("errors", "Scan errors", errors, true));
    }
    region.tables.push(
        Table::new(
            "matches",
            "",
            vec![
                Column::code("rule", "Rule"),
                Column::narrow("namespace", "Namespace"),
                Column::narrow("author", "Author"),
                Column::text("description", "Description"),
                Column::text("reference", "Reference"),
                Column::narrow("license", "Licence"),
            ],
            rows,
        )
        .empty("No rule matched."),
    );
    region
}

fn strings_region(src: &Sources, page: usize) -> Region {
    let title = "Strings";
    let Some(bytes) = src.bytes.as_ref().filter(|b| !b.is_empty()) else {
        return Region::absent("strings", title, "The sample's bytes are not in the store, so no strings were read.");
    };
    let (found, total) = extract_strings(bytes);
    let pages = found.len().div_ceil(STRINGS_PAGE).max(1);
    let page = page.clamp(1, pages);
    let from = (page - 1) * STRINGS_PAGE;
    let rows: Vec<Row> = found
        .iter()
        .skip(from)
        .take(STRINGS_PAGE)
        .map(|s| {
            Row::new(
                format!("{}-{}", s.offset, s.encoding),
                vec![("offset", hex_offset(s.offset)), ("encoding", s.encoding.to_string()), ("value", shown_string(&s.value))],
            )
        })
        .collect();
    let shown_to = from + rows.len();
    let mut region = Region::new("strings", format!("{title} ({})", display::count(total as u64))).description(format!(
        "Printable ASCII and UTF-16LE runs of {MIN_STRING} or more characters{}.",
        if bytes.len() > STRINGS_SCAN_CAP { ", in the first 16 MB" } else { "" }
    ));
    let mut table = Table::new(
        "strings",
        "",
        vec![Column::number("offset", "Offset"), Column::narrow("encoding", "Encoding"), Column::code("value", "String")],
        rows,
    )
    .empty("No printable strings of six or more characters.");
    if total > found.len() {
        table = table.note(format!("The first {} strings are listed.", display::count(found.len() as u64)));
    }
    region.tables.push(table);
    region.pager = Some(Pager {
        param: "strings_page",
        page,
        pages,
        size: STRINGS_PAGE,
        total: found.len(),
        range_text: if found.is_empty() {
            "No strings".into()
        } else {
            format!("{}–{} of {} strings", display::count(from as u64 + 1), display::count(shown_to as u64), display::count(found.len() as u64))
        },
    });
    region
}

const NO_STATICTOOLS: &str = "No Static tools or Ghidra run has analysed this payload.";
const NO_GHIDRA: &str = "No Ghidra run has analysed this payload.";

/// The static part of a static tools result (`_statictools.json`, mirrored as
/// an artifact), under the names a Ghidra document gives the same values.
fn standalone_result(artifact: &Value) -> Option<Value> {
    let result: Value = serde_json::from_slice(&decode(artifact)?).ok()?;
    let mut tools = result["statictools"].as_object()?.clone();
    for key in ["completed_at", "exit_status", "error", "static_stages", "static_coverage"] {
        if let Some(value) = result.get(key) {
            tools.insert(key.into(), value.clone());
        }
    }
    Some(json!({"ghidra": tools}))
}

/// Whether a result holds the value of any of the static tools.
fn holds_values(doc: &Value) -> bool {
    ["lief", "floss", "capa", "fuzzy_hashes"].iter().any(|key| !doc["ghidra"][key].is_null())
}

fn finished(doc: &Value) -> &str {
    text(&doc["ghidra"]["completed_at"])
}

/// The result the static tools' regions show: of the Ghidra run and the static
/// tools run, the one that finished last. A later one that holds no value hides
/// no earlier finding.
fn static_tools(src: &Sources) -> Option<(&'static str, &Value)> {
    let says = |doc: &&Value| holds_values(doc) || !doc["ghidra"]["static_stages"].is_null();
    let rank = |doc: &Value| (holds_values(doc), finished(doc).to_string());
    let ghidra = src.ghidra.as_ref().filter(says).map(|doc| ("Ghidra run", doc));
    let alone = src.statictools.as_ref().filter(says).map(|doc| ("Static tools run", doc));
    match (ghidra, alone) {
        (Some(a), Some(b)) if rank(b.1) > rank(a.1) => Some(b),
        (a, b) => a.or(b),
    }
}

/// Which run the tools' results come from, and how far each stage got (APIARY#5382).
fn stages_region(src: &Sources, time: &TimeDisplay) -> Region {
    let title = "Static tools stages";
    let Some((from, doc)) = static_tools(src) else { return Region::absent("statictools", title, NO_STATICTOOLS) };
    let result = &doc["ghidra"];
    let mut region = Region::new("statictools", title).description("Which run the results of capa, FLOSS, LIEF and the fuzzy hashes come from, and how far each got.");
    region.fact("From", from);
    region.fact("Completed", time.absolute(text(&result["completed_at"])));
    region.fact("Coverage", or_dash(text(&result["static_coverage"])));
    if let Some(error) = result["error"].as_str().filter(|e| !e.is_empty()) {
        region.fact("Error", error);
    }
    if let Some(later) = src.statictools.as_ref().filter(|later| finished(later) > finished(doc)) {
        let error = text(&later["ghidra"]["error"]);
        let outcome = if error.is_empty() { "no result" } else { error };
        region.fact("Later Static tools run", format!("{}: {outcome}", time.absolute(finished(later))));
    }
    let rows: Vec<Row> = [("lief", "LIEF"), ("fuzzy_hashes", "Fuzzy hashes"), ("capa", "capa"), ("floss", "FLOSS")]
        .into_iter()
        .filter_map(|(key, name)| {
            let stage = result["static_stages"][key].as_object().map(|_| &result["static_stages"][key])?;
            let failed = &stage["refresh_failure"];
            let mut reason = text(&stage["reason"]).to_string();
            if let Some(at) = failed["observed_at"].as_str() {
                reason = format!("Refresh failed {}: {}", time.absolute(at), or_dash(text(&failed["reason"])));
            }
            Some(Row::new(
                key,
                vec![
                    ("stage", name.to_string()),
                    ("state", or_dash(text(&stage["state"])).replace('_', " ")),
                    ("established", stage["observed_at"].as_str().map(|at| time.absolute(at)).unwrap_or_else(|| display::UNKNOWN_TIME.into())),
                    ("tool", or_dash(text(&stage["tool"]))),
                    ("reason", or_dash(&reason)),
                ],
            ))
        })
        .collect();
    region.tables.push(
        Table::new(
            "stages",
            "Stages",
            vec![Column::text("stage", "Stage"), Column::narrow("state", "State"), Column::text("established", "Established"), Column::code("tool", "Tool"), Column::text("reason", "Reason")],
            rows,
        )
        .empty("The run recorded no stages."),
    );
    region
}

/// Why a tool recorded no result for this sample: it declined the input
/// (`unsupported`) or failed (`error`), as Static tools writes it.
fn declined(tool: &str, record: &Value) -> Option<String> {
    let unsupported = text(&record["unsupported"]);
    let error = text(&record["error"]);
    match (unsupported.is_empty(), error.is_empty()) {
        (false, _) => Some(format!("{tool} does not cover this sample: {unsupported}.")),
        (true, false) => Some(format!("{tool} failed on this sample: {error}.")),
        _ => None,
    }
}

/// Why a stage has no value, from its own record (#4667). `None` for results
/// from before those records: their coverage is unknown.
fn no_value(tool: &str, stage: &Value) -> Option<String> {
    let reason = or_dash(text(&stage["reason"]));
    match text(&stage["state"]) {
        "transient_failure" => Some(format!("{tool} did not finish on this sample: {reason}. This is not an empty result; a new Static tools run tries again.")),
        "permanent_failure" => Some(format!("{tool} failed on this sample: {reason}.")),
        "unsupported" => Some(format!("{tool} does not cover this sample: {reason}.")),
        "disabled" => Some(format!("{tool} was switched off when this sample was analysed.")),
        _ => None,
    }
}

/// When a stage was established and by what, and whether a later try failed.
fn stage_facts(region: &mut Region, stage: &Value, time: &TimeDisplay) {
    if let Some(at) = stage["observed_at"].as_str() {
        region.fact("Established", time.absolute(at));
        region.fact("Tool", or_dash(text(&stage["tool"])));
    }
    let failed = &stage["refresh_failure"];
    if let Some(at) = failed["observed_at"].as_str() {
        region.fact("Refresh failed", format!("{}: {}", time.absolute(at), or_dash(text(&failed["reason"]))));
    }
}

fn floss_region(ghidra: Option<&Value>, time: &TimeDisplay) -> Region {
    let title = "Decoded strings (FLOSS)";
    let Some(g) = ghidra else { return Region::absent("floss", title, NO_STATICTOOLS) };
    let floss = &g["ghidra"]["floss"];
    if floss.is_null() {
        let why = no_value("FLOSS", &g["ghidra"]["static_stages"]["floss"]);
        return Region::absent("floss", title, why.unwrap_or_else(|| "The analysis recorded no FLOSS result.".into()));
    }
    if let Some(why) = declined("FLOSS", floss) {
        return Region::absent("floss", title, why);
    }
    let mut region = Region::new("floss", title).description("Strings FLOSS recovered: decoded at run time, built on the stack, tight loops, and the static strings.");
    stage_facts(&mut region, &g["ghidra"]["static_stages"]["floss"], time);
    for (key, caption) in [("decoded_strings", "Decoded"), ("stack_strings", "Stack"), ("tight_strings", "Tight"), ("static_strings", "Static")] {
        let items = strings_of(&floss[key]);
        let total = floss[format!("{key}_total")].as_u64().unwrap_or(items.len() as u64);
        let note = kept_note(items.len(), total, "the analyzer");
        region.lists.push(
            List::new(key, format!("{caption} ({})", display::count(total)), items.iter().map(|s| shown_string(s)).collect(), true)
                .note(note)
                .empty("None."),
        );
    }
    region
}

fn capa_region(ghidra: Option<&Value>, time: &TimeDisplay) -> Region {
    let title = "Capabilities (capa)";
    let Some(g) = ghidra else { return Region::absent("capa", title, NO_STATICTOOLS) };
    let capa = &g["ghidra"]["capa"];
    if capa.is_null() {
        let why = no_value("capa", &g["ghidra"]["static_stages"]["capa"]);
        return Region::absent("capa", title, why.unwrap_or_else(|| "The analysis recorded no capa result.".into()));
    }
    if let Some(why) = declined("capa", capa) {
        return Region::absent("capa", title, why);
    }
    let mut region = Region::new("capa", title).description("What the code can do, matched by capa's rules, with the ATT&CK techniques and MBC behaviours they map to.");
    stage_facts(&mut region, &g["ghidra"]["static_stages"]["capa"], time);
    region.fact("Format", or_dash(text(&capa["format"])));
    region.fact("Architecture", or_dash(text(&capa["arch"])));
    region.fact("OS", or_dash(text(&capa["os"])));
    let caps: Vec<Row> = capa["capabilities"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, c)| {
            Row::new(
                format!("{i}"),
                vec![
                    ("name", text(&c["name"]).to_string()),
                    ("namespace", or_dash(text(&c["namespace"]))),
                    ("matches", display::count(count_of(&c["matches"]))),
                ],
            )
        })
        .collect();
    let mut table = Table::new(
        "capabilities",
        format!("Capabilities ({})", caps.len()),
        vec![Column::text("name", "Capability"), Column::code("namespace", "Namespace"), Column::number("matches", "Matches")],
        caps,
    )
    .empty("No capability matched.");
    if capa["capabilities_truncated"].as_bool() == Some(true) {
        table = table.note("The analyzer kept part of the list.");
    }
    region.tables.push(table);
    let attack: Vec<Row> = capa["attack"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, a)| {
            let technique = match text(&a["subtechnique"]) {
                "" => text(&a["technique"]).to_string(),
                sub => format!("{}: {sub}", text(&a["technique"])),
            };
            Row::new(format!("{i}"), vec![("id", text(&a["id"]).to_string()), ("tactic", or_dash(text(&a["tactic"]))), ("technique", technique)])
        })
        .collect();
    region.tables.push(
        Table::new(
            "attack",
            format!("ATT&CK ({})", attack.len()),
            vec![Column::code("id", "ID"), Column::narrow("tactic", "Tactic"), Column::text("technique", "Technique")],
            attack,
        )
        .empty("No ATT&CK technique."),
    );
    let mbc: Vec<Row> = capa["mbc"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, m)| {
            Row::new(
                format!("{i}"),
                vec![
                    ("id", text(&m["id"]).to_string()),
                    ("objective", or_dash(text(&m["objective"]))),
                    ("behavior", or_dash(text(&m["behavior"]))),
                    ("method", or_dash(text(&m["method"]))),
                ],
            )
        })
        .collect();
    region.tables.push(
        Table::new(
            "mbc",
            format!("MBC ({})", mbc.len()),
            vec![Column::code("id", "ID"), Column::narrow("objective", "Objective"), Column::text("behavior", "Behaviour"), Column::text("method", "Method")],
            mbc,
        )
        .empty("No MBC behaviour."),
    );
    region
}

fn structure_region(ghidra: Option<&Value>, time: &TimeDisplay) -> Region {
    let title = "Structure (LIEF)";
    let Some(g) = ghidra else { return Region::absent("structure", title, NO_STATICTOOLS) };
    let lief = &g["ghidra"]["lief"];
    if lief.is_null() {
        let why = no_value("LIEF", &g["ghidra"]["static_stages"]["lief"]);
        return Region::absent("structure", title, why.unwrap_or_else(|| "The analysis recorded no LIEF result.".into()));
    }
    if let Some(why) = declined("LIEF", lief) {
        return Region::absent("structure", title, why);
    }
    let mut region = Region::new("structure", title).description("The executable's headers, sections and linked libraries, as LIEF parsed them.");
    stage_facts(&mut region, &g["ghidra"]["static_stages"]["lief"], time);
    region.fact("Format", or_dash(text(&lief["format"])));
    region.fact("Architecture", or_dash(text(&lief["architecture"])));
    region.code_fact("Entry point", or_dash(text(&lief["entrypoint"])));
    region.fact("Position independent", yes_no(&lief["is_pie"]));
    region.fact("Stripped", yes_no(&lief["stripped"]));
    if !lief["is_dll"].is_null() {
        region.fact("DLL", yes_no(&lief["is_dll"]));
    }
    if let Some(stamp) = lief["compile_timestamp"].as_i64().filter(|s| *s > 0) {
        let iso = chrono::DateTime::from_timestamp(stamp, 0).map(|t| t.to_rfc3339()).unwrap_or_default();
        region.fact("Compile timestamp", time.absolute(&iso));
    }
    region.fact("Sections", display::count(count_of(&lief["section_count"])));
    let sections: Vec<Row> = lief["sections"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, s)| {
            Row::new(
                format!("{i}"),
                vec![
                    ("name", text(&s["name"]).to_string()),
                    ("size", display::count(count_of(&s["size"]))),
                    ("entropy", s["entropy"].as_f64().map(|e| format!("{e:.2}")).unwrap_or_else(|| display::UNKNOWN_TIME.into())),
                ],
            )
        })
        .collect();
    let mut table = Table::new(
        "sections",
        "Sections",
        vec![Column::code("name", "Section"), Column::number("size", "Size (bytes)"), Column::number("entropy", "Entropy")],
        sections,
    )
    .empty("No sections listed.");
    if lief["sections_truncated"].as_bool() == Some(true) {
        table = table.note("The analyzer kept part of the list.");
    }
    region.tables.push(table);
    signatures(&mut region, &lief["authenticode"], time);
    region.lists.push(List::new("libraries", "Libraries", strings_of(&lief["libraries"]), true).empty("No linked libraries."));
    region
}

/// The embedded signatures (#4668): who signed and whether each signature
/// still covers the file. Never that a signer is trusted: nothing checks that.
fn signatures(region: &mut Region, authenticode: &Value, time: &TimeDisplay) {
    let state = match text(&authenticode["state"]) {
        "" => return,
        "none" => "None embedded. The file could still be signed through a Windows catalog.".to_string(),
        "malformed" => "A certificate table is present but cannot be read.".to_string(),
        "failed" => format!("Could not be read: {}", or_dash(text(&authenticode["error"]))),
        _ => "Embedded. Trust in the signer, revocation and timestamps were not checked.".to_string(),
    };
    region.fact("Signature", state);
    let found = authenticode["signatures"].as_array().cloned().unwrap_or_default();
    if found.is_empty() {
        return;
    }
    let rows: Vec<Row> = found
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let integrity = match text(&s["integrity"]) {
                "intact" => "Covers this file".to_string(),
                "digest_mismatch" => "File changed after signing".to_string(),
                "unsupported" => "Not checked: unsupported algorithm".to_string(),
                _ => format!("Invalid: {}", or_dash(&strings_of(&s["failed_checks"]).join(", "))),
            };
            Row::new(
                format!("{i}"),
                vec![
                    ("signer", or_dash(text(&s["signer"]["subject"]))),
                    ("integrity", integrity),
                    ("fingerprint", or_dash(text(&s["signer"]["sha256"]))),
                    ("claimed", s["claimed_signing_time"].as_str().map(|t| time.absolute(t)).unwrap_or_else(|| display::UNKNOWN_TIME.into())),
                ],
            )
        })
        .collect();
    let mut table = Table::new(
        "signatures",
        format!("Signatures ({})", rows.len()),
        vec![
            Column::text("signer", "Signer name (as claimed)"),
            Column::text("integrity", "Integrity"),
            Column::code("fingerprint", "Certificate SHA-256"),
            Column::narrow("claimed", "Claimed signing time"),
        ],
        rows,
    );
    if authenticode["truncated"].as_bool() == Some(true) {
        table = table.note("The file carries more signatures than were read.");
    }
    region.tables.push(table);
}

/// What happened to one nested file, in words (#4672).
fn nested_outcome(child: &Value) -> String {
    let analysis = match text(&child["analysis"]) {
        "" => return "Not recorded".into(),
        "analysed" => "Analysed",
        "reused" => return "Same content as an entry already analysed".into(),
        "failed" => "Analysis failed",
        "not_written" => "Analysed, but its own result could not be saved",
        "node_limit" => return "Stored, not analysed: limit of files per sample".into(),
        "unsupported_kind" => return "Listed only".into(),
        _ if child["storage"] == "integrity_failure" => return "Not stored: bytes did not match their hash".into(),
        _ => return "Not stored".into(),
    };
    match text(&child["traversal"]) {
        "depth_limit" => format!("{analysis}; not searched further: depth limit"),
        "failed" => format!("{analysis}; the search inside it failed"),
        _ => analysis.into(),
    }
}

fn embedded_region(ghidra: Option<&Value>) -> Region {
    let title = "Embedded artifacts";
    let Some(g) = ghidra else { return Region::absent("embedded", title, NO_GHIDRA) };
    let embedded = &g["ghidra"]["embedded"];
    let from = g["ghidra"]["embedded_from"].as_array().cloned().unwrap_or_default();
    if embedded.is_null() && from.is_empty() {
        return Region::absent("embedded", title, "The analysis recorded no embedded-artifact scan.");
    }
    if let Some(why) = declined("The embedded-artifact scan", embedded) {
        return Region::absent("embedded", title, why);
    }
    let mut region = Region::new("embedded", title)
        .description("Payloads carried inside the sample (nested executables, appended archives), found by structure; nothing is run, decompressed or decrypted.");
    let children = embedded["children"].as_array().cloned().unwrap_or_default();
    let child_rows: Vec<Row> = children
        .iter()
        .enumerate()
        .map(|(i, c)| {
            Row::new(
                format!("{i}"),
                vec![
                    ("kind", or_dash(text(&c["kind"]))),
                    ("offset", c["offset"].as_u64().map(hex_offset).unwrap_or_else(|| display::UNKNOWN_TIME.into())),
                    ("size", display::count(count_of(&c["size"]))),
                    ("sha256", or_dash(text(&c["sha256"]))),
                    ("source", or_dash(text(&c["source"]))),
                    ("outcome", nested_outcome(c)),
                ],
            )
        })
        .collect();
    let coverage = &embedded["coverage"];
    if coverage.is_object() {
        let n = |key: &str| display::count(count_of(&coverage[key]));
        let skipped: u64 = coverage["skipped"].as_object().into_iter().flatten().filter_map(|(_, v)| v.as_u64()).sum();
        let unsaved = match count_of(&coverage["not_written"]) {
            0 => String::new(),
            n => format!(", {} without a saved result", display::count(n)),
        };
        region.fact(
            "Coverage",
            if coverage["complete"].as_bool() == Some(true) {
                "Everything found was looked at".to_string()
            } else {
                format!("Incomplete: {} not searched further, {} left out at a limit{unsaved}; more may be inside", n("unexamined"), display::count(skipped))
            },
        );
        region.fact(
            "Nested files",
            format!("{} found, {} distinct, {} analysed, {} reused", n("occurrences"), n("distinct"), n("analysed"), n("reused")),
        );
    } else if !embedded.is_null() {
        region.fact("Coverage", "Unknown: analysed before coverage was recorded");
    }
    let mut table = Table::new(
        "children",
        format!("Found inside ({})", child_rows.len()),
        vec![
            Column::narrow("kind", "Kind"),
            Column::number("offset", "Offset"),
            Column::number("size", "Size (bytes)"),
            Column::code("sha256", "SHA-256"),
            Column::narrow("source", "Found by"),
            Column::text("outcome", "Outcome"),
        ],
        child_rows,
    )
    .empty("No embedded payload found.");
    if embedded["truncated"].as_bool() == Some(true) {
        table = table.note("The scan stopped at its limits; more may be inside.");
    }
    region.tables.push(table);
    for (i, child) in children.iter().enumerate() {
        let archive = &child["archive"];
        let Some(entries) = archive["entries"].as_array() else { continue };
        let rows: Vec<Row> = entries
            .iter()
            .enumerate()
            .map(|(j, e)| {
                Row::new(
                    format!("{j}"),
                    vec![
                        ("name", text(&e["name"]).to_string()),
                        ("size", display::count(count_of(&e["size"]))),
                        ("compressed", display::count(count_of(&e["compressed"]))),
                        ("encrypted", yes_no(&e["encrypted"])),
                    ],
                )
            })
            .collect();
        // `stopped`: the archive goes on behind the last member listed, how far is not known.
        let note = if archive["stopped"].is_string() {
            format!("The first {} members; the scan stopped there, how many follow is unknown.", display::count(rows.len() as u64))
        } else {
            kept_note(rows.len(), archive["entries_total"].as_u64().unwrap_or(rows.len() as u64), "the scan")
        };
        region.tables.push(
            Table::new(
                format!("archive-{i}"),
                format!("Members of the {} at {}", or_dash(text(&child["kind"])), child["offset"].as_u64().map(hex_offset).unwrap_or_default()),
                vec![
                    Column::code("name", "Member"),
                    Column::number("size", "Size (bytes)"),
                    Column::number("compressed", "Compressed"),
                    Column::narrow("encrypted", "Encrypted"),
                ],
                rows,
            )
            .note(note),
        );
    }
    if !from.is_empty() {
        let rows: Vec<Row> = from
            .iter()
            .enumerate()
            .map(|(i, p)| {
                Row::new(
                    format!("{i}"),
                    vec![
                        ("sha256", or_dash(text(&p["sha256"]))),
                        ("kind", or_dash(text(&p["kind"]))),
                        ("offset", p["offset"].as_u64().map(hex_offset).unwrap_or_else(|| display::UNKNOWN_TIME.into())),
                        ("depth", display::count(count_of(&p["depth"]))),
                    ],
                )
            })
            .collect();
        region.tables.push(Table::new(
            "parents",
            "Carved from",
            vec![Column::code("sha256", "Parent SHA-256"), Column::narrow("kind", "Kind"), Column::number("offset", "Offset"), Column::number("depth", "Depth")],
            rows,
        ));
    }
    region
}

fn crypto_region(ghidra: Option<&Value>) -> Region {
    let title = "Crypto constants";
    let Some(g) = ghidra else { return Region::absent("crypto", title, NO_GHIDRA) };
    let rows: Vec<Row> = g["ghidra"]["findcrypt"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, c)| {
            Row::new(
                format!("{i}"),
                vec![
                    ("algorithm", or_dash(text(&c["algorithm"]))),
                    ("constant", or_dash(text(&c["constant"]))),
                    ("address", or_dash(text(&c["address"]))),
                ],
            )
        })
        .collect();
    let mut region = Region::new("crypto", format!("{title} ({})", rows.len()));
    region.tables.push(
        Table::new(
            "findcrypt",
            "",
            vec![Column::narrow("algorithm", "Algorithm"), Column::text("constant", "Constant"), Column::code("address", "Address")],
            rows,
        )
        .empty("No known crypto constant found."),
    );
    region
}

fn ghidra_region(ghidra: Option<&Value>, time: &TimeDisplay) -> Region {
    let title = "Ghidra";
    let Some(g) = ghidra else { return Region::absent("ghidra", title, NO_GHIDRA) };
    let gh = &g["ghidra"];
    let mut region = Region::new("ghidra", title).description("The run itself. The decompiled functions and the call graph are on the Ghidra tab.");
    region.fact("Exit status", or_dash(text(&gh["exit_status"]).to_string().as_str()));
    if let Some(error) = gh["error"].as_str().filter(|e| !e.is_empty()) {
        region.fact("Error", error);
    }
    region.fact("Requested", time.absolute(text(&gh["requested_at"])));
    region.fact("Started", time.absolute(text(&gh["started_at"])));
    region.fact("Completed", time.absolute(text(&gh["completed_at"])));
    if let Some(deepened) = gh["functions_deepened"].as_u64() {
        region.fact("Functions analysed in depth", display::count(deepened));
    }
    let imports = strings_of(&gh["imports"]);
    region.fact("Imports", display::count(imports.len() as u64));
    let strings = strings_of(&gh["strings"]);
    region.lists.push(List::new("imports", format!("Imports ({})", display::count(imports.len() as u64)), imports, true).empty("No imports."));
    region.lists.push(
        List::new("strings", format!("Strings Ghidra defined ({})", display::count(strings.len() as u64)), strings.iter().map(|s| shown_string(s)).collect(), true)
            .empty("None."),
    );
    region
}

fn triage_region(ghidra: Option<&Value>) -> Region {
    let title = "AI triage";
    let Some(g) = ghidra else { return Region::absent("triage", title, "No Ghidra run, so no AI triage.") };
    let triage = &g["ghidra"]["ai_triage"];
    if triage.is_null() || triage.as_object().is_some_and(|o| o.is_empty()) {
        return Region::absent("triage", title, "The Ghidra run recorded no AI triage.");
    }
    let mut region = Region::new("triage", title).description("The local model's reading of the imports, strings and functions. Advisory: a model's guess, not a verdict.");
    if let Some(summary) = triage["summary"].as_str().filter(|s| !s.is_empty()) {
        region.text.push(summary.to_string());
    }
    region.fact("Risk level", or_dash(text(&triage["risk_level"])));
    region.fact("Family guess", or_dash(text(&triage["family_guess"])));
    if let Some(confidence) = triage["confidence"].as_str().filter(|c| !c.is_empty()) {
        region.fact("Confidence", confidence);
    }
    region.code_fact("Model", or_dash(text(&triage["model"])));
    region.fact("Workflow", or_dash(text(&triage["workflow"])));
    region.fact("Evidence shown to the model", or_dash(text(&triage["evidence_shown"])));
    region.lists.push(List::new("behaviors", "Behaviours", strings_of(&triage["behaviors"]), false).empty("None named."));
    region
}

/// The answer: every region in the tab's order.
pub fn answer(src: &Sources, strings_page: usize, time: &TimeDisplay) -> Value {
    let names = yara_names(src);
    let ghidra = src.ghidra.as_ref();
    let result = static_tools(src).map(|(_, doc)| doc);
    let regions = vec![
        file_region(src, time),
        preview_region(src),
        risk_region(src, &names, time),
        rules_region(src),
        yara_region(src, time),
        indicators_region(src),
        strings_region(src, strings_page),
        floss_region(result, time),
        capa_region(result, time),
        structure_region(result, time),
        embedded_region(ghidra),
        crypto_region(ghidra),
        stages_region(src, time),
        ghidra_region(ghidra, time),
        triage_region(ghidra),
    ];
    let regions: Vec<Region> = regions.into_iter().map(Region::empty_in_a_line).collect();
    json!({"hash": src.hash, "sample_in_store": src.inventory.is_some() || src.bytes.is_some(), "regions": regions})
}

fn first_source(result: &Value) -> Option<Value> {
    result["hits"]["hits"].as_array().and_then(|hits| hits.first()).map(|hit| hit["_source"].clone())
}

fn decode(doc: &Value) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(doc["data_base64"].as_str()?).ok()
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/{hash}/static",
    summary = "One payload's whole static analysis in one read, written out as display regions for the dashboard's Static tab (apiary-dashboard#596).",
    params(
        ("hash" = inline(contract::PayloadHash), Path, description = "Payload id: 32 or 64 lower-case hex characters."),
        ("strings_page" = inline(Option<contract::PositiveCount>), Query, description = "1-based page of the strings table (100 per page); past the last page answers the last."),
        ("tz" = inline(Option<String>), Query, description = "The IANA time zone the browser reports, used when the caller's time-zone preference is `browser`."),
    ),
    responses(
        (status = 200, description = "Success: `{hash, sample_in_store, regions: [{id, title, description?, empty?, facts?, text?, code_block?, tables?, lists?, pager?}]}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such record, store, or route for the values given.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn static_analysis(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(hash): Path<String>,
    Query(q): Query<StaticQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let hash = crate::payload_paths::canonical_key(&hash);
    let bad = |error: anyhow::Error| {
        tracing::warn!(error = %error, "payload static: search failed");
        (StatusCode::BAD_GATEWAY, "the payload's analyses could not be read".to_string())
    };
    let verified_actor = verified.as_ref().map(|Extension(v)| v);
    let subject = verified_actor.map(|v| v.subject.as_str());
    let reads = async {
        tokio::try_join!(
            state.es.search_index(&["dashboard-payload-inventory-v1"], json!({"size": 1, "query": {"term": {"Hash": hash}}})),
            state.es.search_index(&["dashboard-payload-bytes-v1"], json!({"size": 1, "query": {"term": {"hash": hash}}})),
            state.es.search_index(
                &["yara-analysis-v1"],
                json!({"size": 1, "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}], "query": {"bool": {"should": [
                    {"term": {"file.hash.sha256": hash}},
                    {"term": {"file.hash.md5": hash}}
                ], "minimum_should_match": 1}}}),
            ),
            state.es.search_index(
                &["ghidra-analysis-v1"],
                json!({"size": 1, "_source": {"excludes": GHIDRA_EXCLUDES}, "query": {"term": {"file.hash.sha256": hash}}}),
            ),
            state.es.search_index(
                &["ghidra-report-artifacts-v1"],
                json!({"size": 1, "query": {"bool": {"filter": [{"term": {"sha256": hash}}, {"term": {"kind": "statictools"}}]}}}),
            ),
        )
    };
    let (read, workbench, time) =
        tokio::join!(reads, crate::payload_detail::workbench_static(&state, &hash), crate::preferences::time_display(&state, subject, q.tz.as_deref()));
    let (inventory, bytes, yara, ghidra, statictools) = read.map_err(bad)?;
    let mut bytes_doc = first_source(&bytes);
    if bytes_doc.is_none() {
        // The same self-heal as the payload detail (#1612): mirror on demand.
        crate::payload_bytes::ensure_mirrored(&state, &hash).await;
        if let Ok(result) = state.es.search_index(&["dashboard-payload-bytes-v1"], json!({"size": 1, "query": {"term": {"hash": hash}}})).await {
            bytes_doc = first_source(&result);
        }
    }
    let src = Sources {
        hash: hash.clone(),
        inventory: first_source(&inventory),
        size_bytes: bytes_doc.as_ref().and_then(|d| d["size_bytes"].as_u64()).unwrap_or(0),
        bytes: bytes_doc.as_ref().and_then(decode),
        yara: first_source(&yara),
        ghidra: first_source(&ghidra),
        statictools: first_source(&statictools).as_ref().and_then(standalone_result),
        workbench,
    };
    if src.inventory.is_none()
        && src.bytes.is_none()
        && src.yara.is_none()
        && src.ghidra.is_none()
        && src.statictools.is_none()
        && src.workbench.is_none()
        // Known only by another analysis: the payload's page opens, so this
        // tab answers too, each region saying there is no record.
        && !crate::payload_detail::has_other_analysis(&state, &src.hash, &headers, verified_actor).await.map_err(bad)?
    {
        return Err((StatusCode::NOT_FOUND, "no such payload".into()));
    }
    Ok(Json(answer(&src, q.strings_page.unwrap_or(1).max(1), &time)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An Elasticsearch that holds nothing but the one document at `known`.
    async fn state_knowing(known: &'static str) -> AppState {
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| async move {
            use axum::response::IntoResponse;
            let path = uri.path().replace("%3A", ":");
            if path.ends_with("/_search") {
                return axum::Json(json!({"took": 1, "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}})).into_response();
            }
            if path == known {
                return axum::Json(json!({"found": true, "_source": {"cape": {}}})).into_response();
            }
            (StatusCode::NOT_FOUND, axum::Json(json!({"found": false}))).into_response()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
        let url = format!("http://{}", listener.local_addr().expect("stub addr"));
        tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        crate::page_rollup_tests::state_at(&url)
    }

    #[tokio::test]
    async fn a_payload_known_only_by_another_analysis_answers_its_static_tab() {
        let hash = "a".repeat(64);
        let ask = |state: AppState| {
            let query = serde_json::from_value(json!({})).expect("query");
            static_analysis(State(state), axum::http::HeaderMap::new(), None, Path(hash.clone()), Query(query))
        };
        let cape = "/cape-analysis-v1/_doc/cape:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let answered = ask(state_knowing(cape).await).await.expect("answered").0;
        assert_eq!(answered["sample_in_store"], false);
        assert!(!answered["regions"].as_array().expect("regions").is_empty());
        let refused = ask(state_knowing("/none").await).await.expect_err("unknown");
        assert_eq!(refused.0, StatusCode::NOT_FOUND);
    }


    /// An Elasticsearch that holds a Ghidra result, if given, and the mirrored
    /// file of a static tools run.
    async fn state_with_static_results(ghidra: Option<Value>, alone: Value) -> AppState {
        use base64::Engine as _;
        let artifact = json!({"kind": "statictools", "data_base64": base64::engine::general_purpose::STANDARD.encode(alone.to_string())});
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            use axum::response::IntoResponse;
            let path = uri.path();
            let found = if path.starts_with("/ghidra-report-artifacts-v1/") {
                Some(artifact.clone())
            } else if path.starts_with("/ghidra-analysis-v1/") {
                ghidra.clone()
            } else {
                None
            };
            let hits: Vec<Value> = found.into_iter().map(|source| json!({"_source": source})).collect();
            let answer = if path.ends_with("/_search") {
                axum::Json(json!({"took": 1, "timed_out": false, "_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": hits.len(), "relation": "eq"}, "hits": hits}})).into_response()
            } else {
                (StatusCode::NOT_FOUND, axum::Json(json!({"found": false}))).into_response()
            };
            async move { answer }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
        let url = format!("http://{}", listener.local_addr().expect("stub addr"));
        tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        crate::page_rollup_tests::state_at(&url)
    }

    fn alone(completed: &str, capability: &str) -> Value {
        json!({
            "sha256": "a".repeat(64), "kind": "statictools", "completed_at": completed, "exit_status": "ok", "static_coverage": "partial",
            "requested_at": completed, "started_at": completed, "format": "PE", "capa_capabilities": 1, "floss_strings": 1,
            "statictools": {
                "capa": {"format": "pe", "capabilities": [{"name": capability, "namespace": "host", "matches": 2}]},
                "floss": {"decoded_strings": ["decoded-at-run-time"], "decoded_strings_total": 1},
                "lief": {"format": "PE", "section_count": 1, "sections": [{"name": ".text", "size": 512, "entropy": 6.1}]},
                "fuzzy_hashes": {"ssdeep": "3:abc", "tlsh": null}
            },
            "static_stages": {
                "capa": {"schema": 1, "state": "findings", "observed_at": completed, "tool": "capa 9"},
                "floss": {"schema": 1, "state": "findings", "observed_at": completed, "tool": "floss 3", "refresh_failure": {"schema": 1, "state": "transient_failure", "observed_at": completed, "reason": "timed out"}},
                "lief": {"schema": 1, "state": "findings", "observed_at": completed, "tool": "lief 0.17"},
                "fuzzy_hashes": {"schema": 1, "state": "transient_failure", "observed_at": completed, "reason": "sidecar unreachable"}
            }
        })
    }

    /// A run in which no tool answered and nothing earlier could be kept.
    fn failed(completed: &str) -> Value {
        let stage = json!({"schema": 1, "state": "transient_failure", "observed_at": completed, "reason": "sidecar unreachable"});
        json!({
            "sha256": "a".repeat(64), "kind": "statictools", "requested_at": completed, "started_at": completed, "completed_at": completed,
            "exit_status": "error", "error": "no static tool gave an answer", "static_coverage": "none", "format": "unknown",
            "capa_capabilities": null, "floss_strings": null,
            "statictools": {"lief": null, "fuzzy_hashes": null, "capa": null, "floss": null},
            "static_stages": {"lief": stage, "fuzzy_hashes": stage, "capa": stage, "floss": stage}
        })
    }

    /// Where `value` is not what `schema` says, as far as the workers' schemas
    /// use JSON Schema.
    fn against(schema: &Value, root: &Value, value: &Value, at: &str, wrong: &mut Vec<String>) {
        if let Some(name) = schema["$ref"].as_str() {
            return against(root.pointer(name.trim_start_matches('#')).expect("reference"), root, value, at, wrong);
        }
        let is = |kind: &str| match kind {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.is_i64() || value.is_u64(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            other => panic!("{at}: type {other}"),
        };
        let kinds: Vec<&str> = match &schema["type"] {
            Value::String(one) => vec![one],
            Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        if !kinds.is_empty() && !kinds.iter().any(|kind| is(kind)) {
            wrong.push(format!("{at}: not {kinds:?}"));
        }
        if schema["enum"].as_array().is_some_and(|all| !all.contains(value)) || schema.get("const").is_some_and(|only| only != value) {
            wrong.push(format!("{at}: {value} is not a listed value"));
        }
        if let Some(object) = value.as_object() {
            for name in schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                if !object.contains_key(name) {
                    wrong.push(format!("{at}: no {name}"));
                }
            }
            // A key the schema does not name would be one the worker never writes.
            if let Some(properties) = schema["properties"].as_object() {
                for (name, inner) in object {
                    match properties.get(name) {
                        Some(of) => against(of, root, inner, &format!("{at}.{name}"), wrong),
                        None => wrong.push(format!("{at}: {name} is not in the schema")),
                    }
                }
            }
        }
        for (i, item) in value.as_array().into_iter().flatten().enumerate() {
            against(&schema["items"], root, item, &format!("{at}[{i}]"), wrong);
        }
    }

    #[test]
    fn the_static_tools_results_of_these_tests_are_what_the_worker_publishes() {
        let schema: Value = serde_json::from_str(include_str!("../contracts/analysis/statictools-result.schema.json")).unwrap();
        for result in [alone("2026-12-24T10:00:00+00:00", "x"), failed("2026-12-24T10:00:00+00:00")] {
            let mut wrong = Vec::new();
            against(&schema, &schema, &result, "result", &mut wrong);
            assert_eq!(wrong, Vec::<String>::new());
        }
    }

    async fn static_tab(ghidra: Option<Value>, result: Value) -> Vec<Value> {
        let state = state_with_static_results(ghidra, result).await;
        let query = serde_json::from_value(json!({})).expect("query");
        regions(&static_analysis(State(state), axum::http::HeaderMap::new(), None, Path("a".repeat(64)), Query(query)).await.expect("answered").0)
    }

    fn capability(regions: &[Value]) -> String {
        region(regions, "capa")["tables"][0]["rows"][0]["cells"]["name"].as_str().unwrap_or("").to_string()
    }

    /// APIARY#5382.
    #[tokio::test]
    async fn a_static_tools_run_can_be_read_in_full() {
        let tab = static_tab(None, alone("2026-12-24T10:00:00+00:00", "encrypt data")).await;
        assert_eq!(capability(&tab), "encrypt data");
        assert_eq!(region(&tab, "floss")["lists"][0]["items"][0], "decoded-at-run-time");
        assert_eq!(region(&tab, "structure")["tables"][0]["rows"][0]["cells"]["name"], ".text");
        assert_eq!(fact(region(&tab, "file"), "ssdeep"), "3:abc");
        let stages = region(&tab, "statictools");
        assert_eq!(fact(stages, "From"), "Static tools run");
        assert_eq!(fact(stages, "Coverage"), "partial");
        let rows = stages["tables"][0]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!((rows[1]["cells"]["state"].as_str(), rows[1]["cells"]["reason"].as_str()), (Some("transient failure"), Some("sidecar unreachable")));
        assert!(rows[3]["cells"]["reason"].as_str().unwrap().starts_with("Refresh failed"), "{}", rows[3]);
        assert_eq!(region(&tab, "crypto")["empty"], "No Ghidra run has analysed this payload.");
    }

    #[tokio::test]
    async fn a_later_run_without_a_result_hides_no_earlier_findings() {
        let ghidra = json!({"ghidra": {"completed_at": "2026-12-01T00:00:00+00:00", "exit_status": "ok", "capa": {"capabilities": [{"name": "from ghidra", "matches": 1}]}}});
        let tab = static_tab(Some(ghidra), failed("2026-12-24T10:00:00+00:00")).await;
        assert_eq!(capability(&tab), "from ghidra");
        let stages = region(&tab, "statictools");
        assert_eq!(fact(stages, "From"), "Ghidra run");
        assert!(fact(stages, "Later Static tools run").ends_with(": no static tool gave an answer"), "{stages}");
        // Alone, it says what went wrong.
        let tab = static_tab(None, failed("2026-12-24T10:00:00+00:00")).await;
        assert!(region(&tab, "capa")["empty"].as_str().unwrap().contains("did not finish"), "{tab:?}");
        assert_eq!(fact(region(&tab, "statictools"), "Error"), "no static tool gave an answer");
    }

    #[tokio::test]
    async fn the_result_that_finished_last_is_shown_whichever_run_wrote_it() {
        let ghidra = |completed: &str| {
            Some(json!({"ghidra": {"completed_at": completed, "exit_status": "ok", "capa": {"capabilities": [{"name": "from ghidra", "matches": 1}]}, "findcrypt": [{"name": "AES"}]}}))
        };
        let newer = static_tab(ghidra("2026-12-01T00:00:00+00:00"), alone("2026-12-24T10:00:00+00:00", "from static tools")).await;
        assert_eq!(capability(&newer), "from static tools");
        // What only a Ghidra run finds stays.
        assert_eq!(region(&newer, "crypto")["title"], "Crypto constants (1)");
        let older = static_tab(ghidra("2026-12-30T00:00:00+00:00"), alone("2026-12-24T10:00:00+00:00", "from static tools")).await;
        assert_eq!(capability(&older), "from ghidra");
        assert_eq!(fact(region(&older, "statictools"), "From"), "Ghidra run");
    }

    fn regions(value: &Value) -> Vec<Value> {
        value["regions"].as_array().cloned().unwrap()
    }

    fn region<'a>(regions: &'a [Value], id: &str) -> &'a Value {
        regions.iter().find(|r| r["id"] == id).unwrap()
    }

    fn fact<'a>(region: &'a Value, label: &str) -> &'a str {
        region["facts"].as_array().unwrap().iter().find(|f| f["label"] == label).map(|f| f["value"].as_str().unwrap()).unwrap()
    }

    fn sample() -> Sources {
        let bytes = b"\x7fELF\x01\x02\x01\x00hello world, a string\x00\x00h\x00t\x00t\x00p\x00:\x00/\x00/\x00x\x00\x00\x00".to_vec();
        Sources {
            hash: "4293".repeat(16),
            inventory: Some(json!({
                "Kind": "Linux ELF executable", "MIME": "application/x-executable", "Platform": "Linux", "Size": bytes.len(),
                "Sources": ["cowrie"], "MtimeUTC": "2026-10-19T04:57:32Z", "Copies": 1, "AnalysisPath": "Native Linux detonation under strace"
            })),
            size_bytes: bytes.len() as u64,
            bytes: Some(bytes),
            yara: Some(json!({
                "yara": {"matches": ["ELF_Packed_UPX", "HP_Native_ELF_Executable"], "scanned_at": "2026-12-11T15:47:11Z", "match_details": [
                    {"rule": "ELF_Packed_UPX", "namespace": "apiary-local", "author": "Honeypot-YARA", "reference": "https://upx.github.io/", "license": "APIARY"},
                    {"rule": "HP_Native_ELF_Executable", "namespace": "apiary-local", "author": "", "reference": "", "license": "APIARY"}
                ]},
                "report": {"rules_release_version": "20261212T0528Z", "rules_release": {"active_total": 15012, "yara_version": "4.5.7"}, "errors": []}
            })),
            ghidra: None,
            statictools: None,
            workbench: Some(json!({
                "run_id": "run_b4d4", "state": "completed", "created_at": "2026-12-12T05:44:24Z", "summary": "risk 80/100",
                "result": {"magic": "ELF executable/shared object", "entropy": 7.8148, "packed_likely": true, "truncated": false, "risk_score": 80,
                    "risk_level": "critical", "iocs": ["http://upx.sf.net", "upx.sf.net"],
                    "rules": [{"name": "executable_payload", "severity": "high", "description": "Native PE or ELF executable content"}],
                    "yara_matches": ["ELF_Packed_UPX"]}
            })),
        }
    }

    #[test]
    fn the_file_region_carries_type_hashes_and_capture() {
        let answer = answer(&sample(), 1, &TimeDisplay::absolute_utc());
        let regions = regions(&answer);
        let file = region(&regions, "file");
        assert_eq!(fact(file, "File type"), "Linux ELF executable");
        assert_eq!(fact(file, "Magic"), "ELF executable/shared object");
        assert_eq!(fact(file, "First captured"), "19 Oct, 04:57:32 UTC");
        assert_eq!(fact(file, "SHA-1").len(), 40);
        assert_eq!(fact(file, "MD5").len(), 32);
        assert_eq!(fact(file, "Captured by"), "cowrie");
    }

    #[test]
    fn risk_and_packing_come_from_the_deterministic_run() {
        let answer = answer(&sample(), 1, &TimeDisplay::absolute_utc());
        let regions = regions(&answer);
        let risk = region(&regions, "risk");
        assert_eq!(fact(risk, "Risk"), "80 / 100 (critical)");
        assert_eq!(fact(risk, "Entropy"), "7.81 bits per byte");
        assert_eq!(fact(risk, "Packer signatures"), "ELF_Packed_UPX");
        assert_eq!(region(&regions, "rules")["title"], "Rule matches (1)");
        assert_eq!(region(&regions, "indicators")["lists"][0]["items"][0], "http://upx.sf.net");
    }

    #[test]
    fn yara_lists_each_rule_with_its_details_and_release() {
        let answer = answer(&sample(), 1, &TimeDisplay::absolute_utc());
        let regions = regions(&answer);
        let yara = region(&regions, "yara");
        assert_eq!(yara["title"], "YARA (2)");
        assert_eq!(fact(yara, "Rules in the release"), "15,012");
        assert_eq!(yara["tables"][0]["rows"][0]["cells"]["reference"], "https://upx.github.io/");
        assert_eq!(yara["tables"][0]["rows"][1]["cells"]["author"], "—");
    }

    #[test]
    fn without_a_ghidra_document_its_regions_say_so() {
        let answer = answer(&sample(), 1, &TimeDisplay::absolute_utc());
        let regions = regions(&answer);
        for id in ["floss", "capa", "structure", "embedded", "crypto", "ghidra", "triage"] {
            assert!(!region(&regions, id)["empty"].as_str().unwrap_or("").is_empty(), "{id} should be empty");
        }
        assert_eq!(regions.len(), 15);
    }

    #[test]
    fn a_ghidra_document_fills_capa_structure_embedded_and_triage() {
        let mut src = sample();
        src.ghidra = Some(json!({"ghidra": {
            "exit_status": "ok", "requested_at": "2026-12-11T02:52:27Z", "started_at": "2026-12-11T02:59:52Z", "completed_at": "2026-12-11T03:01:32Z",
            "imports": ["KERNEL32.DLL!CreateProcessA"], "strings": ["inflate 1.1.3"], "functions_deepened": 134,
            "fuzzy_hashes": {"ssdeep": "24576:nQ", "tlsh": "T15A", "ssdeep_error": null},
            "floss": {"static_strings": ["!This program"], "static_strings_total": 13837, "decoded_strings": [], "decoded_strings_total": 0},
            "capa": {"format": "pe", "arch": "i386", "os": "windows",
                "capabilities": [{"name": "copy file", "namespace": "host-interaction/file-system/copy", "matches": 1}],
                "attack": [{"id": "T1012", "tactic": "Discovery", "technique": "Query Registry", "subtechnique": ""}],
                "mbc": [{"id": "C0017", "objective": "Process", "behavior": "Create Process", "method": ""}]},
            "lief": {"format": "PE", "architecture": "I386", "entrypoint": "0x4077ba", "is_pie": false, "stripped": true, "is_dll": false,
                "compile_timestamp": 1290243905, "section_count": 1, "sections": [{"name": ".text", "size": 28672, "entropy": 6.599}], "libraries": ["KERNEL32.dll"]},
            "embedded": {"children": [{"kind": "zip", "offset": 65776, "size": 278376, "sha256": "fa0f", "source": "carved",
                "archive": {"entries": [{"name": "b.wnry", "size": 1440054, "compressed": 14164, "encrypted": true}], "entries_total": 31}}], "truncated": false},
            "findcrypt": [{"algorithm": "AES", "constant": "AES S-box", "address": "file+0x89fc"}],
            "ai_triage": {"family_guess": "WannaCry", "risk_level": "critical", "model": "m", "workflow": "program_triage", "evidence_shown": "110/110 imports", "behaviors": []}
        }}));
        let answer = answer(&src, 1, &TimeDisplay::absolute_utc());
        let regions = regions(&answer);
        assert_eq!(fact(region(&regions, "file"), "ssdeep"), "24576:nQ");
        assert_eq!(region(&regions, "floss")["lists"][3]["note"], "1 of 13,837 kept by the analyzer");
        assert_eq!(region(&regions, "capa")["tables"][1]["rows"][0]["cells"]["technique"], "Query Registry");
        let structure = region(&regions, "structure");
        assert_eq!(fact(structure, "Compile timestamp"), "20 Nov, 09:05:05 UTC");
        assert_eq!(structure["tables"][0]["rows"][0]["cells"]["entropy"], "6.60");
        let embedded = region(&regions, "embedded");
        assert_eq!(embedded["tables"][0]["rows"][0]["cells"]["offset"], "0x100f0");
        assert_eq!(embedded["tables"][1]["note"], "1 of 31 kept by the scan");
        assert_eq!(fact(region(&regions, "triage"), "Family guess"), "WannaCry");
        assert_eq!(region(&regions, "crypto")["title"], "Crypto constants (1)");
    }

    #[test]
    fn strings_are_ascii_and_utf16_in_offset_order_and_paged() {
        let (found, total) = extract_strings(b"\x00abcdef\x01h\x00t\x00t\x00p\x00s\x00:\x00\x00\x00short\x00");
        assert_eq!(total, 2);
        assert_eq!(found[0], FoundString { offset: 1, encoding: "ASCII", value: "abcdef".into() });
        assert_eq!(found[1].encoding, "UTF-16LE");
        assert_eq!(found[1].value, "https:");
        let many: Vec<u8> = (0..250).flat_map(|i| format!("string{i:04}\x00").into_bytes()).collect();
        let src = Sources { hash: "a".repeat(64), size_bytes: many.len() as u64, bytes: Some(many), ..Default::default() };
        let answer = answer(&src, 9, &TimeDisplay::absolute_utc());
        let strings = region(&regions(&answer), "strings").clone();
        assert_eq!(strings["pager"]["page"], 3);
        assert_eq!(strings["pager"]["pages"], 3);
        assert_eq!(strings["pager"]["range_text"], "201–250 of 250 strings");
        assert_eq!(strings["tables"][0]["rows"].as_array().unwrap().len(), 50);
    }

    #[test]
    fn a_truncated_mirror_says_why_there_are_no_digests() {
        let mut src = sample();
        src.size_bytes = 1 << 30;
        let answer = answer(&src, 1, &TimeDisplay::absolute_utc());
        assert!(fact(region(&regions(&answer), "file"), "SHA-1 and MD5").starts_with("Not computed"));
    }

    #[test]
    fn a_tool_that_declined_the_sample_says_why() {
        let mut src = sample();
        src.ghidra = Some(json!({"ghidra": {
            "capa": {"unsupported": "unsupported architecture -- capa's default backend covers only x86/amd64/arm64"},
            "floss": {"error": "floss timed out"}
        }}));
        let answer = answer(&src, 1, &TimeDisplay::absolute_utc());
        let regions = regions(&answer);
        assert_eq!(
            region(&regions, "capa")["empty"],
            "capa does not cover this sample: unsupported architecture -- capa's default backend covers only x86/amd64/arm64."
        );
        assert_eq!(region(&regions, "floss")["empty"], "FLOSS failed on this sample: floss timed out.");
    }

    /// #4667: a stage without a value says why, and never reads as zero.
    #[test]
    fn a_stage_that_did_not_finish_is_not_an_empty_result() {
        let mut src = sample();
        src.ghidra = Some(json!({"ghidra": {
            "capa": null, "floss": {"static_strings_total": 0},
            "lief": {"format": "PE"},
            "static_stages": {
                "capa": {"state": "transient_failure", "reason": "capa timed out", "observed_at": "2026-12-22T01:00:00Z"},
                "floss": {"state": "empty", "observed_at": "2026-12-22T01:00:00Z", "tool": "flare-floss 3.1.1"},
                "lief": {"state": "findings", "observed_at": "2026-12-01T01:00:00Z", "tool": "lief 1.0.0",
                    "refresh_failure": {"observed_at": "2026-12-22T01:00:00Z", "reason": "refused"}}
            }
        }}));
        let answer = answer(&src, 1, &TimeDisplay::absolute_utc());
        let regions = regions(&answer);
        let why = region(&regions, "capa")["empty"].as_str().unwrap();
        assert!(why.starts_with("capa did not finish on this sample: capa timed out."), "{why}");
        assert_eq!(fact(region(&regions, "floss"), "Tool"), "flare-floss 3.1.1");
        let structure = region(&regions, "structure");
        assert_eq!(fact(structure, "Established"), "01 Dec, 01:00:00 UTC");
        assert_eq!(fact(structure, "Refresh failed"), "22 Dec, 01:00:00 UTC: refused");
    }

    /// #4668: integrity and the certificate, and never a claim of trust.
    #[test]
    fn signatures_show_integrity_and_certificate_apart_from_trust() {
        let mut src = sample();
        let signed = |integrity: &str, cert: &str| json!({"integrity": integrity, "failed_checks": [], "claimed_signing_time": "2026-12-22T01:00:00Z",
            "signer": {"subject": "CN=Same Name", "sha256": cert}});
        src.ghidra = Some(json!({"ghidra": {"lief": {"format": "PE", "authenticode": {"state": "present", "truncated": true,
            "signatures": [signed("intact", "aa"), signed("digest_mismatch", "bb")]}}}}));
        let full = answer(&src, 1, &TimeDisplay::absolute_utc());
        let found = regions(&full);
        let structure = region(&found, "structure");
        assert!(fact(structure, "Signature").contains("were not checked"));
        let table = &structure["tables"][1];
        assert!(table.to_string().contains("Signatures (2)"));
        assert_eq!(table["rows"][0]["cells"]["integrity"], "Covers this file");
        assert_eq!(table["rows"][1]["cells"]["integrity"], "File changed after signing");
        assert_eq!(table["rows"][1]["cells"]["fingerprint"], "bb");
        assert_eq!(table["note"], "The file carries more signatures than were read.");
        src.ghidra = Some(json!({"ghidra": {"lief": {"format": "PE", "authenticode": {"state": "none", "signatures": []}}}}));
        let none = regions(&answer(&src, 1, &TimeDisplay::absolute_utc()));
        assert!(fact(region(&none, "structure"), "Signature").contains("Windows catalog"));
    }

    /// #4672: each nested file says what happened to it; old records say unknown.
    #[test]
    fn nested_files_say_what_was_not_looked_at() {
        let mut src = sample();
        src.ghidra = Some(json!({"ghidra": {"embedded": {"scan": "scanned", "children": [
            {"kind": "pe", "sha256": "aa", "storage": "stored", "analysis": "analysed", "traversal": "depth_limit"},
            {"kind": "pe", "sha256": null, "storage": "integrity_failure", "analysis": "not_stored", "traversal": "not_reached"}
        ], "coverage": {"occurrences": 2, "distinct": 1, "analysed": 1, "reused": 0, "unexamined": 2, "skipped": {"child_limit": 3}, "complete": false}}}}));
        let shown = regions(&answer(&src, 1, &TimeDisplay::absolute_utc()));
        let embedded = region(&shown, "embedded");
        assert!(fact(embedded, "Coverage").starts_with("Incomplete: 2 not searched further, 3 left out"));
        let rows = &embedded["tables"][0]["rows"];
        assert_eq!(rows[0]["cells"]["outcome"], "Analysed; not searched further: depth limit");
        assert_eq!(rows[1]["cells"]["outcome"], "Not stored: bytes did not match their hash");
        assert_eq!(rows[1]["cells"]["sha256"], or_dash(""));
        src.ghidra = Some(json!({"ghidra": {"embedded": {"children": [], "truncated": false}}}));
        let old = regions(&answer(&src, 1, &TimeDisplay::absolute_utc()));
        assert!(fact(region(&old, "embedded"), "Coverage").starts_with("Unknown"));
    }

    #[test]
    fn a_cut_member_list_and_an_unsaved_result_say_so() {
        let member = json!({"name": "a.bin", "size": 1, "compressed": 1, "encrypted": false});
        let zip = |archive: Value| json!({"kind": "zip", "sha256": "bb", "storage": "stored", "analysis": "unsupported_kind", "traversal": "not_applicable", "archive": archive});
        let mut src = sample();
        src.ghidra = Some(json!({"ghidra": {"embedded": {"scan": "scanned", "children": [
            {"kind": "pe", "sha256": "aa", "storage": "stored", "analysis": "not_written", "traversal": "failed"},
            zip(json!({"entries": [member], "entries_total": null, "listed_from": "local headers", "stopped": "entry_limit"})),
            zip(json!({"entries": [member], "entries_total": 1, "listed_from": "local headers"})),
            zip(json!({"entries": [member], "entries_total": 31}))
        ], "coverage": {"occurrences": 4, "distinct": 2, "analysed": 0, "reused": 0, "unexamined": 1, "not_written": 1, "skipped": {}, "complete": false}}}}));
        let shown = regions(&answer(&src, 1, &TimeDisplay::absolute_utc()));
        let embedded = region(&shown, "embedded");
        assert!(fact(embedded, "Coverage").contains("1 without a saved result"));
        assert_eq!(embedded["tables"][0]["rows"][0]["cells"]["outcome"], "Analysed, but its own result could not be saved; the search inside it failed");
        assert_eq!(embedded["tables"][1]["note"], "The first 1 members; the scan stopped there, how many follow is unknown.");
        assert!(embedded["tables"][2]["note"].as_str().unwrap_or("").is_empty());
        assert_eq!(embedded["tables"][3]["note"], "1 of 31 kept by the scan");
    }

    #[test]
    fn a_long_string_is_cut_with_its_length() {
        let long = "x".repeat(STRING_SHOWN + 10);
        assert!(shown_string(&long).ends_with(&format!("({} characters)", STRING_SHOWN + 10)));
    }
}
