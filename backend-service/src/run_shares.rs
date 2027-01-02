//! Read-only share links for one run's report (APIARY #4102, phase 1).
//!
//! A share is a record on the run: an id, who made it, when it expires, and
//! whether it was revoked. The BFF signs a token that names the run and the
//! share; the token proves the BFF issued it, and this record decides whether it
//! still grants anything. Revocation takes effect on the next view because the
//! record is read every time. The view returned to the BFF is redacted: no
//! owner, no result links, no paths, no sample bytes, and no raw results.

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::workbench_domain::{WorkbenchRun, RunShare};

/// The revision of what a shared report may show (APIARY#4699); raise it when
/// `redacted_view` shows something new.
pub const POLICY_REVISION: u32 = 2;

pub const MIN_EXPIRY_DAYS: u32 = 1;
pub const MAX_EXPIRY_DAYS: u32 = 30;
pub const MAX_LABEL_CHARS: usize = 80;
/// Live links one run may carry at a time; revoked and expired ones do not count.
pub const MAX_LIVE_SHARES: usize = 20;

/// A new share, expiring `days` from `now`, with the creator's optional label.
/// A run carries as many links as its owner makes (each with its own expiry and
/// access code), up to `MAX_LIVE_SHARES` live at once.
pub fn new_share(created_by: &str, days: u32, label: &str, now: DateTime<Utc>) -> Result<RunShare, String> {
    if !(MIN_EXPIRY_DAYS..=MAX_EXPIRY_DAYS).contains(&days) {
        return Err(format!("expires_in_days must be between {MIN_EXPIRY_DAYS} and {MAX_EXPIRY_DAYS}"));
    }
    let label: String = label.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string();
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(format!("label must be at most {MAX_LABEL_CHARS} characters"));
    }
    Ok(RunShare {
        label,
        id: crate::workbench_domain::random_id("share"),
        created_at: now.to_rfc3339(),
        expires_at: (now + chrono::Duration::days(i64::from(days))).to_rfc3339(),
        revoked_at: String::new(),
        created_by: created_by.to_string(),
        revoked_by: String::new(),
    })
}

/// Whether a share still grants the view at `now`: not revoked, and not expired.
pub fn share_is_live(share: &RunShare, now: DateTime<Utc>) -> bool {
    if !share.revoked_at.is_empty() {
        return false;
    }
    match DateTime::parse_from_rfc3339(&share.expires_at) {
        Ok(expires) => expires.with_timezone(&Utc) > now,
        Err(_) => false,
    }
}

/// Risk levels the analyzers write.
const RISK: &[&str] = &["critical", "high", "medium", "low", "unrated", "clean", "suspicious", "malicious", ""];
/// States a run or a child can be in.
const STATES: &[&str] = &["queued", "claimed", "running", "completed", "partial", "failed", "timed_out", "unavailable", "skipped", "cancelled"];

fn listed<'a>(word: &str, words: &[&'a str]) -> Option<&'a str> {
    words.iter().find(|listed| **listed == word).copied()
}

fn digits(text: &str) -> bool {
    (1..=12).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

/// A count and its unit, such as `3 IOC(s)`.
fn count(part: &str, unit: &str) -> bool {
    part.strip_suffix(unit).is_some_and(digits)
}

/// A score as the analyzers write one: `7`, `7.5`.
fn score(text: &str) -> bool {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, "0"));
    digits(whole) && digits(fraction)
}

/// `risk 46/100 (medium)`.
fn risk(part: &str) -> bool {
    part.strip_prefix("risk ")
        .and_then(|rest| rest.strip_suffix(')'))
        .and_then(|rest| rest.split_once("/100 ("))
        .is_some_and(|(value, level)| score(value) && listed(level, RISK).is_some())
}

/// Whether `summary` is one of the analyzer's own forms: its counts and listed
/// words and nothing else. The words come from the analyzer's result file, so
/// one that is not listed here keeps the whole line with the owner.
fn summary_is_shareable(analyzer: &str, summary: &str) -> bool {
    let parts: Vec<&str> = summary.split("; ").collect();
    match (analyzer, parts.as_slice()) {
        ("deterministic", [level, iocs, rules]) => risk(level) && count(iocs, " IOC(s)") && count(rules, " rule match(es)"),
        ("ghidra", [functions, imports, hits]) => count(functions, " functions") && count(imports, " imports") && count(hits, " crypto hit(s)"),
        ("linux-sandbox" | "windows-sandbox" | "windows-ghosts" | "browser-check", [level, techniques]) => {
            (*level == "assessment unavailable" || risk(level)) && count(techniques, " ATT&CK technique(s)")
        }
        ("revdeck", [line]) => line.split_once(" (").and_then(|(workflow, rest)| Some((workflow, rest.split_once("): ")?))).is_some_and(|(workflow, (status, calls))| {
            listed(workflow, &["program_triage", "suspicious_behavior", "selected_function", "followup", "copilot", "auto", "manual", "hybrid"]).is_some()
                && listed(status, &["complete", "max_turns", "done", "failed"]).is_some()
                && count(calls, " tool call(s)")
        }),
        ("cape", [malscore, signatures, category]) => {
            malscore.strip_prefix("malscore ").is_some_and(|value| value == "unscored" || score(value))
                && count(signatures, " signature(s)")
                && listed(category, &["file", "url", "static", "pcap"]).is_some()
        }
        ("statictools", [capa, floss, format, rest @ ..]) => {
            (*capa == "no capa result" || count(capa, " capa capabilit(ies)"))
                && (*floss == "no FLOSS result" || count(floss, " FLOSS string(s)"))
                && format.strip_prefix("format ").is_some_and(|name| listed(name, &["PE", "ELF", "MACHO", "OAT", "UNKNOWN", "unknown"]).is_some())
                && matches!(rest, [] | ["partial: a tool failed or could not be refreshed"])
        }
        _ => false,
    }
}

/// The report a share shows: the run's state, the labels of its tags and its
/// children's summaries, in the analyzers' listed forms. Everything else on the
/// run stays with the owner, and so does anything stored that is not listed.
pub fn redacted_view(run: &WorkbenchRun, share: &RunShare) -> Value {
    json!({
        "run": {
            "id": run.id,
            "payload_sha256": run.payload_sha256,
            "state": listed(&run.state, STATES).unwrap_or("unknown"),
            "created_at": run.created_at,
            "updated_at": run.updated_at,
            // The labels only: not who set them, and nothing of a removed one.
            "tags": crate::run_tags::live(&run.tag_log).map(|tag| tag.label.as_str()).collect::<Vec<_>>(),
            "children": run.children.iter().map(|child| {
                // The name is the registry's, never the stored one.
                let name = crate::workbench_domain::analyzer_name(&child.analyzer_id);
                let known = name.is_some();
                json!({
                    "analyzer_id": if known { child.analyzer_id.as_str() } else { "other" },
                    "display_name": name.unwrap_or_else(|| "Another analyzer".into()),
                    "state": listed(&child.state, STATES).unwrap_or("unknown"),
                    "summary": if summary_is_shareable(&child.analyzer_id, &child.summary) { child.summary.as_str() } else { "" },
                })
            }).collect::<Vec<_>>(),
        },
        "share": {"id": share.id, "expires_at": share.expires_at},
    })
}

/// Looks up one share on a run, if it is there.
pub fn find_share<'a>(run: &'a WorkbenchRun, share_id: &str) -> Option<&'a RunShare> {
    run.shares.iter().find(|share| share.id == share_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-30T12:00:00Z").unwrap().with_timezone(&Utc)
    }

    #[test]
    fn the_creator_picks_an_expiry_within_bounds() {
        assert!(new_share("alice", 0, "", now()).is_err());
        assert!(new_share("alice", 31, "", now()).is_err());
        let share = new_share("alice", 7, "", now()).unwrap();
        assert!(share.id.starts_with("share_"));
        assert_eq!(share.created_by, "alice");
        assert!(share.revoked_at.is_empty());
    }

    #[test]
    fn a_label_is_kept_trimmed_and_bounded() {
        assert_eq!(new_share("alice", 7, "  for vendor X \u{7}", now()).unwrap().label, "for vendor X");
        assert!(new_share("alice", 7, &"x".repeat(MAX_LABEL_CHARS + 1), now()).is_err());
        assert!(new_share("alice", 7, "", now()).unwrap().label.is_empty());
    }

    #[test]
    fn a_share_is_live_until_its_expiry() {
        let share = new_share("alice", 2, "", now()).unwrap();
        assert!(share_is_live(&share, now()));
        assert!(share_is_live(&share, now() + Duration::days(1)));
        assert!(!share_is_live(&share, now() + Duration::days(2)), "expired at the expiry instant");
        assert!(!share_is_live(&share, now() + Duration::days(3)));
    }

    #[test]
    fn a_revoked_share_grants_nothing_even_before_expiry() {
        let mut share = new_share("alice", 30, "", now()).unwrap();
        share.revoked_at = now().to_rfc3339();
        assert!(!share_is_live(&share, now()));
    }

    #[test]
    fn an_unparseable_expiry_grants_nothing() {
        let mut share = new_share("alice", 2, "", now()).unwrap();
        share.expires_at = "not a date".into();
        assert!(!share_is_live(&share, now()));
    }

    #[test]
    fn the_view_carries_no_owner_or_links() {
        let mut run = WorkbenchRun { owner: "alice".into(), id: "run_x".into(), ..Default::default() };
        run.children.push(crate::workbench_domain::WorkbenchChild {
            analyzer_id: "linux-sandbox".into(),
            display_name: "Linux sandbox".into(),
            state: "completed".into(),
            summary: "risk 46/100 (medium); 2 ATT&CK technique(s)".into(),
            result_url: "/payloads/abc/sandbox".into(),
            ..Default::default()
        });
        let share = new_share("alice", 1, "", now()).unwrap();
        let view = redacted_view(&run, &share).to_string();
        assert!(!view.contains("alice"), "owner leaked: {view}");
        assert!(!view.contains("result_url") && !view.contains("/payloads/"), "link leaked: {view}");
        assert!(view.contains("risk 46/100"));
    }
}
