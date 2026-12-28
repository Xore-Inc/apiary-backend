//! What the reputation sources said when a payload report was made
//! (APIARY#4659).
//!
//! The live rows are mutable: a provider's next answer replaces the one an
//! analyst read. A payload report therefore keeps, with itself, the verdict
//! each source gave for its SHA-256 at that moment (no summaries, details or
//! other vendor text), and `GET /api/v1/reports/{id}/evidence` sets it beside
//! today's answers. Nothing is looked up for either: both come from
//! Elasticsearch. A report made before this, or while the sources could not be
//! read, says so instead of borrowing today's answer. Deleting the report
//! deletes what it kept.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::reputation::{assemble, bodies, Kind, IOC_INDEX, REPUTATION_INDEX};
use crate::AppState;

/// One source's answer for the sample.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Fact {
    /// feed or lookup.
    pub kind: String,
    pub source: String,
    /// False for a provider that answered that it doesn't know the sample.
    pub found: bool,
    /// malicious, suspicious, benign or unknown.
    pub verdict: String,
    pub score: Option<f64>,
    pub version: String,
    pub looked_up_at: String,
    pub expires_at: String,
}

/// The answers at one moment. `readable` false: they could not be read, which
/// is not the same as no source having one.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub at: String,
    pub sha256: String,
    pub readable: bool,
    pub facts: Vec<Fact>,
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or("").to_string()
}

/// The facts of the lookup rows and of the catalogued feeds that name `sha256`.
fn facts(sha256: &str, lookups: &[Value], catalog: &[Value]) -> Vec<Fact> {
    let mut facts: Vec<Fact> = lookups
        .iter()
        .filter(|row| row["indicator"] == sha256)
        .map(|row| Fact {
            kind: "lookup".into(),
            source: text(&row["source"]),
            // Rows written before the flag was exported were all answers.
            found: row["found"].as_bool().unwrap_or(true),
            verdict: Some(text(&row["verdict"])).filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into()),
            score: row["score"].as_f64(),
            version: text(&row["source_version"]),
            looked_up_at: text(&row["looked_up_at"]),
            expires_at: text(&row["expires_at"]),
        })
        .collect();
    let indicator = [sha256.to_string()];
    for rep in assemble(Kind::Sha256, &indicator, &[], catalog).into_values() {
        facts.extend(rep.sources.into_iter().map(|source| Fact {
            kind: source.kind,
            source: source.source,
            found: true,
            verdict: source.verdict,
            score: source.score,
            version: source.version,
            looked_up_at: source.looked_up_at,
            expires_at: String::new(),
        }));
    }
    facts.sort_by(|a, b| (&a.kind, &a.source).cmp(&(&b.kind, &b.source)));
    facts
}

/// Today's answers for a SHA-256.
pub async fn snapshot(state: &AppState, sha256: &str) -> Snapshot {
    let sha256 = sha256.to_ascii_lowercase();
    let (lookups, catalog) = bodies(Kind::Sha256, std::slice::from_ref(&sha256));
    let (lookups, catalog) = futures::join!(state.es.search_index(&[REPUTATION_INDEX], lookups), state.es.search_index(&[IOC_INDEX], catalog));
    let at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let rows = |found: &Value| found["hits"]["hits"].as_array().into_iter().flatten().map(|hit| hit["_source"].clone()).collect::<Vec<_>>();
    match (lookups, catalog) {
        (Ok(lookups), Ok(catalog)) => Snapshot { at, facts: facts(&sha256, &rows(&lookups), &rows(&catalog)), sha256, readable: true },
        _ => Snapshot { at, sha256, readable: false, facts: Vec::new() },
    }
}

fn expired(fact: &Fact, now: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(&fact.expires_at).is_ok_and(|at| at <= now)
}

/// Per source: what the report kept, what there is now and how they differ.
/// `change` is new (no answer then), withdrawn (none now), changed (another
/// verdict, or found became not found or back), expired (the same answer, past
/// its time) or unchanged.
fn compare(then: &Snapshot, now: &Snapshot, at: DateTime<Utc>) -> Vec<Value> {
    let key = |fact: &Fact| (fact.kind.clone(), fact.source.clone());
    let mut keys: Vec<(String, String)> = then.facts.iter().chain(&now.facts).map(key).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .map(|wanted| {
            let old = then.facts.iter().find(|fact| key(fact) == wanted);
            let new = now.facts.iter().find(|fact| key(fact) == wanted);
            let change = match (old, new) {
                (None, _) => "new",
                (_, None) => "withdrawn",
                (Some(old), Some(new)) if (&old.verdict, old.found) != (&new.verdict, new.found) => "changed",
                (_, Some(new)) if expired(new, at) => "expired",
                _ => "unchanged",
            };
            json!({"kind": wanted.0, "source": wanted.1, "change": change, "then": old, "now": new})
        })
        .collect()
}

/// The answer for a report's stored text (empty: nothing was kept).
fn answer(kept: &str, now: Option<Snapshot>, at: DateTime<Utc>) -> Value {
    let unavailable = |reason: &str| json!({"state": "unavailable", "reason": reason, "captured_at": null, "rows": []});
    if kept.is_empty() {
        return unavailable("This report kept no reputation evidence.");
    }
    let Ok(then) = serde_json::from_str::<Snapshot>(kept) else {
        return unavailable("The evidence this report kept cannot be read.");
    };
    if !then.readable {
        return unavailable("The reputation sources could not be read when this report was made.");
    }
    let Some(now) = now.filter(|now| now.readable) else {
        // What was kept is still shown; today's side is what is missing.
        let rows: Vec<Value> = then.facts.iter().map(|f| json!({"kind": f.kind, "source": f.source, "change": null, "then": f, "now": null})).collect();
        return json!({"state": "captured", "reason": "Today's answers could not be read.", "captured_at": then.at, "rows": rows});
    };
    json!({"state": "captured", "reason": "", "captured_at": then.at, "rows": compare(&then, &now, at)})
}

#[utoipa::path(
    get,
    path = "/api/v1/reports/{id}/evidence",
    summary = "What the reputation sources said when a payload report was made, beside what they say now (APIARY#4659).",
    params(("id" = inline(String), Path, description = "Generated report id.")),
    responses(
        (status = 200, description = "Success: `{state (captured|unavailable), reason, captured_at, rows: [{kind (feed|lookup), source, change (new|withdrawn|changed|expired|unchanged; null when today's answers are unreadable), then, now}]}`; `then` and `now` are `{kind, source, found, verdict, score, version, looked_up_at, expires_at}` or null.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "The report is for administrators.", body = String, content_type = "text/plain"),
        (status = 404, description = "No such report.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn evidence(State(state): State<AppState>, Path(id): Path<String>) -> Result<Json<Value>, (StatusCode, String)> {
    let source = crate::reports::stored_report(&state, &id, &["pdf_base64"]).await?;
    let kept = source["evidence_json"].as_str().unwrap_or("");
    let now = match serde_json::from_str::<Snapshot>(kept) {
        Ok(then) => Some(snapshot(&state, &then.sha256).await),
        Err(_) => None,
    };
    Ok(Json(answer(kept, now, Utc::now())))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "aa";

    fn row(source: &str, verdict: &str, found: bool, expires: &str) -> Value {
        json!({"indicator": HASH, "source": source, "verdict": verdict, "found": found, "looked_up_at": "2026-01-01T00:00:00Z",
               "expires_at": expires, "summary": "vendor text", "details": {"body": "vendor body"}})
    }

    fn taken(rows: &[Value]) -> Snapshot {
        Snapshot { at: "2026-01-01T00:00:00Z".into(), sha256: HASH.into(), readable: true, facts: facts(HASH, rows, &[]) }
    }

    fn at() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z").unwrap().into()
    }

    #[test]
    fn only_the_verdict_is_kept() {
        let kept = serde_json::to_string(&taken(&[row("one", "benign", true, "2027-01-01T00:00:00Z")])).unwrap();
        assert!(!kept.contains("vendor"), "{kept}");
        assert!(taken(&[json!({"indicator": "bb", "source": "other sample"})]).facts.is_empty());
    }

    #[test]
    fn the_report_keeps_its_answer_when_a_provider_changes_it() {
        let then = taken(&[
            row("changes", "benign", true, "2027-01-01T00:00:00Z"),
            row("goes", "malicious", true, "2027-01-01T00:00:00Z"),
            row("ages", "malicious", true, "2026-02-01T00:00:00Z"),
            row("stays", "unknown", false, "2027-01-01T00:00:00Z"),
        ]);
        let now = taken(&[
            row("changes", "malicious", true, "2027-01-01T00:00:00Z"),
            row("ages", "malicious", true, "2026-02-01T00:00:00Z"),
            row("stays", "unknown", false, "2027-01-01T00:00:00Z"),
            row("arrives", "suspicious", true, "2027-01-01T00:00:00Z"),
        ]);
        let answer = answer(&serde_json::to_string(&then).unwrap(), Some(now), at());
        let rows: Vec<(&str, &str)> = answer["rows"].as_array().unwrap().iter().map(|r| (r["source"].as_str().unwrap(), r["change"].as_str().unwrap())).collect();
        assert_eq!(rows, [("ages", "expired"), ("arrives", "new"), ("changes", "changed"), ("goes", "withdrawn"), ("stays", "unchanged")]);
        assert_eq!(answer["rows"][2]["then"]["verdict"], "benign");
        assert_eq!(answer["rows"][4]["then"]["found"], false);
    }

    #[test]
    fn nothing_kept_and_unreadable_are_not_an_answer() {
        assert_eq!(answer("", Some(taken(&[])), at())["state"], "unavailable");
        let unread = Snapshot { readable: false, ..taken(&[]) };
        let kept = serde_json::to_string(&unread).unwrap();
        assert_eq!(answer(&kept, Some(taken(&[row("one", "benign", true, "")])), at())["state"], "unavailable");
        let then = serde_json::to_string(&taken(&[row("one", "benign", true, "")])).unwrap();
        let today_unread = answer(&then, Some(unread), at());
        assert_eq!(today_unread["rows"][0]["then"]["verdict"], "benign");
        assert!(today_unread["rows"][0]["change"].is_null());
    }
}
