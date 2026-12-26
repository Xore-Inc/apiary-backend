//! Family hints of a run's sample (APIARY#4399): what the stored analyses of
//! the file name, each with its source and how far it can be trusted. Read by
//! whoever may read the run. A source that could not be read is said, so that
//! "not read" never looks like "names nothing".

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde_json::{json, Value};

use crate::trust::VerifiedActor;
use crate::workbench_api::{require_actor, run_list_scope};
use crate::{workbench_es, AppState};

type Failure = (StatusCode, Json<Value>);

/// The longest name handed on; the analyses read what a sample says of itself.
const MAX_NAME_CHARS: usize = 80;
/// The most YARA rule names listed.
const MAX_RULES: usize = 30;

/// Where a family name can be looked up: Malpedia's public search. A plain link
/// for the reader to open; this service fetches nothing from it.
const TRACKER_SEARCH: &str = "https://malpedia.caad.fkie.fraunhofer.de/library";

fn tracker(name: &str) -> Option<String> {
    url::Url::parse_with_params(TRACKER_SEARCH, [("search", name)]).ok().map(String::from)
}

/// One analysis that can name something, and how far its naming goes.
struct Source {
    label: &'static str,
    kind: &'static str,
    certainty: &'static str,
    basis: &'static str,
}

const CAPE_CONFIG: Source = Source {
    label: "CAPE configuration",
    kind: "family",
    certainty: "high certainty",
    basis: "a configuration of this family was read out of the sample",
};
const CAPE_DETECTION: Source = Source {
    label: "CAPE detection",
    kind: "family",
    certainty: "medium certainty",
    basis: "CAPE's own signatures matched the run",
};
const GHIDRA: Source = Source {
    label: "Ghidra triage",
    kind: "family",
    certainty: "low certainty",
    basis: "a model's guess from the decompiled code",
};
const GITHUB: Source = Source {
    label: "GitHub analysis",
    kind: "family",
    certainty: "medium certainty",
    basis: "reported by the external analysis pipeline",
};
const YARA: Source = Source {
    label: "YARA",
    kind: "rule",
    certainty: "rule match",
    basis: "a rule matched the file; a rule names a pattern, not a verdict",
};

/// A name as the page may show it: no invisible or reordering characters,
/// bounded, and not a way of saying "none".
fn shown(name: &str) -> Option<String> {
    let clean: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'))
        .take(MAX_NAME_CHARS)
        .collect();
    let none = ["", "unknown", "none", "n/a"].iter().any(|word| clean.eq_ignore_ascii_case(word));
    (!none).then_some(clean)
}

fn add<'a>(hints: &mut Vec<Value>, source: &Source, names: impl IntoIterator<Item = &'a str>) {
    for name in names.into_iter().filter_map(shown) {
        // A rule's name is a pattern's, not a family's: nothing to look up.
        let url = (source.kind == "family").then(|| tracker(&name)).flatten();
        let hint = json!({"kind": source.kind, "name": name, "source": source.label, "certainty": source.certainty, "basis": source.basis, "url": url});
        if !hints.contains(&hint) {
            hints.push(hint);
        }
    }
}

/// The families of a stored CAPE document's `report`: configurations
/// (`[{family: {…}}]`, `_…` keys are CAPE's bookkeeping) and detections
/// (`[{family}]`, or the older `malfamily`).
fn cape_hints(hints: &mut Vec<Value>, report: &Value) {
    let configs = report["CAPE"]["configs"].as_array().into_iter().flatten();
    let families = configs.filter_map(Value::as_object).flat_map(|config| config.keys());
    add(hints, &CAPE_CONFIG, families.map(String::as_str).filter(|key| !key.starts_with('_')));
    let detections = report["detections"].as_array().into_iter().flatten();
    add(hints, &CAPE_DETECTION, detections.filter_map(|d| d["family"].as_str()));
    add(hints, &CAPE_DETECTION, report["malfamily"].as_str());
}

/// The answer from what each source holds of the sample: `Ok(None)` nothing
/// analysed, `Err` not read.
fn answer(reads: [(&'static str, Result<Option<Value>, ()>); 4]) -> Value {
    let mut hints = Vec::new();
    let mut unread = Vec::new();
    let mut analysed = false;
    for (source, read) in reads {
        let doc = match read {
            Ok(Some(doc)) => doc,
            Ok(None) => continue,
            Err(()) => {
                unread.push(source);
                continue;
            }
        };
        analysed = true;
        match source {
            "CAPE" => cape_hints(&mut hints, &doc["cape"]["report"]),
            "Ghidra" => add(&mut hints, &GHIDRA, doc["ghidra"]["ai_triage"]["family_guess"].as_str()),
            "GitHub analysis" => add(&mut hints, &GITHUB, doc["github_analysis"]["family"].as_str()),
            _ => add(&mut hints, &YARA, doc["yara"]["matches"].as_array().into_iter().flatten().filter_map(Value::as_str).take(MAX_RULES)),
        }
    }
    let note = if !hints.is_empty() {
        ""
    } else if analysed {
        "No analysis of this file names a family."
    } else if unread.is_empty() {
        "This file has no analysis that could name a family."
    } else {
        ""
    };
    json!({"hints": hints, "note": note, "unread": unread})
}

/// One hit with the named fields. Each field is its own entry: the store reads
/// a comma-joined text as one pattern, which matches no field.
fn first_hit(query: Value, includes: &[&str]) -> Value {
    json!({"size": 1, "_source": {"includes": includes}, "query": query})
}

/// The first hit's source; `Ok(None)` when nothing matches.
async fn first(es: &crate::es::Es, index: &str, query: Value, includes: &[&str]) -> Result<Option<Value>, ()> {
    let body = first_hit(query, includes);
    match es.search_index(&[index], body).await {
        Ok(mut result) => Ok(result["hits"]["hits"].get_mut(0).map(|hit| hit["_source"].take())),
        Err(err) => {
            tracing::warn!("family hints: {index}: {err}");
            Err(())
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/family-hints",
    summary = "What the analyses of a run's sample name it.",
    params(("id" = String, Path, description = "Workbench run id."), ("x-actor-username" = String, Header)),
    responses(
        (status = 200, description = "Success: `{hints: [{kind: family|rule, name, source, certainty, basis, url}], note, unread: [source]}`; `url` is where a family name can be looked up, null for a rule.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read of the run.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn family_hints(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, Failure> {
    let actor = require_actor(&headers)?;
    let scope = run_list_scope(verified.as_ref().map(|Extension(v)| v), &actor);
    let run = workbench_es::view_run_in_scope(&state.es, &id, scope)
        .await
        .map_err(|err| (StatusCode::BAD_GATEWAY, Json(json!({"error": err.to_string()}))))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(json!({"error": "workbench record not found"}))))?;
    let sha = run.payload_sha256.as_str();
    if sha.is_empty() {
        return Ok(Json(answer([("CAPE", Ok(None)), ("Ghidra", Ok(None)), ("GitHub analysis", Ok(None)), ("YARA", Ok(None))])));
    }
    let es = &state.es;
    let (cape, ghidra, github, yara) = tokio::join!(
        first(es, "cape-analysis-v1", json!({"ids": {"values": [format!("cape:{sha}")]}}), &["cape.report.CAPE.configs", "cape.report.detections", "cape.report.malfamily"]),
        first(es, "ghidra-analysis-v1", json!({"term": {"file.hash.sha256": sha}}), &["ghidra.ai_triage.family_guess"]),
        first(es, "github-analysis-v1", json!({"ids": {"values": [format!("github_analysis:{sha}")]}}), &["github_analysis.family"]),
        // `match`, as the other readers of this index do.
        first(es, "yara-analysis-v1", json!({"match": {"yara.sha256": sha}}), &["yara.matches"]),
    );
    Ok(Json(answer([("CAPE", cape), ("Ghidra", ghidra), ("GitHub analysis", github), ("YARA", yara)])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(doc: Value) -> Result<Option<Value>, ()> {
        Ok(Some(doc))
    }

    #[test]
    fn each_name_carries_its_source_and_certainty() {
        let cape = json!({"cape": {"report": {
            "CAPE": {"configs": [{"Emotet": {"c2": ["x"]}, "_associated_config_hashes": []}]},
            "detections": [{"family": "Emotet", "details": []}],
        }}});
        let answer = answer([
            ("CAPE", found(cape)),
            ("Ghidra", found(json!({"ghidra": {"ai_triage": {"family_guess": "Unknown"}}}))),
            ("GitHub analysis", Ok(None)),
            ("YARA", found(json!({"yara": {"matches": ["Mirai_Generic", "Mirai_Generic"]}}))),
        ]);
        let seen: Vec<(&str, &str, &str)> = answer["hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (h["name"].as_str().unwrap(), h["source"].as_str().unwrap(), h["certainty"].as_str().unwrap()))
            .collect();
        assert_eq!(seen, [("Emotet", "CAPE configuration", "high certainty"), ("Emotet", "CAPE detection", "medium certainty"), ("Mirai_Generic", "YARA", "rule match")]);
        assert_eq!(answer["note"], "");
        assert_eq!(answer["hints"][0]["url"], "https://malpedia.caad.fkie.fraunhofer.de/library?search=Emotet");
        assert_eq!(answer["hints"][2]["url"], Value::Null, "a rule name is not a family");
        // A name cannot reach past the query.
        assert_eq!(tracker("a&b=c#d /e").as_deref(), Some("https://malpedia.caad.fkie.fraunhofer.de/library?search=a%26b%3Dc%23d+%2Fe"));
    }

    #[test]
    fn each_field_is_asked_for_by_itself() {
        let body = first_hit(json!({"match_all": {}}), &["cape.report.detections", "cape.report.malfamily"]);
        assert_eq!(body["_source"]["includes"], json!(["cape.report.detections", "cape.report.malfamily"]));
    }

    #[test]
    fn not_read_is_not_the_same_as_nothing_named() {
        let empty = answer([("CAPE", Ok(None)), ("Ghidra", Ok(None)), ("GitHub analysis", Ok(None)), ("YARA", Ok(None))]);
        assert_eq!(empty["note"], "This file has no analysis that could name a family.");
        let quiet = answer([("CAPE", Ok(None)), ("Ghidra", found(json!({}))), ("GitHub analysis", Ok(None)), ("YARA", Ok(None))]);
        assert_eq!(quiet["note"], "No analysis of this file names a family.");
        let failed = answer([("CAPE", Err(())), ("Ghidra", Ok(None)), ("GitHub analysis", Ok(None)), ("YARA", Ok(None))]);
        assert_eq!((failed["note"].as_str(), &failed["unread"]), (Some(""), &json!(["CAPE"])));
    }

    #[test]
    fn a_name_is_bounded_and_carries_nothing_invisible() {
        assert_eq!(shown(" a\u{202e}b\n ").as_deref(), Some("ab"));
        assert_eq!(shown(&"x".repeat(200)).map(|n| n.chars().count()), Some(MAX_NAME_CHARS));
        assert_eq!(shown("N/A"), None);
    }
}
