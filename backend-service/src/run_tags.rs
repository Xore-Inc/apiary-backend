//! Tags on a workbench run (APIARY#4399). Everyone who may read the run sees
//! them; only a verified administrator adds or removes one. Every change, and
//! every refused one, is in the audit log with the account. A removed tag stays
//! on the run document with who removed it and when. Run answers never carry
//! that history, and only an administrator is told who added a tag.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::audit::AuditEvent;
use crate::trust::{Role, VerifiedActor};
use crate::workbench_api::{require_actor, run_list_scope, share_write_scope};
use crate::workbench_es::{self, UpdateRunError};
use crate::AppState;

pub const MAX_LABEL_CHARS: usize = 40;
/// The most of a requested label or tag id an audit line keeps.
const AUDITED_CHARS: usize = 64;
pub const MAX_LIVE_TAGS: usize = 20;
/// Live and removed tags together, so the history cannot grow without end.
const MAX_LOG: usize = 200;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct RunTag {
    pub id: String,
    pub label: String,
    pub added_by: String,
    pub added_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub removed_by: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub removed_at: String,
}

type Failure = (StatusCode, Json<Value>);

fn error(status: StatusCode, message: impl Into<String>) -> Failure {
    (status, Json(json!({"error": message.into()})))
}

/// Characters that are invisible or reorder the text around them.
pub(crate) fn hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

/// The label as it is stored: single spaces, 1 to [`MAX_LABEL_CHARS`] visible characters.
pub fn clean_label(raw: &str) -> Result<String, String> {
    let label = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if label.is_empty() {
        return Err("a tag needs at least one character".into());
    }
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(format!("a tag has at most {MAX_LABEL_CHARS} characters"));
    }
    if label.chars().any(hidden) {
        return Err("a tag cannot hold control or invisible characters".into());
    }
    Ok(label)
}

pub(crate) fn live(log: &[RunTag]) -> impl Iterator<Item = &RunTag> {
    log.iter().filter(|tag| tag.removed_at.is_empty())
}

/// Adds `label`; `false` when the run already carries it (in any letter case).
pub fn add(log: &mut Vec<RunTag>, id: String, label: &str, actor: &str, now: &str) -> Result<bool, String> {
    let lower = label.to_lowercase();
    if live(log).any(|tag| tag.label.to_lowercase() == lower) {
        return Ok(false);
    }
    if live(log).count() >= MAX_LIVE_TAGS {
        return Err(format!("this run already has {MAX_LIVE_TAGS} tags; remove one first"));
    }
    if log.len() >= MAX_LOG {
        return Err("this run's tag history is full".into());
    }
    log.push(RunTag { id, label: label.into(), added_by: actor.into(), added_at: now.into(), ..Default::default() });
    Ok(true)
}

/// Removes the tag `id`; `false` when it was removed before.
pub fn remove(log: &mut [RunTag], id: &str, actor: &str, now: &str) -> Result<bool, String> {
    let tag = log.iter_mut().find(|tag| tag.id == id).ok_or_else(|| "no such tag on this run".to_string())?;
    if !tag.removed_at.is_empty() {
        return Ok(false);
    }
    tag.removed_by = actor.into();
    tag.removed_at = now.into();
    Ok(true)
}

fn answer(log: &[RunTag], verified: Option<&VerifiedActor>) -> Value {
    let can_edit = admin(verified).is_some();
    let tags: Vec<Value> = live(log)
        .map(|tag| {
            let added_by = if can_edit { tag.added_by.as_str() } else { "" };
            json!({"id": tag.id, "label": tag.label, "added_by": added_by, "added_at": tag.added_at})
        })
        .collect();
    json!({"tags": tags, "can_edit": can_edit, "max_label": MAX_LABEL_CHARS})
}

fn admin(verified: Option<&VerifiedActor>) -> Option<&VerifiedActor> {
    verified.filter(|actor| actor.role == Role::Admin)
}

fn new_id() -> Result<String, Failure> {
    let mut bytes = [0u8; 8];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "no random bytes"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

enum Change {
    Add(String),
    Remove(String),
}

/// One add or remove by a verified administrator, audited whatever comes of it.
/// The trust layer already refuses a viewer's mutation; this check holds also
/// where that layer only observes.
async fn change(state: &AppState, headers: &HeaderMap, verified: Option<&VerifiedActor>, run_id: &str, change: Change) -> Result<Json<Value>, Failure> {
    let actor = require_actor(headers)?;
    // What was asked for goes into the audit line, bounded: it may be refused
    // for being far too long.
    let bounded = |text: &str| text.chars().take(AUDITED_CHARS).collect::<String>();
    let (action, target) = match &change {
        Change::Add(label) => ("workbench_run.tag_add", bounded(label)),
        Change::Remove(tag) => ("workbench_run.tag_remove", bounded(tag)),
    };
    let log = |result: &str, fields: Vec<String>| {
        state.audit.log(AuditEvent {
            actor_subject: verified.map(|v| v.subject.clone()).unwrap_or_default(),
            actor_username: verified.map_or_else(|| actor.clone(), |v| v.username.clone()),
            action: action.into(),
            fields,
            result: result.into(),
            ..Default::default()
        });
    };
    let Some(admin) = admin(verified) else {
        log("denied", vec![run_id.to_string(), target]);
        return Err(error(StatusCode::FORBIDDEN, "administrator role required"));
    };
    let label = match &change {
        Change::Add(raw) => match clean_label(raw) {
            Ok(label) => label,
            Err(message) => {
                log("invalid", vec![run_id.to_string()]);
                return Err(error(StatusCode::BAD_REQUEST, message));
            }
        },
        Change::Remove(_) => String::new(),
    };
    let id = new_id()?;
    let now = chrono::Utc::now().to_rfc3339();
    let scope = share_write_scope(verified, &actor);
    let (mut changed, mut named) = (false, label.clone());
    let outcome = workbench_es::update_run_in_scope(&state.es, run_id, scope, |run| {
        changed = match &change {
            Change::Add(_) => add(&mut run.tag_log, id.clone(), &label, &admin.username, &now)?,
            Change::Remove(tag) => {
                let changed = remove(&mut run.tag_log, tag, &admin.username, &now)?;
                named = run.tag_log.iter().find(|t| &t.id == tag).map(|t| t.label.clone()).unwrap_or_default();
                changed
            }
        };
        Ok(changed)
    })
    .await;
    match outcome {
        Ok(run) => {
            log(if changed { "success" } else { "unchanged" }, vec![run_id.to_string(), named, run.owner.clone()]);
            Ok(Json(answer(&run.tag_log, verified)))
        }
        Err(UpdateRunError::NotFound) => {
            log("not_found", vec![run_id.to_string(), target]);
            Err(error(StatusCode::NOT_FOUND, "workbench record not found"))
        }
        Err(UpdateRunError::Mutate(message)) => {
            log("invalid", vec![run_id.to_string(), target]);
            Err(error(StatusCode::BAD_REQUEST, message))
        }
        Err(UpdateRunError::Storage(err)) => {
            log("error", vec![run_id.to_string(), target]);
            Err(error(StatusCode::BAD_GATEWAY, err.to_string()))
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/tags",
    summary = "The tags on a run, for anyone who may read the run (APIARY#4399).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{tags: [{id, label, added_by, added_at}], can_edit, max_label}`; `added_by` is empty for anyone but an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, Failure> {
    let actor = require_actor(&headers)?;
    let verified = verified.as_ref().map(|Extension(v)| v);
    let run = workbench_es::view_run_in_scope(&state.es, &id, run_list_scope(verified, &actor))
        .await
        .map_err(|err| error(StatusCode::BAD_GATEWAY, err.to_string()))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "workbench record not found"))?;
    Ok(Json(answer(&run.tag_log, verified)))
}

#[derive(Deserialize)]
pub struct AddBody {
    pub label: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/workbench/runs/{id}/tags",
    summary = "Add a tag to a run; administrators only, audited (APIARY#4399).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    request_body(content = inline(serde_json::Value), description = "`{label}`, 1 to 40 visible characters.", content_type = "application/json"),
    responses(
        (status = 200, description = "Success: the run's tags after the change.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the label is not acceptable, or the run has no room for it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 415, description = "Not sent as JSON.", body = String, content_type = "text/plain"),
        (status = 422, description = "The body is not `{label}`.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path(id): Path<String>,
    Json(body): Json<AddBody>,
) -> Result<Json<Value>, Failure> {
    change(&state, &headers, verified.as_ref().map(|Extension(v)| v), &id, Change::Add(body.label)).await
}

#[utoipa::path(
    delete,
    path = "/api/v1/workbench/runs/{id}/tags/{tag_id}",
    summary = "Remove a tag from a run; administrators only, audited (APIARY#4399).",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("tag_id" = inline(String), Path, description = "The tag's id."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: the run's tags after the change.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "No such tag on this run.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 403, description = "Not an administrator.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, tag_id)): Path<(String, String)>,
) -> Result<Json<Value>, Failure> {
    change(&state, &headers, verified.as_ref().map(|Extension(v)| v), &id, Change::Remove(tag_id)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "2026-12-26T08:00:00+00:00";

    fn tag(log: &mut Vec<RunTag>, id: &str, label: &str) -> Result<bool, String> {
        add(log, id.into(), label, "admin", T)
    }

    #[test]
    fn labels_are_bounded_and_visible() {
        assert_eq!(clean_label("  APT \t 29  ").unwrap(), "APT 29");
        assert!(clean_label("   ").is_err());
        assert!(clean_label(&"x".repeat(41)).is_err());
        assert!(clean_label(&"é".repeat(40)).is_ok());
        for hidden in ["a\u{202e}b", "a\u{200b}b", "a\u{0}b"] {
            assert!(clean_label(hidden).is_err(), "{hidden:?}");
        }
    }

    #[test]
    fn a_removed_tag_stays_in_the_history_and_leaves_the_answer() {
        let mut log = Vec::new();
        assert_eq!(tag(&mut log, "a", "phishing"), Ok(true));
        assert_eq!(tag(&mut log, "b", "Phishing"), Ok(false));
        assert_eq!(remove(&mut log, "a", "other-admin", T), Ok(true));
        assert_eq!(remove(&mut log, "a", "admin", T), Ok(false));
        assert!(remove(&mut log, "zz", "admin", T).is_err());
        assert_eq!((log.len(), log[0].removed_by.as_str()), (1, "other-admin"));
        assert_eq!(answer(&log, None)["tags"], json!([]));
        assert_eq!(tag(&mut log, "c", "phishing"), Ok(true));
        assert_eq!(log.len(), 2);
    }

    #[test]
    fn a_run_holds_a_bounded_number() {
        let mut log = Vec::new();
        for n in 0..MAX_LIVE_TAGS {
            assert_eq!(tag(&mut log, &n.to_string(), &n.to_string()), Ok(true));
        }
        assert!(tag(&mut log, "x", "one more").is_err());
    }

    #[test]
    fn only_a_verified_administrator_may_edit() {
        let actor = |role| VerifiedActor { subject: "s".into(), username: "u".into(), role };
        assert_eq!(answer(&[], None)["can_edit"], false);
        assert_eq!(answer(&[], Some(&actor(Role::Viewer)))["can_edit"], false);
        assert_eq!(answer(&[], Some(&actor(Role::Admin)))["can_edit"], true);
        let mut log = Vec::new();
        assert_eq!(tag(&mut log, "a", "phishing"), Ok(true));
        assert_eq!(answer(&log, Some(&actor(Role::Viewer)))["tags"][0]["added_by"], "");
        assert_eq!(answer(&log, Some(&actor(Role::Admin)))["tags"][0]["added_by"], "admin");
    }

    /// The handler refuses on its own, also where the trust layer only observes.
    #[tokio::test]
    async fn a_change_without_a_verified_administrator_is_refused_and_audited() {
        let path = std::env::temp_dir().join(format!("apiary-4399-audit-{}.jsonl", std::process::id()));
        let es = crate::es::Es::connect("http://127.0.0.1:9").expect("client");
        let state = AppState {
            es: std::sync::Arc::new(es),
            trust: std::sync::Arc::new(crate::trust::Trust::closed()),
            audit: std::sync::Arc::new(crate::audit::AuditLogger::new(path.clone())),
            config_history: std::sync::Arc::new(crate::config_history::ConfigHistory::new(path.with_extension("history"))),
            observability: std::sync::Arc::new(crate::obs::Obs::new(String::new())),
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-actor-username", "eve".parse().unwrap());
        let viewer = VerifiedActor { subject: "s".into(), username: "eve".into(), role: Role::Viewer };
        for verified in [None, Some(&viewer)] {
            for wanted in [Change::Add("mine".into()), Change::Remove("ab".into())] {
                let refused = change(&state, &headers, verified, "run_1", wanted).await.unwrap_err();
                assert_eq!(refused.0, StatusCode::FORBIDDEN);
            }
        }
        let _ = change(&state, &headers, None, "run_1", Change::Add("x".repeat(500))).await.unwrap_err();
        let written = state.audit.read(10);
        let _ = std::fs::remove_file(path);
        assert_eq!(written[0]["fields"][1], json!("x".repeat(AUDITED_CHARS)), "newest first, and bounded");
        let written = &written[1..];
        assert_eq!(written.len(), 4);
        assert!(written.iter().all(|event| event["result"] == "denied" && event["actor_username"] == "eve"));
        assert_eq!(written[3]["action"], "workbench_run.tag_add");
        assert_eq!(written[3]["fields"], json!(["run_1", "mine"]));
    }
}
