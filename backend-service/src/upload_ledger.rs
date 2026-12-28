//! APIARY#4698: one receipt per submission, one object per content digest, and
//! a read-only report of where the two disagree.
//!
//! A receipt is written as `pending` before the bytes are stored and becomes
//! `stored` after. A caller that names its submission (`idempotency_key`) gets
//! the same receipt again for a retry; the key counts only for the account and
//! the kind (sample or tool) it was used with. A receipt without a `state`
//! is one from before and stands for a stored upload. Nothing here deletes.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::SystemTime;

use crate::es::{Es, WriteError};
use crate::payload_upload::{TOOLS_INDEX, UPLOADS_INDEX};
use crate::upload_store;
use crate::AppState;

/// Receipts one report reads; more and it says it is not complete.
const REPORT_LIMIT: u64 = 10_000;
/// A temporary file older than this belongs to no running upload.
const ABANDONED_AFTER_SECS: u64 = 3600;

/// Samples and tools are kept apart: index, directory and key scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sample,
    Tool,
}

impl Kind {
    pub fn index(self) -> &'static str {
        match self {
            Self::Sample => UPLOADS_INDEX,
            Self::Tool => TOOLS_INDEX,
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    #[error("idempotency_key is 8 to 128 letters, digits, '.', '_' or '-'")]
    Key,
    #[error("the upload could not be recorded, so it was not taken; try again")]
    Unavailable,
    #[error("this idempotency_key was used for other content")]
    OtherContent,
}

/// The receipt id of a named submission.
fn keyed_id(kind: Kind, subject: &str, key: &str) -> Result<String, LedgerError> {
    let plain = key.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !plain || !(8..=128).contains(&key.len()) {
        return Err(LedgerError::Key);
    }
    // Lengths first, so that no two (subject, key) pairs read the same.
    let scoped = format!("{kind:?}:{}:{subject}:{key}", subject.len());
    let digest: String = Sha256::digest(scoped.as_bytes()).iter().take(20).map(|b| format!("{b:02x}")).collect();
    Ok(format!("upload-{digest}"))
}

/// The receipt of the submission being received.
#[derive(Debug)]
pub struct Receipt {
    pub id: String,
    index: &'static str,
    /// As it was found or written when the submission arrived.
    doc: Value,
    /// An earlier attempt under the same key left it.
    pub repeated: bool,
    /// Named by the caller, so another attempt can have the same receipt.
    keyed: bool,
}

/// Writes the pending receipt before anything is stored, or finds the one an
/// earlier attempt with the same key left.
pub async fn open(es: &Es, kind: Kind, subject: &str, key: &str, mut doc: Value) -> Result<Receipt, LedgerError> {
    let index = kind.index();
    let id = match key {
        "" => crate::workbench_domain::random_id("upload"),
        key => keyed_id(kind, subject, key)?,
    };
    doc["state"] = json!("pending");
    let unavailable = |error: &dyn std::fmt::Debug| {
        tracing::warn!(index, "upload receipt not written: {error:?}");
        LedgerError::Unavailable
    };
    match es.index_doc_create(index, &id, doc.clone()).await {
        Ok(()) => Ok(Receipt { id, index, doc, repeated: false, keyed: !key.is_empty() }),
        Err(WriteError::Conflict) if !key.is_empty() => match es.get_doc(index, &id).await {
            Ok(Some(doc)) => Ok(Receipt { id, index, doc, repeated: true, keyed: true }),
            other => Err(unavailable(&other)),
        },
        Err(error) => Err(unavailable(&error)),
    }
}

impl Receipt {
    fn stored(&self) -> bool {
        self.doc["state"] == "stored"
    }

    /// Whether the content `sha256` may be stored under this receipt. The first
    /// content to ask is written into the receipt before its file is published,
    /// and any other is refused from then on. While the search store does not
    /// answer, only what was already known decides; [`Receipt::complete`] then
    /// stays pending as well.
    pub async fn claim(&self, es: &Es, sha256: String) -> bool {
        let taken = |doc: &Value| ["sha256", "claimed_sha256"].iter().find_map(|field| doc[*field].as_str().map(str::to_string));
        if let Some(taken) = taken(&self.doc) {
            return taken == sha256;
        }
        if !self.keyed {
            return true;
        }
        for _ in 0..5 {
            let Ok(Some((mut doc, seq_no, primary_term))) = es.get_doc_meta(self.index, &self.id).await else {
                break;
            };
            if let Some(taken) = taken(&doc) {
                return taken == sha256;
            }
            doc["claimed_sha256"] = json!(sha256);
            match es.index_doc_cas(self.index, &self.id, doc, seq_no, primary_term).await {
                Ok(()) => return true,
                Err(WriteError::Conflict) => continue,
                Err(error) => {
                    tracing::warn!(index = self.index, "upload receipt not claimed: {error:?}");
                    break;
                }
            }
        }
        true
    }

    pub fn uploaded_at(&self) -> &str {
        self.doc["uploaded_at"].as_str().unwrap_or_default()
    }

    /// What the first attempt answered for "was the content new".
    pub fn first_new(&self) -> Option<bool> {
        self.stored().then(|| self.doc["new"].as_bool()).flatten()
    }

    /// Makes the receipt `stored` with `fields` (which name the `sha256`).
    /// Ok(false): the search store did not take it and it stays pending.
    pub async fn complete(&self, es: &Es, fields: Value) -> Result<bool, LedgerError> {
        for _ in 0..3 {
            let Ok(Some((mut doc, seq_no, primary_term))) = es.get_doc_meta(self.index, &self.id).await else {
                break;
            };
            if doc["state"] == "stored" {
                if doc["sha256"] != fields["sha256"] {
                    return Err(LedgerError::OtherContent);
                }
                // Of two attempts at once one created the file, and either
                // may finish the receipt first: "new" holds once one saw it.
                if fields["new"] == true && doc["new"] == false {
                    if let Err(error) = es.update_doc(self.index, &self.id, json!({"new": true})).await {
                        tracing::warn!(index = self.index, "upload receipt not updated: {error:?}");
                    }
                }
                return Ok(true);
            }
            if let (Some(doc), Some(fields)) = (doc.as_object_mut(), fields.as_object()) {
                doc.extend(fields.clone());
                doc.insert("state".into(), json!("stored"));
            }
            match es.index_doc_cas(self.index, &self.id, doc, seq_no, primary_term).await {
                Ok(()) => return Ok(true),
                Err(WriteError::Conflict) => continue,
                Err(error) => {
                    tracing::warn!(index = self.index, "upload receipt not completed: {error:?}");
                    break;
                }
            }
        }
        Ok(false)
    }

    /// The content was refused (too large, empty): not an interrupted upload.
    pub async fn refuse(&self, es: &Es) {
        if !self.stored() {
            if let Err(error) = es.update_doc(self.index, &self.id, json!({"state": "refused"})).await {
                tracing::warn!(index = self.index, "upload receipt not marked refused: {error:?}");
            }
        }
    }
}

/// How many, and how old the oldest is.
#[derive(Default)]
struct Tally(u64, u64);

impl Tally {
    fn add(&mut self, age: u64) {
        self.0 += 1;
        self.1 = self.1.max(age);
    }

    fn json(&self) -> Value {
        json!({"count": self.0, "oldest_age_seconds": (self.0 > 0).then_some(self.1)})
    }
}

/// Compares the receipts of one kind with the files of its directory (name,
/// age in seconds). Counts and ages only: no name, account or digest.
pub fn reconcile(receipts: &[Value], files: &[(String, u64)], now: chrono::DateTime<chrono::Utc>) -> Value {
    let is_object = |name: &str| name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit());
    let objects: HashMap<&str, u64> = files.iter().filter(|(name, _)| is_object(name)).map(|(name, age)| (name.as_str(), *age)).collect();
    let age_of = |receipt: &Value| {
        let at = receipt["uploaded_at"].as_str().and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok());
        at.map_or(0, |at| (now - at.to_utc()).num_seconds().max(0) as u64)
    };
    let (mut pending, mut missing, mut unreferenced, mut abandoned, mut running) = (Tally::default(), Tally::default(), Tally::default(), Tally::default(), Tally::default());
    let mut referenced: HashSet<&str> = HashSet::new();
    let mut gone: HashMap<&str, u64> = HashMap::new();
    for receipt in receipts {
        match receipt["state"].as_str() {
            Some("pending") => pending.add(age_of(receipt)),
            Some("refused") => {}
            _ => {
                let Some(sha256) = receipt["sha256"].as_str() else { continue };
                referenced.insert(sha256);
                if !objects.contains_key(sha256) {
                    let oldest = gone.entry(sha256).or_default();
                    *oldest = (*oldest).max(age_of(receipt));
                }
            }
        }
    }
    gone.values().for_each(|age| missing.add(*age));
    objects.iter().filter(|(name, _)| !referenced.contains(*name)).for_each(|(_, age)| unreferenced.add(*age));
    for (_, age) in files.iter().filter(|(name, _)| name.starts_with(".upload-") && name.ends_with(".part")) {
        if *age >= ABANDONED_AFTER_SECS {
            abandoned.add(*age);
        } else {
            running.add(*age);
        }
    }
    json!({
        "receipts": receipts.len(),
        "objects": objects.len(),
        "pending_receipts": pending.json(),
        "missing_objects": missing.json(),
        "unreferenced_objects": unreferenced.json(),
        "abandoned_temporary_files": abandoned.json(),
        "uploads_in_progress": running.json(),
    })
}

/// The regular files of `dir` with their age; None when it cannot be listed.
fn listing(dir: &Path) -> Option<Vec<(String, u64)>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let meta = entry.metadata().ok()?;
        if meta.is_file() {
            let age = meta.modified().ok().and_then(|at| SystemTime::now().duration_since(at).ok());
            files.push((entry.file_name().to_string_lossy().into_owned(), age.map_or(0, |age| age.as_secs())));
        }
    }
    Some(files)
}

async fn report_of(es: &Es, kind: Kind, dir: std::path::PathBuf) -> Result<Value, (StatusCode, Json<Value>)> {
    // The files first: an upload that finishes in between then shows as a
    // receipt whose file was not listed, never as a file nobody asked for.
    let Some(files) = tokio::task::spawn_blocking(move || listing(&dir)).await.ok().flatten() else {
        return Ok(json!({"available": false}));
    };
    let query = json!({"size": REPORT_LIMIT, "track_total_hits": true, "_source": ["state", "sha256", "uploaded_at"], "query": {"match_all": {}}});
    let answer = es.search_index(&[kind.index()], query).await.map_err(|error| {
        tracing::error!("upload reconciliation: {error:#}");
        (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "the receipts could not be read"})))
    })?;
    let receipts: Vec<Value> = answer["hits"]["hits"].as_array().into_iter().flatten().map(|hit| hit["_source"].clone()).collect();
    let mut report = reconcile(&receipts, &files, chrono::Utc::now());
    report["available"] = json!(true);
    report["complete"] = json!(answer["hits"]["total"]["value"].as_u64().unwrap_or(0) <= receipts.len() as u64 && answer["_shards"]["failed"].as_u64().unwrap_or(0) == 0);
    Ok(report)
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/upload/reconciliation",
    summary = "Where upload receipts and stored files disagree, by count and age (APIARY#4698). Read only; administrators. `available` is false on a service that does not mount the upload directories.",
    responses(
        (status = 200, description = "The report.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 503, description = "The receipts could not be read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn reconciliation(State(state): State<AppState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let samples = upload_store::dir_from_env(upload_store::UPLOAD_DIR_ENV, upload_store::DEFAULT_UPLOAD_DIR);
    let tools = upload_store::dir_from_env(upload_store::TOOLS_DIR_ENV, upload_store::DEFAULT_TOOLS_DIR);
    Ok(Json(json!({
        "samples": report_of(&state.es, Kind::Sample, samples).await?,
        "tools": report_of(&state.es, Kind::Tool, tools).await?,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_counts_for_one_account_and_one_kind() {
        let id = |kind, subject, key| keyed_id(kind, subject, key).unwrap();
        let first = id(Kind::Sample, "sub-a", "submission-1");
        assert_eq!(first, id(Kind::Sample, "sub-a", "submission-1"));
        for other in [id(Kind::Sample, "sub-b", "submission-1"), id(Kind::Tool, "sub-a", "submission-1"), id(Kind::Sample, "sub-a", "submission-2")] {
            assert_ne!(first, other);
        }
        for bad in ["short", "with space in", "slash/../../x", &"k".repeat(129)] {
            assert_eq!(keyed_id(Kind::Sample, "sub-a", bad), Err(LedgerError::Key), "{bad}");
        }
    }

    #[test]
    fn the_report_counts_what_disagrees_and_names_nothing() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-27T12:00:00Z").unwrap().to_utc();
        let (kept, gone, orphan) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let at = "2026-12-27T11:00:00Z";
        let receipts = [
            // Two receipts of one object; without either the other holds it.
            json!({"state": "stored", "sha256": kept, "uploaded_at": at, "name": "secret-name", "uploaded_by": "someone"}),
            json!({"sha256": kept, "uploaded_at": at}),
            json!({"state": "stored", "sha256": gone, "uploaded_at": at}),
            json!({"state": "pending", "uploaded_at": at}),
            json!({"state": "refused", "uploaded_at": at}),
        ];
        let files = [(kept.clone(), 50), (orphan.clone(), 700), (".upload-1-ab.part".to_string(), 7200), (".upload-1-cd.part".to_string(), 5), ("README".to_string(), 1)];
        let report = reconcile(&receipts, &files, now);
        assert_eq!(report["pending_receipts"], json!({"count": 1, "oldest_age_seconds": 3600}));
        assert_eq!(report["missing_objects"], json!({"count": 1, "oldest_age_seconds": 3600}));
        assert_eq!(report["unreferenced_objects"], json!({"count": 1, "oldest_age_seconds": 700}));
        assert_eq!(report["abandoned_temporary_files"], json!({"count": 1, "oldest_age_seconds": 7200}));
        assert_eq!(report["uploads_in_progress"]["count"], 1);
        for one in &receipts[..2] {
            assert_eq!(reconcile(std::slice::from_ref(one), &files[..1], now)["unreferenced_objects"]["count"], 0);
        }
        let text = report.to_string();
        for private in [kept.as_str(), gone.as_str(), orphan.as_str(), "secret-name", "someone"] {
            assert!(!text.contains(private), "{private}: {text}");
        }
    }
}
