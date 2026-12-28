//! Append-only audit log for settings mutations, ported from
//! settings_audit.go: actor, action, dotted field names, revision, and
//! result; values are never written to the log. JSONL, rotated by size;
//! how many rotated files are kept is DASHBOARD_AUDIT_KEEP_FILES (default 1).
//! A record is deleted a year after it was written ([`AuditLogger::prune`]),
//! by whichever process on the volume gets to it first.
//!
//! APIARY#4694: a failed write never blocks the change that made the event,
//! so the writer says how it is doing: [`AuditLogger::health`] and the
//! `apiary_backend_audit_*` metrics. More than one process writes the same
//! file, so rotating and appending happen under a file lock. Nobody waits long
//! for it: a record that cannot get it is appended without rotating. The counts
//! are this process's; whether the shared volume takes writes is tried when
//! the health is read, so that also covers the other writer.

use crate::contract;
use axum::extract::{Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::TryLockError;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::AppState;

const AUDIT_MAX_BYTES: u64 = 8 << 20;
const MAX_KEEP_FILES: usize = 100;
/// How long a record is kept.
const KEEP_DAYS: i64 = 365;
/// How often each process looks for records past that.
const PRUNE_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
/// The longest a change waits for another process's hold on the files.
const LOCK_WAIT: Duration = Duration::from_millis(500);
/// What a writer without the lock may need from opening the file to its record.
const LATE_WRITER: Duration = Duration::from_millis(50);
/// What can stop a record from reaching the disk. Fixed, so they can label a
/// metric: no path, account or event content.
const CAUSES: [&str; 4] = ["directory", "encode", "open", "write"];

#[derive(Serialize, Default, Clone, Debug)]
pub struct AuditEvent {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub time: String,
    pub actor_subject: String,
    pub actor_username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub request_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_ip: String,
    pub action: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    pub revision: i64,
    /// success | conflict | invalid | error
    pub result: String,
}

/// What this process has written since it started.
#[derive(Default)]
struct Health {
    accepted: u64,
    written: u64,
    failed: [u64; CAUSES.len()],
    degraded: bool,
    /// Times writing went from working to failing.
    outages: u64,
    rotations: u64,
    rotation_failures: u64,
    rotation_failing: bool,
    lock_timeouts: u64,
    pruned: u64,
    last_written: Option<String>,
    last_failed: Option<String>,
}

pub struct AuditLogger {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    started: String,
    health: Mutex<Health>,
}

/// What one append met on the way, for the counters.
#[derive(Default)]
struct Appended {
    lock_timeout: bool,
    /// None when no rotation was tried.
    rotation: Option<std::io::Result<bool>>,
}

/// DASHBOARD_AUDIT_KEEP_FILES: rotated files kept, 1 to 100. Anything else
/// keeps the default of one.
pub fn keep_files(raw: Option<&str>) -> usize {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => 1,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if (1..=MAX_KEEP_FILES).contains(&n) => n,
            _ => {
                tracing::warn!("DASHBOARD_AUDIT_KEEP_FILES is not a number from 1 to {MAX_KEEP_FILES}; keeping 1");
                1
            }
        },
    }
}

impl AuditLogger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::bounded(path, AUDIT_MAX_BYTES, keep_files(std::env::var("DASHBOARD_AUDIT_KEEP_FILES").ok().as_deref()))
    }

    fn bounded(path: impl Into<PathBuf>, max_bytes: u64, keep: usize) -> Self {
        Self { path: path.into(), max_bytes, keep, started: chrono::Utc::now().to_rfc3339(), health: Mutex::default() }
    }

    fn health_lock(&self) -> std::sync::MutexGuard<'_, Health> {
        self.health.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    /// Held while the files are moved, appended to or read, against the other
    /// processes on the same volume. Without it (an unwritable directory, a
    /// file system with no locks) the work goes on; the append itself then
    /// reports what is wrong. Err when another process still holds it after
    /// [`LOCK_WAIT`].
    fn file_lock(&self) -> Result<Option<std::fs::File>, ()> {
        let Ok(file) = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(self.beside(".lock")) else {
            return Ok(None);
        };
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Some(file)),
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                Err(TryLockError::WouldBlock) => return Err(()),
                Err(TryLockError::Error(_)) => return Ok(None),
            }
        }
    }

    fn beside(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    }

    /// Whether a record could be written now: a few bytes go to the volume and
    /// the live file is opened for appending.
    fn writable(&self) -> bool {
        // As an append would: a new volume has no directory yet.
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        // Both services are process 1 of their container, on one volume.
        let probe = self.beside(&format!(".probe-{:016x}", rand::random::<u64>()));
        let written = std::fs::File::create(&probe).and_then(|mut file| file.write_all(b"audit\n").and_then(|()| file.sync_data()));
        let _ = std::fs::remove_file(&probe);
        let appendable = match std::fs::OpenOptions::new().append(true).open(&self.path) {
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
            Ok(_) => true,
        };
        written.is_ok() && appendable
    }

    /// Append one event. Audit failures never block the mutation that
    /// produced the event; they show in [`Self::health`].
    pub fn log(&self, mut event: AuditEvent) {
        self.health_lock().accepted += 1;
        if event.time.is_empty() {
            event.time = chrono::Utc::now().to_rfc3339();
        }
        // The file work is done without the counters: nobody who reads them
        // waits for the disk or for the other process.
        let (met, result) = self.append(&event);
        let now = chrono::Utc::now().to_rfc3339();
        let mut health = self.health_lock();
        health.lock_timeouts += u64::from(met.lock_timeout);
        match met.rotation {
            None => {}
            Some(Ok(rotated)) => {
                health.rotations += u64::from(rotated);
                health.rotation_failing = false;
            }
            // The record still went into the file that could not be moved.
            Some(Err(error)) => {
                health.rotation_failures += 1;
                if !std::mem::replace(&mut health.rotation_failing, true) {
                    tracing::warn!(%error, "[E-AUDIT] the audit file was not rotated");
                }
            }
        }
        match result {
            Ok(()) => {
                health.written += 1;
                health.last_written = Some(now);
                // Said on the change only, so a long outage is two lines.
                if std::mem::take(&mut health.degraded) {
                    tracing::warn!("[E-AUDIT] audit records are being written again");
                }
            }
            Err((cause, error)) => {
                health.failed[cause] += 1;
                health.last_failed = Some(now);
                if !std::mem::replace(&mut health.degraded, true) {
                    health.outages += 1;
                    tracing::error!(cause = CAUSES[cause], %error, "[E-AUDIT] an audit record was not written; further ones are only counted");
                }
            }
        }
    }

    fn append(&self, event: &AuditEvent) -> (Appended, Result<(), (usize, std::io::Error)>) {
        let [directory, encode, open, write] = [0, 1, 2, 3];
        let mut met = Appended::default();
        if let Some(Err(error)) = self.path.parent().map(std::fs::create_dir_all) {
            return (met, Err((directory, error)));
        }
        let mut line = match serde_json::to_string(event) {
            Ok(line) => line,
            Err(error) => return (met, Err((encode, error.into()))),
        };
        line.push('\n');
        let files = self.file_lock();
        if files.is_err() {
            // Rotating now could move the holder's files; appending is safe.
            met.lock_timeout = true;
        } else {
            met.rotation = Some(rotate(&self.path, self.max_bytes, self.keep));
        }
        let result = std::fs::OpenOptions::new().create(true).append(true).open(&self.path).map_err(|error| (open, error)).and_then(|mut file| {
            file.write_all(line.as_bytes()).and_then(|()| file.sync_data()).map_err(|error| (write, error))
        });
        (met, result)
    }

    /// Deletes the records written before `cutoff`, from the live file and
    /// every rotated one, also those a higher retention left behind. A file
    /// with nothing left goes; the live one stays, empty. Under the same lock
    /// as rotating and appending, so both services on the volume may call it;
    /// taken anew for each file, so that a writer waits for one file at most.
    /// Returns how many went, and false when a file was not looked at (the other
    /// process held the files, or there is no lock to be had) or could not be
    /// read or replaced: the next round tries again and no record is lost.
    fn prune_before(&self, cutoff: chrono::DateTime<chrono::Utc>) -> (u64, bool) {
        let mut removed = 0;
        let mut failed = false;
        // The oldest first: a rotation in between moves files up only.
        let rotated = (1..=MAX_KEEP_FILES).rev().map(|n| generation(&self.path, n));
        for path in rotated.chain(std::iter::once(self.path.clone())).filter(|path| path.exists()) {
            let Ok(Some(_files)) = self.file_lock() else {
                failed = true;
                break;
            };
            let pruned = (|| -> std::io::Result<u64> {
                let written = std::fs::metadata(&path)?;
                let mut old = std::fs::File::open(&path)?;
                let mut raw = Vec::new();
                old.read_to_end(&mut raw)?;
                let (kept, removed) = split_records(&raw, written.modified()?.into(), cutoff);
                if removed == 0 {
                    return Ok(0);
                }
                if kept.is_empty() && path != self.path {
                    std::fs::remove_file(&path)?;
                    return Ok(removed);
                }
                // The old records leave through a second file, so a crash in the
                // middle leaves the log as it was.
                let scratch = self.beside(".prune");
                let _ = std::fs::remove_file(&scratch);
                let mut new = std::fs::OpenOptions::new().create_new(true).append(true).open(&scratch)?;
                new.set_permissions(written.permissions())?;
                new.write_all(&kept)?;
                // A writer that gave up waiting for the lock appends without it: take
                // over what it added since the file was read, and what it still adds
                // to the old file while the new one takes its name.
                let mut late = Vec::new();
                old.read_to_end(&mut late)?;
                new.write_all(&late)?;
                new.sync_data()?;
                std::fs::rename(&scratch, &path)?;
                std::thread::sleep(LATE_WRITER);
                late.clear();
                old.read_to_end(&mut late)?;
                new.write_all(&late)?;
                new.sync_data()?;
                Ok(removed)
            })();
            match pruned {
                Ok(count) => removed += count,
                Err(error) => {
                    failed = true;
                    tracing::warn!(%error, "[E-AUDIT] records past their year could not be deleted");
                }
            }
        }
        self.health_lock().pruned += removed;
        (removed, !failed)
    }

    /// Deletes what is older than a year, and writes down that it did. None when
    /// a file is left for the next round.
    pub fn prune(&self) -> Option<u64> {
        let (removed, complete) = self.prune_before(chrono::Utc::now() - chrono::Duration::days(KEEP_DAYS));
        if removed > 0 {
            tracing::info!(removed, days = KEEP_DAYS, actor = "system", action = "audit.prune", "audit records past their year deleted");
            self.log(AuditEvent {
                actor_subject: "system".into(),
                action: "audit.prune".into(),
                fields: vec![format!("removed={removed}"), format!("older_than_days={KEEP_DAYS}")],
                result: "success".into(),
                ..Default::default()
            });
        }
        complete.then_some(removed)
    }

    /// Prunes now and then every few hours, off the request threads.
    pub async fn prune_forever(self: std::sync::Arc<Self>) {
        loop {
            let logger = self.clone();
            let _ = tokio::task::spawn_blocking(move || logger.prune()).await;
            tokio::time::sleep(PRUNE_EVERY).await;
        }
    }

    /// The live file and the kept rotated ones, newest first.
    fn files(&self) -> impl Iterator<Item = PathBuf> + '_ {
        std::iter::once(self.path.clone()).chain((1..=self.keep).map(|n| generation(&self.path, n)))
    }

    /// Newest events first, bounded to limit, over every kept file.
    pub fn read(&self, limit: usize) -> Vec<Value> {
        if limit == 0 {
            return Vec::new();
        }
        let _files = self.file_lock();
        let mut events = Vec::with_capacity(limit.min(256));
        for path in self.files() {
            let Ok(raw) = std::fs::read_to_string(path) else { continue };
            for line in raw.lines().rev() {
                if let Ok(value) = serde_json::from_str::<Value>(line.trim()) {
                    events.push(value);
                    if events.len() >= limit {
                        return events;
                    }
                }
            }
        }
        events
    }

    /// Whether records reach the disk, and how far back they go. No activity
    /// is `accepted` 0 with `degraded` false; a delivery failure is `failed`
    /// and `degraded`. Counts are this process's; the files, and so
    /// `writable`, are everyone's.
    pub fn health(&self) -> Value {
        // The disk first, the counters after: a slow volume never holds up a
        // record that is being written.
        let writable = self.writable();
        let _files = self.file_lock();
        let kept: Vec<PathBuf> = self.files().filter(|path| path.exists()).collect();
        let oldest = kept.last().and_then(|path| {
            let mut first = String::new();
            std::io::BufReader::new(std::fs::File::open(path).ok()?).read_line(&mut first).ok()?;
            serde_json::from_str::<Value>(&first).ok()?["time"].as_str().map(str::to_string)
        });
        drop(_files);
        let health = self.health_lock();
        json!({
            "degraded": health.degraded || !writable,
            "writable": writable,
            "counted_since": self.started,
            "accepted": health.accepted,
            "written": health.written,
            "failed": health.failed.iter().sum::<u64>(),
            "failed_by_cause": CAUSES.iter().zip(health.failed).map(|(cause, n)| (cause.to_string(), json!(n))).collect::<serde_json::Map<_, _>>(),
            "outages": health.outages,
            "last_written_at": health.last_written,
            "last_failed_at": health.last_failed,
            "rotations": health.rotations,
            "rotation_failures": health.rotation_failures,
            "lock_timeouts": health.lock_timeouts,
            "file_max_bytes": self.max_bytes,
            "keep_files": self.keep,
            "keep_days": KEEP_DAYS,
            "pruned": health.pruned,
            "files_present": kept.len(),
            "oldest_record_at": oldest,
        })
    }

    /// The same, as Prometheus text for /metrics.
    pub fn metrics(&self) -> String {
        let health = self.health_lock();
        let mut out = String::new();
        let mut series = |name: &str, kind: &str, rows: &[(String, u64)]| {
            out.push_str(&format!("# TYPE apiary_backend_audit_{name} {kind}\n"));
            for (labels, value) in rows {
                out.push_str(&format!("apiary_backend_audit_{name}{labels} {value}\n"));
            }
        };
        let plain = |value: u64| [(String::new(), value)];
        series("accepted_total", "counter", &plain(health.accepted));
        series("written_total", "counter", &plain(health.written));
        let failed: Vec<_> = CAUSES.iter().zip(health.failed).map(|(cause, n)| (format!("{{cause=\"{cause}\"}}"), n)).collect();
        series("failed_total", "counter", &failed);
        series("degraded", "gauge", &plain(u64::from(health.degraded)));
        series("rotations_total", "counter", &plain(health.rotations));
        series("rotation_failures_total", "counter", &plain(health.rotation_failures));
        series("lock_timeouts_total", "counter", &plain(health.lock_timeouts));
        out
    }
}

fn written_at(line: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let record: Value = serde_json::from_str(line.trim()).ok()?;
    chrono::DateTime::parse_from_rfc3339(record["time"].as_str()?).ok().map(|time| time.to_utc())
}

/// The records of one file that were written at `cutoff` or later, and how
/// many were not. A line without a readable time shares the fate of the
/// record before it (at the start of a file: after it); a file with no
/// readable time at all is judged by when it was last written.
fn split_records(raw: &[u8], last_written: chrono::DateTime<chrono::Utc>, cutoff: chrono::DateTime<chrono::Utc>) -> (Vec<u8>, u64) {
    let lines: Vec<&[u8]> = raw.split_inclusive(|byte| *byte == b'\n').collect();
    let times: Vec<_> = lines.iter().map(|line| written_at(&String::from_utf8_lossy(line))).collect();
    let mut last = times.iter().flatten().next().copied().unwrap_or(last_written);
    let mut kept = Vec::with_capacity(raw.len());
    let mut removed = 0;
    for (line, time) in lines.iter().zip(times) {
        last = time.unwrap_or(last);
        if last < cutoff {
            removed += 1;
        } else {
            kept.extend_from_slice(line);
        }
    }
    (kept, removed)
}

/// Moves a file over `max_bytes` to `.1`, `.1` to `.2` and so on, keeping
/// `keep` of them, and drops any beyond that (a retention that was lowered).
/// Ok(true) when the live file was moved.
pub fn rotate(path: &Path, max_bytes: u64, keep: usize) -> std::io::Result<bool> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > max_bytes => {}
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    for n in keep + 1..=MAX_KEEP_FILES {
        if std::fs::remove_file(generation(path, n)).is_err() {
            break;
        }
    }
    for n in (1..keep).rev() {
        let from = generation(path, n);
        if from.exists() {
            std::fs::rename(from, generation(path, n + 1))?;
        }
    }
    std::fs::rename(path, generation(path, 1))?;
    Ok(true)
}

/// [`rotate`] with one rotated file, for the logs that only need that.
pub fn rotate_if_oversized(path: &Path, max_bytes: u64) {
    let _ = rotate(path, max_bytes, 1);
}

fn generation(path: &Path, n: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

pub fn rotated_path(path: &Path) -> PathBuf {
    generation(path, 1)
}

#[derive(Deserialize)]
pub struct AuditQuery {
    limit: Option<usize>,
    action: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/audit",
    summary = "The audit trail, newest first.",
    params(
        ("limit" = inline(Option<contract::AuditLimit>), Query, description = "How many entries; clamped to [1, 500] by the handler, default 100."),
        ("action" = inline(Option<String>), Query, description = "Only entries with this action."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// GET /api/v1/audit?limit=&action= — newest first, optional action
/// filter, limit clamped to [1, 500] (default 100), ported from
/// serveSettingsAudit.
pub async fn list(State(state): State<AppState>, Query(query): Query<AuditQuery>) -> Json<Value> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    // What was done with the canarytokens is an administrator's to read.
    let viewer = crate::credential_view::accounts_only();
    // File work and a wait for the other process: not on a request thread.
    let audit = state.audit.clone();
    let (events, health) = tokio::task::spawn_blocking(move || (audit.read(500), (!viewer).then(|| audit.health()))).await.unwrap_or_default();
    let filtered: Vec<Value> = events
        .into_iter()
        .filter(|event| !viewer || !event["action"].as_str().is_some_and(|action| action.starts_with("canarytokens.")))
        .filter(|event| match query.action.as_deref() {
            Some(action) => event["action"].as_str() == Some(action),
            None => true,
        })
        .take(limit)
        .collect();
    let mut body = json!({"events": filtered});
    // The counts include the canarytoken actions, so they are not a viewer's.
    if let Some(health) = health {
        body["health"] = health;
    }
    Json(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("apiary-4694-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn event(n: usize) -> AuditEvent {
        AuditEvent { action: format!("test.{n}"), actor_username: "someone".into(), ..Default::default() }
    }

    fn actions(logger: &AuditLogger) -> Vec<usize> {
        logger.read(usize::MAX).iter().map(|e| e["action"].as_str().unwrap()[5..].parse().unwrap()).collect()
    }

    /// Two writers on one file, as the two backend services are, through many
    /// rotations: every record is kept once.
    #[test]
    fn two_writers_keep_every_record_through_rotations() {
        let path = dir("writers").join("audit.jsonl");
        let writers: Vec<_> = (0..2).map(|_| AuditLogger::bounded(&path, 2_000, MAX_KEEP_FILES)).collect();
        std::thread::scope(|scope| {
            for (w, writer) in writers.iter().enumerate() {
                scope.spawn(move || (0..200).for_each(|n| writer.log(event(w * 1000 + n))));
            }
        });
        let mut seen = actions(&writers[0]);
        seen.sort_unstable();
        assert_eq!(seen, (0..200).chain(1000..1200).collect::<Vec<_>>());
        let rotations: u64 = writers.iter().map(|w| w.health()["rotations"].as_u64().unwrap()).sum();
        assert!(rotations >= 2, "{rotations}");
    }

    /// Two processes rotating at once would move each other's files; one
    /// waits while the other holds them.
    #[test]
    fn a_write_waits_for_the_process_that_holds_the_files() {
        let path = dir("held").join("audit.jsonl");
        let (holder, writer) = (AuditLogger::bounded(&path, 2_000, 1), AuditLogger::bounded(&path, 2_000, 1));
        let held = holder.file_lock().expect("not busy").expect("a lock");
        std::thread::scope(|scope| {
            let write = scope.spawn(|| writer.log(event(1)));
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(!path.exists() && !write.is_finished());
            drop(held);
        });
        assert_eq!(actions(&writer), [1]);
    }

    /// Held for longer than anybody waits: the record is kept, nothing is moved.
    #[test]
    fn a_change_does_not_hang_on_a_lock_that_is_never_freed() {
        let path = dir("stuck").join("audit.jsonl");
        let writer = AuditLogger::bounded(&path, 1, 1);
        writer.log(event(0));
        let held = AuditLogger::bounded(&path, 1, 1).file_lock().expect("not busy").expect("a lock");
        let began = Instant::now();
        writer.log(event(1));
        assert!(began.elapsed() >= LOCK_WAIT && began.elapsed() < LOCK_WAIT * 4);
        assert!(!generation(&path, 1).exists());
        drop(held);
        assert_eq!(actions(&writer), [1, 0]);
        let health = writer.health();
        assert_eq!((health["written"].as_u64(), health["lock_timeouts"].as_u64(), health["failed"].as_u64()), (Some(2), Some(1), Some(0)));
    }

    #[test]
    fn retention_is_the_setting_and_the_health_shows_the_span() {
        let path = dir("retention").join("audit.jsonl");
        let two = AuditLogger::bounded(&path, 1, 2);
        (0..5).for_each(|n| two.log(event(n)));
        assert_eq!(actions(&two), [4, 3, 2]);
        let health = two.health();
        assert_eq!((health["keep_files"].as_u64(), health["files_present"].as_u64()), (Some(2), Some(3)));
        assert_eq!(health["oldest_record_at"], two.read(3)[2]["time"]);
        // Lowered: the next rotation drops what is beyond it.
        let one = AuditLogger::bounded(&path, 1, 1);
        one.log(event(5));
        assert_eq!(actions(&one), [5, 4]);
        assert!(!generation(&path, 2).exists());
    }

    #[test]
    fn an_outage_is_one_degraded_change_and_one_recovery() {
        let base = dir("outage");
        std::fs::write(base.join("state"), "a file where the directory should be").unwrap();
        let logger = AuditLogger::bounded(base.join("state/audit.jsonl"), 1 << 20, 1);
        // Seen before this process wrote anything, as when the other one did.
        let idle = logger.health();
        assert_eq!((idle["accepted"].as_u64(), idle["writable"].as_bool(), idle["degraded"].as_bool()), (Some(0), Some(false), Some(true)));
        (0..3).for_each(|n| logger.log(event(n)));
        let down = logger.health();
        assert_eq!(down["degraded"], true);
        assert_eq!((down["failed"].as_u64(), down["outages"].as_u64(), down["written"].as_u64()), (Some(3), Some(1), Some(0)));
        assert_eq!(down["failed_by_cause"]["directory"], 3);
        std::fs::remove_file(base.join("state")).unwrap();
        logger.log(event(3));
        let up = logger.health();
        assert_eq!((up["writable"].as_bool(), up["degraded"].as_bool()), (Some(true), Some(false)));
        assert_eq!((up["written"].as_u64(), up["outages"].as_u64()), (Some(1), Some(1)));
        // Saying how it is doing writes nothing itself.
        assert_eq!(actions(&logger), [3]);
        assert_eq!(logger.health()["accepted"], 4);
    }

    #[test]
    fn metrics_carry_counts_and_fixed_causes_only() {
        let base = dir("metrics");
        let logger = AuditLogger::bounded(base.join("audit.jsonl"), 1 << 20, 1);
        // Appended to the other counters on /metrics, so both end their lines.
        assert!(crate::obs::Metrics::default().render().ends_with('\n'));
        logger.log(event(1));
        let text = logger.metrics();
        assert!(text.contains("apiary_backend_audit_written_total 1\n"), "{text}");
        assert!(text.contains("apiary_backend_audit_failed_total{cause=\"write\"} 0\n"), "{text}");
        for private in ["someone", "test.1", base.to_str().unwrap()] {
            assert!(!text.contains(private), "{private}: {text}");
        }
    }

    #[test]
    fn the_retention_setting_is_read_strictly() {
        for (raw, keep) in [(None, 1), (Some(""), 1), (Some("12"), 12), (Some("0"), 1), (Some("101"), 1), (Some("many"), 1)] {
            assert_eq!(keep_files(raw), keep, "{raw:?}");
        }
    }

    fn stored(logger: &AuditLogger) -> Vec<String> {
        logger.read(1000).iter().map(|event| event["action"].as_str().unwrap_or("").to_string()).collect()
    }

    fn at(days_ago: i64, action: &str) -> String {
        format!("{}\n", json!({"time": (chrono::Utc::now() - chrono::Duration::days(days_ago)).to_rfc3339(), "action": action}))
    }

    #[test]
    fn a_record_goes_a_year_after_it_was_written_in_every_file() {
        let path = dir("prune").join("audit.jsonl");
        let logger = AuditLogger::bounded(&path, AUDIT_MAX_BYTES, 2);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(generation(&path, 2), at(800, "a") + &at(700, "b")).unwrap();
        std::fs::write(generation(&path, 1), at(400, "c") + "cut off\n" + &at(364, "d") + "also cut off\n").unwrap();
        std::fs::write(&path, at(366, "e") + &at(1, "f")).unwrap();
        assert_eq!(logger.prune(), Some(5));
        assert!(!generation(&path, 2).exists(), "nothing left in it");
        assert_eq!(std::fs::read_to_string(generation(&path, 1)).unwrap().lines().count(), 2, "a broken line goes with the record before it");
        assert_eq!(stored(&logger), ["audit.prune", "f", "d"], "the deletion is a record itself");
        assert_eq!(logger.read(1)[0]["fields"], json!(["removed=5", "older_than_days=365"]));
        assert_eq!(logger.prune(), Some(0), "a second round finds nothing");
        assert_eq!((logger.health()["pruned"].as_u64(), logger.health()["keep_days"].as_i64()), (Some(5), Some(365)));
        logger.log(event(1));
        assert_eq!(stored(&logger).len(), 4);
    }

    #[test]
    fn two_services_prune_and_write_one_file_without_losing_a_record() {
        let path = dir("prune-two").join("audit.jsonl");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, (0..200).map(|_| at(400, "old")).collect::<String>()).unwrap();
        let services: Vec<_> = (0..2).map(|_| AuditLogger::bounded(&path, AUDIT_MAX_BYTES, 1)).collect();
        std::thread::scope(|scope| {
            for service in &services {
                scope.spawn(move || (0..40).for_each(|n| service.log(event(n))));
                scope.spawn(move || (0..10).for_each(|_| { service.prune(); }));
            }
        });
        services[0].prune();
        let left = stored(&services[0]);
        let of = |name: &str| left.iter().filter(|action| *action == name).count();
        assert_eq!((left.len() - of("audit.prune"), of("old"), of("audit.prune") > 0), (80, 0, true));
        assert_eq!(services.iter().map(|service| service.health()["pruned"].as_u64().unwrap()).sum::<u64>(), 200);
    }

    #[test]
    fn nothing_is_deleted_while_the_other_service_holds_the_files() {
        let path = dir("prune-held").join("audit.jsonl");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, at(400, "old")).unwrap();
        let (one, two) = (AuditLogger::bounded(&path, AUDIT_MAX_BYTES, 1), AuditLogger::bounded(&path, AUDIT_MAX_BYTES, 1));
        let held = two.file_lock().unwrap();
        assert_eq!(one.prune(), None);
        assert_eq!(stored(&two).len(), 1);
        drop(held);
        assert_eq!(one.prune(), Some(1));
    }

    #[test]
    fn nothing_is_deleted_without_a_lock() {
        let path = dir("prune-no-lock").join("audit.jsonl");
        std::fs::create_dir_all(path.parent().unwrap().join("audit.jsonl.lock")).unwrap();
        std::fs::write(&path, at(400, "old")).unwrap();
        let logger = AuditLogger::bounded(&path, AUDIT_MAX_BYTES, 1);
        assert_eq!(logger.prune(), None);
        assert_eq!(stored(&logger), ["old"]);
    }

    /// A record written to the old file while the new one takes its name.
    #[test]
    fn a_writer_without_the_lock_loses_no_record_to_a_prune() {
        let path = dir("prune-late").join("audit.jsonl");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, at(400, "old").repeat(20_000)).unwrap();
        let logger = AuditLogger::bounded(&path, AUDIT_MAX_BYTES, 1);
        let written = std::thread::scope(|scope| {
            let pruning = scope.spawn(|| logger.prune());
            let mut written = 0;
            while !pruning.is_finished() {
                let mut file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
                std::thread::sleep(Duration::from_millis(2));
                file.write_all(at(0, "late").as_bytes()).unwrap();
                written += 1;
            }
            written
        });
        assert_eq!(stored(&logger).iter().filter(|action| *action == "late").count(), written);
        assert_eq!(stored(&logger).iter().filter(|action| *action == "old").count(), 0);
    }

    #[test]
    fn a_new_volume_is_not_a_fault() {
        let logger = AuditLogger::bounded(dir("new-volume").join("not-there-yet").join("audit.jsonl"), AUDIT_MAX_BYTES, 1);
        assert_eq!((logger.health()["writable"].as_bool(), logger.health()["degraded"].as_bool()), (Some(true), Some(false)));
    }
}
