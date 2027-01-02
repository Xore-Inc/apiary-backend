//! APIARY#4699: what a shared report shows, for every analyzer and report
//! state. Every fixture carries one fact that may be shared and markers that
//! may not; the views are read through the routes, from stored documents.
//! A failure names the analyzer, the state and the policy revision, never the
//! view.

use crate::run_shares::{redacted_view, POLICY_REVISION};
use crate::run_tags::RunTag;
use crate::workbench_domain::{registry, url_classification, RunShare, WorkbenchChild, WorkbenchRun};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use axum::Router;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const MARK: &str = "RESTRICTED-MARK";
const TAG: &str = "triage";
const CODE: &str = "ABCD234567";
const STATES: [&str; 6] = ["queued", "running", "partial", "completed", "failed", "legacy"];

/// The summaries each analyzer writes; all of each may be shared. An analyzer
/// of the registry without an entry fails the matrix.
fn approved(analyzer: &str) -> &'static [&'static str] {
    const SANDBOX: &[&str] = &["risk 46/100 (medium); 4 ATT&CK technique(s)", "risk 12.5/100 (low); 0 ATT&CK technique(s)", "assessment unavailable; 1 ATT&CK technique(s)"];
    match analyzer {
        "deterministic" => &["risk 46/100 (medium); 3 IOC(s); 2 rule match(es)", "risk 100/100 (critical); 0 IOC(s); 0 rule match(es)"],
        "ghidra" => &["12 functions; 30 imports; 1 crypto hit(s)"],
        "linux-sandbox" | "windows-sandbox" | "windows-ghosts" | "browser-check" => SANDBOX,
        "revdeck" => &["program_triage (complete): 7 tool call(s)", "copilot (max_turns): 2 tool call(s)", "selected_function (max_turns): 0 tool call(s)"],
        "cape" => &["malscore 7.5; 3 signature(s); file", "malscore unscored; 0 signature(s); url"],
        "statictools" => &["3 capa capabilit(ies); 120 FLOSS string(s); format PE", "no capa result; 271 FLOSS string(s); format ELF; partial: a tool failed or could not be refreshed"],
        // Publishes elsewhere and writes no summary.
        "github" => &[""],
        _ => &[],
    }
}

/// Stored summaries that carry the marker: in every place where an analyzer's
/// own result names a word, and as free text from an older version.
const RESTRICTED: &[&str] = &[
    "RESTRICTED-MARK",
    "host RESTRICTED-MARK answered",
    "risk 46/100 (RESTRICTED-MARK); 4 ATT&CK technique(s)",
    "risk 46/100 (medium); 3 IOC(s); 2 rule match(es); RESTRICTED-MARK",
    "RESTRICTED-MARK (complete): 7 tool call(s)",
    "program_triage (RESTRICTED-MARK): 7 tool call(s)",
    "program_triage+RESTRICTED-MARK (complete): 7 tool call(s)",
    "malscore 7.5; 3 signature(s); RESTRICTED-MARK",
    "3 capa capabilit(ies); 120 FLOSS string(s); format RESTRICTED-MARK",
    "12 functions; 30 imports; 1 crypto hit(s) RESTRICTED-MARK",
];

fn share() -> RunShare {
    crate::run_shares::new_share("owner-RESTRICTED-MARK", 7, "for RESTRICTED-MARK", chrono::Utc::now()).unwrap()
}

/// One stored run: `summary` on a child of `analyzer` in `state`, and the
/// marker in everything that is the owner's.
fn stored(analyzer: &str, state: &str, summary: &str, share: &RunShare) -> Value {
    let legacy = state == "legacy";
    let child = WorkbenchChild {
        analyzer_id: analyzer.into(),
        display_name: if legacy { MARK.into() } else { "Analyzer".into() },
        state: match state {
            "partial" | "legacy" => "completed".into(),
            other => other.into(),
        },
        reason: MARK.into(),
        summary: summary.into(),
        result_url: format!("/payloads/{MARK}"),
        target_hash: MARK.into(),
        job: MARK.into(),
        result: json!({"iocs": [{"value": MARK}], "nested": {"deeper": MARK}}),
        ..Default::default()
    };
    let mut run = serde_json::to_value(WorkbenchRun {
        id: format!("run_{}", "b".repeat(64)),
        payload_sha256: "a".repeat(64),
        payload_kind: MARK.into(),
        owner: MARK.into(),
        state: if legacy { "completed".into() } else { state.into() },
        children: vec![child],
        shares: vec![share.clone()],
        ..Default::default()
    })
    .unwrap();
    // Never serialized from the struct: put in as the store holds it.
    run["tag_log"] = json!([
        RunTag { id: MARK.into(), label: TAG.into(), added_by: MARK.into(), added_at: MARK.into(), ..Default::default() },
        RunTag { id: "gone".into(), label: MARK.into(), added_by: MARK.into(), removed_by: MARK.into(), removed_at: MARK.into(), ..Default::default() },
    ]);
    // Fields a later version may add stay private until someone lists them.
    run["future_field"] = json!(MARK);
    run["children"][0]["future_field"] = json!({"text": MARK});
    run
}

#[derive(Clone)]
struct Docs {
    run: Arc<Mutex<Value>>,
    access: Arc<Value>,
}

struct Served {
    app: Router,
    docs: Docs,
}

impl Served {
    async fn start(share: &RunShare) -> Self {
        let access = serde_json::to_value(crate::run_share_access::new_access("run", &share.id, CODE)).unwrap();
        let docs = Docs { run: Arc::default(), access: Arc::new(access) };
        let seen = docs.clone();
        let store = Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri| {
            let docs = seen.clone();
            async move {
                let source = if uri.path().contains("share-access") { (*docs.access).clone() } else { docs.run.lock().unwrap().clone() };
                let answer = if method == axum::http::Method::GET { json!({"_source": source, "_seq_no": 1, "_primary_term": 1}) } else { json!({"result": "updated"}) };
                axum::Json(answer).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, store).await.unwrap() });
        Self { app: crate::router(crate::caller_limits_router_tests::state(&url)), docs }
    }

    async fn call(&self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("x-service-token", "bff-token-for-limits")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// The three ways a live link is read: by the dashboard, by a signed-in
    /// viewer and by a code holder.
    async fn views(&self, run: Value, share: &RunShare) -> [(StatusCode, Value); 3] {
        let base = format!("/api/v1/workbench/runs/{}/shares/{}", run["id"].as_str().unwrap(), share.id);
        *self.docs.run.lock().unwrap() = run;
        [
            self.call("GET", &base, Value::Null).await,
            self.call("POST", &format!("{base}/open"), json!({"viewer": "someone", "code": ""})).await,
            self.call("POST", &format!("{base}/open"), json!({"viewer": "", "code": CODE})).await,
        ]
    }
}

/// The approved fact is there and no marker is.
fn holds(view: &Value, fact: &str) -> Result<(), &'static str> {
    if view["run"]["children"][0]["summary"] != fact {
        return Err("the approved summary is not what is shown");
    }
    if view.to_string().contains(MARK) {
        return Err("restricted content is shown");
    }
    Ok(())
}

/// Every key of a view, with arrays written `[]`.
fn keys(value: &Value, at: &str, into: &mut std::collections::BTreeSet<String>) {
    match value {
        Value::Object(map) => map.iter().for_each(|(key, value)| keys(value, &format!("{at}.{key}"), into)),
        Value::Array(items) => items.iter().for_each(|value| keys(value, &format!("{at}[]"), into)),
        _ => {
            into.insert(at.trim_start_matches('.').to_string());
        }
    }
}

#[tokio::test]
async fn every_analyzer_and_state_shows_the_approved_fact_and_nothing_restricted() {
    let share = share();
    let served = Served::start(&share).await;
    let reviewed: std::collections::BTreeSet<String> = [
        "run.id", "run.payload_sha256", "run.state", "run.created_at", "run.updated_at", "run.tags[]",
        "run.children[].analyzer_id", "run.children[].display_name", "run.children[].state", "run.children[].summary",
        "share.id", "share.expires_at",
    ]
    .map(String::from)
    .into();
    let analyzers: Vec<String> = registry(&url_classification()).into_iter().map(|a| a.id).collect();
    assert!(analyzers.len() >= 10);
    let mut failures = std::collections::BTreeSet::new();
    for analyzer in &analyzers {
        assert!(!approved(analyzer).is_empty(), "no matrix entry for {analyzer}");
        for state in STATES {
            // What the analyzer wrote is shown; what carries a marker is not.
            let cases = approved(analyzer).iter().map(|s| (*s, *s)).chain(RESTRICTED.iter().map(|s| (*s, "")));
            for (summary, fact) in cases {
                let [(status, view), signed_in, code] = served.views(stored(analyzer, state, summary, &share), &share).await;
                let case = format!("policy {POLICY_REVISION} {analyzer} {state}");
                assert_eq!(status, StatusCode::OK, "{case}");
                if signed_in != (status, view.clone()) || code != (status, view.clone()) {
                    failures.insert(format!("{case}: signed-in and code holder see different reports"));
                }
                if let Err(what) = holds(&view, fact) {
                    failures.insert(format!("{case}: {what}"));
                }
                let mut shown = std::collections::BTreeSet::new();
                keys(&view, "", &mut shown);
                if shown != reviewed {
                    failures.insert(format!("{case}: the fields differ from the reviewed list"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} failing cases:\n{}", failures.len(), failures.into_iter().collect::<Vec<_>>().join("\n"));
}

/// APIARY#4399: everyone who may open the shared report reads the tags a run
/// carries now; a link that is not one of the run's opens nothing.
#[tokio::test]
async fn a_shared_report_carries_the_live_tags_and_only_through_its_own_link() {
    let share = share();
    let served = Served::start(&share).await;
    let run = stored("ghidra", "completed", approved("ghidra")[0], &share);
    for (status, view) in served.views(run.clone(), &share).await {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(view["run"]["tags"], json!([TAG]));
    }
    let other = crate::run_shares::new_share("owner", 7, "", chrono::Utc::now()).unwrap();
    for (status, body) in served.views(run, &other).await {
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(!body.to_string().contains(TAG));
    }
}

#[tokio::test]
async fn a_link_that_ended_shows_no_content() {
    let share = share();
    let served = Served::start(&share).await;
    let revoked = RunShare { revoked_at: chrono::Utc::now().to_rfc3339(), ..share.clone() };
    let expired = RunShare { expires_at: "2020-01-01T00:00:00Z".into(), ..share.clone() };
    for (name, ended) in [("revoked", revoked), ("expired", expired)] {
        for (status, body) in served.views(stored("cape", "completed", approved("cape")[0], &ended), &ended).await {
            assert_eq!(status, StatusCode::NOT_FOUND, "{name}");
            assert!(!body.to_string().contains("malscore") && !body.to_string().contains(MARK), "{name}");
        }
    }
}

/// The check itself: it fails for a view that lost the fact or gained a marker.
#[test]
fn the_check_catches_a_renderer_that_drops_the_fact_or_adds_a_marker() {
    let share = share();
    let fact = approved("ghidra")[0];
    let run: WorkbenchRun = serde_json::from_value(stored("ghidra", "completed", fact, &share)).unwrap();
    let view = redacted_view(&run, &share);
    assert_eq!(holds(&view, fact), Ok(()));
    let mut empty = view.clone();
    empty["run"]["children"][0]["summary"] = json!("");
    assert!(holds(&empty, fact).is_err());
    let mut leaking = view;
    leaking["run"]["children"][0]["reason"] = json!(MARK);
    assert!(holds(&leaking, fact).is_err());
}
