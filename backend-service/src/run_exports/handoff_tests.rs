//! APIARY#4700: what the internal handoff bundle lets through.

use super::*;
use crate::own_addresses::read_names;
use crate::caller_limits_router_tests::state;
use crate::trust::testkit::Signer;
use crate::trust::{AssertionMode, Rotating, Trust};
use axum::body::Body;
use axum::http::Request;
use std::collections::BTreeSet;
use std::io::Read;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const MARK: &str = "RESTRICTED-MARK";

fn golden(kind: &str) -> (&'static str, Value) {
    let (id, text) = match kind {
        "cape" => ("c".repeat(64), include_str!("../run_exports_golden/cape.record.json")),
        _ => ("linux-1".to_owned(), include_str!("../run_exports_golden/sandbox.record.json")),
    };
    (id.leak(), serde_json::from_str(text).unwrap())
}

fn nothing_hidden() -> Hidden {
    Hidden::default()
}

/// Both lists set, and neither names anything of the fixtures.
fn own() -> Own {
    Own { domains: vec!["ours.invalid".into()], addresses_listed: true }
}

/// Every name and byte of a bundle and of its preview.
fn everything(kind: &str, id: &str, plan: &Plan) -> String {
    let mut out = described(kind, id, plan).to_string();
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive(kind, id, plan).unwrap())).unwrap();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).unwrap();
        out += &entry.name().unwrap();
        entry.read_to_string(&mut out).unwrap();
    }
    out
}

/// The mark behind every string of a record, so no string has a listed form any
/// more, and fields nobody listed at the top and below.
fn marked(value: &mut Value) {
    match value {
        Value::String(text) => *text += &format!(" {MARK}"),
        Value::Array(items) => items.iter_mut().for_each(marked),
        Value::Object(map) => {
            map.values_mut().for_each(marked);
        }
        _ => {}
    }
}

#[test]
fn no_string_outside_the_listed_forms_gets_into_the_bundle() {
    for kind in ["sandbox", "cape"] {
        let (id, mut record) = golden(kind);
        marked(&mut record);
        record["later_field"] = json!({"deeper": [MARK]});
        record["sandbox"]["later_field"] = json!(MARK);
        record["cape"]["report"]["later_field"] = json!(MARK);
        let all = everything(kind, id, &plan(kind, id, &record, &nothing_hidden(), &own(), REVISION));
        assert!(!all.to_ascii_uppercase().contains(MARK), "{kind}");
    }
}

#[test]
fn listed_facts_are_in_and_the_rest_is_counted() {
    let (id, mut record) = golden("sandbox");
    record["sandbox"]["iocs"]["dns_domains"] = json!(["evil.example.net", "db.corp"]);
    record["sandbox"]["techniques"] = json!(["T1547.001", "T1059 said by the sample"]);
    record["sandbox"]["file_type"] = json!("ELF built by RESTRICTED-MARK");
    record["sandbox"]["files_written"] = json!([{"path": "/home/RESTRICTED-MARK/x"}]);
    record["sandbox"]["iocs"]["download_urls"] = json!(["http://example.net/RESTRICTED-MARK?t=1"]);
    record["sandbox"]["iocs"]["static_download_urls"] = json!([]);
    record["sandbox"]["ids"]["signatures"] = json!([{"signature": "RESTRICTED-MARK seen", "severity": 2}]);
    let plan = plan("sandbox", id, &record, &nothing_hidden(), &own(), REVISION);
    let all = everything("sandbox", id, &plan);
    for fact in ["evil.example.net", "T1547.001", record["sandbox"]["hashes"]["sha256"].as_str().unwrap(), "Profile     internal-handoff rev 1", "Signatures: left out"] {
        assert!(all.contains(fact), "{fact}");
    }
    for left_out in [MARK, "db.corp", "said by the sample"] {
        assert!(!all.contains(left_out), "{left_out}");
    }
    for row in [
        row("indicator-domains", "review", Some(1), "may-be-an-internal-name"),
        row("attack-techniques", "review", Some(1), "not-a-listed-form"),
        row("indicator-urls", "omitted", Some(1), "may-carry-credentials"),
        row("indicator-file-paths", "omitted", Some(1), "may-name-the-analysis-environment"),
        row("signatures", "omitted", Some(1), "free-text"),
        row("file-type", "omitted", Some(1), "free-text"),
        row("captures", "omitted", None, "never-in-this-profile"),
    ] {
        assert!(plan.categories.contains(&row), "{row}");
    }
}

#[test]
fn our_own_addresses_and_names_never_get_in() {
    let _own = crate::dashboard::override_self_ips("203.0.113.10, 198.51.100.0/24");
    let (id, mut record) = golden("sandbox");
    record["sandbox"]["iocs"]["dns_domains"] = json!(["example.org", "deep.Update.Example.org", "c2.example.net", "notexample.org"]);
    record["sandbox"]["iocs"]["download_urls"] = json!(["http://deep.example.org/x", "http://203.0.113.10/x"]);
    record["sandbox"]["files_written"] = json!([{"path": "/tmp/example.org-203.0.113.10"}]);
    record["sandbox"]["platform"] = json!("example.org");
    let own = Own { domains: read_names(" *.example.org.\nexample.invalid").unwrap(), addresses_listed: Own::configured().addresses_listed };
    assert!(own.addresses_listed);
    let plan = plan("sandbox", id, &record, &nothing_hidden(), &own, REVISION);
    let all = everything("sandbox", id, &plan).to_ascii_lowercase();
    for ours in ["203.0.113.10", "198.51.100.20", "deep.update", "deep.example.org", " example.org", "\"example.org"] {
        assert!(!all.contains(ours), "{ours}");
    }
    for theirs in ["c2.example.net", "notexample.org", "192.0.2.55"] {
        assert!(all.contains(theirs), "{theirs}");
    }
    assert!(plan.categories.contains(&row("indicator-domains", "omitted", Some(2), "own-name")), "{:?}", plan.categories);
}

#[test]
fn a_list_of_our_names_with_a_mistake_in_it_counts_as_not_set() {
    for raw in ["", " , \n", "example.org", "*.example.org., deep.example.net\nxn--bcher-kva.example"] {
        assert!(read_names(raw).is_ok(), "{raw}");
    }
    assert_eq!(read_names("*.Example.org.").unwrap(), ["example.org"]);
    for raw in [
        "https://example.org/", "example.org:443", "example.org/", "\"example.org\"", "['example.org']",
        "example.org;example.invalid", "example", "203.0.113.10", "ex ample.org", "example..org", "example.org, b\u{fc}cher.example",
    ] {
        assert!(read_names(raw).is_err(), "{raw}");
    }
}

#[test]
fn our_address_inside_a_name_or_another_address_is_ours() {
    let _own = crate::dashboard::override_self_ips("203.0.113.10, 198.51.100.0/24, 2001:db8:5::/48");
    let own = Own { domains: vec!["example.org".into()], addresses_listed: true };
    let left = |kind: IocKind, value: &str| indicator(&Ioc { kind, value: value.into(), context: "resolved", also: Vec::new() }, &own).1.map(|(_, reason)| reason);
    for name in [
        "203-0-113-10.dyn.example.net", "10.113.0.203.dyn.example.net", "host203.0.113.10.example.net", "ip-198-51-100-7.example.net",
        "cb00710a.example.net", "2001-db8-5--7.example.net",
    ] {
        assert_eq!(left(IocKind::Domain, name), Some("own-address"), "{name}");
    }
    for name in ["10.113.0.203.in-addr.arpa", "8.8.8.8.in-addr.arpa", "1.0.0.0.ip6.arpa"] {
        assert_eq!(left(IocKind::Domain, name), Some("reverse-name-of-an-address"), "{name}");
    }
    for name in ["nas.fritz.box", "printer.home"] {
        assert_eq!(left(IocKind::Domain, name), Some("may-be-an-internal-name"), "{name}");
    }
    for name in ["192-0-2-55.dyn.example.net", "c2.example.net", "1.2.3.example.net"] {
        assert_eq!(left(IocKind::Domain, name), None, "{name}");
    }
    for address in ["64:ff9b::cb00:710a", "2002:cb00:710a::1", "2001:0:c000:237::34ff:8ef5", "2001:db8:5::1", "::ffff:203.0.113.10"] {
        assert_eq!(left(IocKind::Ipv6, address), Some("own-address"), "{address}");
    }
    assert_eq!(left(IocKind::Ipv6, "2002:c000:237::1"), None);
    let unlisted = Own { domains: vec!["example.org".into()], addresses_listed: false };
    let ioc = Ioc { kind: IocKind::Domain, value: "192-0-2-55.dyn.example.net".into(), context: "resolved", also: Vec::new() };
    assert_eq!(indicator(&ioc, &unlisted).1.map(|(_, reason)| reason), Some("own-addresses-not-configured"));
}

#[test]
fn without_the_lists_no_address_and_no_name_is_passed_on() {
    let _private = crate::dashboard::override_self_ips("10.0.0.1");
    assert!(!Own::configured().addresses_listed);
    let (id, record) = golden("sandbox");
    let plan = plan("sandbox", id, &record, &nothing_hidden(), &Own { domains: Vec::new(), addresses_listed: false }, REVISION);
    let all = everything("sandbox", id, &plan);
    for value in ["c2.example.net", "update.example.org", "203.0.113.10", "192.0.2.55"] {
        assert!(!all.contains(value), "{value}");
    }
    for reason in ["own-names-not-configured", "own-addresses-not-configured"] {
        assert!(plan.categories.iter().any(|row| row["reason"] == reason && row["state"] == "review"), "{reason}");
    }
}

#[test]
fn a_hidden_name_is_neither_in_the_bundle_nor_counted() {
    let (id, mut record) = golden("sandbox");
    let hidden = Hidden::new(BTreeSet::new(), BTreeSet::from(["quiet.example.org".to_owned()]));
    record["sandbox"]["iocs"]["download_urls"] = json!([]);
    let without = plan("sandbox", id, &record, &hidden, &own(), REVISION);
    record["sandbox"]["iocs"]["dns_domains"].as_array_mut().unwrap().push(json!("abc.quiet.example.org"));
    record["sandbox"]["iocs"]["download_urls"] = json!(["http://abc.quiet.example.org/x"]);
    let with = plan("sandbox", id, &record, &hidden, &own(), REVISION);
    assert!(!everything("sandbox", id, &with).contains("quiet.example.org"));
    // Not in a count and not in the plan's id either.
    assert_eq!((with.id, with.categories), (without.id, without.categories));
}

#[test]
fn a_plan_is_the_same_twice_and_changes_with_the_run_or_the_rules() {
    let (id, mut record) = golden("sandbox");
    let first = plan("sandbox", id, &record, &nothing_hidden(), &own(), REVISION);
    let again = plan("sandbox", id, &record, &nothing_hidden(), &own(), REVISION);
    assert_eq!((first.id.clone(), entries(&first)), (again.id.clone(), entries(&again)));
    assert_ne!(first.id, plan("sandbox", id, &record, &nothing_hidden(), &own(), REVISION + 1).id);
    record["sandbox"]["iocs"]["dns_domains"].as_array_mut().unwrap().push(json!("new.example.net"));
    assert_ne!(first.id, plan("sandbox", id, &record, &nothing_hidden(), &own(), REVISION).id);
}

/// An Elasticsearch with one sandbox record, made for a run of alice's.
async fn store(record: Arc<Mutex<Value>>) -> String {
    let run_id = record.lock().unwrap()["sandbox"]["run_id"].as_str().unwrap().to_owned();
    let sha = record.lock().unwrap()["sandbox"]["hashes"]["sha256"].as_str().unwrap().to_owned();
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let (record, run_id, sha) = (record.clone(), run_id.clone(), sha.clone());
        async move {
            let path = uri.path().to_owned();
            if path.contains("workbench-runs") {
                let run = serde_json::to_value(crate::workbench_domain::WorkbenchRun { id: run_id, owner: "alice".into(), payload_sha256: sha, ..Default::default() }).unwrap();
                return axum::Json(json!({"_source": run, "_seq_no": 1, "_primary_term": 1}));
            }
            let hits = if path.contains("sandbox-analysis") { vec![json!({"_source": record.lock().unwrap().clone()})] } else { Vec::new() };
            axum::Json(json!({"hits": {"total": {"value": hits.len()}, "hits": hits}, "aggregations": {"tokens": {"buckets": []}}, "_shards": {"total": 1, "successful": 1, "failed": 0}, "timed_out": false}))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn the_download_is_the_previewed_plan_for_an_administrator_and_is_logged() {
    let (_, mut record) = golden("sandbox");
    record["sandbox"]["run_id"] = json!(format!("run_{}", "d".repeat(64)));
    let record = Arc::new(Mutex::new(record));
    let url = store(record.clone()).await;
    let app = state(&url);
    let audit = app.audit.clone();
    // Verified identities, as production reads them: a viewer is a viewer.
    let user = Arc::new(Signer::generate());
    let mut app = app;
    app.trust = Arc::new(Trust {
        bff: Some(Rotating::new("bff-token-for-limits".into())),
        mode: AssertionMode::Enforce,
        keys: Some(Rotating::new(user.public())),
        dev: None,
        callers: Vec::new(),
        identity: crate::service_identity::Identity::default(),
    });
    let app = crate::router(app);
    let get_as = |uri: String, actor: &'static str, role: &'static str| {
        let (app, user) = (app.clone(), user.clone());
        async move {
            let path = uri.split('?').next().unwrap().to_owned();
            let assertion = user.mint_as(actor, role, "GET", &path, chrono::Utc::now().timestamp());
            let request = Request::builder().uri(uri).header("x-service-token", "bff-token-for-limits").header("x-actor-assertion", assertion).body(Body::empty()).unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            (status, axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap().to_vec())
        }
    };
    let base = "/api/v1/run-reports/sandbox/linux-1/handoff";
    let get = |uri: String, actor: &'static str| get_as(uri, actor, "admin");

    let (status, body) = get(base.into(), "alice").await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let preview: Value = serde_json::from_slice(&body).unwrap();
    let approved = format!("{base}/zip?plan={}", preview["plan"].as_str().unwrap());

    let (status, zip) = get(approved.clone(), "alice").await;
    assert_eq!(status, StatusCode::OK);
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip)).unwrap();
    let mut names: Vec<String> = zip.file_names().map(|name| name.unwrap().into_owned()).collect();
    names.sort();
    let mut expected: Vec<String> = preview["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap().to_owned()).collect();
    expected.extend(["README.txt".to_owned(), "manifest.json".to_owned()]);
    expected.sort();
    assert_eq!(names, expected);
    let mut manifest = String::new();
    zip.by_name("manifest.json").unwrap().read_to_string(&mut manifest).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&manifest).unwrap(), preview);
    assert!(audit.read(10).iter().any(|e| e["action"] == "run.handoff_downloaded" && e["actor_username"] == "alice"));

    // A viewer: nothing, not even the plan, also of a run of their own.
    for uri in [base.to_owned(), approved.clone()] {
        let (status, body) = get_as(uri, "alice", "viewer").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!body.windows(2).any(|w| w == b"PK"));
    }
    assert_eq!(get(base.into(), "carol").await.0, StatusCode::OK);
    assert_eq!(get(format!("{base}/zip"), "alice").await.0, StatusCode::BAD_REQUEST);
    // The run changed since the preview: refused, and no other bundle instead.
    record.lock().unwrap()["sandbox"]["iocs"]["dns_domains"].as_array_mut().unwrap().push(json!("new.example.net"));
    let (status, body) = get(approved, "alice").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!body.starts_with(b"PK"));
}

/// The bundle of the golden records, kept beside the full exports so CI checks
/// its STIX bundle and MISP event against their standards too.
#[test]
fn golden_handoffs_are_what_the_code_renders() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/run_exports_golden");
    let update = std::env::var_os("UPDATE_RUN_EXPORTS_GOLDEN").is_some();
    let mut stale = Vec::new();
    for (kind, id) in [("sandbox", "windows-20261213T010000Z-0123456789ab"), ("cape", "ab6c0e2b8f4ad1e1c3b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081920")] {
        for file in plan(kind, id, &golden(kind).1, &nothing_hidden(), &own(), REVISION).files {
            let name = format!("{kind}.handoff.{}", file.path.trim_start_matches("report/"));
            if !["report.txt", "stix-2.1.json", "misp-event.json"].iter().any(|kept| name.ends_with(kept)) {
                continue;
            }
            if update {
                std::fs::write(dir.join(&name), &file.bytes).expect("write golden");
            } else if std::fs::read(dir.join(&name)).ok().as_deref() != Some(file.bytes.as_slice()) {
                stale.push(name);
            }
        }
    }
    assert!(stale.is_empty(), "stale golden handoffs (re-render with UPDATE_RUN_EXPORTS_GOLDEN=1): {stale:?}");
}
