"""What the stack files of the backend have to keep."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
STACKS = {
    name: yaml.safe_load((ROOT / "stacks" / name / "stack.yml").read_text())
    for name in ("backend-api", "backend-workers", "host-gateway")
}
API = STACKS["backend-api"]
WORKERS = STACKS["backend-workers"]
SERVICES = [(s, n, svc) for s, doc in STACKS.items() for n, svc in doc["services"].items()]
LIVE = [row for row in SERVICES if row[0] != "host-gateway"]

# Their values are Swarm secrets, so a plain setting with that name is a leak.
SECRET = re.compile(r"(PASSWORD|TOKEN|SECRET|_KEY|SELF_IPS|SELF_DOMAINS|PREVIOUS|UNAUTH)(_UNTIL)?$")


@pytest.mark.parametrize(("stack", "name", "svc"), SERVICES)
def test_every_image_is_pinned_by_digest(stack, name, svc):
    assert re.fullmatch(r"ghcr\.io/xore-inc/honeypot-[a-z-]+@sha256:[0-9a-f]{64}", svc["image"])


def test_the_api_and_the_workers_run_the_same_build():
    images = {svc["image"] for _, name, svc in LIVE if name != "services-adapter"}
    assert len(images) == 1


@pytest.mark.parametrize(("stack", "name", "svc"), LIVE)
def test_one_replica_on_the_homeserver_that_stops_before_it_starts(stack, name, svc):
    # One writer per index, and replay protection is per process.
    deploy = svc["deploy"]
    assert deploy["replicas"] == 1
    assert "node.labels.sensor == true" in deploy["placement"]["constraints"]
    assert deploy["update_config"]["order"] == "stop-first"
    assert deploy["labels"]["apiary.pause"] in {"never", "safe"}


@pytest.mark.parametrize(("stack", "name", "svc"), SERVICES)
def test_no_secret_value_in_the_settings(stack, name, svc):
    assert [k for k in svc.get("environment", {}) if SECRET.search(k)] == []


def test_elasticsearch_is_reached_over_tls_with_a_secret():
    for doc in (API, WORKERS):
        assert doc["networks"]["es"] == {"external": True, "name": "apiary-es"}
    for _, name, svc in LIVE:
        if "es" in svc["networks"]:
            env = svc["environment"]
            assert env["ELASTICSEARCH_URL"] == "https://elasticsearch:9200", name
            assert env["ELASTICSEARCH_PASSWORD_FILE"] == "/run/secrets/es_password", name
            assert env["HONEYPOT_SELF_IPS_FILE"] == "/run/secrets/self_ips", name


def test_the_api_knows_our_domain_names_from_a_secret():
    for name in ("api", "mounted"):
        svc = API["services"][name]
        assert svc["environment"]["HONEYPOT_SELF_DOMAINS_FILE"] == "/run/secrets/self_domains"
        assert "self_domains" in [secret["source"] for secret in svc["secrets"]]


def test_the_dashboard_finds_the_backend_under_its_names():
    bff = API["networks"]["bff"]
    assert bff["internal"] and bff["attachable"]
    assert bff["driver_opts"]["encrypted"] == "true"
    for name, alias in (("api", "backend-service"), ("mounted", "backend-service-mounted")):
        assert alias in API["services"][name]["networks"]["bff"]["aliases"]


def test_the_canary_key_reaches_the_api_from_its_secret_file():
    assert "/run/secrets/canary_secret_key" in " ".join(API["services"]["api"]["entrypoint"])


def test_ollama_is_on_a_network_the_api_joins():
    api = API["services"]["api"]
    assert api["environment"]["OLLAMA_URL"] == "http://ollama:11434"
    assert "ollama" in api["networks"]
    assert API["networks"]["ollama"] == {"external": True, "name": "llm_ollama"}


def test_both_api_services_accept_only_signed_identities_for_themselves():
    audiences = set()
    for name in ("api", "mounted"):
        env = API["services"][name]["environment"]
        assert env["ACTOR_ASSERTION_MODE"] == "enforce"
        assert env["IDENTITY_MODE"] == "strict"
        assert env["SERVICE_IDENTITIES_FILE"] == "/etc/apiary/backend-identities/registry"
        assert env["IDENTITY_DENYLIST_FILE"] == "/etc/apiary/backend-identities/denylist"
        assert not any(k.startswith(("EXPORT_TOKEN", "DIAGNOSTICS_TOKEN")) for k in env)
        assert re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", env["IDENTITY_AUDIENCE"])
        audiences.add(env["IDENTITY_AUDIENCE"])
    assert len(audiences) == 2
    assert "apiary-backend" not in audiences


def test_identity_files_are_read_only_and_no_private_key_is_mounted():
    for name in ("api", "mounted"):
        binds = [v for v in API["services"][name]["volumes"] if v.get("type") == "bind"]
        registry = [v for v in binds if v["target"] == "/etc/apiary/backend-identities"]
        assert [v["read_only"] for v in registry] == [True]
        assert not any("service-identities" in v["source"] for v in binds)


def test_the_enrichment_and_the_adapter_have_no_way_out():
    for name, network in (("enrichment", "isolated"), ("services-adapter", "adapter")):
        assert list(WORKERS["services"][name]["networks"]) == [network]
        assert WORKERS["networks"][network]["internal"]
    # The group that can read the sensors' logs.
    assert WORKERS["services"]["enrichment"]["user"] == "65534:977"


def test_every_worker_loop_runs_once():
    loops = [
        loop
        for _, _, svc in LIVE
        for loop in svc.get("environment", {}).get("WORKER_LOOPS", "").split(",")
        if loop
    ]
    assert len(loops) == len(set(loops))
    known = (ROOT / "backend-service/src/worker.rs").read_text()
    assert [loop for loop in loops if f'"{loop}"' not in known] == []


def test_both_writers_of_the_audit_file_keep_as_many_files():
    """One lowering it would delete what the other keeps (APIARY#4694)."""
    keep = {
        API["services"][name]["environment"]["DASHBOARD_AUDIT_KEEP_FILES"]
        for name in ("api", "mounted")
    }
    assert len(keep) == 1 and 1 <= int(keep.pop()) <= 100
