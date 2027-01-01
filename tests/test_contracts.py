"""What other repositories rely on in the backend, and the other way round."""

from __future__ import annotations

import base64
import fnmatch
import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend-service"
SRC = BACKEND / "src"
OPENAPI = json.loads((BACKEND / "openapi.json").read_text())


def test_the_pinned_copies_are_untouched():
    subprocess.run(["python3", ROOT / "scripts/contracts.py", "--check"], check=True)


def test_a_different_catalogue_names_its_sensors_and_columns():
    """#140: the copy had one sensor less, and equal counts would not have shown another."""
    spec = importlib.util.spec_from_file_location("contracts", ROOT / "scripts/contracts.py")
    contracts = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contracts)

    def catalogue(**ids):
        rows = [
            {
                "id": i,
                "status": "enabled",
                "active": True,
                "columns": [{"field": f} for f in fields],
            }
            for i, fields in ids.items()
        ]
        return {"sensors": rows}

    def difference(copy, source):
        return contracts.catalogue_difference(json.dumps(copy), json.dumps(source))

    source = catalogue(coap=["path", "code"], http=["query"])
    assert difference(source, source) == []
    # As many entries as before, but another one.
    assert difference(catalogue(ftp=["path"], http=["query"]), source) == [
        "coap: missing in the copy (status enabled)",
        "ftp: only in the copy",
    ]
    assert difference(catalogue(coap=["code", "path"], http=["query"]), source) == [
        "coap: columns differ; copy: code, path; source: path, code"
    ]
    # The same fields, shown in another way.
    badge = catalogue(coap=["path", "code"], http=["query"])
    badge["sensors"][1]["columns"][0]["badge"] = "info"
    assert len(difference(badge, source)) == 1
    off = catalogue(coap=["path", "code"], http=["query"])
    off["sensors"][0].update(status="disabled", active=False)
    assert difference(off, source) == [
        "coap: status is disabled, source enabled",
        "coap: active is False, source True",
    ]
    twice = {"sensors": source["sensors"] + source["sensors"][:1]}
    assert difference(twice, source) == ["coap: twice in the copy"]
    real = (BACKEND / "contracts" / contracts.CATALOGUE).read_text()
    assert contracts.catalogue_difference(real, real) == []


def test_the_backends_elasticsearch_role_covers_every_index_it_names():
    security = json.loads((BACKEND / "contracts/elasticsearch/security.json").read_text())
    allowed = [n for i in security["roles"]["apiary_backend"]["indices"] for n in i["names"]]
    constant = re.compile(r'const [A-Z0-9_]*INDEX[A-Z0-9_]*: &str = "([^"]+)"')
    used = {name for file in SRC.rglob("*.rs") for name in constant.findall(file.read_text())}
    assert len(used) > 20
    missing = [
        name
        for name in sorted(used)
        if not any(fnmatch.fnmatchcase(n, p) for n in (name, name.rstrip("*")) for p in allowed)
    ]
    assert missing == [], "add these to ops/elasticsearch/security.json in APIARY first"


def test_the_block_list_export_answers_what_the_edge_expects():
    """The edge replaces its list only on a 200 with text, and follows no redirect."""
    export = OPENAPI["paths"]["/api/v1/ip-block-export"]["get"]
    assert set(export["responses"]) == {"200", "401", "502"}
    assert "text/plain" in export["responses"]["200"]["content"]
    assert {} not in export["security"], "the export needs a login"
    handler = (SRC / "ip_block.rs").read_text().split("pub async fn export(")[1]
    assert "BAD_GATEWAY" in handler, "a failed search must not look like an empty list"


def test_words_that_other_repositories_spell_the_same():
    # The canary benchmark in APIARY cleans up tokens by this prefix.
    assert '_MEMO_PREFIX: &str = "[apiary self-test] ";' in (SRC / "canarytokens.rs").read_text()
    # The sensors write the same word where they leave out a secret.
    assert 'MARKER: &str = "[redacted]"' in (SRC / "secrets_boundary.rs").read_text()


@pytest.mark.parametrize(
    ("file", "symbol"),
    [
        ("event_detail.rs", "detail_for"),
        ("event_page.rs", "scrub_source(&sensor, &source)"),
        ("events.rs", "scrub_source"),
        ("sensors.rs", "scrub_event"),
        ("session.rs", "scrub_event"),
    ],
)
def test_everything_that_serves_an_event_leaves_out_real_secrets(file, symbol):
    text = (SRC / file).read_text()
    assert "secrets_boundary" in text
    assert symbol in text


def test_the_image_says_which_commit_it_was_built_from():
    stages = re.split(r"(?m)^FROM\s+", (BACKEND / "Dockerfile").read_text())[1:]
    assert len(stages) == 2
    for stage in stages:
        assert re.search(r"(?m)^ARG GIT_SHA$", stage)
    assert 'org.opencontainers.image.revision="${GIT_SHA:-unknown}"' in stages[-1]
    build = (BACKEND / "build.rs").read_text()
    assert "cargo:rerun-if-env-changed=GIT_SHA" in build
    assert "APIARY_GIT_SHA" in build


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not installed")
def test_a_signed_request_names_the_service_it_is_for(tmp_path):
    kid = "diagnostics-20261206-abcdef"
    key = tmp_path / f"{kid}.key"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key], check=True)
    (tmp_path / "diagnostics.kid").write_text(kid + "\n")

    def mint(audience: str) -> subprocess.CompletedProcess:
        script = BACKEND / "contracts/service-identity/mint-service-assertion.sh"
        request = ["diagnostics", "GET", "/api/v1/source-health", "--aud", audience]
        env = {**os.environ, "SERVICE_IDENTITY_DIR": str(tmp_path)}
        return subprocess.run(["bash", script, *request], env=env, capture_output=True, text=True)

    body = mint("apiary-backend:api").stdout.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    assert claims["aud"] == "apiary-backend:api"
    assert mint("x y").returncode != 0
