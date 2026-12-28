#!/usr/bin/env python3
"""apiary-backend#166: the loop that removes the requests of ended runs runs in
exactly one service, and that service can write to the request folders. In the
worker, which has them read-only, it would fail on every request."""

import pathlib

import yaml

STACKS = pathlib.Path(__file__).resolve().parents[1] / "stacks"
LOOP = "workbench-withdraw"
SPOOLS = ("/sandbox-requests", "/windows-sandbox-requests", "/ghosts-sandbox-requests")


def _services_running(loop):
    for path in sorted(STACKS.glob("*/stack.yml")):
        for name, service in yaml.safe_load(path.read_text(encoding="utf-8"))["services"].items():
            env = service.get("environment") or {}
            if isinstance(env, dict) and loop in str(env.get("WORKER_LOOPS", "")).split(","):
                yield f"{path.parent.name}_{name}", service


def test_one_service_runs_it_and_may_write_the_request_folders():
    found = list(_services_running(LOOP))
    assert [name for name, _ in found] == ["backend-api_mounted"]
    mounts = {mount["target"]: mount for mount in found[0][1]["volumes"]}
    for spool in SPOOLS:
        assert not mounts[spool].get("read_only", False), spool
