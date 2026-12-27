#!/usr/bin/env python3
"""APIARY#4674: the loop that starts the second run of a comparison writes
sandbox requests and watches for results, so it runs in exactly one service, the
one with the request folders writable and the result folders mounted."""

import pathlib

import yaml

STACKS = pathlib.Path(__file__).resolve().parents[1] / "stacks"
LOOP = "workbench-comparisons"
REQUESTS = (
    "/sandbox-requests",
    "/windows-sandbox-requests",
    "/ghidra-requests",
    "/revdeck-requests",
)
RESULTS = ("/sandbox-results", "/windows-sandbox-results", "/ghidra-results", "/revdeck-results")


def _services_running(loop):
    for path in sorted(STACKS.glob("*/stack.yml")):
        for name, service in yaml.safe_load(path.read_text(encoding="utf-8"))["services"].items():
            env = service.get("environment") or {}
            if isinstance(env, dict) and loop in str(env.get("WORKER_LOOPS", "")).split(","):
                yield f"{path.parent.name}_{name}", service


def test_one_service_runs_it_with_the_folders_it_needs():
    found = list(_services_running(LOOP))
    assert [name for name, _ in found] == ["backend-api_mounted"]
    mounts = {mount["target"]: mount for mount in found[0][1]["volumes"]}
    for folder in REQUESTS:
        assert not mounts[folder].get("read_only", False), folder
    for folder in RESULTS:
        assert mounts[folder]["read_only"], folder
