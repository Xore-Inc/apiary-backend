"""APIARY#4729: the check of the exports' meaning fails when meaning is lost."""

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/compare-run-exports.py"
GOLDEN = ROOT / "backend-service/src/run_exports_golden"
_spec = importlib.util.spec_from_file_location("compare_run_exports", SCRIPT)
meaning = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(meaning)


def read(run, name):
    return json.loads((GOLDEN / f"{run}.{name}.json").read_text(encoding="utf-8"))


def unexpected(run, bundle=None, event=None):
    """The unexpected reasons per path, for a run with one document changed."""
    expected = meaning.from_iocs(read(run, "iocs"), read(run, "summary"))
    results = meaning.check(
        expected, bundle or read(run, "stix-2.1"), event or read(run, "misp-event")
    )
    found = {
        path: {(kind, reason) for outcome, kind, reason in counts if outcome == "unexpected"}
        for path, counts in results.items()
    }
    return {path: reasons for path, reasons in found.items() if reasons}


@pytest.mark.parametrize("run", ["sandbox", "cape", "exchange"])
def test_another_order_means_the_same(run):
    bundle, event = read(run, "stix-2.1"), read(run, "misp-event")
    # The marking first: a consumer may read the bundle from the front.
    bundle["objects"][1:] = bundle["objects"][:0:-1]
    event["Event"]["Attribute"].reverse()
    event["Event"]["Tag"].reverse()
    assert unexpected(run, bundle, event) == {}


def test_a_lost_value_is_found_in_both_formats():
    bundle, event = read("sandbox", "stix-2.1"), read("sandbox", "misp-event")
    lost = next(o for o in bundle["objects"] if o["type"] == "url")
    bundle["objects"].remove(lost)
    for item in bundle["objects"]:
        if "object_refs" in item:
            item["object_refs"] = [ref for ref in item["object_refs"] if ref != lost["id"]]
    event["Event"]["Attribute"] = [a for a in event["Event"]["Attribute"] if a["type"] != "mutex"]
    assert ("url", "value-lost") in unexpected("sandbox", bundle)["stix"]
    event = read("exchange", "misp-event")
    event["Event"]["Attribute"] = [a for a in event["Event"]["Attribute"] if a["type"] != "mutex"]
    assert unexpected("exchange", event=event) == {
        "misp": {("mutex", "value-lost")},
        "misp>stix": {("mutex", "value-lost")},
    }


def test_context_must_not_become_a_detection():
    event = read("sandbox", "misp-event")
    static = next(a for a in event["Event"]["Attribute"] if a["comment"] == "static")
    static["to_ids"] = True
    assert set(unexpected("sandbox", event=event)) == {"misp", "misp>stix"}
    # What the STIX bundle did before: an indicator that only says "unknown".
    bundle = read("sandbox", "stix-2.1")
    observable = next(o for o in bundle["objects"] if o["type"] == "ipv4-addr")
    indicator = copy.deepcopy(next(o for o in bundle["objects"] if o["type"] == "indicator"))
    indicator |= {
        "id": "indicator--00000000-0000-4000-8000-000000000001",
        "name": "ipv4 (static)",
        "indicator_types": ["unknown"],
        "pattern": f"[ipv4-addr:value = '{observable['value']}']",
    }
    bundle["objects"].insert(1, indicator)
    found = unexpected("sandbox", bundle)
    assert ("ipv4", "context-became-detection") in found["stix"]


def test_only_a_comment_that_asks_for_nothing_is_passed_over():
    event = read("sandbox", "misp-event")
    note = {"type": "comment", "value": "Left out: signatures: 1.", "to_ids": False}
    event["Event"]["Attribute"].append(note)
    assert unexpected("sandbox", event=event) == {}
    note["to_ids"] = True
    assert ("comment", "value-added") in unexpected("sandbox", event=event)["misp"]


def test_a_weaker_restriction_and_a_lost_role_are_found():
    bundle, event = read("exchange", "stix-2.1"), read("exchange", "misp-event")
    for item in bundle["objects"]:
        item.pop("object_marking_refs", None)
    weakened = {("restriction", "weakened")}
    # The definition alone still tags the converted event; the objects are bare.
    assert unexpected("exchange", bundle) == {"stix": weakened}
    bundle["objects"] = [o for o in bundle["objects"] if o["type"] != "marking-definition"]
    event["Event"]["Tag"] = [t for t in event["Event"]["Tag"] if t["name"] != "tlp:amber"]
    assert unexpected("exchange", bundle, event) == dict.fromkeys(
        ("stix", "misp", "stix>misp", "misp>stix"), weakened
    )
    event = read("exchange", "misp-event")
    both = next(a for a in event["Event"]["Attribute"] if a["comment"] == "sample+dropped")
    both["comment"] = "sample"
    assert unexpected("exchange", event=event) == {"misp": {("sha256", "role-changed")}}


def test_the_output_names_no_value_and_a_wider_exception_fails(tmp_path):
    for file in GOLDEN.glob("*.json"):
        (tmp_path / file.name).write_bytes(file.read_bytes())

    def run():
        return subprocess.run(
            [sys.executable, SCRIPT, tmp_path], capture_output=True, text=True, check=False
        )

    done = run()
    assert done.returncode == 0, done.stdout + done.stderr
    for name in ("sandbox", "cape", "exchange"):
        for row in read(name, "iocs")["iocs"]:
            assert row["value"] not in done.stdout + done.stderr
    pinned = json.loads((tmp_path / "meaning.json").read_text())
    pinned["exchange stix"]["omitted file-path not-mapped-to-stix"] += 1
    (tmp_path / "meaning.json").write_text(json.dumps(pinned))
    done = run()
    assert done.returncode == 1
    assert "differ from meaning.json" in done.stdout
