#!/usr/bin/env python3
"""Checks that the run exports still mean the same in STIX and MISP, and after a
consumer converts one into the other (APIARY#4729). A document can be valid
(validate-run-exports.py) and still have lost evidence on the way.

For every golden run: its indicators (``*.iocs.json`` with the verdict of
``*.summary.json``; the MISP event itself for the reduced ``*.handoff`` bundles)
are compared with the STIX bundle, the MISP event, and both after a conversion
by MISP's own misp-stix, offline. Compared are the values, their roles, whether
a consumer is asked to look for them, and the TLP restriction. Order and
regenerated ids do not matter.

Each path is summed up as preserved, transformed, omitted or unexpected with a
reason, never with a value. ``unexpected`` fails. The other counts are pinned in
``meaning.json``, so a wider exception shows up in review; ``--update`` rewrites
that file. ``converter-`` reasons are limits of misp-stix, not of our exports.

Usage: compare-run-exports.py [--update] <dir>
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import sys
import warnings
from collections import Counter
from pathlib import Path
from typing import NamedTuple

warnings.filterwarnings("ignore")

import stix2  # noqa: E402
from misp_stix_converter import (  # noqa: E402
    ExternalSTIX2toMISPParser,
    MISPtoSTIX21Parser,
)

AMBER = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
# What a path may leave out: (path, indicator type) -> reason.
OMITTED = {
    ("stix", "file-path"): "not-mapped-to-stix",
    ("stix>misp", "file-path"): "not-mapped-to-stix",
}
MISP_TYPES = {
    "sha256": "sha256",
    "sha1": "sha1",
    "md5": "md5",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "mutex": "mutex",
    "regkey": "registry-key",
    "filename": "file-path",
}
HASHES = {"SHA-256": "sha256", "SHA-1": "sha1", "MD5": "md5"}
PATTERNS = {
    "ipv4-addr:value": "ipv4",
    "ipv6-addr:value": "ipv6",
    "domain-name:value": "domain",
    "url:value": "url",
    "mutex:name": "mutex",
    "windows-registry-key:key": "registry-key",
    "file:name": "file-path",
    "network-traffic:dst_ref.value": "address",
    **{f"file:hashes.'{name}'": kind for name, kind in HASHES.items()},
    **{f"file:hashes.{name}": kind for name, kind in HASHES.items()},
}
COMPARISON = re.compile(r"([\w-]+:[\w.]+(?:'[^']+')?) = '((?:[^'\\]|\\.)*)'")


class Fact(NamedTuple):
    detect: bool
    # None where the document does not say it in a form that can be read back.
    roles: frozenset[str] | None


class Document(NamedTuple):
    facts: dict[tuple[str, str], Fact]
    amber: bool


def roles_of(text: str) -> frozenset[str]:
    return frozenset(text.split("+"))


def address(value: str) -> str:
    return f"ipv{ipaddress.ip_address(value).version}"


def from_iocs(iocs: dict, summary: dict) -> Document:
    """The meaning the other documents have to keep. The rule for detection is
    written out here a second time on purpose."""
    malicious = summary["verdict"]["level"] == "malicious"
    facts = {}
    for row in iocs["iocs"]:
        roles = frozenset([row["context"], *row.get("also", [])])
        detect = malicious and roles != {"static"} and row["type"] != "file-path"
        facts[row["type"], row["value"]] = Fact(detect, roles)
    return Document(facts, True)


def from_misp(document: dict, native: bool = True) -> Document:
    event = document["Event"]
    attributes = list(event.get("Attribute", []))
    for item in event.get("Object", []):
        if item["name"] != "malware-analysis":
            attributes += item["Attribute"]
    facts = {}
    for row in attributes:
        # The sentence about what was left out is no fact about the run. One
        # that asks a consumer to look for it would be.
        if row["type"] == "comment" and not row.get("to_ids"):
            continue
        value = str(row["value"])
        is_address = row["type"] in ("ip-dst", "ip-src")
        kind = address(value) if is_address else MISP_TYPES.get(row["type"], row["type"])
        roles = roles_of(row.get("comment", "")) if native else None
        facts[kind, value] = Fact(bool(row.get("to_ids")), roles)
    return Document(facts, "tlp:amber" in {tag["name"] for tag in event.get("Tag", [])})


def from_pattern(pattern: str) -> tuple[str, str]:
    found = [
        (PATTERNS[path], re.sub(r"\\(.)", r"\1", value))
        for path, value in COMPARISON.findall(pattern)
        if path in PATTERNS
    ]
    if len(found) != 1:
        raise ValueError("a pattern this check cannot read")
    kind, value = found[0]
    return (address(value) if kind == "address" else kind), value


def from_observable(item: dict) -> list[tuple[str, str]]:
    if item["type"] == "file":
        rows = [(HASHES[name], value) for name, value in item.get("hashes", {}).items()]
        return rows + ([("file-path", item["name"])] if "name" in item else [])
    names = {path.split(":")[0]: (path.split(":")[1], kind) for path, kind in PATTERNS.items()}
    if item["type"] in ("network-traffic", "file") or item["type"] not in names:
        return []
    field, kind = names[item["type"]]
    return [(kind, item[field])]


def from_stix(objects: list[dict], native: bool = True) -> Document:
    notes: dict[str, str] = {}
    for item in objects:
        if item["type"] == "note":
            notes |= dict.fromkeys(item["object_refs"], item["abstract"])
    facts: dict[tuple[str, str], Fact] = {}
    for item in objects:
        if item["type"] == "indicator":
            role = item["name"].rpartition("(")[2].rstrip(")") if native else ""
            facts[from_pattern(item["pattern"])] = Fact(True, roles_of(role) if native else None)
    for item in objects:
        for key in from_observable(item):
            # A converter writes a detection as an indicator and an observation.
            role = roles_of(notes.get(item["id"], "")) if native else None
            facts.setdefault(key, Fact(False, role))
    marked = [i for i in objects if i["type"] not in ("marking-definition", "identity")]
    if not native:  # misp-stix marks the container only.
        marked = [i for i in objects if i["type"] in ("grouping", "report")]
    amber = bool(marked) and all(AMBER in i.get("object_marking_refs", []) for i in marked)
    return Document(facts, amber)


def to_misp(bundle: dict) -> dict:
    parser = ExternalSTIX2toMISPParser()
    parser.load_stix_bundle(stix2.parse(json.dumps(bundle), allow_custom=True))
    parser.parse_stix_bundle()
    if parser.errors:
        raise ValueError("misp-stix reports errors for the STIX bundle")
    event = json.loads(parser.misp_event.to_json())
    return event if "Event" in event else {"Event": event}


def to_stix(event: dict) -> list[dict]:
    parser = MISPtoSTIX21Parser()
    parser.parse_misp_event(event)
    if parser.errors:
        raise ValueError("misp-stix reports errors for the MISP event")
    return [json.loads(item.serialize()) for item in parser.stix_objects]


def compare(path: str, expected: Document, got: Document) -> Counter:
    """(outcome, indicator type, reason) -> count."""
    out: Counter = Counter()
    for key, fact in expected.facts.items():
        kind = key[0]
        other = got.facts.get(key)
        if other is None:
            reason = OMITTED.get((path, kind))
            out["omitted" if reason else "unexpected", kind, reason or "value-lost"] += 1
        elif other.detect and not fact.detect:
            out["unexpected", kind, "context-became-detection"] += 1
        elif fact.detect and not other.detect:
            out["unexpected", kind, "detection-lost"] += 1
        elif other.roles is None:
            out["transformed", kind, "converter-role-not-structured"] += 1
        elif other.roles != fact.roles:
            out["unexpected", kind, "role-changed"] += 1
        else:
            out["preserved", kind, "same"] += 1
    for kind, _ in got.facts.keys() - expected.facts.keys():
        out["unexpected", kind, "value-added"] += 1
    kept = got.amber or not expected.amber
    out["preserved" if kept else "unexpected", "restriction", "same" if kept else "weakened"] += 1
    return out


def check(expected: Document, bundle: dict, event: dict) -> dict[str, Counter]:
    documents = {
        "stix": from_stix(bundle["objects"]),
        "misp": from_misp(event),
        "stix>misp": from_misp(to_misp(bundle), native=False),
        "misp>stix": from_stix(to_stix(event), native=False),
    }
    return {path: compare(path, expected, got) for path, got in documents.items()}


def summary(counts: Counter) -> dict[str, int]:
    return {" ".join(key): counts[key] for key in sorted(counts)}


def main() -> int:
    arguments = sys.argv[1:]
    update = "--update" in arguments
    arguments = [a for a in arguments if a != "--update"]
    if len(arguments) != 1:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    logging.disable(logging.CRITICAL)
    root = Path(arguments[0])

    def read(name: str) -> dict:
        return json.loads((root / name).read_text(encoding="utf-8"))

    results, failed = {}, False
    for path in sorted(root.glob("*.misp-event.json")):
        run = path.name.removesuffix(".misp-event.json")
        event = read(path.name)
        full = (root / f"{run}.iocs.json").exists()
        expected = (
            from_iocs(read(f"{run}.iocs.json"), read(f"{run}.summary.json"))
            if full
            else from_misp(event)
        )
        for name, counts in check(expected, read(f"{run}.stix-2.1.json"), event).items():
            results[f"{run} {name}"] = summary(counts)
            wrong = any(outcome == "unexpected" for outcome, _, _ in counts)
            failed |= wrong
            print(f"{'FAIL' if wrong else 'ok'} {run} {name}")
            totals = Counter()
            for (outcome, _, _), count in counts.items():
                totals[outcome] += count
            print("  " + ", ".join(f"{k} {totals[k]}" for k in sorted(totals)))
            for (outcome, kind, reason), count in sorted(counts.items()):
                if outcome != "preserved":
                    print(f"  {outcome}: {kind}, {reason}: {count}")
    if not results:
        print(f"no exports under {root}", file=sys.stderr)
        return 1
    pinned = root / "meaning.json"
    if update and not failed:
        pinned.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    elif not pinned.exists() or read(pinned.name) != results:
        print("the counts differ from meaning.json: review them, then run with --update")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
