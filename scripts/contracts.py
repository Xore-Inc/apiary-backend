#!/usr/bin/env python3
"""Pinned copies of what the backend needs from other repositories.

backend-service/contracts/SOURCE.json names, for each copy, the repository and file it comes
from, the commit and hash it was taken at, and which part of the file is used.

    contracts.py --check          the copies match SOURCE.json (offline, in CI)
    contracts.py --stale          say which copies differ from the source's main now, and for
                                  the sensor catalogue which sensors and columns
    contracts.py --update [NAME]  take them again from the source's main

A changed copy goes through a normal PR, where the backend's tests say whether
the change breaks something here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

CATALOGUE = "sensors/sensor-catalog.json"
HERE = Path(__file__).resolve().parents[1] / "backend-service" / "contracts"
SOURCE = HERE / "SOURCE.json"


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "contracts.py"})
    with urllib.request.urlopen(request, timeout=30) as answer:
        return answer.read()


def main_commit(repo: str) -> str:
    ref = json.loads(fetch(f"https://api.github.com/repos/{repo}/commits/main"))
    return ref["sha"]


def part(text: str, row: dict) -> str:
    """The piece between `from` and `to`, or the whole file."""
    if "from" not in row:
        return text
    if text.count(row["from"]) != 1:
        raise ValueError(f"{row['path']}: {row['from']!r} is there {text.count(row['from'])} times")
    start = text.rfind("\n", 0, text.index(row["from"])) + 1
    end = text.find(row["to"], start)
    if end < 0:
        raise ValueError(f"{row['path']}: no {row['to']!r} after {row['from']!r}")
    return text[start:end].rstrip("\n") + "\n"


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def sensors(text: str) -> tuple[dict[str, dict], list[str]]:
    """The catalogue's entries by id, and the ids it has more than once."""
    entries = json.loads(text)["sensors"]
    ids = [entry["id"] for entry in entries]
    return {entry["id"]: entry for entry in entries}, sorted({i for i in ids if ids.count(i) > 1})


def catalogue_difference(copy: str, source: str) -> list[str]:
    """What the backend's copy gets wrong, sensor by sensor (#140). The event table asks
    only for the columns the copy names, in its order, so equal counts say nothing."""
    ours, ours_twice = sensors(copy)
    theirs, theirs_twice = sensors(source)
    out = [f"{i}: twice in the copy" for i in ours_twice]
    out += [f"{i}: twice in the source" for i in theirs_twice]
    for i in sorted(ours.keys() | theirs.keys()):
        if i not in ours:
            out.append(f"{i}: missing in the copy (status {theirs[i].get('status')})")
        elif i not in theirs:
            out.append(f"{i}: only in the copy")
        else:
            for key in ("status", "active"):
                if ours[i].get(key) != theirs[i].get(key):
                    out.append(f"{i}: {key} is {ours[i].get(key)}, source {theirs[i].get(key)}")
            here, there = ours[i].get("columns", []), theirs[i].get("columns", [])
            if here != there:
                fields = [
                    ", ".join(str(c.get("field")) for c in columns) for columns in (here, there)
                ]
                out.append(f"{i}: columns differ; copy: {fields[0]}; source: {fields[1]}")
    return out


def check(rows: dict) -> list[str]:
    problems = []
    for name, row in rows.items():
        file = HERE / name
        if not file.is_file():
            problems.append(f"{name}: missing")
        elif digest(file.read_text()) != row.get("sha256"):
            problems.append(f"{name}: edited by hand; run scripts/contracts.py --update {name}")
    known = {HERE / name for name in rows} | {SOURCE, HERE / "README.md"}
    problems += [
        f"{p.relative_to(HERE)}: not in SOURCE.json"
        for p in HERE.rglob("*")
        if p.is_file() and p not in known
    ]
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--stale", action="store_true")
    mode.add_argument("--update", nargs="?", const="", metavar="NAME")
    args = parser.parse_args()
    rows = json.loads(SOURCE.read_text())

    if args.check:
        problems = check(rows)
    else:
        problems = []
        commits: dict[str, str] = {}
        for name, row in rows.items():
            if args.update not in (None, "", name):
                continue
            commit = commits.setdefault(row["repo"], "") or main_commit(row["repo"])
            commits[row["repo"]] = commit
            url = f"https://raw.githubusercontent.com/{row['repo']}/{commit}/{row['path']}"
            text = part(fetch(url).decode(), row)
            if digest(text) == row.get("sha256"):
                continue
            if args.stale:
                problems.append(f"{name}: {row['repo']} has a newer version")
                if name == CATALOGUE:
                    difference = catalogue_difference((HERE / name).read_text(), text)
                    problems += [f"  {line}" for line in difference]
                continue
            (HERE / name).parent.mkdir(parents=True, exist_ok=True)
            (HERE / name).write_text(text)
            row.update(commit=commit, sha256=digest(text))
            print(f"updated {name}")
        if args.update is not None:
            SOURCE.write_text(json.dumps(rows, indent=2) + "\n")
    print("\n".join(problems) or "contracts: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
