#!/usr/bin/env python3
"""Write the ATT&CK technique ids the Navigator layer is checked against.

The layer (run_exports/navigator.rs) is pinned to one release of
mitre-attack/attack-stix-data. Bump VERSION, run this, then re-render the
golden exports (UPDATE_RUN_EXPORTS_GOLDEN=1 cargo test run_exports).
"""

import hashlib
import http.client
import json
import sys
from pathlib import Path

VERSION = "20.2"
DOMAINS = ("enterprise-attack", "ics-attack", "mobile-attack")
REPOSITORY = "mitre-attack/attack-stix-data"
OUT = Path(__file__).resolve().parent.parent / "backend-service/src/run_exports/attack-ids.json"


def fetch(host: str, path: str) -> bytes:
    """One file from one of two fixed hosts; a redirect is not followed."""
    connection = http.client.HTTPSConnection(host, timeout=120)
    try:
        connection.request("GET", path, headers={"User-Agent": "apiary-attack-ids"})
        answer = connection.getresponse()
        if answer.status != 200:
            raise ValueError(f"{host}{path}: {answer.status}")
        return answer.read()
    finally:
        connection.close()


def techniques(bundle: dict) -> tuple[set[str], set[str]]:
    """The ids of a bundle: those in use, and those revoked or deprecated."""
    current, retired = set(), set()
    for obj in bundle["objects"]:
        if obj["type"] != "attack-pattern":
            continue
        for reference in obj.get("external_references", []):
            if reference.get("source_name", "").endswith("attack"):
                gone = obj.get("revoked") or obj.get("x_mitre_deprecated")
                (retired if gone else current).add(reference["external_id"])
                break
    return current, retired


def main() -> int:
    release = json.loads(fetch("api.github.com", f"/repos/{REPOSITORY}/releases/tags/v{VERSION}"))
    digest_of = {asset["name"]: asset.get("digest") for asset in release["assets"]}
    found, digests = {}, {}
    for domain in DOMAINS:
        # The tag's file and the release's are the same bytes; the release's
        # digest says so.
        path = f"/{REPOSITORY}/v{VERSION}/{domain}/{domain}-{VERSION}.json"
        data = fetch("raw.githubusercontent.com", path)
        got = hashlib.sha256(data).hexdigest()
        want = digest_of.get(f"{domain}.json")
        if want != f"sha256:{got}":
            print(f"{domain}: sha256 {got} is not the release's {want}", file=sys.stderr)
            return 1
        digests[domain] = got
        found[domain] = techniques(json.loads(data))

    current, retired = found["enterprise-attack"]
    other = set()
    for domain in DOMAINS[1:]:
        other |= found[domain][0]
    document = {
        "version": VERSION,
        "source": f"https://github.com/{REPOSITORY}/releases/tag/v{VERSION}",
        "copyright": "ATT&CK technique ids: (c) The MITRE Corporation, reproduced under the ATT&CK Terms of Use.",
        "sha256": digests,
        "current": sorted(current),
        "retired": sorted(retired - current),
        "other_domains": sorted(other - current - retired),
    }
    OUT.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    print(
        f"{OUT}: {len(current)} current, {len(document['retired'])} retired, {len(document['other_domains'])} other"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
