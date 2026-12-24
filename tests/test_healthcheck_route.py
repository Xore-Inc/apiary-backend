"""APIARY#3316: the image's healthcheck asks a route that exists."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "backend-service" / "Dockerfile"
BACKEND_SRC = ROOT / "backend-service" / "src"


def declared_backend_routes() -> set[str]:
    """Every path the router registers: the `path = "..."` of each `#[utoipa::path(`
    under src/, and any plain `.route("/...")`. The leading slash is required because
    openapi.rs names `.route(` in a string of its own."""
    paths: set[str] = set()
    for source in sorted(BACKEND_SRC.rglob("*.rs")):
        text = source.read_text(encoding="utf-8")
        for match in re.finditer(r"\.route\(\s*\"(/[^\"]+)\"", text):
            paths.add(match.group(1))
        # Each attribute's own text, from just inside `#[utoipa::path(` to
        # its matching close paren, so a `path = "..."` belonging to some
        # other attribute cannot be mistaken for this one's.
        for start in (m.start() for m in re.finditer(r"#\[utoipa::path\(", text)):
            open_at = start + len("#[utoipa::path(")
            depth = 1
            end = open_at
            while depth > 0 and end < len(text):
                if text[end] == "(":
                    depth += 1
                elif text[end] == ")":
                    depth -= 1
                end += 1
            declared = re.search(r"path\s*=\s*\"(/[^\"]+)\"", text[open_at:end])
            if declared:
                paths.add(declared.group(1))
    return paths


def test_the_backend_healthcheck_path_is_a_registered_route_too() -> None:
    """The healthcheck is the gate the smoke waits on, and nothing else
    checks that its path still exists -- a rename would leave the
    container permanently unhealthy with a green build."""
    declared = declared_backend_routes()
    healthcheck = re.search(
        r"--start-period=\d+s \\\n\s+CMD (.*)", DOCKERFILE.read_text(encoding="utf-8")
    )
    assert healthcheck
    # The probe is exec form (#3941 B3): the URL sits inside a JSON string,
    # so its closing quote is escaped as \" there.
    path = re.search(r"/(\w+)\\?\"", healthcheck.group(1))
    assert path, healthcheck.group(1)
    assert f"/{path.group(1)}" in declared, sorted(declared)
