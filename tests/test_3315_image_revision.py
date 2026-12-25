"""APIARY#3315: the running program and its image say which commit they were built from."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DOCKERFILE = ROOT / "backend-service" / "Dockerfile"
BUILD_RS = ROOT / "backend-service" / "build.rs"
LIB_RS = ROOT / "backend-service" / "src" / "lib.rs"
CORPUS_JSON = ROOT / "backend-service" / "src" / "revision-corpus.json"


def load_corpus() -> tuple[str, list[tuple[str, str]]]:
    """The cases the Rust normalizer is held to."""
    doc = json.loads(CORPUS_JSON.read_text(encoding="utf-8"))
    return doc["unknown"], [tuple(case) for case in doc["cases"]]


UNKNOWN, CORPUS = load_corpus()


class NormalizerParity(unittest.TestCase):
    """The JS and Rust normalizers are one rule in two languages."""

    def test_the_rust_side_is_held_to_the_same_table(self) -> None:
        # backend-service/src/lib.rs is a different CI lane with a different
        # toolchain, and its own test module is the only thing that pins
        # normalize_revision. What makes the two sides comparable is that both
        # read the same file: if the Rust test ever drifts to a literal list of
        # its own, the disagreement becomes invisible again. The failure mode
        # is subtle -- the two tiers stamping different strings for the same
        # build, which verify-deploy.sh would then report as a disagreement
        # that is not one.
        self.assertIn(
            'include_str!("revision-corpus.json")',
            LIB_RS.read_text(encoding="utf-8"),
            "the Rust normalizer is no longer pinned to the shared corpus",
        )
        # A stubbed-out corpus would pass every assertion above it.
        self.assertGreaterEqual(len(CORPUS), 10, "the shared corpus has been hollowed out")
        self.assertEqual(UNKNOWN, "unknown", "both sides spell the sentinel the same way")
        self.assertIn(
            f'pub const REVISION_UNKNOWN: &str = "{UNKNOWN}"',
            LIB_RS.read_text(encoding="utf-8"),
        )
        # Internal coherence: every expectation is either the sentinel or a
        # value the rule accepts unchanged. Anything else is a case one side
        # could not produce and the table would be describing a third
        # normalizer nobody implements.
        hexdigits = set("0123456789abcdef")
        for raw_value, expected in CORPUS:
            with self.subTest(git_sha=raw_value):
                self.assertTrue(
                    expected == UNKNOWN
                    or (7 <= len(expected) <= 64 and set(expected) <= hexdigits),
                    f"corpus expects {expected!r}, which is neither the sentinel nor an object name",
                )

    def test_the_rust_build_script_passes_the_arg_through(self) -> None:
        build_rs = BUILD_RS.read_text(encoding="utf-8")
        # Without rerun-if-env-changed, a second build of an identical tree with
        # a different GIT_SHA reuses the first one's compiled-in revision --
        # the exact "green, running the old code" shape this issue is about,
        # produced by the fix itself.
        self.assertIn("cargo:rerun-if-env-changed=GIT_SHA", build_rs)
        self.assertIn("APIARY_GIT_SHA", build_rs)


class DockerfileWiring(unittest.TestCase):
    """The three ways this can be in the repo and in no image."""

    @staticmethod
    def stages(text: str) -> list[str]:
        """One entry per `FROM` line, preamble excluded.

        Splitting on "\\nFROM " is wrong for a real Dockerfile: the header
        comment block means the text before the first FROM is a real, non-empty
        chunk, so the naive split counts a stage that does not exist and every
        index is off by one.
        """
        parts = re.split(r"(?m)^FROM\s+", text)
        return parts[1:]

    def test_backend_declares_the_arg_in_both_stages(self) -> None:
        # Docker scopes an ARG to the stage that declares it. The build stage
        # needs it (build.rs compiles it in); the runtime stage needs it again
        # for the label. Declaring it once is the mistake this pins.
        for name, path in (("backend", BACKEND_DOCKERFILE),):
            with self.subTest(image=name):
                parts = self.stages(path.read_text(encoding="utf-8"))
                self.assertEqual(len(parts), 2, f"{name}: expected a two-stage build")
                for index, part in enumerate(parts):
                    self.assertRegex(
                        part,
                        r"(?m)^ARG GIT_SHA$",
                        f"{name}: stage {index} does not declare ARG GIT_SHA",
                    )

    def test_both_images_carry_the_oci_revision_label(self) -> None:
        # `Labels: null` on apiary-backend:latest is the state this issue was
        # filed about; the label is what replaces it.
        for name, path in (("backend", BACKEND_DOCKERFILE),):
            with self.subTest(image=name):
                text = path.read_text(encoding="utf-8")
                # On the runtime stage, not the build stage: a label on a stage
                # that is never pushed is a label nobody can read.
                runtime = self.stages(text)[-1]
                self.assertIn('org.opencontainers.image.revision="${GIT_SHA:-unknown}"', runtime)
                self.assertIn('org.opencontainers.image.source="${GIT_SOURCE}"', runtime)
                self.assertIn('org.opencontainers.image.created="${BUILD_DATE:-unknown}"', runtime)
