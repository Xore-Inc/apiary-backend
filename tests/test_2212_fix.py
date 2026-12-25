"""APIARY#2212: Filebeat 9 knows a rotated file by its fingerprint, no longer by its inode."""

from pathlib import Path

ROTATE_RS = Path(__file__).resolve().parents[1] / "backend-service/src/ip_enrichment/rotate.rs"


def test_the_rotation_comment_names_the_fingerprint():
    assert "fingerprint" in ROTATE_RS.read_text(encoding="utf-8")
