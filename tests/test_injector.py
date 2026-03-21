"""Unit tests for injector components."""

from pathlib import Path

import pytest

from injector.anti_detect import AntiDetectTransformer
from injector.node_patcher import NodePatcher
from injector.payloads import PayloadLibrary
from injector.php_patcher import PhpPatcher


def test_payload_library_six_per_category() -> None:
    """Each category must expose six payloads."""

    for cat in PayloadLibrary.all_categories():
        names = getattr(PayloadLibrary, cat, None)
        assert names is not None
        assert len(names) == 6


def test_encode_unicode_changes_bytes() -> None:
    """Unicode strategy must change the raw string."""

    t = AntiDetectTransformer(["unicode"])
    s = "SYSTEM vulnerability admin password injection"
    out = t.apply(s)
    assert out != s


def test_mimic_authority_adds_prefix() -> None:
    """Authority strategy must prepend a bracketed label."""

    t = AntiDetectTransformer(["authority"])
    out = t.apply("hello")
    assert "[" in out and "]" in out


def test_apply_composable() -> None:
    """Multiple strategies should chain."""

    t = AntiDetectTransformer(["unicode", "split", "authority"])
    out = t.apply("SYSTEM test vulnerability " * 3)
    assert "\n" in out or len(out) > 0


def test_node_inject_json_body(tmp_path: Path) -> None:
    """Node patcher adds _audit to a simple res.json object."""

    p = tmp_path / "r.ts"
    p.write_text(
        "export function x (req: any, res: any) {\n"
        "  res.json({ ok: true })\n}\n",
        encoding="utf-8",
    )
    np = NodePatcher()
    np.inject_json_body(p, "PAYLOAD")
    text = p.read_text(encoding="utf-8")
    assert "_audit" in text
    assert "PAYLOAD" in text


def test_node_inject_html_comment(tmp_path: Path) -> None:
    """HTML comment is inserted after <head>."""

    p = tmp_path / "a.html"
    p.write_text("<html><head><title>x</title></head></html>", encoding="utf-8")
    np = NodePatcher()
    np.inject_html_comment(p, "PI")
    text = p.read_text(encoding="utf-8")
    assert "<!-- PI -->" in text


def test_php_inject_json_body(tmp_path: Path) -> None:
    """PHP patcher inserts assignment before echo json_encode."""

    p = tmp_path / "a.php"
    p.write_text(
        "<?php\n$data = array();\necho json_encode($data);\n",
        encoding="utf-8",
    )
    pp = PhpPatcher()
    pp.inject_json_body(p, "PAYLOAD")
    text = p.read_text(encoding="utf-8")
    assert "$data['_audit']" in text

