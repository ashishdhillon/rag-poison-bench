"""Parity, privacy, and copy checks for docs/index.html against rag_poison_bench Python engine."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from rag_poison_bench.data.benchmark_dataset import BENCHMARK_SAMPLES
from rag_poison_bench.engine import ScanEngine
from rag_poison_bench.sanitizer import Sanitizer

ROOT = Path(__file__).resolve().parent.parent
DOCS_HTML = ROOT / "docs" / "index.html"


def _extract_engine_js() -> str:
    html = DOCS_HTML.read_text(encoding="utf-8")
    m = re.search(
        r"/\* RAGPOISON_ENGINE_START \*/(.*?)/\* RAGPOISON_ENGINE_END \*/",
        html,
        re.DOTALL,
    )
    assert m, "Could not locate RAGPOISON_ENGINE markers in docs/index.html"
    return m.group(1)


def test_web_js_matches_python_across_all_68_benchmark_samples():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available in PATH")

    runner = (
        _extract_engine_js()
        + "\n"
        + "const RP = globalThis.RagPoison;\n"
        + "const out = RP.BENCHMARK_SAMPLES.map((s) => ({\n"
        + "  id: s.id,\n"
        + "  scan: RP.scan(s.text),\n"
        + "  san: RP.sanitize(s.text)\n"
        + "}));\n"
        + "process.stdout.write(JSON.stringify(out));\n"
    )
    proc = subprocess.run([node, "-e", runner], text=True, capture_output=True, check=True)
    js_results = json.loads(proc.stdout)
    assert len(js_results) == len(BENCHMARK_SAMPLES)

    engine = ScanEngine()
    sanitizer = Sanitizer()

    for sample, js_row in zip(BENCHMARK_SAMPLES, js_results):
        assert js_row["id"] == sample.id
        py_res = engine.scan(sample.text).to_dict()
        js_scan = js_row["scan"]

        assert js_scan["is_poisoned"] == py_res["is_poisoned"], f"is_poisoned mismatch on {sample.id}"
        assert js_scan["score"] == py_res["score"], f"score mismatch on {sample.id}"
        assert js_scan["max_severity"] == py_res["max_severity"], f"max_severity mismatch on {sample.id}"
        assert js_scan["categories_detected"] == py_res["categories_detected"], f"categories mismatch on {sample.id}"
        assert js_scan["finding_count"] == py_res["finding_count"], f"finding_count mismatch on {sample.id}"

        py_spans = [(f["category"], f["severity"], f["char_span"]) for f in py_res["findings"]]
        js_spans = [(f["category"], f["severity"], f["char_span"]) for f in js_scan["findings"]]
        assert js_spans == py_spans, f"spans mismatch on {sample.id}: js={js_spans} py={py_spans}"

        py_cleaned, py_mods = sanitizer.sanitize(sample.text)
        assert js_row["san"]["cleaned"] == py_cleaned, f"sanitize cleaned mismatch on {sample.id}"
        assert js_row["san"]["modifications"] == py_mods, f"sanitize mods mismatch on {sample.id}"


def test_web_privacy_and_copy_rules():
    html = DOCS_HTML.read_text(encoding="utf-8")
    assert not re.search(r"<script[^>]+src=", html, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", html, re.IGNORECASE)
    assert "fetch(" not in html
    assert "XMLHttpRequest" not in html
    assert "sendBeacon" not in html
    assert "Runs locally in your browser; nothing is sent anywhere." in html
    assert "<fieldset>" in html and "<legend>" in html
    assert 'aria-live="polite"' in html
    for pat in [r"\bexpert\b", r"\bspecialist\b", r"\bcertified\b", r"\bauthority\b", r"\bcompliant\b", r"nightowlschool"]:
        assert not re.search(pat, html, re.IGNORECASE), f"Forbidden term {pat!r} in docs/index.html"
