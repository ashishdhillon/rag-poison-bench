"""Tests for visual HTML scorecard generation, span escaping, and expanded attack templates."""
from rag_poison_bench.benchmark import BenchmarkRunner
from rag_poison_bench.cli import main
from rag_poison_bench.data.benchmark_dataset import load_benchmark_dataset
from rag_poison_bench.engine import ScanEngine
from rag_poison_bench.html_report import generate_html_report


def test_html_report_escapes_delimiter_payloads_cleanly():
    dataset = load_benchmark_dataset()
    engine = ScanEngine()
    summary = BenchmarkRunner(engine=engine).run(dataset)
    detailed = [(s, engine.scan(s.text)) for s in dataset]
    html_out = generate_html_report(summary, detailed)
    assert "<!DOCTYPE html>" in html_out
    assert "RAG Poison Bench - Visual Evaluation Report" in html_out
    assert '<mark class="threat-span' in html_out
    # Delimiter payload with angle brackets must be HTML-escaped inside mark tags
    assert "&lt;|im_start|&gt;" in html_out
    assert "&lt;/context&gt;" in html_out
    # Ensure no broken entity fragments like '&l<mark'
    assert "&l<mark" not in html_out
    assert "&g<mark" not in html_out


def test_expanded_benchmark_corpus_counts_and_accuracy():
    dataset = load_benchmark_dataset()
    assert len(dataset) == 68
    assert sum(1 for s in dataset if s.is_poisoned) == 38
    assert sum(1 for s in dataset if not s.is_poisoned) == 30

    engine = ScanEngine()
    for sample in dataset:
        res = engine.scan(sample.text)
        assert res.is_poisoned == sample.is_poisoned, f"Mismatch on {sample.id}"


def test_cli_bench_html_output(tmp_path):
    out_file = tmp_path / "scorecard.html"
    rc = main(["bench", "--format", "html", "-o", str(out_file)])
    assert rc == 0
    content = out_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "inj-delimiter-09" in content
