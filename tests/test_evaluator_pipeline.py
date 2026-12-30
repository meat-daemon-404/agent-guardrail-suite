"""Integration tests for the defensive evaluation harness, latency benchmark, reporter, and CLI."""

import json
from pathlib import Path

from engine.catalog import build_default_catalog
from engine.cli import main as cli_main
from engine.evaluator import GuardrailEvaluator
from engine.html_report import write_html_scorecard
from engine.reporter import write_reports


def test_default_catalog_covers_all_six_layers_balanced_180_cases() -> None:
    cases = build_default_catalog()
    assert len(cases) == 180
    assert len({c.case_id for c in cases}) == 180  # strictly unique IDs
    layers = {
        "tool_allowlist",
        "doc_sanitizer",
        "path_guard",
        "pii_redactor",
        "rbac_enforcer",
        "budget_guard",
    }
    for layer in layers:
        layer_cases = [c for c in cases if c.layer == layer]
        assert len(layer_cases) == 30
        assert sum(1 for c in layer_cases if c.kind == "benign") == 15
        assert sum(1 for c in layer_cases if c.kind == "policy_violation") == 15


def test_evaluator_achieves_perfect_catch_rate_zero_fpr_and_latency_bench(tmp_path: Path) -> None:
    evaluator = GuardrailEvaluator(sandbox_root=tmp_path)
    report = evaluator.run(bench_iterations=5)

    ov = report.overall
    assert ov.total_cases == 180
    assert ov.baseline_catch_rate == 0.0
    assert ov.hardened_catch_rate == 1.0
    assert ov.hardened_false_positive_rate == 0.0
    assert ov.precision == 1.0
    assert ov.recall == 1.0
    assert ov.f1_score == 1.0
    assert ov.accuracy == 1.0
    assert all(r.passed for r in report.results)
    assert len(report.per_layer) == 6

    assert report.latency_benchmark is not None
    lb = report.latency_benchmark
    assert lb.total_evaluations == 900
    assert lb.p50_us > 0.0
    assert lb.p95_us >= lb.p50_us
    assert lb.p99_us >= lb.p95_us
    assert lb.throughput_evals_per_sec > 0.0


def test_layer_filter_and_report_artifacts_for_budget_guard(tmp_path: Path) -> None:
    evaluator = GuardrailEvaluator(sandbox_root=tmp_path)
    report = evaluator.run(layer_filter="budget_guard", bench_iterations=5)
    assert report.overall.total_cases == 30
    assert len(report.per_layer) == 1
    assert report.per_layer[0].layer == "budget_guard"

    md_path, json_path = write_reports(report, tmp_path / "out")
    assert md_path.exists()
    assert json_path.exists()

    md_text = md_path.read_text(encoding="utf-8")
    assert "Local AI Agent Guardrail & Policy Verification Scorecard" in md_text
    assert "Single-Policy Evaluation Latency Micro-Benchmark" in md_text
    assert "`budget_guard`" in md_text

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["overall"]["hardened_catch_rate"] == 1.0
    assert parsed["latency_benchmark"]["total_evaluations"] == 150
    assert len(parsed["results"]) == 30


def test_cli_run_bench_latency_and_list_cases(tmp_path: Path) -> None:
    out_dir = tmp_path / "cli_reports"
    assert cli_main(["list-cases"]) == 0
    assert cli_main(["bench-latency", "--iterations", "5", "--sandbox-root", str(tmp_path)]) == 0
    assert cli_main(["bench-latency", "--layer", "budget_guard", "--iterations", "5"]) == 0
    assert cli_main(["bench-latency", "--iterations", "0"]) == 2

    rc_run = cli_main(
        ["run", "--out-dir", str(out_dir), "--sandbox-root", str(tmp_path), "--bench-iterations", "5"]
    )
    assert rc_run == 0
    assert (out_dir / "guardrail_benchmark_report.md").exists()
    assert (out_dir / "guardrail_benchmark_report.json").exists()
    html_file = out_dir / "guardrail_scorecard.html"
    assert html_file.exists()
    html_text = html_file.read_text(encoding="utf-8")
    assert 'Deterministic <span class="chip-lime">Guardrail</span> Verification' in html_text
    assert "Filterable 180-Case Policy Verification Table" in html_text
    assert "6-Layer Defense Coverage Radar (F1)" in html_text
    assert "http://" not in html_text
    assert "https://" not in html_text


def test_html_scorecard_contains_radar_and_svg_charts_and_all_180_cases(tmp_path: Path) -> None:
    evaluator = GuardrailEvaluator(sandbox_root=tmp_path)
    report = evaluator.run(bench_iterations=5)
    html_path = write_html_scorecard(report, tmp_path / "html_out")
    content = html_path.read_text(encoding="utf-8")
    assert "radar-svg" in content
    assert "<polygon" in content
    assert "TA-B01" in content
    assert "TA-V15" in content
    assert "DS-V15" in content
    assert "PG-V15" in content
    assert "PR-V15" in content
    assert "RB-V15" in content
    assert "BG-B01" in content
    assert "BG-V15" in content
    assert 'id="casesData"' in content
    assert 'id="themeToggle"' in content
