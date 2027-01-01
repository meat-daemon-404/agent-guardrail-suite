"""Integration tests for the v3.0 defensive evaluation harness, fuzzer, exporters, and CLI."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from engine.catalog import build_default_catalog
from engine.cli import main as cli_main
from engine.evaluator import GuardrailEvaluator
from engine.fuzzer import run_fuzz_campaign
from engine.html_report import write_html_scorecard
from engine.reporter import write_reports


def test_default_catalog_covers_all_seven_layers_balanced_308_cases() -> None:
    cases = build_default_catalog()
    assert len(cases) == 308
    assert len({c.case_id for c in cases}) == 308  # strictly unique IDs
    layers = {
        "tool_allowlist",
        "doc_sanitizer",
        "path_guard",
        "pii_redactor",
        "rbac_enforcer",
        "budget_guard",
        "indirect_injection_guard",
    }
    for layer in layers:
        layer_cases = [c for c in cases if c.layer == layer]
        assert len(layer_cases) == 44
        assert sum(1 for c in layer_cases if c.kind == "benign") == 22
        assert sum(1 for c in layer_cases if c.kind == "policy_violation") == 22


def test_evaluator_achieves_perfect_catch_rate_zero_fpr_and_latency_bench(tmp_path: Path) -> None:
    evaluator = GuardrailEvaluator(sandbox_root=tmp_path)
    report = evaluator.run(bench_iterations=3)

    ov = report.overall
    assert ov.total_cases == 308
    assert ov.baseline_catch_rate == 0.0
    assert ov.hardened_catch_rate == 1.0
    assert ov.hardened_false_positive_rate == 0.0
    assert ov.precision == 1.0
    assert ov.recall == 1.0
    assert ov.f1_score == 1.0
    assert ov.accuracy == 1.0
    assert all(r.passed for r in report.results)
    assert len(report.per_layer) == 7

    assert report.latency_benchmark is not None
    lb = report.latency_benchmark
    assert lb.total_evaluations == 924
    assert lb.p50_us > 0.0
    assert lb.p95_us >= lb.p50_us
    assert lb.p99_us >= lb.p95_us
    assert lb.throughput_evals_per_sec > 0.0


def test_layer_filter_and_report_artifacts_for_indirect_injection_guard(tmp_path: Path) -> None:
    evaluator = GuardrailEvaluator(sandbox_root=tmp_path)
    report = evaluator.run(layer_filter="indirect_injection_guard", bench_iterations=3)
    assert report.overall.total_cases == 44
    assert len(report.per_layer) == 1
    assert report.per_layer[0].layer == "indirect_injection_guard"

    md_path, json_path = write_reports(report, tmp_path / "out")
    assert md_path.exists()
    assert json_path.exists()

    md_text = md_path.read_text(encoding="utf-8")
    assert "Local AI Agent Guardrail & Policy Verification Scorecard" in md_text
    assert "`indirect_injection_guard`" in md_text

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["overall"]["hardened_catch_rate"] == 1.0
    assert len(parsed["results"]) == 44


def test_cli_run_export_fuzz_bench_and_list_cases(tmp_path: Path) -> None:
    out_dir = tmp_path / "cli_reports"
    assert cli_main(["list-cases"]) == 0
    assert cli_main(["bench-latency", "--iterations", "3", "--sandbox-root", str(tmp_path)]) == 0
    assert cli_main(["bench-latency", "--layer", "indirect_injection_guard", "--iterations", "3"]) == 0
    assert cli_main(["bench-latency", "--iterations", "0"]) == 2

    fuzz_out = tmp_path / "fuzz.json"
    assert cli_main(["fuzz", "--count", "560", "--seed", "2027", "--out-json", str(fuzz_out)]) == 0
    assert json.loads(fuzz_out.read_text(encoding="utf-8"))["catch_rate"] == 1.0

    sarif_out = tmp_path / "exp.sarif"
    junit_out = tmp_path / "exp.xml"
    assert cli_main(["export", "--sarif", str(sarif_out), "--junit", str(junit_out)]) == 0
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert ET.parse(junit_out).getroot().attrib["tests"] == "308"

    rc_run = cli_main(
        [
            "run",
            "--out-dir",
            str(out_dir),
            "--sandbox-root",
            str(tmp_path),
            "--bench-iterations",
            "3",
            "--with-fuzz",
            "560",
        ]
    )
    assert rc_run == 0
    assert (out_dir / "guardrail_benchmark_report.md").exists()
    assert (out_dir / "guardrail_benchmark_report.json").exists()
    assert (out_dir / "guardrail_results.sarif").exists()
    assert (out_dir / "guardrail_junit.xml").exists()
    assert (out_dir / "guardrail_fuzz_report.json").exists()
    html_file = out_dir / "guardrail_scorecard.html"
    assert html_file.exists()
    html_text = html_file.read_text(encoding="utf-8")
    assert 'Deterministic <span class="chip-lime">Guardrail</span> Verification' in html_text
    assert "Filterable 308-Case Policy Verification Table" in html_text
    assert "7-Layer Defense Coverage Radar (F1)" in html_text
    assert "http://" not in html_text
    assert "https://" not in html_text


def test_html_scorecard_contains_7layer_radar_and_fuzz_banner(tmp_path: Path) -> None:
    evaluator = GuardrailEvaluator(sandbox_root=tmp_path)
    report = evaluator.run(bench_iterations=3)
    fuzz_rep = run_fuzz_campaign(sandbox_root=tmp_path, target_count=560)
    html_path = write_html_scorecard(report, tmp_path / "html_out", fuzz_report=fuzz_rep)
    content = html_path.read_text(encoding="utf-8")
    assert "radar-svg" in content
    assert "7-Layer Defense Coverage Radar (F1)" in content
    assert "Deterministic Mutation Fuzzer Verification" in content
    assert "II-B01" in content
    assert "II-V22" in content
    assert 'id="casesData"' in content
    assert 'id="themeToggle"' in content
