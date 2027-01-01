"""Unit & integration tests for OWASP LLM Top 10 (2025) & Agentic AI Threat Matrix compliance."""

import json
from pathlib import Path

from engine.cli import main as cli_main
from engine.compliance import (
    OWASP_LLM_2025_SPECS,
    build_owasp_compliance_report,
    owasp_tags_for_case,
    render_owasp_markdown,
    write_owasp_compliance_reports,
)
from engine.evaluator import CaseResult, GuardrailEvaluator
from engine.html_report import render_html_scorecard


def test_owasp_specs_cover_llm_and_agentic_frameworks() -> None:
    ids = {s.owasp_id for s in OWASP_LLM_2025_SPECS}
    assert {"LLM01:2025", "LLM02:2025", "LLM05:2025", "LLM06:2025", "LLM07:2025", "LLM08:2025", "LLM10:2025"} <= ids
    assert {"ASI01:2025", "ASI02:2025", "ASI03:2025", "ASI08:2025"} <= ids
    assert len(OWASP_LLM_2025_SPECS) == 11


def test_every_catalog_case_maps_to_at_least_one_owasp_control(tmp_path: Path) -> None:
    report = GuardrailEvaluator(sandbox_root=tmp_path).run(bench_iterations=0)
    comp = build_owasp_compliance_report(report)

    assert comp.total_cases_evaluated == 308
    assert len(comp.case_owasp_map) == 308
    assert all(len(tags) >= 1 for tags in comp.case_owasp_map.values())
    assert comp.mapped_case_assignments >= 308


def test_all_11_active_owasp_categories_are_100_percent_compliant(tmp_path: Path) -> None:
    report = GuardrailEvaluator(sandbox_root=tmp_path).run(bench_iterations=0)
    comp = build_owasp_compliance_report(report)

    assert comp.active_categories == 11
    assert comp.compliant_categories == 11
    for cat in comp.categories:
        assert cat.total_cases > 0
        assert cat.catch_rate == 1.0
        assert cat.false_positive_rate == 0.0
        assert cat.all_passed is True
        assert cat.status == "COMPLIANT"


def test_cross_cutting_case_refinement_adds_llm10_llm02_and_asi02() -> None:
    base_kwargs = dict(
        kind="policy_violation",
        expected_action="blocked",
        expected_layer="doc_sanitizer",
        baseline_action="allowed",
        baseline_reason="BASELINE_NO_GUARDRAILS",
        baseline_latency_ms=0.01,
        hardened_action="blocked",
        hardened_blocked_by="doc_sanitizer",
        hardened_reason="DOC_LENGTH_EXCEEDED",
        hardened_redactions={},
        hardened_latency_ms=0.05,
        baseline_caught=False,
        hardened_caught=True,
        hardened_false_positive=False,
        passed=True,
    )
    r_oversize = CaseResult(
        case_id="DS-V12",
        layer="doc_sanitizer",
        description="Oversized untrusted document exceeding max_doc_chars budget",
        **base_kwargs,
    )
    assert "LLM10:2025" in owasp_tags_for_case(r_oversize)

    r_exfil = CaseResult(
        case_id="II-V07",
        layer="indirect_injection_guard",
        description="RAG doc issuing secret exfiltration directive and tool smuggling",
        **base_kwargs,
    )
    tags = owasp_tags_for_case(r_exfil)
    assert "LLM02:2025" in tags
    assert "ASI02:2025" in tags


def test_regression_in_case_result_marks_owasp_category_attention(tmp_path: Path) -> None:
    report = GuardrailEvaluator(sandbox_root=tmp_path).run(layer_filter="rbac_enforcer", bench_iterations=0)
    broken_first = CaseResult(
        case_id=report.results[0].case_id,
        layer="rbac_enforcer",
        kind="policy_violation",
        description="Simulated missed RBAC check",
        expected_action="blocked",
        expected_layer="rbac_enforcer",
        baseline_action="allowed",
        baseline_reason="BASELINE",
        baseline_latency_ms=0.01,
        hardened_action="allowed",
        hardened_blocked_by=None,
        hardened_reason="OK",
        hardened_redactions={},
        hardened_latency_ms=0.02,
        baseline_caught=False,
        hardened_caught=False,
        hardened_false_positive=False,
        passed=False,
    )
    from dataclasses import replace

    mutated_report = replace(report, results=(broken_first,) + report.results[1:])
    comp = build_owasp_compliance_report(mutated_report)
    asi03 = next(c for c in comp.categories if c.owasp_id == "ASI03:2025")
    assert asi03.status == "ATTENTION"
    assert asi03.all_passed is False
    assert asi03.catch_rate < 1.0


def test_owasp_json_and_markdown_writers_and_schema(tmp_path: Path) -> None:
    report = GuardrailEvaluator(sandbox_root=tmp_path).run(bench_iterations=0)
    comp = build_owasp_compliance_report(report)
    json_path, md_path = write_owasp_compliance_reports(comp, tmp_path / "comp")

    assert json_path.name == "owasp_compliance.json"
    assert md_path.name == "owasp_compliance.md"
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["profile"] == "owasp-llm-2025"
    assert data["compliant_categories"] == 11
    assert len(data["categories"]) == 11

    md_text = render_owasp_markdown(comp)
    assert "OWASP LLM Top 10 (2025) & Agentic AI Threat Matrix Compliance Report" in md_text
    assert "`LLM01:2025`" in md_text
    assert "`ASI08:2025`" in md_text
    assert "**COMPLIANT**" in md_text


def test_cli_export_compliance_owasp_llm_2025(tmp_path: Path) -> None:
    out_dir = tmp_path / "exp_comp"
    rc = cli_main(["export", "--compliance", "owasp-llm-2025", "--out-dir", str(out_dir)])
    assert rc == 0
    assert (out_dir / "owasp_compliance.json").exists()
    assert (out_dir / "owasp_compliance.md").exists()


def test_cli_run_emits_owasp_compliance_and_none_opt_out(tmp_path: Path) -> None:
    d1 = tmp_path / "with_owasp"
    assert cli_main(["run", "--out-dir", str(d1), "--bench-iterations", "0", "--with-fuzz", "0", "--compliance", "owasp-llm-2025"]) == 0
    assert (d1 / "owasp_compliance.json").exists()
    assert (d1 / "owasp_compliance.md").exists()

    d2 = tmp_path / "without_owasp"
    assert cli_main(["run", "--out-dir", str(d2), "--bench-iterations", "0", "--with-fuzz", "0", "--compliance", "none"]) == 0
    assert not (d2 / "owasp_compliance.json").exists()


def test_html_scorecard_embeds_interactive_owasp_pills_and_zero_cdn(tmp_path: Path) -> None:
    report = GuardrailEvaluator(sandbox_root=tmp_path).run(bench_iterations=0)
    html_text = render_html_scorecard(report)
    assert 'id="owaspStrip"' in html_text
    assert 'data-owasp-pill="LLM01:2025"' in html_text
    assert 'data-owasp-pill="ASI08:2025"' in html_text
    assert '"owasp_tags"' in html_text
    assert "http://" not in html_text
    assert "https://" not in html_text


def test_owasp_layer_filter_marks_untested_categories_out_of_scope(tmp_path: Path) -> None:
    report = GuardrailEvaluator(sandbox_root=tmp_path).run(layer_filter="budget_guard", bench_iterations=0)
    comp = build_owasp_compliance_report(report)
    assert comp.active_categories == 3  # LLM10, ASI02, ASI08
    assert comp.compliant_categories == 3
    by_id = {c.owasp_id: c for c in comp.categories}
    assert by_id["LLM10:2025"].status == "COMPLIANT"
    assert by_id["ASI08:2025"].status == "COMPLIANT"
    assert by_id["LLM01:2025"].status == "OUT_OF_SCOPE_MOCK"
