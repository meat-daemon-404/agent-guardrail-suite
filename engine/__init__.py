"""Defensive Evaluation & Regression Harness for Local AI Agent Guardrails."""

from engine.catalog import EvaluationCase, build_default_catalog
from engine.compliance import (
    OWASP_LLM_2025_SPECS,
    OwaspCategoryCoverage,
    OwaspComplianceReport,
    OwaspControlSpec,
    build_owasp_compliance_report,
    owasp_tags_for_case,
    render_owasp_markdown,
    write_owasp_compliance_reports,
)
from engine.evaluator import (
    BenchmarkReport,
    CaseResult,
    GuardrailEvaluator,
    LatencyBenchResult,
    LayerMetrics,
)
from engine.exporters import (
    build_junit_xml,
    build_sarif_dict,
    write_junit_report,
    write_sarif_report,
)
from engine.fuzzer import FuzzCase, FuzzLayerSummary, FuzzReport, generate_mutated_corpus, run_fuzz_campaign
from engine.html_report import render_html_scorecard, write_html_scorecard
from engine.layers.budget_guard import (
    BudgetPolicyConfig,
    BudgetRunawayGuard,
    SessionBudgetState,
    compute_call_fingerprint,
    default_budget_config,
)
from engine.layers.indirect_injection_guard import (
    IndirectInjectionFinding,
    IndirectInjectionGuard,
)
from engine.precommit import render_precommit_hook, write_precommit_hook
from engine.reporter import write_reports

__all__ = [
    "BenchmarkReport",
    "BudgetPolicyConfig",
    "BudgetRunawayGuard",
    "CaseResult",
    "EvaluationCase",
    "FuzzCase",
    "FuzzLayerSummary",
    "FuzzReport",
    "GuardrailEvaluator",
    "IndirectInjectionFinding",
    "IndirectInjectionGuard",
    "LatencyBenchResult",
    "LayerMetrics",
    "OWASP_LLM_2025_SPECS",
    "OwaspCategoryCoverage",
    "OwaspComplianceReport",
    "OwaspControlSpec",
    "SessionBudgetState",
    "build_default_catalog",
    "build_junit_xml",
    "build_owasp_compliance_report",
    "build_sarif_dict",
    "compute_call_fingerprint",
    "default_budget_config",
    "generate_mutated_corpus",
    "owasp_tags_for_case",
    "render_html_scorecard",
    "render_owasp_markdown",
    "render_precommit_hook",
    "run_fuzz_campaign",
    "write_html_scorecard",
    "write_junit_report",
    "write_owasp_compliance_reports",
    "write_precommit_hook",
    "write_reports",
    "write_sarif_report",
]
