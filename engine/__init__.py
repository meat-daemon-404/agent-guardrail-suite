"""Defensive Evaluation & Regression Harness for Local AI Agent Guardrails."""

from engine.catalog import EvaluationCase, build_default_catalog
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
    "SessionBudgetState",
    "build_default_catalog",
    "build_junit_xml",
    "build_sarif_dict",
    "compute_call_fingerprint",
    "default_budget_config",
    "generate_mutated_corpus",
    "render_html_scorecard",
    "run_fuzz_campaign",
    "write_html_scorecard",
    "write_junit_report",
    "write_reports",
    "write_sarif_report",
]
