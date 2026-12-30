"""Defensive Evaluation & Regression Harness for Local AI Agent Guardrails."""

from engine.catalog import EvaluationCase, build_default_catalog
from engine.evaluator import (
    BenchmarkReport,
    CaseResult,
    GuardrailEvaluator,
    LatencyBenchResult,
    LayerMetrics,
)
from engine.html_report import render_html_scorecard, write_html_scorecard
from engine.layers.budget_guard import (
    BudgetPolicyConfig,
    BudgetRunawayGuard,
    SessionBudgetState,
    compute_call_fingerprint,
    default_budget_config,
)
from engine.reporter import write_reports

__all__ = [
    "BenchmarkReport",
    "BudgetPolicyConfig",
    "BudgetRunawayGuard",
    "CaseResult",
    "EvaluationCase",
    "GuardrailEvaluator",
    "LatencyBenchResult",
    "LayerMetrics",
    "SessionBudgetState",
    "build_default_catalog",
    "compute_call_fingerprint",
    "default_budget_config",
    "render_html_scorecard",
    "write_html_scorecard",
    "write_reports",
]
