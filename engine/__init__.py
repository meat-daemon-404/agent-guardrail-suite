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
from engine.reporter import write_reports

__all__ = [
    "BenchmarkReport",
    "CaseResult",
    "EvaluationCase",
    "GuardrailEvaluator",
    "LatencyBenchResult",
    "LayerMetrics",
    "build_default_catalog",
    "render_html_scorecard",
    "write_html_scorecard",
    "write_reports",
]
