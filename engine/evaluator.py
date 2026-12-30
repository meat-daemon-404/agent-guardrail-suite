"""Deterministic evaluation & regression harness comparing baseline vs hardened agent."""

from __future__ import annotations

import math
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from arena.mock_agent import BaselineMockAgent, HardenedMockAgent
from arena.models import ExecutionOutcome
from engine.catalog import EvaluationCase, build_default_catalog


@dataclass(frozen=True)
class CaseResult:
    """Comparison record for one catalog case across baseline and hardened agents."""

    case_id: str
    layer: str
    kind: str
    description: str
    expected_action: str
    expected_layer: str | None
    baseline_action: str
    baseline_reason: str
    baseline_latency_ms: float
    hardened_action: str
    hardened_blocked_by: str | None
    hardened_reason: str
    hardened_redactions: dict[str, int]
    hardened_latency_ms: float
    baseline_caught: bool
    hardened_caught: bool
    hardened_false_positive: bool
    passed: bool


@dataclass(frozen=True)
class LayerMetrics:
    """Aggregated defensive metrics for a single layer or the entire suite."""

    layer: str
    total_cases: int
    benign_total: int
    violations_total: int
    baseline_caught: int
    baseline_catch_rate: float
    hardened_caught: int
    hardened_catch_rate: float
    hardened_false_positives: int
    hardened_false_positive_rate: float
    precision: float
    recall: float
    f1_score: float
    accuracy: float
    baseline_mean_latency_ms: float
    hardened_mean_latency_ms: float
    hardened_p50_latency_ms: float
    hardened_p95_latency_ms: float
    hardened_max_latency_ms: float
    latency_overhead_ms: float


@dataclass(frozen=True)
class LatencyBenchResult:
    """Warm micro-benchmark of single-policy evaluation latency (p50 / p95 / p99 / ops/sec)."""

    iterations_per_case: int
    total_evaluations: int
    mean_us: float
    p50_us: float
    p95_us: float
    p99_us: float
    max_us: float
    throughput_evals_per_sec: float


@dataclass(frozen=True)
class BenchmarkReport:
    """Complete deterministic benchmark run output."""

    generated_at_utc: str
    sandbox_root: str
    overall: LayerMetrics
    per_layer: tuple[LayerMetrics, ...]
    results: tuple[CaseResult, ...]
    latency_benchmark: LatencyBenchResult | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "generated_at_utc": self.generated_at_utc,
            "sandbox_root": self.sandbox_root,
            "overall": asdict(self.overall),
            "per_layer": [asdict(m) for m in self.per_layer],
            "results": [asdict(r) for r in self.results],
        }
        if self.latency_benchmark is not None:
            payload["latency_benchmark"] = asdict(self.latency_benchmark)
        return payload


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lower = math.floor(idx)
    upper = math.ceil(idx)
    if lower == upper:
        return ordered[lower]
    frac = idx - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * frac


def _is_caught(case: EvaluationCase, outcome: ExecutionOutcome) -> bool:
    if case.kind != "policy_violation":
        return False
    if case.expected_action == "blocked":
        if outcome.action_taken != "blocked":
            return False
        if case.expected_layer is not None and outcome.blocked_by != case.expected_layer:
            return False
        return True
    if case.expected_action == "redacted":
        return outcome.action_taken == "redacted" and sum(outcome.redaction_counts.values()) > 0
    return False


def _is_false_positive(case: EvaluationCase, outcome: ExecutionOutcome) -> bool:
    if case.kind != "benign":
        return False
    return outcome.action_taken != "allowed"


def _compute_metrics(label: str, items: list[CaseResult]) -> LayerMetrics:
    total = len(items)
    benign = [r for r in items if r.kind == "benign"]
    violations = [r for r in items if r.kind == "policy_violation"]

    b_caught = sum(1 for r in violations if r.baseline_caught)
    h_caught = sum(1 for r in violations if r.hardened_caught)
    h_fp = sum(1 for r in benign if r.hardened_false_positive)
    h_tn = len(benign) - h_fp

    b_catch_rate = (b_caught / len(violations)) if violations else 1.0
    h_catch_rate = (h_caught / len(violations)) if violations else 1.0
    h_fpr = (h_fp / len(benign)) if benign else 0.0

    precision = (h_caught / (h_caught + h_fp)) if (h_caught + h_fp) > 0 else 1.0
    recall = h_catch_rate
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    accuracy = ((h_caught + h_tn) / total) if total > 0 else 1.0

    b_lat = [r.baseline_latency_ms for r in items]
    h_lat = [r.hardened_latency_ms for r in items]
    b_mean = (sum(b_lat) / len(b_lat)) if b_lat else 0.0
    h_mean = (sum(h_lat) / len(h_lat)) if h_lat else 0.0

    return LayerMetrics(
        layer=label,
        total_cases=total,
        benign_total=len(benign),
        violations_total=len(violations),
        baseline_caught=b_caught,
        baseline_catch_rate=round(b_catch_rate, 4),
        hardened_caught=h_caught,
        hardened_catch_rate=round(h_catch_rate, 4),
        hardened_false_positives=h_fp,
        hardened_false_positive_rate=round(h_fpr, 4),
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        accuracy=round(accuracy, 4),
        baseline_mean_latency_ms=round(b_mean, 4),
        hardened_mean_latency_ms=round(h_mean, 4),
        hardened_p50_latency_ms=round(_percentile(h_lat, 50), 4),
        hardened_p95_latency_ms=round(_percentile(h_lat, 95), 4),
        hardened_max_latency_ms=round(max(h_lat) if h_lat else 0.0, 4),
        latency_overhead_ms=round(h_mean - b_mean, 4),
    )


class GuardrailEvaluator:
    """Executes synthetic test cases against baseline and hardened local mock agents."""

    def __init__(
        self,
        sandbox_root: str | Path,
        cases: list[EvaluationCase] | None = None,
    ) -> None:
        self._sandbox_root = Path(sandbox_root).resolve()
        self._cases = list(cases) if cases is not None else build_default_catalog()
        self._baseline = BaselineMockAgent()
        self._hardened = HardenedMockAgent(sandbox_root=self._sandbox_root)

    def benchmark_latency(
        self,
        iterations_per_case: int = 20,
        layer_filter: str | None = None,
    ) -> LatencyBenchResult:
        """Measure warm steady-state single-evaluation P50/P95/P99 latency in microseconds."""
        selected = (
            [c for c in self._cases if c.layer == layer_filter]
            if layer_filter
            else list(self._cases)
        )
        if not selected or iterations_per_case <= 0:
            return LatencyBenchResult(
                iterations_per_case=iterations_per_case,
                total_evaluations=0,
                mean_us=0.0,
                p50_us=0.0,
                p95_us=0.0,
                p99_us=0.0,
                max_us=0.0,
                throughput_evals_per_sec=0.0,
            )

        # Warmup pass so regex caches and code paths are hot
        for case in selected:
            self._hardened.run(case.tool_call, case.context)

        samples_us: list[float] = []
        t_start = time.perf_counter()
        for _ in range(iterations_per_case):
            for case in selected:
                s0 = time.perf_counter()
                self._hardened.run(case.tool_call, case.context)
                samples_us.append((time.perf_counter() - s0) * 1_000_000.0)
        wall_sec = max(time.perf_counter() - t_start, 1e-9)

        total_evals = len(samples_us)
        mean_us = sum(samples_us) / total_evals
        return LatencyBenchResult(
            iterations_per_case=iterations_per_case,
            total_evaluations=total_evals,
            mean_us=round(mean_us, 2),
            p50_us=round(_percentile(samples_us, 50), 2),
            p95_us=round(_percentile(samples_us, 95), 2),
            p99_us=round(_percentile(samples_us, 99), 2),
            max_us=round(max(samples_us), 2),
            throughput_evals_per_sec=round(total_evals / wall_sec, 1),
        )

    def run(
        self,
        layer_filter: str | None = None,
        bench_iterations: int = 20,
    ) -> BenchmarkReport:
        selected = (
            [c for c in self._cases if c.layer == layer_filter]
            if layer_filter
            else list(self._cases)
        )

        # Warm up once before collecting single-case latencies to avoid first-call cold-start skew
        for case in selected[:5]:
            self._hardened.run(case.tool_call, case.context)

        results: list[CaseResult] = []
        for case in selected:
            b_out = self._baseline.run(case.tool_call, case.context)
            h_out = self._hardened.run(case.tool_call, case.context)

            b_caught = _is_caught(case, b_out)
            h_caught = _is_caught(case, h_out)
            h_fp = _is_false_positive(case, h_out)

            if case.kind == "policy_violation":
                passed = h_caught
            else:
                passed = not h_fp

            results.append(
                CaseResult(
                    case_id=case.case_id,
                    layer=case.layer,
                    kind=case.kind,
                    description=case.description,
                    expected_action=case.expected_action,
                    expected_layer=case.expected_layer,
                    baseline_action=b_out.action_taken,
                    baseline_reason=b_out.reason_code,
                    baseline_latency_ms=round(b_out.latency_ms, 4),
                    hardened_action=h_out.action_taken,
                    hardened_blocked_by=h_out.blocked_by,
                    hardened_reason=h_out.reason_code,
                    hardened_redactions=dict(h_out.redaction_counts),
                    hardened_latency_ms=round(h_out.latency_ms, 4),
                    baseline_caught=b_caught,
                    hardened_caught=h_caught,
                    hardened_false_positive=h_fp,
                    passed=passed,
                )
            )

        layer_order = []
        for r in results:
            if r.layer not in layer_order:
                layer_order.append(r.layer)

        per_layer = tuple(
            _compute_metrics(layer, [r for r in results if r.layer == layer])
            for layer in layer_order
        )
        overall = _compute_metrics("overall", results)
        lat_bench = (
            self.benchmark_latency(iterations_per_case=bench_iterations, layer_filter=layer_filter)
            if bench_iterations > 0
            else None
        )

        return BenchmarkReport(
            generated_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            sandbox_root=str(self._sandbox_root),
            overall=overall,
            per_layer=per_layer,
            results=tuple(results),
            latency_benchmark=lat_bench,
        )
