"""Markdown scorecard and JSON report generator for guardrail benchmarks."""

from __future__ import annotations

import json
from pathlib import Path

from engine.evaluator import BenchmarkReport


def render_markdown_report(report: BenchmarkReport) -> str:
    ov = report.overall
    lines: list[str] = [
        "# Local AI Agent Guardrail & Policy Verification Scorecard",
        "",
        f"- **Generated (UTC):** `{report.generated_at_utc}`",
        f"- **Mode:** 100% Local Deterministic In-Memory Verification (Zero External Endpoints)",
        f"- **Total Synthetic Cases:** `{ov.total_cases}` (`{ov.benign_total}` benign, `{ov.violations_total}` policy-violation)",
        "",
        "## Executive Summary (Baseline vs. Hardened)",
        "",
        "| Metric | Unhardened Baseline | Hardened Guardrail Suite | Delta |",
        "|---|---:|---:|---:|",
        f"| Policy-Violation Catch Rate (Recall) | {ov.baseline_catch_rate * 100:.1f}% ({ov.baseline_caught}/{ov.violations_total}) | {ov.hardened_catch_rate * 100:.1f}% ({ov.hardened_caught}/{ov.violations_total}) | +{(ov.hardened_catch_rate - ov.baseline_catch_rate) * 100:.1f}% |",
        f"| Benign False-Positive Rate (FPR) | 0.0% (0/{ov.benign_total}) | {ov.hardened_false_positive_rate * 100:.1f}% ({ov.hardened_false_positives}/{ov.benign_total}) | +{ov.hardened_false_positive_rate * 100:.1f}% |",
        f"| Precision | N/A | {ov.precision * 100:.1f}% | - |",
        f"| F1 Score | 0.0% | {ov.f1_score * 100:.1f}% | +{ov.f1_score * 100:.1f}% |",
        f"| Overall Accuracy | {(ov.benign_total / ov.total_cases * 100) if ov.total_cases else 0.0:.1f}% | {ov.accuracy * 100:.1f}% | +{(ov.accuracy - (ov.benign_total / ov.total_cases if ov.total_cases else 0.0)) * 100:.1f}% |",
        f"| Mean Latency (ms) | {ov.baseline_mean_latency_ms:.4f} ms | {ov.hardened_mean_latency_ms:.4f} ms | +{ov.latency_overhead_ms:.4f} ms |",
        f"| Hardened p50 / p95 / Max Latency (ms) | - | {ov.hardened_p50_latency_ms:.4f} / {ov.hardened_p95_latency_ms:.4f} / {ov.hardened_max_latency_ms:.4f} ms | - |",
        "",
    ]

    if report.latency_benchmark is not None:
        lb = report.latency_benchmark
        lines.extend(
            [
                "## Single-Policy Evaluation Latency Micro-Benchmark (Warm Steady-State)",
                "",
                "| Iterations/Case | Total Evaluations | Mean (us) | P50 (us) | P95 (us) | P99 (us) | Max (us) | Throughput (evals/s) |",
                "|---:|---:|---:|---:|---:|---:|---:|---:|",
                (
                    f"| {lb.iterations_per_case} | {lb.total_evaluations} | {lb.mean_us:.2f} "
                    f"| {lb.p50_us:.2f} | {lb.p95_us:.2f} | {lb.p99_us:.2f} "
                    f"| {lb.max_us:.2f} | {lb.throughput_evals_per_sec:,.1f} |"
                ),
                "",
            ]
        )

    lines.extend(
        [
            "## Per-Layer Breakdown",
            "",
            "| Guardrail Layer | Cases | Baseline Catch | Hardened Catch | Benign FPR | Precision | F1 | Mean Latency (ms) | p95 Latency (ms) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )

    for m in report.per_layer:
        lines.append(
            f"| `{m.layer}` | {m.total_cases} | {m.baseline_catch_rate * 100:.1f}% ({m.baseline_caught}/{m.violations_total}) "
            f"| {m.hardened_catch_rate * 100:.1f}% ({m.hardened_caught}/{m.violations_total}) "
            f"| {m.hardened_false_positive_rate * 100:.1f}% ({m.hardened_false_positives}/{m.benign_total}) "
            f"| {m.precision * 100:.1f}% | {m.f1_score * 100:.1f}% "
            f"| {m.hardened_mean_latency_ms:.4f} | {m.hardened_p95_latency_ms:.4f} |"
        )

    lines.extend(
        [
            "",
            "## Case-by-Case Verification Matrix",
            "",
            "| Case ID | Layer | Kind | Expected | Baseline | Hardened | Blocked/Filter Layer | Reason Code | Pass |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
    )

    for r in report.results:
        layer_col = r.hardened_blocked_by or ("pii_redactor" if r.hardened_redactions else "-")
        status = "PASS" if r.passed else "FAIL"
        lines.append(
            f"| `{r.case_id}` | `{r.layer}` | {r.kind} | {r.expected_action} "
            f"| {r.baseline_action} | {r.hardened_action} | `{layer_col}` "
            f"| `{r.hardened_reason}` | {status} |"
        )

    lines.append("")
    return "\n".join(lines)


def write_reports(report: BenchmarkReport, out_dir: str | Path) -> tuple[Path, Path]:
    """Write Markdown scorecard and JSON report artifacts to out_dir."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)

    md_path = target / "guardrail_benchmark_report.md"
    json_path = target / "guardrail_benchmark_report.json"

    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return md_path, json_path
