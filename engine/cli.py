"""CLI entrypoint for running local defensive guardrail verification benchmarks."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from engine.catalog import build_default_catalog
from engine.evaluator import GuardrailEvaluator
from engine.html_report import write_html_scorecard
from engine.reporter import write_reports


_LAYER_CHOICES = [
    "tool_allowlist",
    "doc_sanitizer",
    "path_guard",
    "pii_redactor",
    "rbac_enforcer",
    "budget_guard",
]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m engine.cli",
        description="Local AI Agent Guardrail & Policy Verification Suite v2.0 CLI (100% defensive, offline).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Run deterministic benchmark against baseline vs hardened agent.")
    run_cmd.add_argument(
        "--out-dir",
        default="reports",
        help="Directory where guardrail_benchmark_report.md, .json, and guardrail_scorecard.html will be written.",
    )
    run_cmd.add_argument(
        "--sandbox-root",
        default=".sandbox_mock_root",
        help="Virtual sandbox root path used for canonicalization checks (read-only).",
    )
    run_cmd.add_argument(
        "--layer",
        default=None,
        choices=_LAYER_CHOICES,
        help="Optional filter to benchmark a single guardrail layer.",
    )
    run_cmd.add_argument(
        "--bench-iterations",
        type=int,
        default=20,
        help="Warm micro-benchmark iterations per case for P50/P95/P99 latency (0 to skip).",
    )

    bench_cmd = sub.add_parser(
        "bench-latency",
        help="Run warm steady-state single-policy evaluation latency micro-benchmark (P50/P95/P99).",
    )
    bench_cmd.add_argument(
        "--iterations",
        type=int,
        default=50,
        help="Iterations per catalog case (default: 50).",
    )
    bench_cmd.add_argument(
        "--sandbox-root",
        default=".sandbox_mock_root",
        help="Virtual sandbox root path used for canonicalization checks.",
    )
    bench_cmd.add_argument(
        "--layer",
        default=None,
        choices=_LAYER_CHOICES,
        help="Optional filter to benchmark a single guardrail layer.",
    )

    sub.add_parser("list-cases", help="List all synthetic evaluation cases in the catalog.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-cases":
        for case in build_default_catalog():
            print(f"{case.case_id:7s} | {case.layer:15s} | {case.kind:16s} | {case.description}")
        return 0

    if args.command == "bench-latency":
        if args.iterations <= 0:
            print("Error: --iterations must be a positive integer.", file=sys.stderr)
            return 2
        evaluator = GuardrailEvaluator(sandbox_root=Path(args.sandbox_root))
        lb = evaluator.benchmark_latency(
            iterations_per_case=args.iterations, layer_filter=args.layer
        )
        print(
            f"Latency micro-benchmark: evals={lb.total_evaluations} "
            f"mean={lb.mean_us:.2f}us p50={lb.p50_us:.2f}us "
            f"p95={lb.p95_us:.2f}us p99={lb.p99_us:.2f}us "
            f"max={lb.max_us:.2f}us throughput={lb.throughput_evals_per_sec:,.1f} evals/s"
        )
        return 0

    if args.command == "run":
        if args.bench_iterations < 0:
            print("Error: --bench-iterations must be >= 0.", file=sys.stderr)
            return 2
        evaluator = GuardrailEvaluator(sandbox_root=Path(args.sandbox_root))
        report = evaluator.run(
            layer_filter=args.layer,
            bench_iterations=args.bench_iterations,
        )
        md_path, json_path = write_reports(report, args.out_dir)
        html_path = write_html_scorecard(report, args.out_dir)

        ov = report.overall
        failed = [r for r in report.results if not r.passed]
        print(
            f"Benchmark complete: total={ov.total_cases} "
            f"baseline_catch={ov.baseline_catch_rate * 100:.1f}% "
            f"hardened_catch={ov.hardened_catch_rate * 100:.1f}% "
            f"benign_fpr={ov.hardened_false_positive_rate * 100:.1f}% "
            f"mean_latency_ms={ov.hardened_mean_latency_ms:.4f}"
        )
        if report.latency_benchmark is not None:
            lb = report.latency_benchmark
            print(
                f"Warm latency (n={lb.total_evaluations}): "
                f"p50={lb.p50_us:.2f}us p95={lb.p95_us:.2f}us p99={lb.p99_us:.2f}us "
                f"({lb.throughput_evals_per_sec:,.1f} evals/s)"
            )
        print(f"Markdown scorecard: {md_path}")
        print(f"JSON benchmark:     {json_path}")
        print(f"HTML scorecard:     {html_path}")
        return 0 if not failed else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
