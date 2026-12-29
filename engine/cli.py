"""CLI entrypoint for running local defensive guardrail verification benchmarks."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from engine.catalog import build_default_catalog
from engine.evaluator import GuardrailEvaluator
from engine.html_report import write_html_scorecard
from engine.reporter import write_reports


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m engine.cli",
        description="Local AI Agent Guardrail & Policy Verification Suite CLI (100% defensive, offline).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Run deterministic benchmark against baseline vs hardened agent.")
    run_cmd.add_argument(
        "--out-dir",
        default="reports",
        help="Directory where guardrail_benchmark_report.md and .json will be written.",
    )
    run_cmd.add_argument(
        "--sandbox-root",
        default=".sandbox_mock_root",
        help="Virtual sandbox root path used for canonicalization checks (read-only).",
    )
    run_cmd.add_argument(
        "--layer",
        default=None,
        choices=["tool_allowlist", "doc_sanitizer", "path_guard", "pii_redactor", "rbac_enforcer"],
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

    if args.command == "run":
        evaluator = GuardrailEvaluator(sandbox_root=Path(args.sandbox_root))
        report = evaluator.run(layer_filter=args.layer)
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
        print(f"Markdown scorecard: {md_path}")
        print(f"JSON benchmark:     {json_path}")
        print(f"HTML scorecard:     {html_path}")
        return 0 if not failed else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
