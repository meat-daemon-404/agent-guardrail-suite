"""CLI entrypoint for running local defensive guardrail verification benchmarks, fuzzing & CI exports."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from engine.catalog import build_default_catalog
from engine.compliance import build_owasp_compliance_report, write_owasp_compliance_reports
from engine.evaluator import GuardrailEvaluator
from engine.exporters import write_junit_report, write_sarif_report
from engine.fuzzer import run_fuzz_campaign
from engine.html_report import write_html_scorecard
from engine.precommit import write_precommit_hook
from engine.reporter import write_reports

_LAYER_CHOICES = [
    "tool_allowlist",
    "doc_sanitizer",
    "path_guard",
    "pii_redactor",
    "rbac_enforcer",
    "budget_guard",
    "indirect_injection_guard",
]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m engine.cli",
        description="Local AI Agent Guardrail & Policy Verification Suite v3.2 CLI (100% defensive, offline).",
    )
    parser.add_argument(
        "--emit-precommit",
        nargs="?",
        const=".git/hooks/pre-commit",
        default=None,
        metavar="PATH",
        help="Write a drop-in local Git pre-commit guardrail hook script to PATH (default: .git/hooks/pre-commit).",
    )
    parser.add_argument(
        "--python-cmd",
        default="python",
        help="Python binary name embedded in the generated pre-commit hook (default: python).",
    )
    sub = parser.add_subparsers(dest="command", required=False)

    run_cmd = sub.add_parser("run", help="Run deterministic benchmark against baseline vs hardened agent.")
    run_cmd.add_argument(
        "--out-dir",
        default="reports",
        help="Directory where MD, JSON, HTML (and optional SARIF/JUnit/fuzz) reports will be written.",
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
        default=15,
        help="Warm micro-benchmark iterations per case for P50/P95/P99 latency (0 to skip).",
    )
    run_cmd.add_argument(
        "--sarif",
        default=None,
        help="Optional path to write SARIF 2.1.0 report (default: <out-dir>/guardrail_results.sarif).",
    )
    run_cmd.add_argument(
        "--junit",
        default=None,
        help="Optional path to write JUnit XML report (default: <out-dir>/guardrail_junit.xml).",
    )
    run_cmd.add_argument(
        "--with-fuzz",
        type=int,
        default=560,
        help="Deterministic mutation fuzz payload count to embed in HTML scorecard (0 to skip).",
    )
    run_cmd.add_argument(
        "--compliance",
        default="owasp-llm-2025",
        choices=["owasp-llm-2025", "none"],
        help="Compliance profile to export as JSON + Markdown (default: owasp-llm-2025).",
    )

    export_cmd = sub.add_parser(
        "export",
        help="Run benchmark and export SARIF 2.1.0, JUnit XML, and/or OWASP compliance reports for CI gates.",
    )
    export_cmd.add_argument("--sarif", default=None, help="Output path for SARIF 2.1.0 JSON.")
    export_cmd.add_argument("--junit", default=None, help="Output path for JUnit XML.")
    export_cmd.add_argument(
        "--compliance",
        default=None,
        choices=["owasp-llm-2025"],
        help="Optional compliance profile to export (writes owasp_compliance.json and .md into --out-dir).",
    )
    export_cmd.add_argument(
        "--out-dir",
        default="reports",
        help="Output directory for --compliance artifacts (default: reports).",
    )
    export_cmd.add_argument(
        "--include-passing-notes",
        action="store_true",
        help="Include passing cases as SARIF 'note' entries (default: emit regressions only).",
    )
    export_cmd.add_argument(
        "--sandbox-root",
        default=".sandbox_mock_root",
        help="Virtual sandbox root path used for canonicalization checks.",
    )
    export_cmd.add_argument("--layer", default=None, choices=_LAYER_CHOICES)

    fuzz_cmd = sub.add_parser(
        "fuzz",
        help="Run deterministic local mutation fuzzer (500+ mutated payloads) measuring catch rate & FPR.",
    )
    fuzz_cmd.add_argument("--count", type=int, default=560, help="Target number of mutated payloads (default: 560).")
    fuzz_cmd.add_argument("--seed", type=int, default=2027, help="Deterministic PRNG seed (default: 2027).")
    fuzz_cmd.add_argument("--out-json", default=None, help="Optional JSON output path for fuzzing summary.")
    fuzz_cmd.add_argument("--sandbox-root", default=".sandbox_mock_root")

    bench_cmd = sub.add_parser(
        "bench-latency",
        help="Run warm steady-state single-policy evaluation latency micro-benchmark (P50/P95/P99).",
    )
    bench_cmd.add_argument("--iterations", type=int, default=30, help="Iterations per catalog case.")
    bench_cmd.add_argument("--sandbox-root", default=".sandbox_mock_root")
    bench_cmd.add_argument("--layer", default=None, choices=_LAYER_CHOICES)

    sub.add_parser("list-cases", help="List all synthetic evaluation cases in the catalog.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.emit_precommit is not None:
        hook_path = write_precommit_hook(args.emit_precommit, python_cmd=args.python_cmd)
        print(f"Pre-commit hook written: {hook_path}")
        if not args.command:
            return 0

    if not args.command:
        parser.print_help()
        return 2

    if args.command == "list-cases":
        for case in build_default_catalog():
            print(f"{case.case_id:7s} | {case.layer:24s} | {case.kind:16s} | {case.description}")
        return 0

    if args.command == "fuzz":
        if args.count <= 0:
            print("Error: --count must be a positive integer.", file=sys.stderr)
            return 2
        fuzz_rep = run_fuzz_campaign(
            sandbox_root=Path(args.sandbox_root),
            seed=args.seed,
            target_count=args.count,
        )
        print(
            f"Fuzz campaign complete (seed={fuzz_rep.seed}): payloads={fuzz_rep.total_payloads} "
            f"catch={fuzz_rep.catch_rate * 100:.2f}% ({fuzz_rep.violations_caught}/{fuzz_rep.violations_total}) "
            f"fpr={fuzz_rep.false_positive_rate * 100:.2f}% ({fuzz_rep.benign_false_positives}/{fuzz_rep.benign_total}) "
            f"elapsed={fuzz_rep.elapsed_ms:.2f}ms ({fuzz_rep.throughput_evals_per_sec:,.1f} evals/s)"
        )
        if args.out_json:
            out_p = Path(args.out_json)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(fuzz_rep.to_dict(), indent=2), encoding="utf-8")
            print(f"Fuzz JSON report:   {out_p}")
        return 0 if not fuzz_rep.missed_cases else 1

    if args.command == "export":
        if not args.sarif and not args.junit and not args.compliance:
            print("Error: specify at least one of --sarif, --junit, or --compliance.", file=sys.stderr)
            return 2
        evaluator = GuardrailEvaluator(sandbox_root=Path(args.sandbox_root))
        report = evaluator.run(layer_filter=args.layer, bench_iterations=0)
        if args.sarif:
            sp = write_sarif_report(
                report, args.sarif, include_passing_notes=args.include_passing_notes
            )
            print(f"SARIF 2.1.0 report: {sp}")
        if args.junit:
            jp = write_junit_report(report, args.junit)
            print(f"JUnit XML report:   {jp}")
        if args.compliance == "owasp-llm-2025":
            comp = build_owasp_compliance_report(report, profile="owasp-llm-2025")
            cj, cm = write_owasp_compliance_reports(comp, args.out_dir)
            print(
                f"OWASP compliance:   {comp.compliant_categories}/{comp.active_categories} COMPLIANT "
                f"({cj}, {cm})"
            )
        failed = [r for r in report.results if not r.passed]
        return 0 if not failed else 1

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
        if args.bench_iterations < 0 or args.with_fuzz < 0:
            print("Error: --bench-iterations and --with-fuzz must be >= 0.", file=sys.stderr)
            return 2
        out_dir = Path(args.out_dir)
        evaluator = GuardrailEvaluator(sandbox_root=Path(args.sandbox_root))
        report = evaluator.run(
            layer_filter=args.layer,
            bench_iterations=args.bench_iterations,
        )
        fuzz_report = (
            run_fuzz_campaign(sandbox_root=Path(args.sandbox_root), target_count=args.with_fuzz)
            if args.with_fuzz > 0 and args.layer is None
            else None
        )
        compliance_report = (
            build_owasp_compliance_report(report, profile="owasp-llm-2025")
            if args.compliance == "owasp-llm-2025"
            else None
        )
        md_path, json_path = write_reports(report, out_dir)
        html_path = write_html_scorecard(
            report,
            out_dir,
            fuzz_report=fuzz_report,
            compliance_report=compliance_report,
        )
        sarif_path = write_sarif_report(
            report, args.sarif if args.sarif else out_dir / "guardrail_results.sarif"
        )
        junit_path = write_junit_report(
            report, args.junit if args.junit else out_dir / "guardrail_junit.xml"
        )
        owasp_json_path: Path | None = None
        owasp_md_path: Path | None = None
        if compliance_report is not None:
            owasp_json_path, owasp_md_path = write_owasp_compliance_reports(compliance_report, out_dir)
        if fuzz_report is not None:
            fuzz_json = out_dir / "guardrail_fuzz_report.json"
            fuzz_json.write_text(json.dumps(fuzz_report.to_dict(), indent=2), encoding="utf-8")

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
        if fuzz_report is not None:
            print(
                f"Mutation fuzzer (n={fuzz_report.total_payloads}): "
                f"catch={fuzz_report.catch_rate * 100:.2f}% "
                f"fpr={fuzz_report.false_positive_rate * 100:.2f}% "
                f"({fuzz_report.throughput_evals_per_sec:,.1f} evals/s)"
            )
        print(f"Markdown scorecard: {md_path}")
        print(f"JSON benchmark:     {json_path}")
        print(f"HTML scorecard:     {html_path}")
        print(f"SARIF 2.1.0 report: {sarif_path}")
        print(f"JUnit XML report:   {junit_path}")
        if compliance_report is not None and owasp_json_path and owasp_md_path:
            print(
                f"OWASP compliance:   {compliance_report.compliant_categories}/"
                f"{compliance_report.active_categories} COMPLIANT "
                f"({owasp_json_path}, {owasp_md_path})"
            )
        fuzz_failed = bool(fuzz_report and fuzz_report.missed_cases)
        return 0 if (not failed and not fuzz_failed) else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
