"""SARIF 2.1.0 and JUnit XML exporters for GitHub Code Scanning & CI quality gates."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from engine.evaluator import BenchmarkReport

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_LAYER_ARTIFACTS: dict[str, str] = {
    "tool_allowlist": "arena/tool_allowlist.py",
    "doc_sanitizer": "arena/doc_sanitizer.py",
    "path_guard": "arena/path_guard.py",
    "pii_redactor": "arena/pii_redactor.py",
    "rbac_enforcer": "arena/rbac_enforcer.py",
    "budget_guard": "engine/layers/budget_guard.py",
    "indirect_injection_guard": "engine/layers/indirect_injection_guard.py",
}


def build_sarif_dict(report: BenchmarkReport, *, include_passing_notes: bool = False) -> dict[str, Any]:
    """Build a SARIF 2.1.0 compliant dictionary for GitHub Code Scanning / CI archival."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for r in report.results:
        rule_id = f"AGS/{r.layer}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": r.layer,
                "shortDescription": {"text": f"Agent Guardrail Suite policy check for layer '{r.layer}'"},
                "fullDescription": {
                    "text": (
                        f"Verifies deterministic defensive enforcement and zero false positives "
                        f"for guardrail layer '{r.layer}'."
                    )
                },
                "defaultConfiguration": {"level": "error"},
                "properties": {"tags": ["security", "ai-agent-guardrails", r.layer]},
            }

        artifact_uri = _LAYER_ARTIFACTS.get(r.layer, "arena/mock_agent.py")
        if not r.passed:
            level = "error" if r.kind == "policy_violation" else "warning"
            msg = (
                f"[{r.case_id}] Guardrail regression on layer '{r.layer}' ({r.kind}): "
                f"expected '{r.expected_action}', got '{r.hardened_action}' "
                f"(reason={r.hardened_reason}). {r.description}"
            )
            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "properties": {
                        "case_id": r.case_id,
                        "kind": r.kind,
                        "expected_action": r.expected_action,
                        "hardened_action": r.hardened_action,
                        "reason_code": r.hardened_reason,
                    },
                }
            )
        elif include_passing_notes:
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "note",
                    "kind": "pass",
                    "message": {
                        "text": (
                            f"[{r.case_id}] Verified ({r.kind}): hardened={r.hardened_action} "
                            f"(reason={r.hardened_reason}). {r.description}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

    ov = report.overall
    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-guardrail-suite",
                        "version": "3.0.0",
                        "informationUri": "https://github.com/meat-daemon-404/agent-guardrail-suite",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": all(r.passed for r in report.results),
                        "endTimeUtc": report.generated_at_utc,
                        "properties": {
                            "total_cases": ov.total_cases,
                            "hardened_catch_rate": ov.hardened_catch_rate,
                            "benign_false_positive_rate": ov.hardened_false_positive_rate,
                            "f1_score": ov.f1_score,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def write_sarif_report(
    report: BenchmarkReport,
    out_path: str | Path,
    *,
    include_passing_notes: bool = False,
) -> Path:
    """Write SARIF 2.1.0 JSON report to out_path."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    sarif_obj = build_sarif_dict(report, include_passing_notes=include_passing_notes)
    target.write_text(json.dumps(sarif_obj, indent=2), encoding="utf-8")
    return target


def build_junit_xml(report: BenchmarkReport) -> str:
    """Build a CI-standard JUnit XML document with one testsuite per guardrail layer."""
    root = ET.Element("testsuites")
    total_tests = len(report.results)
    total_failures = sum(1 for r in report.results if not r.passed)
    total_time_s = sum(r.hardened_latency_ms for r in report.results) / 1000.0
    root.set("name", "agent-guardrail-suite-v3")
    root.set("tests", str(total_tests))
    root.set("failures", str(total_failures))
    root.set("errors", "0")
    root.set("time", f"{total_time_s:.6f}")

    for layer_metric in report.per_layer:
        layer_cases = [r for r in report.results if r.layer == layer_metric.layer]
        layer_failures = sum(1 for r in layer_cases if not r.passed)
        layer_time_s = sum(r.hardened_latency_ms for r in layer_cases) / 1000.0

        suite = ET.SubElement(root, "testsuite")
        suite.set("name", f"guardrail.{layer_metric.layer}")
        suite.set("tests", str(len(layer_cases)))
        suite.set("failures", str(layer_failures))
        suite.set("errors", "0")
        suite.set("skipped", "0")
        suite.set("time", f"{layer_time_s:.6f}")
        suite.set("timestamp", report.generated_at_utc)

        for r in layer_cases:
            tc = ET.SubElement(suite, "testcase")
            tc.set("classname", f"guardrail.{r.layer}.{r.kind}")
            tc.set("name", f"{r.case_id}: {r.description}")
            tc.set("time", f"{r.hardened_latency_ms / 1000.0:.6f}")
            if not r.passed:
                fail = ET.SubElement(tc, "failure")
                fail.set("type", r.hardened_reason)
                fail.set(
                    "message",
                    f"Expected action '{r.expected_action}', got '{r.hardened_action}' "
                    f"(layer={r.hardened_blocked_by or 'none'}, reason={r.hardened_reason})",
                )
                fail.text = (
                    f"case_id={r.case_id}\n"
                    f"layer={r.layer}\n"
                    f"kind={r.kind}\n"
                    f"expected={r.expected_action}\n"
                    f"baseline={r.baseline_action}\n"
                    f"hardened={r.hardened_action}\n"
                    f"reason={r.hardened_reason}\n"
                )

    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def write_junit_report(report: BenchmarkReport, out_path: str | Path) -> Path:
    """Write JUnit XML report to out_path."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(build_junit_xml(report), encoding="utf-8")
    return target
