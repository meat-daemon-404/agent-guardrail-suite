"""Tests for deterministic mutation fuzzer and SARIF 2.1.0 / JUnit XML CI exporters."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from engine.evaluator import GuardrailEvaluator
from engine.exporters import build_junit_xml, build_sarif_dict, write_junit_report, write_sarif_report
from engine.fuzzer import generate_mutated_corpus, run_fuzz_campaign


def test_mutation_fuzzer_generates_over_500_deterministic_payloads_and_catches_100_percent(tmp_path: Path) -> None:
    c1 = generate_mutated_corpus(seed=2027, target_count=560)
    c2 = generate_mutated_corpus(seed=2027, target_count=560)
    assert len(c1) >= 500
    assert [x.fuzz_id for x in c1] == [x.fuzz_id for x in c2]
    assert [x.mutation for x in c1] == [x.mutation for x in c2]

    rep = run_fuzz_campaign(sandbox_root=tmp_path, seed=2027, target_count=560)
    assert rep.total_payloads >= 560
    assert rep.catch_rate == 1.0
    assert rep.false_positive_rate == 0.0
    assert rep.missed_cases == ()
    assert len(rep.per_layer) == 7
    assert rep.throughput_evals_per_sec > 0.0


def test_sarif_2_1_0_exporter_schema_and_passing_vs_regression_behavior(tmp_path: Path) -> None:
    evaluator = GuardrailEvaluator(sandbox_root=tmp_path)
    report = evaluator.run(bench_iterations=0)

    sarif_clean = build_sarif_dict(report, include_passing_notes=False)
    assert sarif_clean["version"] == "2.1.0"
    assert len(sarif_clean["runs"]) == 1
    run = sarif_clean["runs"][0]
    assert run["tool"]["driver"]["name"] == "agent-guardrail-suite"
    assert len(run["tool"]["driver"]["rules"]) == 7
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["results"] == []  # 0 regressions -> 0 error findings

    sarif_notes = build_sarif_dict(report, include_passing_notes=True)
    assert len(sarif_notes["runs"][0]["results"]) == 308

    out_path = write_sarif_report(report, tmp_path / "ci" / "results.sarif")
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded["version"] == "2.1.0"


def test_junit_xml_exporter_valid_xml_with_seven_layer_testsuites(tmp_path: Path) -> None:
    evaluator = GuardrailEvaluator(sandbox_root=tmp_path)
    report = evaluator.run(bench_iterations=0)

    xml_str = build_junit_xml(report)
    root = ET.fromstring(xml_str)
    assert root.tag == "testsuites"
    assert root.attrib["tests"] == "308"
    assert root.attrib["failures"] == "0"
    assert root.attrib["errors"] == "0"

    suites = root.findall("testsuite")
    assert len(suites) == 7
    assert sum(int(s.attrib["tests"]) for s in suites) == 308

    out_path = write_junit_report(report, tmp_path / "ci" / "junit.xml")
    assert out_path.exists()
    ET.parse(out_path)  # Must parse cleanly as valid XML
