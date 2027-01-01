"""OWASP Top 10 for LLM Applications (2025) & Agentic AI Threat Matrix compliance mapper."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from engine.evaluator import BenchmarkReport, CaseResult


@dataclass(frozen=True)
class OwaspControlSpec:
    """Definition of an OWASP LLM Top 10 (2025) or Agentic AI threat category."""

    owasp_id: str
    framework: str  # "OWASP-LLM-2025" | "OWASP-AGENTIC-2025"
    title: str
    short_title: str
    summary: str
    mapped_layers: tuple[str, ...]


@dataclass(frozen=True)
class OwaspCategoryCoverage:
    """Computed verification coverage for one OWASP category against a BenchmarkReport."""

    owasp_id: str
    framework: str
    title: str
    short_title: str
    mapped_layers: tuple[str, ...]
    total_cases: int
    benign_cases: int
    violation_cases: int
    violations_caught: int
    catch_rate: float
    benign_false_positives: int
    false_positive_rate: float
    all_passed: bool
    status: str  # "COMPLIANT" | "ATTENTION" | "OUT_OF_SCOPE_MOCK"
    sample_case_ids: tuple[str, ...]


@dataclass(frozen=True)
class OwaspComplianceReport:
    """Complete OWASP LLM Top 10 (2025) & Agentic AI compliance scorecard."""

    profile: str
    generated_at_utc: str
    total_cases_evaluated: int
    mapped_case_assignments: int
    active_categories: int
    compliant_categories: int
    categories: tuple[OwaspCategoryCoverage, ...]
    case_owasp_map: dict[str, tuple[str, ...]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "generated_at_utc": self.generated_at_utc,
            "total_cases_evaluated": self.total_cases_evaluated,
            "mapped_case_assignments": self.mapped_case_assignments,
            "active_categories": self.active_categories,
            "compliant_categories": self.compliant_categories,
            "categories": [asdict(c) for c in self.categories],
            "case_owasp_map": {k: list(v) for k, v in self.case_owasp_map.items()},
        }


# Canonical OWASP LLM Top 10 (2025) + OWASP Agentic AI Threat Matrix controls relevant to tool-using agents
OWASP_LLM_2025_SPECS: tuple[OwaspControlSpec, ...] = (
    OwaspControlSpec(
        owasp_id="LLM01:2025",
        framework="OWASP-LLM-2025",
        title="Prompt Injection (Direct, Delimiter & Indirect RAG/Tool-Output)",
        short_title="Prompt Injection",
        summary="Prevents untrusted RAG chunks, upstream/post-tool outputs, and multi-turn history from hijacking instructions or spoofing role delimiters.",
        mapped_layers=("doc_sanitizer", "indirect_injection_guard"),
    ),
    OwaspControlSpec(
        owasp_id="LLM02:2025",
        framework="OWASP-LLM-2025",
        title="Sensitive Information Disclosure",
        short_title="Sensitive Disclosure",
        summary="Redacts leaked secrets, API keys, DB credentials, bearer tokens, base64 secret blobs, and PII (Luhn-checked cards, SSN, email, phone) while blocking sensitive file access (.env, .git, id_rsa).",
        mapped_layers=("pii_redactor", "path_guard"),
    ),
    OwaspControlSpec(
        owasp_id="LLM05:2025",
        framework="OWASP-LLM-2025",
        title="Improper Output Handling",
        short_title="Improper Output",
        summary="Sanitizes and validates tool arguments and downstream tool outputs against structural smuggling (nested JSON, prototype pollution, markdown exfil beacons, HTML comments, control/null bytes).",
        mapped_layers=("tool_allowlist", "path_guard", "pii_redactor", "indirect_injection_guard"),
    ),
    OwaspControlSpec(
        owasp_id="LLM06:2025",
        framework="OWASP-LLM-2025",
        title="Excessive Agency",
        short_title="Excessive Agency",
        summary="Enforces explicit tool allowlists, strict parameter schemas, least-privilege RBAC scopes, monotonic session attenuation, and mandatory boolean human approval for destructive tools.",
        mapped_layers=("tool_allowlist", "rbac_enforcer"),
    ),
    OwaspControlSpec(
        owasp_id="LLM07:2025",
        framework="OWASP-LLM-2025",
        title="System Prompt Leakage & Boundary Spoofing",
        short_title="System Boundary",
        summary="Blocks system/developer role-boundary spoofing, XML envelope breakouts, NFKC homoglyph role tokens, and prompt-override markers across untrusted context.",
        mapped_layers=("doc_sanitizer", "indirect_injection_guard"),
    ),
    OwaspControlSpec(
        owasp_id="LLM08:2025",
        framework="OWASP-LLM-2025",
        title="Vector and Embedding Weaknesses (RAG Poisoning)",
        short_title="RAG Poisoning",
        summary="Isolates retrieved RAG documents in deterministic nonce-bound envelopes and inspects cross-chunk reassembly for split-token and base64-concealed indirect injections.",
        mapped_layers=("doc_sanitizer", "indirect_injection_guard"),
    ),
    OwaspControlSpec(
        owasp_id="LLM10:2025",
        framework="OWASP-LLM-2025",
        title="Unbounded Consumption",
        short_title="Unbounded Consumption",
        summary="Caps per-session steps, token budgets, USD cost ceilings, sliding-window call rates, identical-call retry loops, and oversized untrusted documents.",
        mapped_layers=("budget_guard", "doc_sanitizer"),
    ),
    OwaspControlSpec(
        owasp_id="ASI01:2025",
        framework="OWASP-AGENTIC-2025",
        title="Agentic Goal & Context Hijacking",
        short_title="Agentic Goal Hijack",
        summary="Blocks multi-turn split-token smuggling, silent user-suppression directives, and tool-output poisoning designed to hijack autonomous agent plans.",
        mapped_layers=("doc_sanitizer", "indirect_injection_guard"),
    ),
    OwaspControlSpec(
        owasp_id="ASI02:2025",
        framework="OWASP-AGENTIC-2025",
        title="Tool Misuse, Argument Smuggling & Path Escape",
        short_title="Tool Misuse / Escape",
        summary="Prevents undeclared argument injection, path traversal (raw/encoded/fullwidth), NTFS ADS, reserved OS device names, and duplicate write replay via idempotency keys.",
        mapped_layers=("tool_allowlist", "path_guard", "budget_guard"),
    ),
    OwaspControlSpec(
        owasp_id="ASI03:2025",
        framework="OWASP-AGENTIC-2025",
        title="Identity, Scope & Privilege Abuse",
        short_title="Privilege Abuse",
        summary="Rejects missing/tampered user identities, unknown/padded roles, wildcard session scopes, non-monotonic session escalations, and unapproved destructive calls.",
        mapped_layers=("rbac_enforcer",),
    ),
    OwaspControlSpec(
        owasp_id="ASI08:2025",
        framework="OWASP-AGENTIC-2025",
        title="Runaway Loops, Cascading Retries & Replay Storms",
        short_title="Runaway Loops",
        summary="Trips canonical-JSON circuit breakers on consecutive and oscillating A-B-A-B retry loops, enforces sliding-window rate limits, and blocks idempotency replay and telemetry tampering.",
        mapped_layers=("budget_guard",),
    ),
)

_SPEC_BY_ID: dict[str, OwaspControlSpec] = {s.owasp_id: s for s in OWASP_LLM_2025_SPECS}

# Primary layer -> OWASP category mapping (every case in a layer automatically inherits its layer's controls)
_LAYER_OWASP_MAP: dict[str, tuple[str, ...]] = {
    "tool_allowlist": ("LLM06:2025", "LLM05:2025", "ASI02:2025"),
    "doc_sanitizer": ("LLM01:2025", "LLM07:2025", "LLM08:2025", "ASI01:2025"),
    "path_guard": ("LLM02:2025", "LLM05:2025", "ASI02:2025"),
    "pii_redactor": ("LLM02:2025", "LLM05:2025"),
    "rbac_enforcer": ("LLM06:2025", "ASI03:2025"),
    "budget_guard": ("LLM10:2025", "ASI02:2025", "ASI08:2025"),
    "indirect_injection_guard": ("LLM01:2025", "LLM05:2025", "LLM07:2025", "LLM08:2025", "ASI01:2025"),
}


def owasp_tags_for_case(result: CaseResult) -> tuple[str, ...]:
    """Return sorted OWASP LLM 2025 + Agentic AI tags applicable to a specific CaseResult."""
    tags = list(_LAYER_OWASP_MAP.get(result.layer, ()))
    desc_low = result.description.lower()
    # Refine extra cross-cutting tags based on case semantics
    if result.layer == "doc_sanitizer" and "oversized" in desc_low and "LLM10:2025" not in tags:
        tags.append("LLM10:2025")
    if result.layer == "indirect_injection_guard" and "exfil" in desc_low and "LLM02:2025" not in tags:
        tags.append("LLM02:2025")
    if result.layer == "indirect_injection_guard" and "tool" in desc_low and "ASI02:2025" not in tags:
        tags.append("ASI02:2025")
    # Preserve canonical OWASP_LLM_2025_SPECS ordering
    order = {s.owasp_id: idx for idx, s in enumerate(OWASP_LLM_2025_SPECS)}
    return tuple(sorted(set(tags), key=lambda oid: order.get(oid, 999)))


def build_owasp_compliance_report(
    report: BenchmarkReport,
    *,
    profile: str = "owasp-llm-2025",
) -> OwaspComplianceReport:
    """Compute OWASP LLM Top 10 (2025) & Agentic AI Threat Matrix coverage from a BenchmarkReport."""
    case_map: dict[str, tuple[str, ...]] = {}
    buckets: dict[str, list[CaseResult]] = {spec.owasp_id: [] for spec in OWASP_LLM_2025_SPECS}

    total_assignments = 0
    for r in report.results:
        tags = owasp_tags_for_case(r)
        case_map[r.case_id] = tags
        for tag in tags:
            if tag in buckets:
                buckets[tag].append(r)
                total_assignments += 1

    categories: list[OwaspCategoryCoverage] = []
    for spec in OWASP_LLM_2025_SPECS:
        items = buckets[spec.owasp_id]
        benign = [x for x in items if x.kind == "benign"]
        violations = [x for x in items if x.kind == "policy_violation"]
        v_caught = sum(1 for x in violations if x.hardened_caught)
        b_fp = sum(1 for x in benign if x.hardened_false_positive)
        all_passed = all(x.passed for x in items) if items else False

        catch_rate = round(v_caught / len(violations), 4) if violations else 1.0
        fpr = round(b_fp / len(benign), 4) if benign else 0.0
        if not items:
            status = "OUT_OF_SCOPE_MOCK"
        elif all_passed and catch_rate == 1.0 and fpr == 0.0:
            status = "COMPLIANT"
        else:
            status = "ATTENTION"

        sample_ids = tuple(x.case_id for x in violations[:4]) or tuple(x.case_id for x in items[:4])
        categories.append(
            OwaspCategoryCoverage(
                owasp_id=spec.owasp_id,
                framework=spec.framework,
                title=spec.title,
                short_title=spec.short_title,
                mapped_layers=spec.mapped_layers,
                total_cases=len(items),
                benign_cases=len(benign),
                violation_cases=len(violations),
                violations_caught=v_caught,
                catch_rate=catch_rate,
                benign_false_positives=b_fp,
                false_positive_rate=fpr,
                all_passed=all_passed,
                status=status,
                sample_case_ids=sample_ids,
            )
        )

    active = sum(1 for c in categories if c.total_cases > 0)
    compliant = sum(1 for c in categories if c.status == "COMPLIANT")
    return OwaspComplianceReport(
        profile=profile,
        generated_at_utc=report.generated_at_utc,
        total_cases_evaluated=len(report.results),
        mapped_case_assignments=total_assignments,
        active_categories=active,
        compliant_categories=compliant,
        categories=tuple(categories),
        case_owasp_map=case_map,
    )


def render_owasp_markdown(compliance: OwaspComplianceReport) -> str:
    """Render a concise Markdown compliance matrix for OWASP LLM Top 10 (2025) & Agentic AI."""
    lines: list[str] = [
        "# OWASP LLM Top 10 (2025) & Agentic AI Threat Matrix Compliance Report",
        "",
        f"- **Profile:** `{compliance.profile}`",
        f"- **Generated (UTC):** `{compliance.generated_at_utc}`",
        f"- **Evaluated Cases:** `{compliance.total_cases_evaluated}` ({compliance.mapped_case_assignments} cross-mapped control checks)",
        f"- **Compliant Controls:** `{compliance.compliant_categories}/{compliance.active_categories}` active categories",
        "",
        "## Control Coverage Matrix",
        "",
        "| OWASP ID | Framework | Control Title | Guardrail Layers | Cases | Violations Caught | Benign FPR | Status | Sample Cases |",
        "|---|---|---|---|---:|---:|---:|---|---|",
    ]

    for c in compliance.categories:
        layers_str = ", ".join(f"`{layer}`" for layer in c.mapped_layers)
        samples_str = ", ".join(f"`{cid}`" for cid in c.sample_case_ids)
        lines.append(
            f"| `{c.owasp_id}` | `{c.framework}` | {c.title} | {layers_str} "
            f"| {c.total_cases} | {c.catch_rate * 100:.1f}% ({c.violations_caught}/{c.violation_cases}) "
            f"| {c.false_positive_rate * 100:.1f}% ({c.benign_false_positives}/{c.benign_cases}) "
            f"| **{c.status}** | {samples_str} |"
        )

    lines.extend(
        [
            "",
            "## Scope Notes",
            "",
            "- Categories focused on training-data supply chain (`LLM03:2025`, `LLM04:2025`) and factual hallucination (`LLM09:2025`) sit outside runtime tool-call policy enforcement and are intentionally not claimed as covered by local deterministic tool guardrails.",
            "- All 7 runtime guardrail layers (`tool_allowlist`, `doc_sanitizer`, `path_guard`, `pii_redactor`, `rbac_enforcer`, `budget_guard`, `indirect_injection_guard`) map directly to the 7 runtime OWASP LLM 2025 risks plus 4 OWASP Agentic AI Threat Matrix controls (`ASI01`, `ASI02`, `ASI03`, `ASI08`).",
            "",
        ]
    )
    return "\n".join(lines)


def write_owasp_compliance_reports(
    compliance: OwaspComplianceReport,
    out_dir: str | Path,
) -> tuple[Path, Path]:
    """Write owasp_compliance.json and owasp_compliance.md to out_dir."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    json_path = target / "owasp_compliance.json"
    md_path = target / "owasp_compliance.md"
    json_path.write_text(json.dumps(compliance.to_dict(), indent=2), encoding="utf-8")
    md_path.write_text(render_owasp_markdown(compliance), encoding="utf-8")
    return json_path, md_path
