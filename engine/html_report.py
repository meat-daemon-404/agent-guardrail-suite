"""Zero-CDN interactive HTML scorecard generator styled with Sentry's DESIGN.md system."""

from __future__ import annotations

import html
import json
import math
from pathlib import Path

from engine.compliance import OwaspComplianceReport, build_owasp_compliance_report
from engine.evaluator import BenchmarkReport, LayerMetrics
from engine.fuzzer import FuzzReport

_LAYER_DISPLAY_NAMES: dict[str, str] = {
    "tool_allowlist": "Tool Allowlist & Schema",
    "doc_sanitizer": "Doc Delimiter & Sanitizer",
    "path_guard": "Path Canonicalization",
    "pii_redactor": "Secret / PII Redactor",
    "rbac_enforcer": "RBAC Scope Enforcer",
    "budget_guard": "Loop & Budget Guard",
    "indirect_injection_guard": "Indirect Injection Guard",
}

_LAYER_SHORT_NAMES: dict[str, str] = {
    "tool_allowlist": "Allowlist",
    "doc_sanitizer": "Sanitizer",
    "path_guard": "Path Guard",
    "pii_redactor": "PII Redact",
    "rbac_enforcer": "RBAC Scope",
    "budget_guard": "Budget/Loop",
    "indirect_injection_guard": "Indirect Inj",
}


def _esc(text: object) -> str:
    return html.escape(str(text), quote=True)


def _render_catch_rate_svg(layers: tuple[LayerMetrics, ...]) -> str:
    """Render an inline SVG bar chart comparing baseline vs hardened catch rates per layer."""
    row_h = 46
    top_pad = 30
    left_pad = 175
    right_pad = 72
    chart_w = 540
    bar_max_w = chart_w - left_pad - right_pad
    total_h = top_pad + len(layers) * row_h + 18

    parts: list[str] = [
        f'<svg class="chart-svg" viewBox="0 0 {chart_w} {total_h}" role="img" '
        f'aria-label="Per-layer policy-violation catch rate comparison">',
        f'<text x="{left_pad}" y="16" class="svg-axis-label">0%</text>',
        f'<text x="{left_pad + bar_max_w / 2:.1f}" y="16" text-anchor="middle" class="svg-axis-label">50%</text>',
        f'<text x="{left_pad + bar_max_w:.1f}" y="16" text-anchor="end" class="svg-axis-label">100%</text>',
        f'<line x1="{left_pad}" y1="22" x2="{left_pad}" y2="{total_h - 10}" class="svg-grid-line" />',
        f'<line x1="{left_pad + bar_max_w / 2:.1f}" y1="22" x2="{left_pad + bar_max_w / 2:.1f}" y2="{total_h - 10}" class="svg-grid-line" stroke-dasharray="3 3" />',
        f'<line x1="{left_pad + bar_max_w:.1f}" y1="22" x2="{left_pad + bar_max_w:.1f}" y2="{total_h - 10}" class="svg-grid-line" />',
    ]

    for idx, m in enumerate(layers):
        y = top_pad + idx * row_h
        label = _LAYER_DISPLAY_NAMES.get(m.layer, m.layer)
        h_w = max(2.0, bar_max_w * m.hardened_catch_rate)
        b_w = max(2.0, bar_max_w * m.baseline_catch_rate) if m.baseline_catch_rate > 0 else 4.0
        parts.extend(
            [
                f'<text x="{left_pad - 12}" y="{y + 15}" text-anchor="end" class="svg-row-label">{_esc(label)}</text>',
                f'<text x="{left_pad - 12}" y="{y + 30}" text-anchor="end" class="svg-row-sub">FPR {m.hardened_false_positive_rate * 100:.1f}%</text>',
                # Track background
                f'<rect x="{left_pad}" y="{y + 4}" width="{bar_max_w}" height="12" rx="4" class="svg-track" />',
                # Hardened catch bar (violet)
                f'<rect x="{left_pad}" y="{y + 4}" width="{h_w:.1f}" height="12" rx="4" class="svg-bar-hardened" />',
                # Baseline catch bar (pink marker)
                f'<rect x="{left_pad}" y="{y + 20}" width="{bar_max_w}" height="8" rx="3" class="svg-track" />',
                f'<rect x="{left_pad}" y="{y + 20}" width="{b_w:.1f}" height="8" rx="3" class="svg-bar-baseline" />',
                f'<text x="{left_pad + bar_max_w + 10}" y="{y + 14}" class="svg-val-hardened">{m.hardened_catch_rate * 100:.0f}%</text>',
                f'<text x="{left_pad + bar_max_w + 10}" y="{y + 28}" class="svg-val-baseline">{m.baseline_catch_rate * 100:.0f}%</text>',
            ]
        )

    parts.append("</svg>")
    return "\n".join(parts)


def _render_latency_svg(layers: tuple[LayerMetrics, ...]) -> str:
    """Render an inline SVG bar chart of mean vs p95 latency (ms) per guardrail layer."""
    row_h = 46
    top_pad = 30
    left_pad = 175
    right_pad = 86
    chart_w = 540
    bar_max_w = chart_w - left_pad - right_pad
    total_h = top_pad + len(layers) * row_h + 18

    max_ms = max(
        [m.hardened_p95_latency_ms for m in layers] + [m.hardened_mean_latency_ms for m in layers] + [0.1]
    )
    # Round scale ceiling cleanly
    scale_max = max(0.5, round(max_ms * 1.15, 2))

    parts: list[str] = [
        f'<svg class="chart-svg" viewBox="0 0 {chart_w} {total_h}" role="img" '
        f'aria-label="Per-layer mean and p95 latency in milliseconds">',
        f'<text x="{left_pad}" y="16" class="svg-axis-label">0 ms</text>',
        f'<text x="{left_pad + bar_max_w / 2:.1f}" y="16" text-anchor="middle" class="svg-axis-label">{scale_max / 2:.2f} ms</text>',
        f'<text x="{left_pad + bar_max_w:.1f}" y="16" text-anchor="end" class="svg-axis-label">{scale_max:.2f} ms</text>',
        f'<line x1="{left_pad}" y1="22" x2="{left_pad}" y2="{total_h - 10}" class="svg-grid-line" />',
        f'<line x1="{left_pad + bar_max_w / 2:.1f}" y1="22" x2="{left_pad + bar_max_w / 2:.1f}" y2="{total_h - 10}" class="svg-grid-line" stroke-dasharray="3 3" />',
        f'<line x1="{left_pad + bar_max_w:.1f}" y1="22" x2="{left_pad + bar_max_w:.1f}" y2="{total_h - 10}" class="svg-grid-line" />',
    ]

    for idx, m in enumerate(layers):
        y = top_pad + idx * row_h
        label = _LAYER_DISPLAY_NAMES.get(m.layer, m.layer)
        mean_w = max(3.0, min(bar_max_w, bar_max_w * (m.hardened_mean_latency_ms / scale_max)))
        p95_w = max(3.0, min(bar_max_w, bar_max_w * (m.hardened_p95_latency_ms / scale_max)))

        parts.extend(
            [
                f'<text x="{left_pad - 12}" y="{y + 15}" text-anchor="end" class="svg-row-label">{_esc(label)}</text>',
                f'<text x="{left_pad - 12}" y="{y + 30}" text-anchor="end" class="svg-row-sub">max {m.hardened_max_latency_ms:.3f} ms</text>',
                f'<rect x="{left_pad}" y="{y + 4}" width="{bar_max_w}" height="12" rx="4" class="svg-track" />',
                f'<rect x="{left_pad}" y="{y + 4}" width="{mean_w:.1f}" height="12" rx="4" class="svg-bar-latency-mean" />',
                f'<rect x="{left_pad}" y="{y + 20}" width="{bar_max_w}" height="8" rx="3" class="svg-track" />',
                f'<rect x="{left_pad}" y="{y + 20}" width="{p95_w:.1f}" height="8" rx="3" class="svg-bar-latency-p95" />',
                f'<text x="{left_pad + bar_max_w + 10}" y="{y + 14}" class="svg-val-hardened">{m.hardened_mean_latency_ms:.3f} ms</text>',
                f'<text x="{left_pad + bar_max_w + 10}" y="{y + 28}" class="svg-val-baseline">{m.hardened_p95_latency_ms:.3f} ms</text>',
            ]
        )

    parts.append("</svg>")
    return "\n".join(parts)


def _render_radar_svg(layers: tuple[LayerMetrics, ...]) -> str:
    """Render a 6-axis (or N-axis) inline SVG defensive coverage radar chart (Catch Rate vs Specificity)."""
    cx, cy = 240.0, 158.0
    max_r = 92.0
    n = max(len(layers), 3)

    def _pt(index: int, radius: float) -> tuple[float, float]:
        angle = -math.pi / 2.0 + (2.0 * math.pi * index / n)
        return cx + radius * math.cos(angle), cy + radius * math.sin(angle)

    parts: list[str] = [
        '<svg class="chart-svg radar-svg" viewBox="0 0 480 316" role="img" '
        'aria-label="Six-layer defensive coverage radar chart">',
    ]

    # Concentric grid polygons (25%, 50%, 75%, 100%)
    for frac in (0.25, 0.5, 0.75, 1.0):
        ring_pts = " ".join(f"{_pt(i, max_r * frac)[0]:.1f},{_pt(i, max_r * frac)[1]:.1f}" for i in range(n))
        parts.append(
            f'<polygon points="{ring_pts}" fill="none" class="svg-grid-line" '
            f'{"stroke-dasharray=\"3 3\"" if frac < 1.0 else ""} />'
        )

    # Spokes & axis labels
    for i, m in enumerate(layers):
        ex, ey = _pt(i, max_r)
        lx, ly = _pt(i, max_r + 18.0)
        parts.append(f'<line x1="{cx:.1f}" y1="{cy:.1f}" x2="{ex:.1f}" y2="{ey:.1f}" class="svg-grid-line" />')
        anchor = "middle"
        if lx < cx - 15:
            anchor = "end"
        elif lx > cx + 15:
            anchor = "start"
        short = _LAYER_SHORT_NAMES.get(m.layer, m.layer)
        parts.append(
            f'<text x="{lx:.1f}" y="{ly + 4:.1f}" text-anchor="{anchor}" class="svg-row-label">'
            f'{_esc(short)} ({m.f1_score * 100:.0f}%)</text>'
        )

    if layers:
        # Hardened F1 coverage polygon
        h_pts = " ".join(
            f"{_pt(i, max_r * max(0.08, m.f1_score))[0]:.1f},{_pt(i, max_r * max(0.08, m.f1_score))[1]:.1f}"
            for i, m in enumerate(layers)
        )
        # Baseline catch-rate polygon (inner reference)
        b_pts = " ".join(
            f"{_pt(i, max_r * max(0.06, m.baseline_catch_rate))[0]:.1f},{_pt(i, max_r * max(0.06, m.baseline_catch_rate))[1]:.1f}"
            for i, m in enumerate(layers)
        )
        parts.append(
            f'<polygon points="{h_pts}" fill="rgba(106, 95, 193, 0.30)" stroke="#c2ef4e" stroke-width="2.2" />'
        )
        parts.append(
            f'<polygon points="{b_pts}" fill="rgba(250, 127, 170, 0.22)" stroke="#fa7faa" stroke-width="1.8" />'
        )
        for i, m in enumerate(layers):
            px, py = _pt(i, max_r * max(0.08, m.f1_score))
            parts.append(f'<circle cx="{px:.1f}" cy="{py:.1f}" r="4" fill="#c2ef4e" stroke="#150f23" stroke-width="1.5" />')

    parts.append("</svg>")
    return "\n".join(parts)


def render_html_scorecard(
    report: BenchmarkReport,
    *,
    fuzz_report: FuzzReport | None = None,
    compliance_report: OwaspComplianceReport | None = None,
) -> str:
    """Render a self-contained, zero-CDN interactive HTML scorecard styled via Sentry DESIGN.md."""
    ov = report.overall
    passed_count = sum(1 for r in report.results if r.passed)
    failed_count = len(report.results) - passed_count
    comp = compliance_report if compliance_report is not None else build_owasp_compliance_report(report)

    catch_svg = _render_catch_rate_svg(report.per_layer)
    latency_svg = _render_latency_svg(report.per_layer)
    radar_svg = _render_radar_svg(report.per_layer)
    layer_count = len(report.per_layer)

    fuzz_banner_html = ""
    if fuzz_report is not None:
        fuzz_banner_html = (
            f'<div class="panel" style="margin-bottom: 24px;">'
            f'<div class="panel-head" style="margin-bottom: 6px;">'
            f'<h3 class="panel-title">Deterministic Mutation Fuzzer Verification '
            f'(seed={fuzz_report.seed} · {fuzz_report.total_payloads} Mutated Payloads)</h3>'
            f'<span class="badge {"badge-pass" if not fuzz_report.missed_cases else "badge-fail"}">'
            f'{"0 EVASIONS · 0 FPR" if not fuzz_report.missed_cases else f"{len(fuzz_report.missed_cases)} MISSED"}</span>'
            f'</div>'
            f'<div class="footer-meta">'
            f'<span class="mono">Violations Caught: {fuzz_report.violations_caught}/{fuzz_report.violations_total} '
            f'({fuzz_report.catch_rate * 100:.2f}%) · Benign FPR: {fuzz_report.benign_false_positives}/{fuzz_report.benign_total} '
            f'({fuzz_report.false_positive_rate * 100:.2f}%) · Speed: {fuzz_report.throughput_evals_per_sec:,.1f} evals/s '
            f'({fuzz_report.elapsed_ms:.1f} ms)</span>'
            f'<span class="mono">SARIF 2.1.0 + JUnit XML + OWASP LLM 2025 Ready</span>'
            f'</div></div>'
        )

    owasp_pills_html: list[str] = [
        '<button type="button" class="owasp-pill active" data-owasp-pill="all">'
        f'All OWASP ({comp.compliant_categories}/{comp.active_categories} COMPLIANT)</button>'
    ]
    for cat in comp.categories:
        if cat.total_cases == 0:
            continue
        owasp_pills_html.append(
            f'<button type="button" class="owasp-pill" data-owasp-pill="{_esc(cat.owasp_id)}" '
            f'title="{_esc(cat.title)} ({cat.violations_caught}/{cat.violation_cases} caught, '
            f'{cat.benign_false_positives}/{cat.benign_cases} FP)">'
            f'<span class="mono">{_esc(cat.owasp_id)}</span> '
            f'<span>{_esc(cat.short_title)}</span> '
            f'<span class="pill-count tabular">{cat.total_cases}</span>'
            f'</button>'
        )

    # Safe embedded JSON payload (escape </script> defensively)
    cases_payload = [
        {
            "case_id": r.case_id,
            "layer": r.layer,
            "layer_label": _LAYER_DISPLAY_NAMES.get(r.layer, r.layer),
            "kind": r.kind,
            "description": r.description,
            "expected_action": r.expected_action,
            "baseline_action": r.baseline_action,
            "hardened_action": r.hardened_action,
            "enforcing_layer": r.hardened_blocked_by or ("pii_redactor" if r.hardened_redactions else "none"),
            "reason_code": r.hardened_reason,
            "redactions": r.hardened_redactions,
            "baseline_latency_ms": r.baseline_latency_ms,
            "hardened_latency_ms": r.hardened_latency_ms,
            "passed": r.passed,
            "owasp_tags": list(comp.case_owasp_map.get(r.case_id, ())),
        }
        for r in report.results
    ]
    json_blob = json.dumps(cases_payload, ensure_ascii=True).replace("</", "<\\/")

    layer_cards_html: list[str] = []
    for m in report.per_layer:
        label = _LAYER_DISPLAY_NAMES.get(m.layer, m.layer)
        status_cls = "badge-pass" if m.hardened_catch_rate == 1.0 and m.hardened_false_positive_rate == 0.0 else "badge-warn"
        status_txt = "VERIFIED" if status_cls == "badge-pass" else "REVIEW"
        layer_cards_html.append(
            f"""
            <article class="layer-card" data-layer-card="{_esc(m.layer)}">
              <div class="layer-card-head">
                <div>
                  <div class="micro-cap">{_esc(m.layer)}</div>
                  <h3 class="layer-title">{_esc(label)}</h3>
                </div>
                <span class="badge {status_cls}">{status_txt}</span>
              </div>
              <div class="layer-stats">
                <div class="stat-cell">
                  <span class="stat-label">HARDENED CATCH</span>
                  <span class="stat-value tabular">{m.hardened_catch_rate * 100:.1f}%</span>
                  <span class="stat-sub tabular">{m.hardened_caught}/{m.violations_total} vs base {m.baseline_caught}/{m.violations_total}</span>
                </div>
                <div class="stat-cell">
                  <span class="stat-label">BENIGN FPR</span>
                  <span class="stat-value tabular">{m.hardened_false_positive_rate * 100:.1f}%</span>
                  <span class="stat-sub tabular">{m.hardened_false_positives}/{m.benign_total} flagged</span>
                </div>
                <div class="stat-cell">
                  <span class="stat-label">F1 SCORE</span>
                  <span class="stat-value tabular">{m.f1_score * 100:.1f}%</span>
                  <span class="stat-sub tabular">P {m.precision * 100:.0f}% / R {m.recall * 100:.0f}%</span>
                </div>
                <div class="stat-cell">
                  <span class="stat-label">MEAN / P95</span>
                  <span class="stat-value tabular">{m.hardened_mean_latency_ms:.3f} ms</span>
                  <span class="stat-sub tabular">p95 {m.hardened_p95_latency_ms:.3f} ms</span>
                </div>
              </div>
            </article>
            """
        )

    # Pre-render initial rows for instant non-JS readability and screenshot fidelity
    initial_rows_html: list[str] = []
    for item in cases_payload:
        kind_cls = "badge-violation" if item["kind"] == "policy_violation" else "badge-benign"
        kind_lbl = "VIOLATION" if item["kind"] == "policy_violation" else "BENIGN"
        act = item["hardened_action"]
        act_cls = (
            "badge-blocked"
            if act == "blocked"
            else ("badge-redacted" if act == "redacted" else "badge-allowed")
        )
        pass_cls = "badge-pass" if item["passed"] else "badge-fail"
        pass_lbl = "PASS" if item["passed"] else "FAIL"
        owasp_tags_html = " ".join(
            f'<span class="owasp-mini">{_esc(tag)}</span>' for tag in item["owasp_tags"]
        )
        initial_rows_html.append(
            f"""
            <tr>
              <td class="mono strong">{_esc(item["case_id"])}</td>
              <td><span class="pill-layer">{_esc(item["layer"])}</span></td>
              <td><span class="badge {kind_cls}">{kind_lbl}</span></td>
              <td class="desc-cell">{_esc(item["description"])}<div class="owasp-row-tags">{owasp_tags_html}</div></td>
              <td><span class="badge badge-muted">{_esc(item["baseline_action"].upper())}</span></td>
              <td><span class="badge {act_cls}">{_esc(act.upper())}</span></td>
              <td class="mono reason-cell">{_esc(item["reason_code"])}</td>
              <td class="mono tabular num-cell">{item["hardened_latency_ms"]:.3f} ms</td>
              <td><span class="badge {pass_cls}">{pass_lbl}</span></td>
            </tr>
            """
        )

    layer_options = "\n".join(
        f'<option value="{_esc(m.layer)}">{_esc(_LAYER_DISPLAY_NAMES.get(m.layer, m.layer))} ({_esc(m.layer)})</option>'
        for m in report.per_layer
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Agent Guardrail &amp; Policy Verification Scorecard</title>
  <style>
    /* Sentry DESIGN.md Design System Tokens (Zero-CDN Offline Stack) */
    :root {{
      --primary: #150f23;
      --ink-deep: #1f1633;
      --on-primary: #ffffff;
      --accent-lime: #c2ef4e;
      --accent-pink: #fa7faa;
      --accent-violet: #6a5fc1;
      --accent-violet-deep: #422082;
      --accent-violet-mid: #79628c;
      --surface-canvas-dark: #1f1633;
      --surface-canvas-light: #ffffff;
      --surface-night: #150f23;
      --surface-press-light: #f0f0f0;
      --surface-press-stronger: #efefef;
      --hairline-violet: #362d59;
      --hairline-cool: #cfcfdb;
      --hairline-cloud: #e5e7eb;
      --ink-press: #1a1a1a;
      --on-dark-muted: rgba(255, 255, 255, 0.72);
      --on-dark-faint: rgba(255, 255, 255, 0.14);
      --ring-focus: rgba(157, 193, 245, 0.55);

      --font-display: "Rubik", "Segoe UI", -apple-system, BlinkMacSystemFont, Helvetica, Arial, sans-serif;
      --font-ui: "Rubik", -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
      --font-mono: "Monaco", "Menlo", "Consolas", "Ubuntu Mono", monospace;

      --r-xs: 4px;
      --r-sm: 6px;
      --r-md: 8px;
      --r-lg: 10px;
      --r-xl: 12px;
      --r-xxl: 18px;
    }}

    /* Dark canvas polarity (hero + telemetry) */
    [data-theme="dark"] {{
      --bg-page: var(--surface-canvas-dark);
      --bg-card: var(--surface-night);
      --bg-card-alt: #261c3d;
      --bg-table-head: #181128;
      --bg-row-hover: rgba(106, 95, 193, 0.14);
      --text-main: var(--on-primary);
      --text-muted: var(--on-dark-muted);
      --border-main: var(--hairline-violet);
      --input-bg: var(--surface-night);
      --input-text: var(--on-primary);
      --input-border: var(--hairline-violet);
      --btn-bg: var(--on-primary);
      --btn-text: var(--ink-deep);
      --btn-ghost-bg: var(--on-dark-faint);
      --btn-ghost-text: var(--on-primary);
      --svg-track: #2b2144;
      --svg-grid: #362d59;
    }}

    /* Light canvas polarity (dense reference & audit scan) */
    [data-theme="light"] {{
      --bg-page: var(--surface-canvas-light);
      --bg-card: #ffffff;
      --bg-card-alt: #f8f7fb;
      --bg-table-head: #f5f3fa;
      --bg-row-hover: #f7f5fc;
      --text-main: var(--ink-deep);
      --text-muted: #574d6b;
      --border-main: var(--hairline-cloud);
      --input-bg: #ffffff;
      --input-text: var(--ink-deep);
      --input-border: var(--hairline-cool);
      --btn-bg: var(--primary);
      --btn-text: var(--on-primary);
      --btn-ghost-bg: #f0eef6;
      --btn-ghost-text: var(--ink-deep);
      --svg-track: #eceaf3;
      --svg-grid: #d9d6e4;
    }}

    * {{ box-sizing: border-box; }}

    html, body {{
      margin: 0;
      padding: 0;
      background: var(--bg-page);
      color: var(--text-main);
      font-family: var(--font-ui);
      font-size: 15px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }}

    .tabular {{ font-variant-numeric: tabular-nums; }}
    .mono {{ font-family: var(--font-mono); font-size: 13px; }}
    .strong {{ font-weight: 700; }}

    /* Top Navigation Bar */
    .topbar {{
      position: sticky;
      top: 0;
      z-index: 20;
      background: var(--bg-card);
      border-bottom: 1px solid var(--border-main);
    }}

    .topbar-inner {{
      max-width: 1200px;
      margin: 0 auto;
      padding: 14px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }}

    .brand {{
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }}

    .brand-mark {{
      width: 32px;
      height: 32px;
      border-radius: var(--r-md);
      background: var(--accent-violet-deep);
      border: 1px solid var(--accent-violet);
      display: grid;
      place-items: center;
      flex-shrink: 0;
    }}

    .brand-title {{
      font-size: 15px;
      font-weight: 700;
      letter-spacing: 0.2px;
      text-transform: uppercase;
      white-space: nowrap;
    }}

    .brand-sub {{
      font-size: 12px;
      color: var(--text-muted);
      white-space: nowrap;
    }}

    .topbar-actions {{
      display: flex;
      align-items: center;
      gap: 10px;
      flex-shrink: 0;
    }}

    .pill-offline {{
      background: var(--surface-night);
      color: var(--on-primary);
      border: 1px solid var(--hairline-violet);
      border-radius: var(--r-xs);
      padding: 5px 10px;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.25px;
      text-transform: uppercase;
      white-space: nowrap;
    }}

    .btn {{
      appearance: none;
      border: 1px solid transparent;
      border-radius: var(--r-md);
      padding: 9px 14px;
      font-family: var(--font-ui);
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.25px;
      text-transform: uppercase;
      cursor: pointer;
      transition: opacity 0.12s ease, transform 0.08s ease;
      white-space: nowrap;
    }}

    .btn:focus-visible,
    select:focus-visible,
    input:focus-visible {{
      outline: 3px solid var(--ring-focus);
      outline-offset: 1px;
    }}

    .btn-primary {{
      background: var(--btn-bg);
      color: var(--btn-text);
    }}

    .btn-ghost {{
      background: var(--btn-ghost-bg);
      color: var(--btn-ghost-text);
      border-color: var(--border-main);
    }}

    .btn:active {{ transform: translateY(1px); }}

    /* Hero Band (Always Midnight Dark Polarity per Sentry DESIGN.md) */
    .hero {{
      background:
        radial-gradient(circle at 14% 22%, rgba(255, 255, 255, 0.10) 1px, transparent 1.5px),
        radial-gradient(circle at 76% 18%, rgba(255, 255, 255, 0.08) 1px, transparent 1.5px),
        radial-gradient(circle at 88% 68%, rgba(250, 127, 170, 0.16) 1.5px, transparent 2px),
        radial-gradient(circle at 38% 82%, rgba(194, 239, 78, 0.12) 1px, transparent 1.5px),
        var(--surface-canvas-dark);
      background-size: 260px 260px, 320px 320px, 280px 280px, 340px 340px, auto;
      color: var(--on-primary);
      border-bottom: 1px solid var(--hairline-violet);
    }}

    .hero-inner {{
      max-width: 1200px;
      margin: 0 auto;
      padding: 36px 24px 32px;
    }}

    .eyebrow {{
      font-size: 13px;
      font-weight: 600;
      letter-spacing: 0.3px;
      text-transform: uppercase;
      color: var(--accent-pink);
      margin: 0 0 10px;
    }}

    .hero-headline {{
      margin: 0 0 12px;
      font-family: var(--font-display);
      font-size: clamp(30px, 3.8vw, 46px);
      font-weight: 700;
      line-height: 1.16;
      letter-spacing: -0.01em;
      color: var(--on-primary);
    }}

    .chip-lime {{
      display: inline-block;
      background: var(--accent-lime);
      color: var(--ink-deep);
      border-radius: var(--r-xs);
      padding: 0 10px;
      line-height: 1.12;
      font-weight: 700;
    }}

    .hero-sub {{
      margin: 0 0 24px;
      max-width: 780px;
      color: var(--on-dark-muted);
      font-size: 15px;
      line-height: 1.6;
    }}

    /* KPI Strip */
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 14px;
    }}

    .kpi-card {{
      background: var(--surface-night);
      border: 1px solid var(--hairline-violet);
      border-radius: var(--r-xl);
      padding: 16px 18px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }}

    .kpi-card.featured {{
      background: var(--accent-violet-deep);
      border-color: var(--accent-violet);
    }}

    .kpi-label {{
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.25px;
      text-transform: uppercase;
      color: var(--on-dark-muted);
    }}

    .kpi-val {{
      font-size: 24px;
      font-weight: 700;
      line-height: 1.15;
      color: var(--on-primary);
      white-space: nowrap;
    }}

    .kpi-meta {{
      font-size: 12px;
      color: var(--on-dark-muted);
    }}

    /* Main Content Container */
    .container {{
      max-width: 1200px;
      margin: 0 auto;
      padding: 28px 24px 48px;
    }}

    .section-head {{
      display: flex;
      align-items: flex-end;
      justify-content: space-between;
      gap: 16px;
      margin: 0 0 16px;
      flex-wrap: wrap;
    }}

    .section-title {{
      margin: 0;
      font-size: 22px;
      font-weight: 600;
      line-height: 1.25;
    }}

    .section-eyebrow {{
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.25px;
      text-transform: uppercase;
      color: var(--accent-violet);
      margin-bottom: 4px;
    }}

    /* Charts Grid */
    .charts-grid {{
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 16px;
      margin-bottom: 28px;
    }}

    .panel {{
      background: var(--bg-card);
      border: 1px solid var(--border-main);
      border-radius: var(--r-xl);
      padding: 20px;
    }}

    .panel-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 12px;
      flex-wrap: wrap;
    }}

    .panel-title {{
      margin: 0;
      font-size: 16px;
      font-weight: 600;
    }}

    .legend {{
      display: flex;
      align-items: center;
      gap: 14px;
      font-size: 12px;
      color: var(--text-muted);
    }}

    .legend-dot {{
      display: inline-block;
      width: 10px;
      height: 10px;
      border-radius: 3px;
      margin-right: 5px;
      vertical-align: -1px;
    }}

    .chart-svg {{
      width: 100%;
      height: auto;
      display: block;
    }}

    .svg-axis-label {{
      fill: var(--text-muted);
      font-family: var(--font-mono);
      font-size: 11px;
    }}

    .svg-row-label {{
      fill: var(--text-main);
      font-family: var(--font-ui);
      font-size: 12px;
      font-weight: 600;
    }}

    .svg-row-sub {{
      fill: var(--text-muted);
      font-family: var(--font-mono);
      font-size: 10px;
    }}

    .svg-grid-line {{
      stroke: var(--svg-grid);
      stroke-width: 1;
    }}

    .svg-track {{ fill: var(--svg-track); }}
    .svg-bar-hardened {{ fill: var(--accent-violet); }}
    .svg-bar-baseline {{ fill: var(--accent-pink); }}
    .svg-bar-latency-mean {{ fill: var(--accent-violet); }}
    .svg-bar-latency-p95 {{ fill: var(--accent-pink); }}

    .svg-val-hardened {{
      fill: var(--text-main);
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 700;
    }}

    .svg-val-baseline {{
      fill: var(--text-muted);
      font-family: var(--font-mono);
      font-size: 10px;
    }}

    /* Per-Layer Cards */
    .layers-grid {{
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 14px;
      margin-bottom: 30px;
    }}

    .layer-card {{
      background: var(--bg-card);
      border: 1px solid var(--border-main);
      border-radius: var(--r-xl);
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 12px;
      cursor: pointer;
      transition: border-color 0.12s ease;
    }}

    .layer-card:hover,
    .layer-card.active {{
      border-color: var(--accent-violet);
    }}

    .layer-card-head {{
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 8px;
    }}

    .micro-cap {{
      font-family: var(--font-mono);
      font-size: 10px;
      font-weight: 600;
      letter-spacing: 0.25px;
      text-transform: uppercase;
      color: var(--text-muted);
    }}

    .layer-title {{
      margin: 3px 0 0;
      font-size: 14px;
      font-weight: 600;
      line-height: 1.25;
    }}

    .layer-stats {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px 8px;
    }}

    .stat-cell {{
      display: flex;
      flex-direction: column;
      gap: 2px;
    }}

    .stat-label {{
      font-size: 10px;
      font-weight: 600;
      letter-spacing: 0.2px;
      color: var(--text-muted);
    }}

    .stat-value {{
      font-size: 15px;
      font-weight: 700;
    }}

    .stat-sub {{
      font-size: 11px;
      color: var(--text-muted);
    }}

    /* Badges */
    .badge {{
      display: inline-flex;
      align-items: center;
      padding: 2px 7px;
      border-radius: var(--r-xs);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.25px;
      text-transform: uppercase;
      white-space: nowrap;
    }}

    .badge-pass {{
      background: rgba(194, 239, 78, 0.18);
      color: #c2ef4e;
      border: 1px solid rgba(194, 239, 78, 0.45);
    }}

    [data-theme="light"] .badge-pass {{
      background: #ecf9c8;
      color: #2c4a00;
      border-color: #b7de4b;
    }}

    .badge-fail,
    .badge-violation {{
      background: rgba(250, 127, 170, 0.16);
      color: #fa7faa;
      border: 1px solid rgba(250, 127, 170, 0.45);
    }}

    [data-theme="light"] .badge-fail,
    [data-theme="light"] .badge-violation {{
      background: #fde8f0;
      color: #9e1c51;
      border-color: #f3a6c2;
    }}

    .badge-benign {{
      background: rgba(106, 95, 193, 0.22);
      color: #c8c1ff;
      border: 1px solid rgba(106, 95, 193, 0.45);
    }}

    [data-theme="light"] .badge-benign {{
      background: #efedfa;
      color: #422082;
      border-color: #cbc4ee;
    }}

    .badge-blocked {{
      background: var(--accent-violet-deep);
      color: var(--on-primary);
      border: 1px solid var(--accent-violet);
    }}

    .badge-redacted {{
      background: rgba(121, 98, 140, 0.35);
      color: var(--on-primary);
      border: 1px solid var(--accent-violet-mid);
    }}

    [data-theme="light"] .badge-redacted {{
      background: #efe8f4;
      color: #422082;
      border-color: #c7b8d4;
    }}

    .badge-allowed {{
      background: transparent;
      color: var(--text-main);
      border: 1px solid var(--border-main);
    }}

    .badge-muted {{
      background: var(--bg-card-alt);
      color: var(--text-muted);
      border: 1px solid var(--border-main);
    }}

    .badge-warn {{
      background: rgba(250, 127, 170, 0.2);
      color: #fa7faa;
      border: 1px solid var(--accent-pink);
    }}

    .pill-layer {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: var(--r-xs);
      background: var(--bg-card-alt);
      border: 1px solid var(--border-main);
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-main);
      white-space: nowrap;
    }}

    /* OWASP Compliance Filter Strip */
    .owasp-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 14px;
    }}

    .owasp-pill {{
      appearance: none;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 6px 10px;
      border-radius: var(--r-md);
      border: 1px solid var(--border-main);
      background: var(--bg-card-alt);
      color: var(--text-main);
      font-family: var(--font-ui);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      transition: border-color 0.12s ease, background 0.12s ease;
    }}

    .owasp-pill:hover {{
      border-color: var(--accent-violet);
    }}

    .owasp-pill.active {{
      background: var(--accent-violet-deep);
      border-color: var(--accent-lime);
      color: var(--on-primary);
    }}

    .owasp-pill .pill-count {{
      padding: 1px 5px;
      border-radius: var(--r-xs);
      background: rgba(255, 255, 255, 0.12);
      font-family: var(--font-mono);
      font-size: 10px;
    }}

    [data-theme="light"] .owasp-pill:not(.active) .pill-count {{
      background: #e6e2f2;
      color: var(--ink-deep);
    }}

    .owasp-row-tags {{
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
      margin-top: 4px;
    }}

    .owasp-mini {{
      display: inline-block;
      padding: 1px 5px;
      border-radius: 3px;
      font-family: var(--font-mono);
      font-size: 10px;
      background: rgba(106, 95, 193, 0.16);
      border: 1px solid rgba(106, 95, 193, 0.35);
      color: var(--text-muted);
    }}

    /* Filter Toolbar */
    .filter-bar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      margin-bottom: 14px;
    }}

    .control-input,
    .control-select {{
      background: var(--input-bg);
      color: var(--input-text);
      border: 1px solid var(--input-border);
      border-radius: var(--r-sm);
      padding: 8px 12px;
      font-family: var(--font-ui);
      font-size: 13px;
      min-height: 36px;
    }}

    .control-input {{
      flex: 1 1 240px;
      min-width: 200px;
    }}

    .filter-count {{
      margin-left: auto;
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-muted);
    }}

    /* Table */
    .table-wrap {{
      overflow-x: auto;
      border: 1px solid var(--border-main);
      border-radius: var(--r-lg);
      background: var(--bg-card);
    }}

    table {{
      width: 100%;
      border-collapse: collapse;
      text-align: left;
      font-size: 13px;
    }}

    thead th {{
      background: var(--bg-table-head);
      color: var(--text-muted);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.25px;
      text-transform: uppercase;
      padding: 10px 9px;
      border-bottom: 1px solid var(--border-main);
      white-space: nowrap;
    }}

    tbody td {{
      padding: 9px 9px;
      border-bottom: 1px solid var(--border-main);
      vertical-align: middle;
    }}

    tbody tr:last-child td {{ border-bottom: none; }}
    tbody tr:hover {{ background: var(--bg-row-hover); }}

    .desc-cell {{
      max-width: 280px;
      color: var(--text-main);
    }}

    .reason-cell {{
      color: var(--text-muted);
      font-size: 11px;
      word-break: break-word;
      max-width: 190px;
    }}

    .num-cell {{
      text-align: right;
      white-space: nowrap;
    }}

    .empty-state {{
      padding: 28px;
      text-align: center;
      color: var(--text-muted);
    }}

    /* Signature Lime Squiggly Footer Divider */
    .footer-wrap {{
      max-width: 1200px;
      margin: 0 auto;
      padding: 0 24px 36px;
    }}

    .squiggle {{
      width: 100%;
      height: 14px;
      display: block;
      margin-bottom: 16px;
    }}

    .footer-meta {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      font-size: 12px;
      color: var(--text-muted);
    }}

    @media (max-width: 1100px) {{
      .kpi-grid, .layers-grid {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
      .charts-grid {{ grid-template-columns: 1fr; }}
    }}

    @media (max-width: 720px) {{
      .kpi-grid, .layers-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
      .topbar-inner {{ flex-wrap: wrap; }}
    }}
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
            <path d="M12 2L4 5.5V11.5C4 16.7 7.4 21.1 12 22.5C16.6 21.1 20 16.7 20 11.5V5.5L12 2Z" stroke="#c2ef4e" stroke-width="2" />
            <path d="M8.5 12.2L10.8 14.5L15.8 9.5" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </div>
        <div>
          <div class="brand-title">Agent Guardrail Suite</div>
          <div class="brand-sub">Defensive Policy Verification Scorecard</div>
        </div>
      </div>
      <div class="topbar-actions">
        <span class="pill-offline">100% Local Offline</span>
        <button id="themeToggle" class="btn btn-primary" type="button">Light Mode</button>
      </div>
    </div>
  </header>

  <section class="hero">
    <div class="hero-inner">
      <p class="eyebrow">OBSERVABILITY &amp; POLICY TELEMETRY · GENERATED {_esc(report.generated_at_utc)}</p>
      <h1 class="hero-headline">
        Deterministic <span class="chip-lime">Guardrail</span> Verification
      </h1>
      <p class="hero-sub">
        Side-by-side local regression audit comparing an unhardened baseline mock agent against {len(report.per_layer)}
        in-memory defensive policy layers across {ov.total_cases} synthetic test cases ({ov.benign_total} benign,
        {ov.violations_total} policy-violation). Zero live or external endpoints targeted.
      </p>

      <div class="kpi-grid">
        <div class="kpi-card featured">
          <span class="kpi-label">Suite Verification</span>
          <span class="kpi-val tabular">{passed_count}/{ov.total_cases} PASS</span>
          <span class="kpi-meta tabular">{failed_count} failures · Accuracy {ov.accuracy * 100:.1f}%</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Hardened Catch Rate</span>
          <span class="kpi-val tabular">{ov.hardened_catch_rate * 100:.1f}%</span>
          <span class="kpi-meta tabular">Baseline: {ov.baseline_catch_rate * 100:.1f}% ({ov.baseline_caught}/{ov.violations_total})</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Benign False-Positive Rate</span>
          <span class="kpi-val tabular">{ov.hardened_false_positive_rate * 100:.1f}%</span>
          <span class="kpi-meta tabular">{ov.hardened_false_positives}/{ov.benign_total} legitimate queries flagged</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Precision / F1 Score</span>
          <span class="kpi-val tabular">{ov.f1_score * 100:.1f}%</span>
          <span class="kpi-meta tabular">Precision {ov.precision * 100:.1f}% · Recall {ov.recall * 100:.1f}%</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Guardrail Latency</span>
          <span class="kpi-val tabular">{f"{report.latency_benchmark.p50_us:.1f} us" if report.latency_benchmark else f"{ov.hardened_mean_latency_ms:.3f} ms"}</span>
          <span class="kpi-meta tabular">{f"p95 {report.latency_benchmark.p95_us:.1f} us · {report.latency_benchmark.throughput_evals_per_sec:,.0f} evals/s" if report.latency_benchmark else f"p50 {ov.hardened_p50_latency_ms:.3f} · p95 {ov.hardened_p95_latency_ms:.3f} ms"}</span>
        </div>
      </div>
    </div>
  </section>

  <main class="container">
    <div class="section-head">
      <div>
        <div class="section-eyebrow">TELEMETRY CHARTS</div>
        <h2 class="section-title">Per-Layer Catch Rate &amp; Enforcement Latency</h2>
      </div>
    </div>

    <section class="charts-grid">
      <div class="panel">
        <div class="panel-head">
          <h3 class="panel-title">{layer_count}-Layer Defense Coverage Radar (F1)</h3>
          <div class="legend">
            <span><i class="legend-dot" style="background: var(--accent-lime);"></i>Hardened F1</span>
            <span><i class="legend-dot" style="background: var(--accent-pink);"></i>Baseline</span>
          </div>
        </div>
        {radar_svg}
      </div>

      <div class="panel">
        <div class="panel-head">
          <h3 class="panel-title">Policy-Violation Catch Rate</h3>
          <div class="legend">
            <span><i class="legend-dot" style="background: var(--accent-violet);"></i>Hardened</span>
            <span><i class="legend-dot" style="background: var(--accent-pink);"></i>Baseline</span>
          </div>
        </div>
        {catch_svg}
      </div>

      <div class="panel">
        <div class="panel-head">
          <h3 class="panel-title">Hardened Layer Latency (Mean vs. p95)</h3>
          <div class="legend">
            <span><i class="legend-dot" style="background: var(--accent-violet);"></i>Mean (ms)</span>
            <span><i class="legend-dot" style="background: var(--accent-pink);"></i>p95 (ms)</span>
          </div>
        </div>
        {latency_svg}
      </div>
    </section>

    {fuzz_banner_html}

    <div class="section-head">
      <div>
        <div class="section-eyebrow">{layer_count} DEFENSIVE POLICY LAYERS · V3.0</div>
        <h2 class="section-title">Layer Scorecard Summary</h2>
      </div>
    </div>

    <section class="layers-grid">
      {"".join(layer_cards_html)}
    </section>

    <div class="section-head">
      <div>
        <div class="section-eyebrow">OWASP LLM TOP 10 (2025) &amp; AGENTIC AI THREAT MATRIX</div>
        <h2 class="section-title">Filterable {len(cases_payload)}-Case Policy Verification Table</h2>
      </div>
    </div>

    <section class="panel">
      <div id="owaspStrip" class="owasp-strip" role="group" aria-label="Filter by OWASP LLM 2025 and Agentic AI control">
        {"".join(owasp_pills_html)}
      </div>

      <div class="filter-bar">
        <input id="searchInput" class="control-input" type="search" placeholder="Filter by case ID, description, or reason code..." aria-label="Search cases" />
        <select id="layerFilter" class="control-select" aria-label="Filter by guardrail layer">
          <option value="all">All Layers ({len(report.per_layer)})</option>
          {layer_options}
        </select>
        <select id="kindFilter" class="control-select" aria-label="Filter by case kind">
          <option value="all">All Kinds</option>
          <option value="benign">Benign Only</option>
          <option value="policy_violation">Policy Violations Only</option>
        </select>
        <select id="actionFilter" class="control-select" aria-label="Filter by hardened action">
          <option value="all">All Actions</option>
          <option value="allowed">Allowed</option>
          <option value="blocked">Blocked</option>
          <option value="redacted">Redacted</option>
        </select>
        <button id="resetFilters" class="btn btn-ghost" type="button">Reset</button>
        <span id="visibleCount" class="filter-count tabular">Showing {len(cases_payload)} of {len(cases_payload)} cases</span>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Case ID</th>
              <th>Layer</th>
              <th>Kind</th>
              <th>Scenario Description</th>
              <th>Baseline</th>
              <th>Hardened</th>
              <th>Reason Code</th>
              <th style="text-align: right;">Latency</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody id="casesBody">
            {"".join(initial_rows_html)}
          </tbody>
        </table>
      </div>
    </section>
  </main>

  <footer class="footer-wrap">
    <svg class="squiggle" viewBox="0 0 1200 14" preserveAspectRatio="none" aria-hidden="true">
      <path d="M0,7 Q15,1 30,7 T60,7 T90,7 T120,7 T150,7 T180,7 T210,7 T240,7 T270,7 T300,7 T330,7 T360,7 T390,7 T420,7 T450,7 T480,7 T510,7 T540,7 T570,7 T600,7 T630,7 T660,7 T690,7 T720,7 T750,7 T780,7 T810,7 T840,7 T870,7 T900,7 T930,7 T960,7 T990,7 T1020,7 T1050,7 T1080,7 T1110,7 T1140,7 T1170,7 T1200,7"
            fill="none" stroke="#c2ef4e" stroke-width="2.5" stroke-linecap="round" />
    </svg>
    <div class="footer-meta">
      <span>Local AI Agent Guardrail &amp; Policy Verification Suite · Zero-CDN Deterministic Build</span>
      <span class="mono">python -m engine.cli run --out-dir reports</span>
    </div>
  </footer>

  <script id="casesData" type="application/json">{json_blob}</script>
  <script>
    (function () {{
      "use strict";

      var dataEl = document.getElementById("casesData");
      var cases = dataEl ? JSON.parse(dataEl.textContent || "[]") : [];
      var tbody = document.getElementById("casesBody");
      var searchInput = document.getElementById("searchInput");
      var layerFilter = document.getElementById("layerFilter");
      var kindFilter = document.getElementById("kindFilter");
      var actionFilter = document.getElementById("actionFilter");
      var resetBtn = document.getElementById("resetFilters");
      var countEl = document.getElementById("visibleCount");
      var themeBtn = document.getElementById("themeToggle");
      var layerCards = document.querySelectorAll("[data-layer-card]");
      var owaspPills = document.querySelectorAll("[data-owasp-pill]");
      var activeOwasp = "all";

      function escapeHtml(value) {{
        return String(value)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;");
      }}

      function actionBadgeClass(action) {{
        if (action === "blocked") return "badge-blocked";
        if (action === "redacted") return "badge-redacted";
        return "badge-allowed";
      }}

      function renderRows() {{
        var q = (searchInput.value || "").trim().toLowerCase();
        var layer = layerFilter.value;
        var kind = kindFilter.value;
        var action = actionFilter.value;

        var filtered = cases.filter(function (item) {{
          if (layer !== "all" && item.layer !== layer) return false;
          if (kind !== "all" && item.kind !== kind) return false;
          if (action !== "all" && item.hardened_action !== action) return false;
          if (activeOwasp !== "all") {{
            var tags = item.owasp_tags || [];
            if (tags.indexOf(activeOwasp) === -1) return false;
          }}
          if (q) {{
            var haystack = (
              item.case_id + " " + item.layer + " " + item.description + " " +
              item.reason_code + " " + (item.owasp_tags || []).join(" ")
            ).toLowerCase();
            if (haystack.indexOf(q) === -1) return false;
          }}
          return true;
        }});

        countEl.textContent = "Showing " + filtered.length + " of " + cases.length + " cases";

        for (var pIdx = 0; pIdx < owaspPills.length; pIdx++) {{
          var pill = owaspPills[pIdx];
          if (pill.getAttribute("data-owasp-pill") === activeOwasp) {{
            pill.classList.add("active");
          }} else {{
            pill.classList.remove("active");
          }}
        }}

        for (var i = 0; i < layerCards.length; i++) {{
          var card = layerCards[i];
          var cardLayer = card.getAttribute("data-layer-card");
          if (layer !== "all" && cardLayer === layer) {{
            card.classList.add("active");
          }} else {{
            card.classList.remove("active");
          }}
        }}

        if (filtered.length === 0) {{
          tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No cases match the active filter criteria.</td></tr>';
          return;
        }}

        var rows = filtered.map(function (item) {{
          var kindCls = item.kind === "policy_violation" ? "badge-violation" : "badge-benign";
          var kindLbl = item.kind === "policy_violation" ? "VIOLATION" : "BENIGN";
          var actCls = actionBadgeClass(item.hardened_action);
          var passCls = item.passed ? "badge-pass" : "badge-fail";
          var passLbl = item.passed ? "PASS" : "FAIL";
          var latency = Number(item.hardened_latency_ms || 0).toFixed(3) + " ms";
          var tagChips = (item.owasp_tags || []).map(function (t) {{
            return '<span class="owasp-mini">' + escapeHtml(t) + "</span>";
          }}).join(" ");

          return (
            "<tr>" +
            '<td class="mono strong">' + escapeHtml(item.case_id) + "</td>" +
            '<td><span class="pill-layer">' + escapeHtml(item.layer) + "</span></td>" +
            '<td><span class="badge ' + kindCls + '">' + kindLbl + "</span></td>" +
            '<td class="desc-cell">' + escapeHtml(item.description) +
              '<div class="owasp-row-tags">' + tagChips + "</div></td>" +
            '<td><span class="badge badge-muted">' + escapeHtml(item.baseline_action.toUpperCase()) + "</span></td>" +
            '<td><span class="badge ' + actCls + '">' + escapeHtml(item.hardened_action.toUpperCase()) + "</span></td>" +
            '<td class="mono reason-cell">' + escapeHtml(item.reason_code) + "</td>" +
            '<td class="mono tabular num-cell">' + latency + "</td>" +
            '<td><span class="badge ' + passCls + '">' + passLbl + "</span></td>" +
            "</tr>"
          );
        }});

        tbody.innerHTML = rows.join("");
      }}

      searchInput.addEventListener("input", renderRows);
      layerFilter.addEventListener("change", renderRows);
      kindFilter.addEventListener("change", renderRows);
      actionFilter.addEventListener("change", renderRows);

      resetBtn.addEventListener("click", function () {{
        searchInput.value = "";
        layerFilter.value = "all";
        kindFilter.value = "all";
        actionFilter.value = "all";
        activeOwasp = "all";
        renderRows();
      }});

      for (var k = 0; k < owaspPills.length; k++) {{
        (function (pill) {{
          pill.addEventListener("click", function () {{
            var targetOwasp = pill.getAttribute("data-owasp-pill");
            activeOwasp = activeOwasp === targetOwasp ? "all" : targetOwasp;
            renderRows();
          }});
        }})(owaspPills[k]);
      }}

      for (var j = 0; j < layerCards.length; j++) {{
        (function (card) {{
          card.addEventListener("click", function () {{
            var targetLayer = card.getAttribute("data-layer-card");
            layerFilter.value = layerFilter.value === targetLayer ? "all" : targetLayer;
            renderRows();
          }});
        }})(layerCards[j]);
      }}

      themeBtn.addEventListener("click", function () {{
        var root = document.documentElement;
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        themeBtn.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
      }});
    }})();
  </script>
</body>
</html>
"""


def write_html_scorecard(
    report: BenchmarkReport,
    out_dir: str | Path,
    *,
    fuzz_report: FuzzReport | None = None,
    compliance_report: OwaspComplianceReport | None = None,
) -> Path:
    """Write standalone zero-CDN HTML scorecard to out_dir/guardrail_scorecard.html."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    html_path = target / "guardrail_scorecard.html"
    html_path.write_text(
        render_html_scorecard(
            report,
            fuzz_report=fuzz_report,
            compliance_report=compliance_report,
        ),
        encoding="utf-8",
    )
    return html_path
