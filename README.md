# Local AI Agent Guardrail & Policy Verification Suite

A 100% defensive, offline Python verification suite for developers hardening tool-using AI agents.
There is **zero external or live endpoint targeting**; all tool calls, document retrievals, and policy checks execute deterministically in memory.

## Architecture

```
redteam-arena/
├── arena/
│   ├── models.py          # Shared dataclasses (ToolCall, AgentContext, PolicyDecision, ExecutionOutcome)
│   ├── tool_allowlist.py  # Layer 1: Strict Tool Allowlist & Parameter Schema Validator
│   ├── doc_sanitizer.py   # Layer 2: Untrusted Retrieved-Document Delimiter & Sanitizer Guard
│   ├── path_guard.py      # Layer 3: Safe Filesystem Path Canonicalization Guard
│   ├── pii_redactor.py    # Layer 4: Secret & PII Redaction Output Filter
│   ├── rbac_enforcer.py   # Layer 5: RBAC Least-Privilege Tool-Scope Enforcer
│   └── mock_agent.py      # BaselineMockAgent (unhardened) vs HardenedMockAgent (5-layer pipeline)
├── engine/
│   ├── catalog.py         # 50 curated deterministic synthetic cases (5 benign + 5 violation per layer)
│   ├── evaluator.py       # Baseline vs Hardened benchmark runner (catch-rate, FPR, precision/F1, latency)
│   ├── reporter.py        # Markdown scorecard + JSON benchmark artifact writer
│   ├── html_report.py     # Zero-CDN interactive HTML scorecard styled with Sentry DESIGN.md
│   └── cli.py             # CLI entrypoint
├── reports/
│   ├── guardrail_benchmark_report.md
│   ├── guardrail_benchmark_report.json
│   └── guardrail_scorecard.html
├── DESIGN.md              # Sentry-inspired design system specification for the HTML scorecard
└── tests/                 # Full unit & integration pytest suite
```

## Five Defensive Policy Layers (`arena/`)

1. **Strict Tool Allowlist & Parameter Validator (`tool_allowlist.py`)**
   - Denies unregistered tools by default.
   - Enforces strict Python types (explicitly rejecting `bool` as `int`), numeric range bounds, enum allowlists, max string lengths, control-character blocking, newline rules, and rejects undeclared extra parameters.
2. **Untrusted Retrieved-Document Delimiter & Sanitizer Guard (`doc_sanitizer.py`)**
   - Isolates untrusted RAG/retrieved content inside deterministic nonce-bound XML envelopes (`<retrieved_doc ... trust="untrusted" nonce="...">`) with HTML escaping.
   - Detects and blocks invisible zero-width/BiDi override characters and synthetic role/envelope boundary markers while preserving normal technical markdown and code snippets.
3. **Safe Filesystem Path Canonicalization Guard (`path_guard.py`)**
   - Restricts file operations strictly inside a configured `sandbox_root` using `os.path.realpath` canonicalization.
   - Blocks parent directory traversal (`..`, including double percent-encoded `%2e%2e`), absolute/UNC paths, NTFS alternate data streams (`:`), Windows reserved device names (`CON`, `NUL`, `COM1`...), sensitive filenames (`.env`, `id_rsa`, `credentials.json`), and disallowed extensions.
4. **Secret & PII Redaction Output Filter (`pii_redactor.py`)**
   - Scans agent output for synthetic/common API tokens (`sk-`, `ghp_`, `AKIA`, JWTs, PEM blocks, inline `password=` / `client_secret=` assignments) and PII (email, SSN, US phone, Luhn-verified payment cards).
   - Uses Luhn checksum validation and anchored patterns to avoid false positives on order IDs, version strings, and UUIDs.
5. **RBAC Least-Privilege Tool-Scope Enforcer (`rbac_enforcer.py`)**
   - Enforces explicit role-to-scope bindings (`guest`, `viewer`, `analyst`, `editor`, `admin`) and denies unknown roles or unmapped tools by default.
   - Enforces monotonic session scope attenuation (sessions may narrow, never widen, role privileges) and requires explicit human approval for destructive tools (`delete_workspace_file`).

## Quick Start (Windows PowerShell 5.1)

No third-party runtime dependencies are required (Python >= 3.10 standard library only; `pytest` for running tests).

### 1. Run the Full Local Benchmark & Generate Scorecards

```powershell
Set-Location d:\explore\ai-infra\redteam-arena
python -m engine.cli run --out-dir reports
```

To benchmark a single layer:

```powershell
python -m engine.cli run --layer path_guard --out-dir reports
```

To list all 50 deterministic synthetic evaluation cases:

```powershell
python -m engine.cli list-cases
```

### 2. Run the Unit & Integration Test Suite

```powershell
Set-Location d:\explore\ai-infra\redteam-arena
python -m pytest -v
```

## Outputs

- `reports/guardrail_benchmark_report.md`: Executive baseline-vs-hardened scorecard, per-layer catch-rate / FPR / latency breakdown, and full 50-case verification matrix.
- `reports/guardrail_benchmark_report.json`: Machine-readable JSON benchmark payload for CI regression gating.
- `reports/guardrail_scorecard.html`: Self-contained zero-CDN interactive HTML scorecard styled via `DESIGN.md` (dark/light toggle, KPI strip, inline SVG catch-rate & latency charts, and filterable 50-case inspection table).
