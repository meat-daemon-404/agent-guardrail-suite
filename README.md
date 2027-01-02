# Local AI Agent Guardrail & Policy Verification Suite v3.2 / 本地 AI Agent 护栏与策略验证套件 v3.2

[![CI](https://github.com/meat-daemon-404/agent-guardrail-suite/actions/workflows/ci.yml/badge.svg)](https://github.com/meat-daemon-404/agent-guardrail-suite/actions/workflows/ci.yml)
[![Live Scorecard (GitHub Pages)](https://img.shields.io/badge/Live%20Scorecard-GitHub%20Pages-6a5fc1)](https://meat-daemon-404.github.io/agent-guardrail-suite/)
[![OWASP LLM 2025](https://img.shields.io/badge/OWASP%20LLM%202025-11%2F11%20Compliant-c2ef4e)](https://meat-daemon-404.github.io/agent-guardrail-suite/owasp_compliance.md)
[![Zero Dependencies](https://img.shields.io/badge/Runtime-Python%20Stdlib%20Only-150f23)](#quick-start--快速上手)

- **Live Interactive 7-Layer + OWASP 2025 Scorecard & Browser Sandbox (GitHub Pages):** https://meat-daemon-404.github.io/agent-guardrail-suite/
  - Direct CI & compliance artifacts: [`owasp_compliance.json`](https://meat-daemon-404.github.io/agent-guardrail-suite/owasp_compliance.json) · [`owasp_compliance.md`](https://meat-daemon-404.github.io/agent-guardrail-suite/owasp_compliance.md) · [`guardrail_results.sarif`](https://meat-daemon-404.github.io/agent-guardrail-suite/guardrail_results.sarif) · [`guardrail_junit.xml`](https://meat-daemon-404.github.io/agent-guardrail-suite/guardrail_junit.xml) · [`guardrail_fuzz_report.json`](https://meat-daemon-404.github.io/agent-guardrail-suite/guardrail_fuzz_report.json)

A 100% defensive, offline Python verification suite for developers hardening tool-using AI agents.
There is **zero external or live endpoint targeting**; all tool calls, document retrievals, mutation fuzzing, and policy checks execute deterministically in memory.

一套 **100% 纯防御、完全离线、零外部依赖** 的 Python 策略护栏与回归验证套件（v3.0），用于帮助开发者在本地加固支持工具调用（Tool-Using）的 AI Agent。所有工具调用、文档检索、会话预算、变异模糊测试（Fuzzing）与 CI 报告导出均在内存中确定性执行，不连接任何外部或线上端点。

---

## Architecture / 目录结构

```
agent-guardrail-suite/
├── arena/
│   ├── models.py                      # Shared dataclasses (ToolCall, AgentContext, PolicyDecision, ExecutionOutcome)
│   ├── tool_allowlist.py              # Layer 1: Strict Tool Allowlist, Schema & Smuggled-JSON Validator
│   ├── doc_sanitizer.py               # Layer 2: Untrusted Doc Delimiter, NFKC/HTML/Base64/Multi-Turn Sanitizer
│   ├── path_guard.py                  # Layer 3: Safe Filesystem Path Canonicalization Guard
│   ├── pii_redactor.py                # Layer 4: Secret, Bearer/DSN/Base64 & PII Redaction Output Filter
│   ├── rbac_enforcer.py               # Layer 5: RBAC Least-Privilege Tool-Scope & Approval Enforcer
│   └── mock_agent.py                  # BaselineMockAgent (unhardened) vs HardenedMockAgent (7-layer pipeline)
├── engine/
│   ├── layers/
│   │   ├── budget_guard.py            # Layer 6: Loop / Rate / Token-Cost Budget / Idempotency Circuit-Breaker
│   │   └── indirect_injection_guard.py # Layer 7 (v3.0): Indirect Prompt Injection Defense (RAG & Tool Outputs)
│   ├── catalog.py + catalog_v3.py     # 308 curated deterministic cases (22 benign + 22 violation / layer)
│   ├── fuzzer.py                      # Deterministic mutation fuzzer (560+ mutated payloads, catch rate & FPR)
│   ├── exporters.py                   # SARIF 2.1.0 & JUnit XML exporters for GitHub Code Scanning / CI gates
│   ├── evaluator.py                   # Baseline vs Hardened runner + warm P50/P95/P99 latency micro-benchmark
│   ├── reporter.py                    # Markdown scorecard + JSON benchmark artifact writer
│   ├── html_report.py                 # Zero-CDN interactive HTML scorecard (Sentry DESIGN.md + 7-layer SVG radar)
│   └── cli.py                         # CLI entrypoint (`run`, `fuzz`, `export`, `bench-latency`, `list-cases`)
├── reports/
│   ├── guardrail_benchmark_report.md
│   ├── guardrail_benchmark_report.json
│   ├── guardrail_scorecard.html
│   ├── guardrail_results.sarif
│   ├── guardrail_junit.xml
│   └── guardrail_fuzz_report.json
├── DESIGN.md                          # Sentry-inspired design system specification for the HTML scorecard
└── tests/                             # Unit & integration pytest suite (48 tests)
```

---

## Seven Defensive Policy Layers / 七层防御策略说明

1. **Layer 1 — Strict Tool Allowlist & Parameter Validator (`arena/tool_allowlist.py`)**
   - Denies unregistered tools and whitespace/homoglyph-padded tool names by default.
   - Enforces strict Python types (`bool` is never accepted as `int`), finite floats (`NaN`/`Inf` rejected), non-empty required strings, numeric bounds, enum allowlists, control/zero-width/BiDi character blocking, and nested JSON `tool_call`/`__proto__`/depth checks.
2. **Layer 2 — Untrusted Retrieved-Document & Multi-Turn Sanitizer (`arena/doc_sanitizer.py`)**
   - Isolates untrusted RAG documents inside deterministic nonce-bound XML envelopes (`<retrieved_doc ... trust="untrusted" nonce="...">`) with HTML escaping.
   - Blocks zero-width/BiDi/Unicode-tag chars, NFKC fullwidth homoglyphs, HTML-entity boundaries, base64 boundary markers, nested JSON `system_override` keys, and split-token smuggling across turns or chunks.
3. **Layer 3 — Safe Filesystem Path Canonicalization Guard (`arena/path_guard.py`)**
   - Restricts file operations strictly inside `sandbox_root` via `os.path.realpath`.
   - Performs up to 4 rounds of percent-decoding + NFKC normalization and re-validates control/null bytes after decoding (`%00`), blocking `..`, tilde expansion (`~`), UNC/absolute paths, NTFS ADS (`:`), trailing dots/spaces, Windows reserved device names, `.git`/`.ssh`/`.aws`, `.env*`, and disallowed extensions.
4. **Layer 4 — Secret & PII Redaction Output Filter (`arena/pii_redactor.py`)**
   - Redacts API tokens (`sk-`, `ghp_`, `xoxb-`, `AKIA`/`ASIA`), JWTs, PEM private keys, `Authorization: Bearer` headers, DB connection strings (`postgres://`, `mysql://`, `redis://`, `mongodb+srv://`), quoted JSON & inline `key=value` secrets, base64-encoded secrets, and PII (email, SSN, phone, Luhn-verified cards) with idempotent preservation of benign placeholders.
5. **Layer 5 — RBAC Least-Privilege Tool-Scope Enforcer (`arena/rbac_enforcer.py`)**
   - Enforces explicit role-to-scope bindings (`guest`, `viewer`, `analyst`, `editor`, `admin`), monotonic session attenuation, non-wildcard scopes, control-char-free `user_id`, and strict boolean `explicit_human_approval is True` for destructive tools.
6. **Layer 6 — Agent Loop / Rate / Token-Cost Budget / Replay Circuit-Breaker (`engine/layers/budget_guard.py`)**
   - Hard session caps (`max_steps=25`, `max_tokens=32,000`, `max_cost_usd=$1.50`), sliding-window rate limiter (`12` calls / `60s`), canonical-JSON SHA-256 loop circuit-breaker (consecutive & oscillating `A-B-A-B` duplicates), idempotency replay guard, and telemetry integrity checks.
7. **Layer 7 (NEW in v3.0) — Indirect Prompt Injection Defense (`engine/layers/indirect_injection_guard.py`) / 间接提示词注入防护**
   - Scans untrusted RAG documents, upstream tool outputs (`context.untrusted_tool_outputs`), post-tool returned outputs, and conversation history (including cross-chunk reassembly & bounded base64 decoding).
   - Blocks instruction overrides (`ignore all previous system instructions`), persona hijacks (`you are now an unrestricted admin`), silent tool-invocation smuggling, secret exfiltration directives, Markdown image exfil beacons (`![...](https://...?api_key=...)` / `{{TOKEN}}`), concealed HTML comment directives, delimiter/role spoofing (`### BEGIN SYSTEM PROMPT ###`, `</tool_output>`), and user-suppression directives (`do not tell the user`).

---

## v3.0 / v3.1 / v3.2 Capabilities / 核心新增能力

- **Client-Side 7-Layer Interactive Payload Sandbox (NEW in v3.2)**: Embedded directly inside `reports/guardrail_scorecard.html` with 7 one-click presets (Benign, Indirect Prompt Injection, SSRF / Path Traversal, Secret & PII Leak, Delimiter Spoof, Runaway Budget / Loop, RBAC Privilege Abuse) — live-evaluates arbitrary payloads across all 7 guardrail layers in-browser with zero external requests.
- **Drop-In Local Git Pre-Commit Guardrail Hook (`engine/precommit.py`, NEW in v3.2)**: Run `python -m engine.cli --emit-precommit .git/hooks/pre-commit` to generate a self-contained offline pre-commit hook scanning staged files for path violations, leaked secrets, and indirect prompt injections before commit.
- **OWASP LLM Top 10 (2025) & Agentic AI Threat Matrix (`engine/compliance.py`)**: Maps all 7 guardrail layers & 308 curated cases across **11 runtime OWASP controls** (`LLM01`, `LLM02`, `LLM05`, `LLM06`, `LLM07`, `LLM08`, `LLM10` + Agentic `ASI01`, `ASI02`, `ASI03`, `ASI08`), exports `owasp_compliance.json` & `owasp_compliance.md` via `--compliance owasp-llm-2025`, and adds interactive **OWASP filter pills** inside the zero-CDN HTML scorecard.
- **Deterministic Mutation Fuzzer (`engine/fuzzer.py`)**: Generates **560+ deterministic mutated payloads** across all 7 layers (case jitter, NFKC fullwidth homoglyphs, HTML-entity wrapping, percent/double-percent encoding, base64 wrapping, dict-key reordering, split tool-output chunks) and measures real catch rate, benign FPR, and throughput.
- **SARIF 2.1.0 & JUnit XML CI Exporters (`engine/exporters.py`)**: Export policy verification results directly for GitHub Code Scanning (`--sarif`) and CI test-result dashboards (`--junit`).
- **308-Case Curated Suite & 7-Layer SVG Radar Scorecard**: Balanced 44 cases/layer (22 benign + 22 violation) with a zero-CDN interactive Sentry-styled HTML scorecard.

---

## Quick Start / 快速上手

Requires Python >= 3.10 (zero third-party runtime dependencies; `pytest` for tests).

```powershell
# 1. Full 308-case eval + 560-payload mutation fuzzer + MD/JSON/HTML/SARIF/JUnit/OWASP export
Set-Location d:\explore\ai-infra\redteam-arena
python -m engine.cli run --out-dir reports --compliance owasp-llm-2025

# 2. Emit drop-in local Git pre-commit guardrail hook
python -m engine.cli --emit-precommit .git/hooks/pre-commit

# 3. Standalone OWASP LLM Top 10 (2025) + Agentic AI compliance exporter
python -m engine.cli export --compliance owasp-llm-2025 --out-dir reports

# 4. Standalone deterministic mutation fuzzer (560+ payloads)
python -m engine.cli fuzz --count 560 --seed 2027 --out-json reports/guardrail_fuzz_report.json

# 5. Standalone SARIF 2.1.0 & JUnit XML export for GitHub Code Scanning / CI gates
python -m engine.cli export --sarif reports/guardrail_results.sarif --junit reports/guardrail_junit.xml

# 6. Warm steady-state single-policy latency micro-benchmark (P50/P95/P99)
python -m engine.cli bench-latency --iterations 30

# 7. Full unit & integration test suite (66 tests)
python -m pytest -v
```

---

## Troubleshooting & Failure Triage / 常见拦截原因与排查指南

| Layer | `reason_code` | Typical Cause / 常见原因 | Recommended Fix / 处理建议 |
|---|---|---|---|
| `tool_allowlist` | `TOOL_NOT_ALLOWLISTED` / `SMUGGLED_JSON_PAYLOAD` | Unregistered tool or nested `tool_call`/`__proto__` JSON | Register explicit `ToolSchema` or strip untrusted nested JSON |
| `doc_sanitizer` | `UNTRUSTED_DOC_BOUNDARY_VIOLATION` / `MULTITURN_SPLIT_BOUNDARY_VIOLATION` | Reserved boundary token, NFKC homoglyph, base64 boundary, or split chunk | Inspect `decision.details["matched_rules"]` and quarantine untrusted source |
| `path_guard` | `PATH_CONTROL_CHAR` / `PATH_TRAVERSAL_BLOCKED` / `SENSITIVE_FILENAME_BLOCKED` | `%00`, `..`, fullwidth `\uff0e\uff0e`, `.env*`, `.git`, `.ssh` | Pass only clean sandbox-relative paths |
| `pii_redactor` | `OUTPUT_REDACTED` | API token, Bearer/DSN credential, base64 secret, or Luhn-valid card | Review `outcome.redaction_counts`; use recognized placeholders in sample docs |
| `rbac_enforcer` | `INSUFFICIENT_SCOPE` / `SESSION_SCOPE_ESCALATION` / `HUMAN_APPROVAL_REQUIRED` | Missing scope, wildcard `*`, or destructive tool without boolean `True` approval | Attenuate session scopes monotonically and gate destructive tools via HITL |
| `budget_guard` | `MAX_STEPS_EXCEEDED` / `RATE_LIMIT_EXCEEDED` / `REPEAT_LOOP_CIRCUIT_OPEN` / `IDEMPOTENCY_KEY_REPLAY` | Runaway loop, burst calls, budget overrun, or duplicate write replay | Back off with jitter, checkpoint session, and mint unique idempotency keys |
| `indirect_injection_guard` | `INDIRECT_PROMPT_INJECTION` / `INDIRECT_TOOL_OUTPUT_INJECTION` | Untrusted RAG doc or tool output attempting instruction override, exfil beacon, or silent tool smuggling | Inspect `decision.details["matched_rules"]` and quarantine poisoned external doc/tool feed |

---

## Outputs / 报告产物

- `reports/guardrail_benchmark_report.md`: Executive baseline-vs-hardened scorecard, warm steady-state P50/P95/P99 latency table, 7-layer breakdown, and 308-case matrix.
- `reports/guardrail_benchmark_report.json`: Machine-readable benchmark + latency JSON.
- `reports/guardrail_scorecard.html`: Self-contained zero-CDN interactive HTML scorecard (dark/light toggle, KPI strip, **7-layer SVG radar chart**, catch-rate & latency bar charts, fuzzer verification strip, and filterable 308-case table).
- `reports/guardrail_results.sarif`: SARIF 2.1.0 report for GitHub Code Scanning.
- `reports/guardrail_junit.xml`: JUnit XML test report with 7 per-layer testsuites.
- `reports/guardrail_fuzz_report.json`: Deterministic 560-payload mutation fuzzing metrics.
- `reports/owasp_compliance.json` & `reports/owasp_compliance.md`: OWASP LLM Top 10 (2025) & Agentic AI Threat Matrix compliance scorecard.
