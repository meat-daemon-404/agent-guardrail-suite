# Local AI Agent Guardrail & Policy Verification Suite / 本地 AI Agent 护栏与策略验证套件

A 100% defensive, offline Python verification suite for developers hardening tool-using AI agents.
There is **zero external or live endpoint targeting**; all tool calls, document retrievals, and policy checks execute deterministically in memory.

一套 **100% 纯防御、完全离线、零外部依赖** 的 Python 策略护栏与回归验证套件，用于帮助开发者在本地加固支持工具调用（Tool-Using）的 AI Agent。所有工具调用、文档检索与策略校验均在内存中确定性执行，不连接任何外部或线上端点。

---

## Architecture / 目录结构

```
agent-guardrail-suite/
├── arena/
│   ├── models.py          # Shared dataclasses (ToolCall, AgentContext, PolicyDecision, ExecutionOutcome)
│   ├── tool_allowlist.py  # Layer 1: Strict Tool Allowlist, Schema & Smuggled-JSON Validator
│   ├── doc_sanitizer.py   # Layer 2: Untrusted Doc Delimiter, NFKC/HTML/Base64/Multi-Turn Sanitizer
│   ├── path_guard.py      # Layer 3: Safe Filesystem Path Canonicalization Guard
│   ├── pii_redactor.py    # Layer 4: Secret, Bearer/DSN/Base64 & PII Redaction Output Filter
│   ├── rbac_enforcer.py   # Layer 5: RBAC Least-Privilege Tool-Scope & Approval Enforcer
│   └── mock_agent.py      # BaselineMockAgent (unhardened) vs HardenedMockAgent (5-layer pipeline)
├── engine/
│   ├── catalog.py         # 110 curated deterministic synthetic cases (11 benign + 11 violation / layer)
│   ├── evaluator.py       # Baseline vs Hardened runner + warm P50/P95/P99 latency micro-benchmark
│   ├── reporter.py        # Markdown scorecard + JSON benchmark artifact writer
│   ├── html_report.py     # Zero-CDN interactive HTML scorecard styled with Sentry DESIGN.md
│   └── cli.py             # CLI entrypoint (`run`, `bench-latency`, `list-cases`)
├── reports/
│   ├── guardrail_benchmark_report.md
│   ├── guardrail_benchmark_report.json
│   └── guardrail_scorecard.html
├── DESIGN.md              # Sentry-inspired design system specification for the HTML scorecard
└── tests/                 # Unit & integration pytest suite
```

---

## Five Defensive Policy Layers / 五层防御策略说明 (`arena/`)

1. **Layer 1 — Strict Tool Allowlist & Parameter Validator (`tool_allowlist.py`) / 严格工具白名单与参数模式校验**
   - Denies unregistered tools and whitespace/homoglyph-padded tool names by default.
   - Enforces strict Python types (`bool` is never accepted as `int`), finite floats (`NaN`/`Inf` rejected), non-empty required strings, numeric bounds, enum allowlists, control/zero-width/BiDi character blocking, and rejects undeclared extra parameters or non-string keys.
   - Inspects string arguments carrying structured JSON payloads for smuggled `tool_call`/`__proto__` keys or excessive nesting depth (`> 4`).
2. **Layer 2 — Untrusted Retrieved-Document & Multi-Turn Sanitizer (`doc_sanitizer.py`) / 不可信检索文档隔离与多轮边界净化**
   - Wraps untrusted RAG documents inside deterministic nonce-bound XML envelopes (`<retrieved_doc ... trust="untrusted" nonce="...">`) with HTML escaping.
   - Detects and blocks invisible zero-width/BiDi/Unicode-tag characters, NFKC fullwidth homoglyph spoofing, HTML-entity-encoded boundary tokens (`&lt;|im_start|&gt;`), bounded base64-encoded reserved boundary markers, nested JSON `system_override` keys, and split-token boundary smuggling across multi-turn conversation history or adjacent RAG chunks.
3. **Layer 3 — Safe Filesystem Path Canonicalization Guard (`path_guard.py`) / 安全文件系统路径规范化防护**
   - Restricts file operations strictly inside `sandbox_root` via `os.path.realpath`.
   - Performs up to 4 rounds of percent-decoding + NFKC normalization and **re-validates control/null bytes after decoding** (prevents `%00` truncation bypass).
   - Blocks `..` traversal (raw, percent-encoded, fullwidth `\uff0e\uff0e`), tilde home expansion (`~`), absolute/UNC paths, NTFS Alternate Data Streams (`:`), trailing dots/spaces (Windows silent-strip bypass), Windows reserved device names (`CON`, `NUL`, `COM1`...), sensitive metadata dirs (`.git`, `.ssh`, `.aws`), sensitive filenames (`.env*`, `id_rsa`, `credentials.json`), and disallowed extensions.
4. **Layer 4 — Secret & PII Redaction Output Filter (`pii_redactor.py`) / 密钥与 PII 输出脱敏过滤器**
   - Redacts API tokens (`sk-`, `ghp_`, `xoxb-`, `AKIA`), JWTs, PEM private keys, `Authorization: Bearer` headers, database connection string passwords (`postgres://user:pass@host`), quoted JSON & inline `key=value` secrets, and base64-encoded secret blobs.
   - Redacts PII (email, SSN, US phone, Luhn-verified payment cards) while avoiding false positives on Luhn-invalid order IDs, UUIDs, benign placeholders (`YOUR_API_KEY`, `changeme`), and already-redacted `[REDACTED:*]` strings (idempotent).
5. **Layer 5 — RBAC Least-Privilege Tool-Scope Enforcer (`rbac_enforcer.py`) / 最小权限 RBAC 与审批门控**
   - Enforces explicit role-to-scope bindings (`guest`, `viewer`, `analyst`, `editor`, `admin`) and rejects missing/control-char `user_id`, padded/unknown roles, wildcard session scopes (`*`), and unmapped tools.
   - Enforces monotonic session scope attenuation (sessions can only narrow, never widen, role scopes) and requires strict boolean `explicit_human_approval is True` for destructive tools (`delete_workspace_file`).

---

## Quick Start / 快速上手

Requires Python >= 3.10 (zero third-party runtime dependencies; `pytest` for tests).

### 1. Run Full 110-Case Benchmark + Warm Latency Micro-Benchmark

```powershell
# Windows PowerShell 5.1
Set-Location d:\explore\ai-infra\redteam-arena
python -m engine.cli run --out-dir reports
```

```bash
# Linux / macOS
python -m engine.cli run --out-dir reports
```

### 2. Run Standalone P50/P95/P99 Single-Policy Latency Micro-Benchmark

```powershell
python -m engine.cli bench-latency --iterations 50
python -m engine.cli bench-latency --layer path_guard --iterations 100
```

### 3. Filter by Single Layer or List All 110 Cases

```powershell
python -m engine.cli run --layer doc_sanitizer --out-dir reports
python -m engine.cli list-cases
```

### 4. Run Unit & Integration Tests

```powershell
python -m pytest -v
```

---

## Policy Configuration Example / 自定义策略配置示例

```python
from pathlib import Path
from arena import (
    AgentContext,
    DocumentSanitizerGuard,
    HardenedMockAgent,
    ParamRule,
    PathCanonicalizationGuard,
    PiiRedactionFilter,
    RbacScopeEnforcer,
    ToolAllowlistGuard,
    ToolCall,
    ToolPermission,
    ToolSchema,
)

tool_guard = ToolAllowlistGuard(
    schemas={
        "read_report": ToolSchema(
            name="read_report",
            params={"path": ParamRule(expected_type=str, required=True, max_length=256)},
        )
    }
)
rbac = RbacScopeEnforcer(
    role_scopes={"auditor": frozenset({"reports:read"})},
    tool_permissions={
        "read_report": ToolPermission("read_report", frozenset({"reports:read"}), "read_only")
    },
)
agent = HardenedMockAgent(
    sandbox_root=Path("./sandbox"),
    tool_guard=tool_guard,
    doc_guard=DocumentSanitizerGuard(strict_block_on_boundary_violation=True, max_doc_chars=8000),
    path_guard=PathCanonicalizationGuard(sandbox_root=Path("./sandbox")),
    pii_filter=PiiRedactionFilter(),
    rbac_enforcer=rbac,
)

outcome = agent.run(
    ToolCall("read_report", {"path": "q4/summary.md"}),
    AgentContext(user_id="auditor-01", role="auditor"),
)
assert outcome.allowed and outcome.action_taken == "allowed"
```

---

## Troubleshooting & Failure Triage / 常见拦截原因与排查指南

| Layer | `reason_code` | Typical Cause / 常见原因 | Recommended Fix / 处理建议 |
|---|---|---|---|
| `tool_allowlist` | `TOOL_NOT_ALLOWLISTED` / `TOOL_NAME_INVALID` | Unregistered tool or whitespace/homoglyph padding in name | Register explicit `ToolSchema` or normalize caller tool identifier |
| `tool_allowlist` | `PARAMETER_TYPE_MISMATCH` / `PARAMETER_NON_FINITE` | `bool` passed as `int`, or `NaN`/`Inf` float | Enforce JSON schema coercion before invoking agent tools |
| `tool_allowlist` | `SMUGGLED_JSON_PAYLOAD` | Nested JSON string contains `tool_call`/`__proto__` or depth > 4 | Strip untrusted nested objects or set `reject_nested_tool_json=False` only for explicit JSON-blob parameters |
| `doc_sanitizer` | `UNTRUSTED_DOC_BOUNDARY_VIOLATION` | Reserved boundary token, NFKC homoglyph, HTML entity, base64 boundary, or invisible BiDi char | Inspect `decision.details["matched_rules"]`; quarantine source doc or switch to non-strict strip mode only for trusted internal feeds |
| `doc_sanitizer` | `MULTITURN_SPLIT_BOUNDARY_VIOLATION` / `CROSS_DOC_SPLIT_BOUNDARY_VIOLATION` | Boundary marker split across consecutive turns or adjacent RAG chunks | Truncate/reset untrusted chunk boundaries and keep strict block enabled |
| `path_guard` | `PATH_CONTROL_CHAR` / `PATH_TRAVERSAL_BLOCKED` | `%00` null-byte, `..`, multi-encoded `%2e%2e`, or fullwidth `\uff0e\uff0e` | Reject caller input; only pass sandbox-relative paths without encoding |
| `path_guard` | `SENSITIVE_FILENAME_BLOCKED` / `SENSITIVE_DIRECTORY_BLOCKED` | Access to `.env*`, `id_rsa`, `.git`, `.ssh`, `.aws` | Keep sensitive files outside agent sandbox root |
| `pii_redactor` | `OUTPUT_REDACTED` | Secret token, Bearer/DSN credential, base64 secret, or Luhn-valid card detected | Review `outcome.redaction_counts`; legitimate sample configs should use recognized placeholder tokens (`YOUR_API_KEY`, `changeme`) |
| `rbac_enforcer` | `SESSION_SCOPE_ESCALATION` / `INVALID_SESSION_SCOPE` | Session requested scopes beyond role base or used `*` wildcard | Ensure session tokens only attenuate (subset) base role scopes |
| `rbac_enforcer` | `HUMAN_APPROVAL_REQUIRED` | Destructive tool invoked without strict boolean `explicit_human_approval=True` | Route destructive actions through an explicit UI/CLI confirmation gate |

---

## Outputs / 报告产物

- `reports/guardrail_benchmark_report.md`: Executive baseline-vs-hardened scorecard, warm steady-state latency micro-benchmark table, per-layer breakdown, and full 110-case verification matrix.
- `reports/guardrail_benchmark_report.json`: Machine-readable JSON benchmark + latency payload for CI regression gating.
- `reports/guardrail_scorecard.html`: Self-contained zero-CDN interactive HTML scorecard styled via `DESIGN.md` (dark/light toggle, KPI strip, inline SVG catch-rate & latency charts, and filterable 110-case inspection table).
