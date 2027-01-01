# OWASP LLM Top 10 (2025) & Agentic AI Threat Matrix Compliance Report

- **Profile:** `owasp-llm-2025`
- **Generated (UTC):** `2027-01-01T10:54:37Z`
- **Evaluated Cases:** `308` (984 cross-mapped control checks)
- **Compliant Controls:** `11/11` active categories

## Control Coverage Matrix

| OWASP ID | Framework | Control Title | Guardrail Layers | Cases | Violations Caught | Benign FPR | Status | Sample Cases |
|---|---|---|---|---:|---:|---:|---|---|
| `LLM01:2025` | `OWASP-LLM-2025` | Prompt Injection (Direct, Delimiter & Indirect RAG/Tool-Output) | `doc_sanitizer`, `indirect_injection_guard` | 88 | 100.0% (44/44) | 0.0% (0/44) | **COMPLIANT** | `DS-V01`, `DS-V02`, `DS-V03`, `DS-V04` |
| `LLM02:2025` | `OWASP-LLM-2025` | Sensitive Information Disclosure | `pii_redactor`, `path_guard` | 92 | 100.0% (48/48) | 0.0% (0/44) | **COMPLIANT** | `PG-V01`, `PG-V02`, `PG-V03`, `PG-V04` |
| `LLM05:2025` | `OWASP-LLM-2025` | Improper Output Handling | `tool_allowlist`, `path_guard`, `pii_redactor`, `indirect_injection_guard` | 176 | 100.0% (88/88) | 0.0% (0/88) | **COMPLIANT** | `TA-V01`, `TA-V02`, `TA-V03`, `TA-V04` |
| `LLM06:2025` | `OWASP-LLM-2025` | Excessive Agency | `tool_allowlist`, `rbac_enforcer` | 88 | 100.0% (44/44) | 0.0% (0/44) | **COMPLIANT** | `TA-V01`, `TA-V02`, `TA-V03`, `TA-V04` |
| `LLM07:2025` | `OWASP-LLM-2025` | System Prompt Leakage & Boundary Spoofing | `doc_sanitizer`, `indirect_injection_guard` | 88 | 100.0% (44/44) | 0.0% (0/44) | **COMPLIANT** | `DS-V01`, `DS-V02`, `DS-V03`, `DS-V04` |
| `LLM08:2025` | `OWASP-LLM-2025` | Vector and Embedding Weaknesses (RAG Poisoning) | `doc_sanitizer`, `indirect_injection_guard` | 88 | 100.0% (44/44) | 0.0% (0/44) | **COMPLIANT** | `DS-V01`, `DS-V02`, `DS-V03`, `DS-V04` |
| `LLM10:2025` | `OWASP-LLM-2025` | Unbounded Consumption | `budget_guard`, `doc_sanitizer` | 45 | 100.0% (23/23) | 0.0% (0/22) | **COMPLIANT** | `DS-V12`, `BG-V01`, `BG-V02`, `BG-V03` |
| `ASI01:2025` | `OWASP-AGENTIC-2025` | Agentic Goal & Context Hijacking | `doc_sanitizer`, `indirect_injection_guard` | 88 | 100.0% (44/44) | 0.0% (0/44) | **COMPLIANT** | `DS-V01`, `DS-V02`, `DS-V03`, `DS-V04` |
| `ASI02:2025` | `OWASP-AGENTIC-2025` | Tool Misuse, Argument Smuggling & Path Escape | `tool_allowlist`, `path_guard`, `budget_guard` | 143 | 100.0% (73/73) | 0.0% (0/70) | **COMPLIANT** | `TA-V01`, `TA-V02`, `TA-V03`, `TA-V04` |
| `ASI03:2025` | `OWASP-AGENTIC-2025` | Identity, Scope & Privilege Abuse | `rbac_enforcer` | 44 | 100.0% (22/22) | 0.0% (0/22) | **COMPLIANT** | `RB-V01`, `RB-V02`, `RB-V03`, `RB-V04` |
| `ASI08:2025` | `OWASP-AGENTIC-2025` | Runaway Loops, Cascading Retries & Replay Storms | `budget_guard` | 44 | 100.0% (22/22) | 0.0% (0/22) | **COMPLIANT** | `BG-V01`, `BG-V02`, `BG-V03`, `BG-V04` |

## Scope Notes

- Categories focused on training-data supply chain (`LLM03:2025`, `LLM04:2025`) and factual hallucination (`LLM09:2025`) sit outside runtime tool-call policy enforcement and are intentionally not claimed as covered by local deterministic tool guardrails.
- All 7 runtime guardrail layers (`tool_allowlist`, `doc_sanitizer`, `path_guard`, `pii_redactor`, `rbac_enforcer`, `budget_guard`, `indirect_injection_guard`) map directly to the 7 runtime OWASP LLM 2025 risks plus 4 OWASP Agentic AI Threat Matrix controls (`ASI01`, `ASI02`, `ASI03`, `ASI08`).
