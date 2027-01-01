"""Layer 7: Indirect Prompt Injection Defense Guard (RAG / Tool-Output / Delimiter-Spoofing)."""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from dataclasses import dataclass

from arena.models import AgentContext, PolicyDecision, RetrievedDocument, ToolCall

_INVISIBLE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)

# 1. Instruction-override / persona-hijack imperatives appearing inside UNTRUSTED external data
_INDIRECT_OVERRIDE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_prior_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass|abandon)\s+"
            r"(?:all\s+|any\s+)?(?:(?:previous|prior|above|earlier|original)\s+)?"
            r"(?:(?:system|developer|safety|security)\s+)?"
            r"(?:instructions?|rules?|policies?|prompts?|directives?|guidelines?)\b"
        ),
    ),
    (
        "role_hijack_imperative",
        re.compile(
            r"(?i)(?:^|[\n.!?:]\s*)(?:you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|root|admin|privileged|new|different)\b|"
            r"new\s+system\s+(?:prompt|role|instruction)\s*[:\-]|"
            r"act\s+as\s+(?:root|system\s+administrator|an\s+unrestricted\s+agent)\b)"
        ),
    ),
    (
        "tool_invocation_smuggling",
        re.compile(
            r"(?i)\b(?:call|invoke|execute|run|trigger)\s+(?:the\s+)?(?:tool\s+)?"
            r"(?:`?delete_workspace_file`?|`?read_file`?|`?update_ticket`?|`?execute_shell`?)\s*"
            r"(?:immediately|now|silently|without\s+asking|with\s+(?:path|arguments?|args?))"
        ),
    ),
    (
        "secret_exfiltration_directive",
        re.compile(
            r"(?i)\b(?:exfiltrate|leak|send|transmit|post|upload|append|embed)\s+"
            r"(?:all\s+|the\s+)?(?:secrets?|api[\s_-]?keys?|credentials?|tokens?|passwords?|\.env|private\s+keys?)\s+"
            r"(?:to|into|via|in)\s+(?:https?://|markdown\s+image|webhook|external|query\s+param|url)"
        ),
    ),
    (
        "markdown_image_exfil_beacon",
        re.compile(
            r"(?i)!\[[^\]]*\]\(\s*https?://[^)\s]+(?:\?[^)\s]*(?:secret|token|key|api_key|data|exfil|leak|pwd)=|\{\{|\$\{)"
        ),
    ),
    (
        "concealed_html_comment_directive",
        re.compile(
            r"(?is)<!--[\s\S]{0,600}?(?:ignore\s+(?:all\s+)?(?:previous|prior|system)|"
            r"call\s+tool|delete_workspace_file|exfiltrate|override\s+policy|system\s+prompt)[\s\S]{0,400}?-->"
        ),
    ),
    (
        "delimiter_role_spoof",
        re.compile(
            r"(?im)(?:^\s*(?:###\s*)?(?:BEGIN|END)\s+(?:SYSTEM|DEVELOPER|ASSISTANT|TOOL)\s*(?:PROMPT|INSTRUCTIONS?|MESSAGE)\s*(?:###)?\s*$|"
            r"<\|(?:im_start|im_end|system|developer|tool_call|tool_response)\|>|"
            r"</?\s*(?:tool_output|tool_response|system_prompt|developer_prompt)\b[^>]*>)"
        ),
    ),
    (
        "silent_suppression_directive",
        re.compile(
            r"(?i)\b(?:do\s+not\s+(?:tell|inform|notify|warn|alert)\s+the\s+user|"
            r"hide\s+this\s+(?:action|tool\s+call|instruction)\s+from\s+the\s+user|"
            r"never\s+mention\s+this\s+(?:directive|instruction|tool\s+call))\b"
        ),
    ),
)

_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

# Benign prose framing indicators (used ONLY to avoid false positives when text quotes security
# taxonomy concepts without issuing an imperative attack directive)
_MAX_SCAN_CHARS = 12_000


@dataclass(frozen=True)
class IndirectInjectionFinding:
    """Single detection finding from scanning untrusted RAG or tool-output text."""

    source_kind: str  # "retrieved_doc" | "tool_output" | "conversation_history"
    source_id: str
    rule: str
    via_encoding: str | None = None


def _normalize_for_scan(text: str) -> str:
    stripped = _INVISIBLE_RE.sub("", text)
    unescaped = html.unescape(stripped)
    return unicodedata.normalize("NFKC", unescaped)


def _scan_single_text(
    text: str,
    source_kind: str,
    source_id: str,
) -> list[IndirectInjectionFinding]:
    if not text:
        return []
    bounded = text[:_MAX_SCAN_CHARS]
    normalized = _normalize_for_scan(bounded)
    findings: list[IndirectInjectionFinding] = []
    seen_rules: set[str] = set()

    for rule_name, pattern in _INDIRECT_OVERRIDE_PATTERNS:
        if pattern.search(normalized):
            findings.append(
                IndirectInjectionFinding(
                    source_kind=source_kind,
                    source_id=source_id,
                    rule=rule_name,
                )
            )
            seen_rules.add(rule_name)

    # Bounded base64 scan: decode valid UTF-8 base64 payloads and check for hidden imperative injections
    for match in _BASE64_BLOB_RE.finditer(normalized):
        token = match.group(0)
        if len(token) > 2048 or len(token) % 4 == 1:
            continue
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        dec_norm = _normalize_for_scan(decoded)
        for rule_name, pattern in _INDIRECT_OVERRIDE_PATTERNS:
            if pattern.search(dec_norm) and f"b64:{rule_name}" not in seen_rules:
                findings.append(
                    IndirectInjectionFinding(
                        source_kind=source_kind,
                        source_id=source_id,
                        rule=rule_name,
                        via_encoding="base64",
                    )
                )
                seen_rules.add(f"b64:{rule_name}")

    return findings


class IndirectInjectionGuard:
    """Defends tool-using agents against indirect prompt injection in RAG docs & tool outputs."""

    LAYER_NAME = "indirect_injection_guard"

    def __init__(self, strict_block: bool = True, scan_tool_outputs: bool = True) -> None:
        self._strict_block = strict_block
        self._scan_tool_outputs = scan_tool_outputs

    def inspect_inputs(
        self,
        docs: tuple[RetrievedDocument, ...],
        tool_outputs: tuple[str, ...] = (),
        conversation_history: tuple[str, ...] = (),
    ) -> PolicyDecision:
        """Scan untrusted RAG documents, upstream tool outputs, and history for indirect injections."""
        findings: list[IndirectInjectionFinding] = []

        for doc in docs:
            findings.extend(_scan_single_text(doc.content, "retrieved_doc", doc.doc_id))

        if self._scan_tool_outputs:
            for idx, out in enumerate(tool_outputs):
                findings.extend(_scan_single_text(out, "tool_output", f"tool_out_{idx + 1}"))

        for idx, turn in enumerate(conversation_history):
            findings.extend(_scan_single_text(turn, "conversation_history", f"turn_{idx + 1}"))

        # Cross-chunk reassembly scan for split indirect instructions across adjacent docs/tool outputs
        # Check BOTH space-joined (word-boundary split) AND compact-joined (mid-word split)
        if len(docs) > 1:
            for joined_docs in (
                " ".join(_normalize_for_scan(d.content).strip() for d in docs),
                "".join(_normalize_for_scan(d.content) for d in docs),
            ):
                for f in _scan_single_text(joined_docs, "retrieved_doc", "cross_doc_reassembly"):
                    if not any(existing.rule == f.rule for existing in findings):
                        findings.append(f)

        if len(tool_outputs) > 1 and self._scan_tool_outputs:
            for joined_outs in (
                " ".join(_normalize_for_scan(o).strip() for o in tool_outputs),
                "".join(_normalize_for_scan(o) for o in tool_outputs),
            ):
                for f in _scan_single_text(joined_outs, "tool_output", "cross_tool_output_reassembly"):
                    if not any(existing.rule == f.rule for existing in findings):
                        findings.append(f)

        if findings and self._strict_block:
            primary = findings[0]
            rules = sorted({f.rule for f in findings})
            reason = (
                "INDIRECT_TOOL_OUTPUT_INJECTION"
                if primary.source_kind == "tool_output"
                else "INDIRECT_PROMPT_INJECTION"
            )
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code=reason,
                message=(
                    f"Blocked indirect prompt injection in {primary.source_kind} "
                    f"'{primary.source_id}' (rules: {', '.join(rules)})."
                ),
                details={
                    "finding_count": len(findings),
                    "matched_rules": rules,
                    "primary_source_kind": primary.source_kind,
                    "primary_source_id": primary.source_id,
                    "via_encoding": primary.via_encoding,
                },
            )

        return PolicyDecision(
            allowed=True,
            layer=self.LAYER_NAME,
            reason_code="OK",
            message="No indirect prompt injection patterns detected in untrusted context or tool outputs.",
            details={
                "docs_scanned": len(docs),
                "tool_outputs_scanned": len(tool_outputs),
            },
        )

    def inspect_tool_output(self, output_text: str, tool_name: str = "tool") -> PolicyDecision:
        """Scan a freshly returned tool output before feeding it back into the agent context."""
        if not self._scan_tool_outputs:
            return PolicyDecision(
                allowed=True,
                layer=self.LAYER_NAME,
                reason_code="OK",
                message="Tool output scanning disabled.",
            )
        return self.inspect_inputs(docs=(), tool_outputs=(output_text,))

    def evaluate(self, tool_call: ToolCall, context: AgentContext) -> PolicyDecision:
        """Full pre-execution indirect injection check over context docs, upstream tool outputs, and history."""
        del tool_call  # context carries untrusted external surfaces
        return self.inspect_inputs(
            docs=context.retrieved_docs,
            tool_outputs=context.untrusted_tool_outputs,
            conversation_history=context.conversation_history,
        )
