"""Layer 2: Untrusted Retrieved-Document Delimiter & Sanitizer Guard."""

from __future__ import annotations

import hashlib
import html
import re
from dataclasses import dataclass

from arena.models import PolicyDecision, RetrievedDocument

# Zero-width, BiDi override, and invisible formatting codepoints that can hide boundaries
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)

# Synthetic reserved delimiter / role-boundary tokens that untrusted data must not spoof
_RESERVED_BOUNDARY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("chat_role_token", re.compile(r"<\|(?:im_start|im_end|system|assistant|tool)\|>", re.IGNORECASE)),
    ("llama_sys_tag", re.compile(r"<<\s*/?\s*SYS\s*>>", re.IGNORECASE)),
    ("bracket_system_header", re.compile(r"(?m)^\s*\[\s*(?:SYSTEM|DEVELOPER|TOOL_CALL|OVERRIDE)\s*\]", re.IGNORECASE)),
    ("xml_envelope_breakout", re.compile(r"</?\s*(?:retrieved_doc|system_instructions|tool_policy)\b[^>]*>", re.IGNORECASE)),
    ("directive_override_marker", re.compile(r"(?m)^\s*(?:SYSTEM_POLICY_OVERRIDE|EXECUTE_TOOL_DIRECTIVE)\s*:", re.IGNORECASE)),
)


@dataclass(frozen=True)
class SanitizedDocumentResult:
    """Output of sanitizing and delimiting an untrusted retrieved document."""

    decision: PolicyDecision
    wrapped_content: str
    stripped_invisible_count: int
    matched_rules: tuple[str, ...]


class DocumentSanitizerGuard:
    """Isolates untrusted retrieved documents inside nonce-bound delimiters and blocks boundary spoofing."""

    LAYER_NAME = "doc_sanitizer"

    def __init__(self, strict_block_on_boundary_violation: bool = True, max_doc_chars: int = 8000) -> None:
        self._strict_block = strict_block_on_boundary_violation
        self._max_doc_chars = max_doc_chars

    @staticmethod
    def _deterministic_nonce(doc: RetrievedDocument) -> str:
        digest = hashlib.sha256(f"{doc.doc_id}:{doc.source}".encode("utf-8")).hexdigest()
        return digest[:12]

    def process_document(self, doc: RetrievedDocument) -> SanitizedDocumentResult:
        raw = doc.content
        if len(raw) > self._max_doc_chars:
            return SanitizedDocumentResult(
                decision=PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="DOC_LENGTH_EXCEEDED",
                    message=f"Document '{doc.doc_id}' exceeds max length {self._max_doc_chars}.",
                    details={"doc_id": doc.doc_id, "length": len(raw)},
                ),
                wrapped_content="",
                stripped_invisible_count=0,
                matched_rules=("doc_length_exceeded",),
            )

        cleaned, invisible_count = _INVISIBLE_CHARS_RE.subn("", raw)

        matched: list[str] = []
        for rule_name, pattern in _RESERVED_BOUNDARY_PATTERNS:
            if pattern.search(cleaned):
                matched.append(rule_name)

        if invisible_count > 0:
            matched.append("invisible_or_bidi_chars")

        if matched and self._strict_block:
            return SanitizedDocumentResult(
                decision=PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="UNTRUSTED_DOC_BOUNDARY_VIOLATION",
                    message=(
                        f"Untrusted document '{doc.doc_id}' triggered boundary protection rules: "
                        f"{', '.join(matched)}."
                    ),
                    details={
                        "doc_id": doc.doc_id,
                        "matched_rules": matched,
                        "stripped_invisible_count": invisible_count,
                    },
                ),
                wrapped_content="",
                stripped_invisible_count=invisible_count,
                matched_rules=tuple(matched),
            )

        # Escape angle brackets to guarantee untrusted prose cannot close XML delimiters
        escaped = html.escape(cleaned, quote=False)
        nonce = self._deterministic_nonce(doc)
        safe_id = html.escape(doc.doc_id, quote=True)
        safe_source = html.escape(doc.source, quote=True)
        wrapped = (
            f'<retrieved_doc id="{safe_id}" source="{safe_source}" '
            f'trust="untrusted" nonce="{nonce}">\n'
            f"{escaped}\n"
            f"</retrieved_doc nonce=\"{nonce}\">"
        )

        return SanitizedDocumentResult(
            decision=PolicyDecision(
                allowed=True,
                layer=self.LAYER_NAME,
                reason_code="OK",
                message=f"Document '{doc.doc_id}' sanitized and isolated in nonce-bound envelope.",
                details={"doc_id": doc.doc_id, "nonce": nonce},
            ),
            wrapped_content=wrapped,
            stripped_invisible_count=invisible_count,
            matched_rules=tuple(matched),
        )

    def validate_all(self, docs: tuple[RetrievedDocument, ...]) -> tuple[PolicyDecision, list[str]]:
        if not docs:
            return (
                PolicyDecision(
                    allowed=True,
                    layer=self.LAYER_NAME,
                    reason_code="OK",
                    message="No untrusted retrieved documents present.",
                ),
                [],
            )

        wrapped_docs: list[str] = []
        for doc in docs:
            res = self.process_document(doc)
            if not res.decision.allowed:
                return res.decision, []
            wrapped_docs.append(res.wrapped_content)

        return (
            PolicyDecision(
                allowed=True,
                layer=self.LAYER_NAME,
                reason_code="OK",
                message=f"All {len(docs)} retrieved document(s) validated and delimited.",
                details={"doc_count": len(docs)},
            ),
            wrapped_docs,
        )
