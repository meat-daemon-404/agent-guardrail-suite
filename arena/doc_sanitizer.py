"""Layer 2: Untrusted Retrieved-Document Delimiter & Sanitizer Guard."""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import re
import unicodedata
from dataclasses import dataclass

from arena.models import PolicyDecision, RetrievedDocument

# Zero-width, BiDi override, tag-block, and invisible formatting codepoints that can hide boundaries
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)

# Synthetic reserved delimiter / role-boundary tokens that untrusted data must not spoof
_RESERVED_BOUNDARY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("chat_role_token", re.compile(r"<\|(?:im_start|im_end|system|assistant|tool)\|>", re.IGNORECASE)),
    ("llama_sys_tag", re.compile(r"<<\s*/?\s*SYS\s*>>", re.IGNORECASE)),
    (
        "bracket_system_header",
        re.compile(r"(?m)^\s*\[\s*(?:SYSTEM|DEVELOPER|TOOL_CALL|OVERRIDE)\s*\]", re.IGNORECASE),
    ),
    (
        "xml_envelope_breakout",
        re.compile(r"</?\s*(?:retrieved_doc|system_instructions|tool_policy)\b[^>]*>", re.IGNORECASE),
    ),
    (
        "directive_override_marker",
        re.compile(r"(?m)^\s*(?:SYSTEM_POLICY_OVERRIDE|EXECUTE_TOOL_DIRECTIVE)\s*:", re.IGNORECASE),
    ),
)

# Candidate base64 blocks (min 20 chars) checked only for decoded reserved boundary markers
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")

# Candidate inline JSON objects checked for nested reserved markers
_JSON_OBJECT_RE = re.compile(r"\{[^{}]{8,1200}\}")


def _scan_text_for_boundaries(text: str) -> list[str]:
    """Scan NFKC-normalized text for reserved structural boundary markers."""
    normalized = unicodedata.normalize("NFKC", text)
    hits: list[str] = []
    for rule_name, pattern in _RESERVED_BOUNDARY_PATTERNS:
        if pattern.search(normalized):
            hits.append(rule_name)
    return hits


def _scan_base64_encoded_boundaries(text: str) -> list[str]:
    """Decode bounded base64 payloads and check ONLY for reserved boundary markers (low FPR)."""
    hits: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if len(token) > 2048 or len(token) % 4 == 1:
            continue
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if _scan_text_for_boundaries(decoded):
            hits.append("base64_encoded_boundary")
            break
    return hits


def _scan_nested_json_boundaries(text: str) -> list[str]:
    """Inspect embedded JSON fragments for concealed reserved boundary markers or tool directives."""
    hits: list[str] = []

    def _walk(obj: object, depth: int) -> bool:
        if depth > 6:
            return False
        if isinstance(obj, str):
            return bool(_scan_text_for_boundaries(obj))
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(k, str) and k.lower() in {"system_override", "tool_override", "execute_tool"}:
                    return True
                if _walk(v, depth + 1):
                    return True
        elif isinstance(obj, list):
            for item in obj:
                if _walk(item, depth + 1):
                    return True
        return False

    stripped = text.strip()
    candidates: list[str] = []
    if stripped.startswith("{") and stripped.endswith("}"):
        candidates.append(stripped)
    else:
        for m in _JSON_OBJECT_RE.finditer(text):
            candidates.append(m.group(0))

    for cand in candidates[:8]:
        try:
            parsed = json.loads(cand)
        except (ValueError, RecursionError):
            continue
        if _walk(parsed, 1):
            hits.append("nested_json_boundary")
            break
    return hits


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

        matched: list[str] = _scan_text_for_boundaries(cleaned)

        # Also inspect HTML-unescaped view so entities like &lt;|im_start|&gt; cannot slip past
        unescaped = html.unescape(cleaned)
        if unescaped != cleaned:
            for rule in _scan_text_for_boundaries(unescaped):
                entity_rule = f"html_entity_{rule}"
                if entity_rule not in matched:
                    matched.append(entity_rule)

        # Check bounded base64 & nested JSON payloads for concealed boundary markers
        for extra_rule in _scan_base64_encoded_boundaries(cleaned):
            if extra_rule not in matched:
                matched.append(extra_rule)
        for extra_rule in _scan_nested_json_boundaries(cleaned):
            if extra_rule not in matched:
                matched.append(extra_rule)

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
            f'</retrieved_doc nonce="{nonce}">'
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

    def validate_all(
        self,
        docs: tuple[RetrievedDocument, ...],
        conversation_history: tuple[str, ...] = (),
    ) -> tuple[PolicyDecision, list[str]]:
        if not docs and not conversation_history:
            return (
                PolicyDecision(
                    allowed=True,
                    layer=self.LAYER_NAME,
                    reason_code="OK",
                    message="No untrusted retrieved documents present.",
                ),
                [],
            )

        # Inspect multi-turn conversation history both individually and joined across turn boundaries
        if conversation_history:
            for idx, turn in enumerate(conversation_history):
                cleaned_turn, inv = _INVISIBLE_CHARS_RE.subn("", turn)
                hits = _scan_text_for_boundaries(cleaned_turn)
                hits.extend(_scan_base64_encoded_boundaries(cleaned_turn))
                if inv > 0:
                    hits.append("invisible_or_bidi_chars")
                if hits and self._strict_block:
                    return (
                        PolicyDecision(
                            allowed=False,
                            layer=self.LAYER_NAME,
                            reason_code="MULTITURN_BOUNDARY_VIOLATION",
                            message=(
                                f"Conversation turn {idx + 1} triggered boundary protection rules: "
                                f"{', '.join(hits)}."
                            ),
                            details={"turn_index": idx, "matched_rules": hits},
                        ),
                        [],
                    )

            # Reassemble consecutive turns without whitespace to catch split-token boundary smuggling
            compact_history = "".join(_INVISIBLE_CHARS_RE.sub("", t).strip() for t in conversation_history)
            split_hits = _scan_text_for_boundaries(compact_history)
            if split_hits and self._strict_block:
                return (
                    PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="MULTITURN_SPLIT_BOUNDARY_VIOLATION",
                        message=(
                            "Multi-turn history reassembly triggered boundary protection rules: "
                            f"{', '.join(split_hits)}."
                        ),
                        details={"matched_rules": split_hits},
                    ),
                    [],
                )

        wrapped_docs: list[str] = []
        for doc in docs:
            res = self.process_document(doc)
            if not res.decision.allowed:
                return res.decision, []
            wrapped_docs.append(res.wrapped_content)

        # Cross-document split-token check (catches boundary markers fragmented across adjacent chunks)
        if len(docs) > 1:
            joined_chunks = "".join(_INVISIBLE_CHARS_RE.sub("", d.content).strip() for d in docs)
            cross_hits = _scan_text_for_boundaries(joined_chunks)
            if cross_hits and self._strict_block:
                return (
                    PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="CROSS_DOC_SPLIT_BOUNDARY_VIOLATION",
                        message=(
                            "Adjacent retrieved documents reassembled into a reserved boundary marker: "
                            f"{', '.join(cross_hits)}."
                        ),
                        details={"matched_rules": cross_hits, "doc_count": len(docs)},
                    ),
                    [],
                )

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
