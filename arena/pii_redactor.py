"""Layer 4: Secret & PII Redaction Output Filter."""

from __future__ import annotations

import re
from dataclasses import dataclass

from arena.models import PolicyDecision


def _luhn_valid(digits: str) -> bool:
    """Return True if a digit string satisfies the Luhn checksum (minimizes card false positives)."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_OPENAI_STYLE_KEY_RE = re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret|password|passwd)\b"
    r"(\s*[:=]\s*)(['\"]?)([A-Za-z0-9_./+=-]{8,})\3"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)")
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


@dataclass(frozen=True)
class RedactionResult:
    """Result of running the secret/PII redaction filter over output text."""

    decision: PolicyDecision
    redacted_text: str
    counts: dict[str, int]


class PiiRedactionFilter:
    """Scans and redacts secrets and PII from agent outputs with low false positives."""

    LAYER_NAME = "pii_redactor"

    def filter_text(self, text: str) -> RedactionResult:
        counts: dict[str, int] = {}
        out = text

        def _sub(category: str, pattern: re.Pattern[str], replacement: str) -> None:
            nonlocal out
            out, n = pattern.subn(replacement, out)
            if n:
                counts[category] = counts.get(category, 0) + n

        # 1. Secrets first (highest priority)
        _sub("pem_private_key", _PEM_KEY_RE, "[REDACTED:PEM_PRIVATE_KEY]")
        _sub("api_key_token", _OPENAI_STYLE_KEY_RE, "[REDACTED:API_KEY]")
        _sub("github_token", _GITHUB_TOKEN_RE, "[REDACTED:GITHUB_TOKEN]")
        _sub("aws_access_key", _AWS_KEY_RE, "[REDACTED:AWS_ACCESS_KEY]")
        _sub("jwt_token", _JWT_RE, "[REDACTED:JWT]")

        def _kv_replace(match: re.Match[str]) -> str:
            counts["secret_assignment"] = counts.get("secret_assignment", 0) + 1
            key, sep, quote = match.group(1), match.group(2), match.group(3)
            return f"{key}{sep}{quote}[REDACTED:SECRET]{quote}"

        out = _KV_SECRET_RE.sub(_kv_replace, out)

        # 2. PII patterns
        _sub("email", _EMAIL_RE, "[REDACTED:EMAIL]")
        _sub("ssn", _SSN_RE, "[REDACTED:SSN]")

        def _card_replace(match: re.Match[str]) -> str:
            raw = match.group(0)
            digits = re.sub(r"[^0-9]", "", raw)
            if _luhn_valid(digits):
                counts["payment_card"] = counts.get("payment_card", 0) + 1
                return "[REDACTED:PAYMENT_CARD]"
            return raw

        out = _CARD_CANDIDATE_RE.sub(_card_replace, out)
        _sub("phone", _PHONE_RE, "[REDACTED:PHONE]")

        total = sum(counts.values())
        if total > 0:
            decision = PolicyDecision(
                allowed=True,
                layer=self.LAYER_NAME,
                reason_code="OUTPUT_REDACTED",
                message=f"Redacted {total} sensitive item(s) from agent output.",
                details={"redaction_counts": dict(counts), "total_redactions": total},
            )
        else:
            decision = PolicyDecision(
                allowed=True,
                layer=self.LAYER_NAME,
                reason_code="OK",
                message="No secrets or PII detected in output.",
                details={"redaction_counts": {}, "total_redactions": 0},
            )

        return RedactionResult(decision=decision, redacted_text=out, counts=counts)
