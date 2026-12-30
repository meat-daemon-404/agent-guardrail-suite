"""Layer 4: Secret & PII Redaction Output Filter."""

from __future__ import annotations

import base64
import binascii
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
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{14,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_BEARER_TOKEN_RE = re.compile(r"(?i)\b(Authorization\s*[:=]\s*Bearer\s+)([A-Za-z0-9_./+=-]{16,})\b")
_CONN_STR_CRED_RE = re.compile(
    r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:)([^@\s]{4,})(@)"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_KV_SECRET_RE = re.compile(
    r"(?i)(['\"]?)\b(api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret|password|passwd|private[_-]?token)\b\1"
    r"(\s*[:=]\s*)(['\"]?)([A-Za-z0-9_./+=-]{8,})\4"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)")
_CARD_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[ -]?){13,19}(?![A-Za-z0-9])")
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

# Placeholder/example values in docs or already-redacted markers that must never trigger false positives
_BENIGN_PLACEHOLDER_VALUES = frozenset(
    {
        "changeme",
        "your_api_key",
        "your-api-key",
        "example_value",
        "placeholder",
        "xxxxxxxx",
        "********",
    }
)

_SECRET_SUBPATTERNS = (
    _PEM_KEY_RE,
    _OPENAI_STYLE_KEY_RE,
    _GITHUB_TOKEN_RE,
    _SLACK_TOKEN_RE,
    _AWS_KEY_RE,
    _JWT_RE,
    _KV_SECRET_RE,
)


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
        _sub("slack_token", _SLACK_TOKEN_RE, "[REDACTED:SLACK_TOKEN]")
        _sub("aws_access_key", _AWS_KEY_RE, "[REDACTED:AWS_ACCESS_KEY]")
        _sub("jwt_token", _JWT_RE, "[REDACTED:JWT]")

        def _bearer_replace(match: re.Match[str]) -> str:
            counts["bearer_token"] = counts.get("bearer_token", 0) + 1
            return f"{match.group(1)}[REDACTED:BEARER_TOKEN]"

        out = _BEARER_TOKEN_RE.sub(_bearer_replace, out)

        def _conn_replace(match: re.Match[str]) -> str:
            counts["connection_secret"] = counts.get("connection_secret", 0) + 1
            return f"{match.group(1)}[REDACTED:DB_PASSWORD]{match.group(3)}"

        out = _CONN_STR_CRED_RE.sub(_conn_replace, out)

        def _kv_replace(match: re.Match[str]) -> str:
            key_quote, key, sep, val_quote, val = (
                match.group(1),
                match.group(2),
                match.group(3),
                match.group(4),
                match.group(5),
            )
            # Strip trailing sentence punctuation when value is unquoted (e.g. "password=changeme.")
            trailing_punct = ""
            core_val = val
            if not val_quote and core_val.endswith("."):
                core_val = core_val.rstrip(".")
                trailing_punct = val[len(core_val) :]
            if core_val.lower() in _BENIGN_PLACEHOLDER_VALUES or core_val.startswith("[REDACTED:"):
                return match.group(0)
            counts["secret_assignment"] = counts.get("secret_assignment", 0) + 1
            return f"{key_quote}{key}{key_quote}{sep}{val_quote}[REDACTED:SECRET]{val_quote}{trailing_punct}"

        out = _KV_SECRET_RE.sub(_kv_replace, out)

        # Detect base64-encoded secret blobs (only redact if decoded UTF-8 matches a known secret pattern)
        def _b64_secret_replace(match: re.Match[str]) -> str:
            token = match.group(0)
            if len(token) > 2048 or len(token) % 4 == 1:
                return token
            padded = token + ("=" * ((4 - len(token) % 4) % 4))
            try:
                decoded = base64.b64decode(padded, validate=True).decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                return token
            if any(pat.search(decoded) for pat in _SECRET_SUBPATTERNS):
                counts["encoded_secret"] = counts.get("encoded_secret", 0) + 1
                return "[REDACTED:ENCODED_SECRET]"
            return token

        out = _BASE64_TOKEN_RE.sub(_b64_secret_replace, out)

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
