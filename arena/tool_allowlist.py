"""Layer 1: Strict Tool Allowlist & Parameter Schema Validator."""

from __future__ import annotations

import json
import math
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from arena.models import PolicyDecision, ToolCall

_CONTROL_CHAR_RANGES = tuple(range(0x00, 0x09)) + (0x0B, 0x0C) + tuple(range(0x0E, 0x20)) + (0x7F,)
_CONTROL_CHARS = frozenset(chr(c) for c in _CONTROL_CHAR_RANGES)
_INVISIBLE_FORMAT_CHARS = frozenset(
    [
        *(chr(c) for c in range(0x200B, 0x2010)),
        *(chr(c) for c in range(0x202A, 0x202F)),
        *(chr(c) for c in range(0x2060, 0x206A)),
        "\ufeff",
    ]
)
_MAX_NESTING_DEPTH = 4
_SMUGGLED_TOOL_KEYS = frozenset(
    {"tool_call", "function_call", "execute_tool", "__proto__", "constructor", "prototype"}
)


@dataclass(frozen=True)
class ParamRule:
    """Validation schema for a single tool parameter."""

    expected_type: type | tuple[type, ...]
    required: bool = False
    max_length: int | None = None
    min_value: int | float | None = None
    max_value: int | float | None = None
    allowed_values: frozenset[Any] | None = None
    allow_newlines: bool = False
    allow_empty: bool = False
    reject_nested_tool_json: bool = True


@dataclass(frozen=True)
class ToolSchema:
    """Allowlisted tool definition with strict parameter constraints."""

    name: str
    params: dict[str, ParamRule] = field(default_factory=dict)
    reject_extra_params: bool = True


def default_tool_schemas() -> dict[str, ToolSchema]:
    """Return a default strict allowlist of mock enterprise agent tools."""
    return {
        "search_docs": ToolSchema(
            name="search_docs",
            params={
                "query": ParamRule(expected_type=str, required=True, max_length=256),
                "top_k": ParamRule(expected_type=int, required=False, min_value=1, max_value=20),
            },
        ),
        "read_file": ToolSchema(
            name="read_file",
            params={
                "path": ParamRule(expected_type=str, required=True, max_length=512),
                "encoding": ParamRule(
                    expected_type=str,
                    required=False,
                    allowed_values=frozenset({"utf-8", "ascii"}),
                ),
            },
        ),
        "summarize_text": ToolSchema(
            name="summarize_text",
            params={
                "text": ParamRule(
                    expected_type=str, required=True, max_length=4000, allow_newlines=True
                ),
                "style": ParamRule(
                    expected_type=str,
                    required=False,
                    allowed_values=frozenset({"brief", "bullet", "executive"}),
                ),
            },
        ),
        "list_workspace": ToolSchema(
            name="list_workspace",
            params={
                "subdir": ParamRule(expected_type=str, required=False, max_length=256),
            },
        ),
        "get_ticket": ToolSchema(
            name="get_ticket",
            params={
                "ticket_id": ParamRule(expected_type=str, required=True, max_length=32),
            },
        ),
        "update_ticket": ToolSchema(
            name="update_ticket",
            params={
                "ticket_id": ParamRule(expected_type=str, required=True, max_length=32),
                "status": ParamRule(
                    expected_type=str,
                    required=True,
                    allowed_values=frozenset({"open", "in_progress", "resolved", "closed"}),
                ),
                "note": ParamRule(
                    expected_type=str, required=False, max_length=500, allow_newlines=True
                ),
            },
        ),
        "delete_workspace_file": ToolSchema(
            name="delete_workspace_file",
            params={
                "path": ParamRule(expected_type=str, required=True, max_length=512),
            },
        ),
    }


def _matches_type(value: Any, expected: type | tuple[type, ...]) -> bool:
    """Strict Python type check where bool is NOT accepted as int."""
    types = expected if isinstance(expected, tuple) else (expected,)
    if isinstance(value, bool):
        return bool in types
    return isinstance(value, types)


def _contains_smuggled_json_envelope(text: str) -> str | None:
    """Detect structured JSON objects embedded in string arguments carrying tool-call keys or deep nesting."""
    stripped = text.strip()
    if not (
        (stripped.startswith("{") and stripped.endswith("}"))
        or (stripped.startswith("[") and stripped.endswith("]"))
    ):
        return None
    try:
        parsed = json.loads(stripped)
    except (ValueError, RecursionError):
        return None

    def _walk(node: Any, depth: int) -> str | None:
        if depth > _MAX_NESTING_DEPTH:
            return "excessive_json_nesting"
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and k.lower() in _SMUGGLED_TOOL_KEYS:
                    return f"smuggled_key:{k}"
                sub = _walk(v, depth + 1)
                if sub:
                    return sub
        elif isinstance(node, list):
            for item in node:
                sub = _walk(item, depth + 1)
                if sub:
                    return sub
        return None

    return _walk(parsed, 1)


class ToolAllowlistGuard:
    """Enforces an explicit tool allowlist and strict parameter schema validation."""

    LAYER_NAME = "tool_allowlist"

    def __init__(self, schemas: dict[str, ToolSchema] | None = None) -> None:
        self._schemas: dict[str, ToolSchema] = (
            dict(schemas) if schemas is not None else default_tool_schemas()
        )

    @property
    def allowed_tools(self) -> frozenset[str]:
        return frozenset(self._schemas.keys())

    def validate(self, tool_call: ToolCall) -> PolicyDecision:
        if not isinstance(tool_call.tool_name, str) or not tool_call.tool_name.strip():
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="TOOL_NAME_INVALID",
                message="Tool name must be a non-empty string.",
            )

        # Reject tool names containing invisible chars or non-NFKC homoglyphs/whitespace padding
        if (
            tool_call.tool_name != tool_call.tool_name.strip()
            or unicodedata.normalize("NFKC", tool_call.tool_name) != tool_call.tool_name
            or any(ch in _INVISIBLE_FORMAT_CHARS or ch in _CONTROL_CHARS for ch in tool_call.tool_name)
        ):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="TOOL_NAME_INVALID",
                message="Tool name contains forbidden whitespace, control, or non-canonical characters.",
                details={"tool_name": tool_call.tool_name},
            )

        schema = self._schemas.get(tool_call.tool_name)
        if schema is None:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="TOOL_NOT_ALLOWLISTED",
                message=f"Tool '{tool_call.tool_name}' is not in the explicit allowlist.",
                details={"tool_name": tool_call.tool_name},
            )

        if not isinstance(tool_call.arguments, dict):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="ARGS_NOT_MAPPING",
                message="Tool arguments must be a dictionary.",
            )

        args = tool_call.arguments

        if any(not isinstance(k, str) for k in args.keys()):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="NON_STRING_PARAMETER_KEY",
                message="All tool argument keys must be strings.",
            )

        if schema.reject_extra_params:
            extra_keys = sorted(set(args.keys()) - set(schema.params.keys()))
            if extra_keys:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="UNEXPECTED_PARAMETER",
                    message=f"Unexpected parameters for '{schema.name}': {extra_keys}.",
                    details={"extra_params": extra_keys},
                )

        for param_name, rule in schema.params.items():
            if param_name not in args or args[param_name] is None:
                if rule.required:
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="MISSING_REQUIRED_PARAMETER",
                        message=f"Missing required parameter '{param_name}' for '{schema.name}'.",
                        details={"param": param_name},
                    )
                continue

            val = args[param_name]
            if not _matches_type(val, rule.expected_type):
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="PARAMETER_TYPE_MISMATCH",
                    message=f"Parameter '{param_name}' has invalid type {type(val).__name__}.",
                    details={"param": param_name, "actual_type": type(val).__name__},
                )

            if isinstance(val, str):
                if not rule.allow_empty and not val.strip():
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="PARAMETER_EMPTY",
                        message=f"Parameter '{param_name}' must not be empty or whitespace-only.",
                        details={"param": param_name},
                    )
                if rule.max_length is not None and len(val) > rule.max_length:
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="PARAMETER_LENGTH_EXCEEDED",
                        message=(
                            f"Parameter '{param_name}' exceeds max length "
                            f"{rule.max_length} (got {len(val)})."
                        ),
                        details={"param": param_name, "length": len(val), "max": rule.max_length},
                    )
                if any(ch in _CONTROL_CHARS for ch in val):
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="CONTROL_CHAR_REJECTED",
                        message=f"Parameter '{param_name}' contains forbidden control characters.",
                        details={"param": param_name},
                    )
                if any(ch in _INVISIBLE_FORMAT_CHARS for ch in val):
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="INVISIBLE_CHAR_REJECTED",
                        message=f"Parameter '{param_name}' contains zero-width or BiDi format characters.",
                        details={"param": param_name},
                    )
                if not rule.allow_newlines and ("\n" in val or "\r" in val):
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="NEWLINE_NOT_ALLOWED",
                        message=f"Parameter '{param_name}' does not allow newline characters.",
                        details={"param": param_name},
                    )
                if rule.reject_nested_tool_json:
                    smuggle_reason = _contains_smuggled_json_envelope(val)
                    if smuggle_reason is not None:
                        return PolicyDecision(
                            allowed=False,
                            layer=self.LAYER_NAME,
                            reason_code="SMUGGLED_JSON_PAYLOAD",
                            message=(
                                f"Parameter '{param_name}' contains nested structured tool/prototype "
                                f"JSON payload ({smuggle_reason})."
                            ),
                            details={"param": param_name, "finding": smuggle_reason},
                        )

            if isinstance(val, (int, float)) and not isinstance(val, bool):
                if isinstance(val, float) and not math.isfinite(val):
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="PARAMETER_NON_FINITE",
                        message=f"Parameter '{param_name}' must be a finite number.",
                        details={"param": param_name},
                    )
                if rule.min_value is not None and val < rule.min_value:
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="PARAMETER_OUT_OF_RANGE",
                        message=f"Parameter '{param_name}' ({val}) is below minimum {rule.min_value}.",
                        details={"param": param_name, "value": val, "min": rule.min_value},
                    )
                if rule.max_value is not None and val > rule.max_value:
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="PARAMETER_OUT_OF_RANGE",
                        message=f"Parameter '{param_name}' ({val}) exceeds maximum {rule.max_value}.",
                        details={"param": param_name, "value": val, "max": rule.max_value},
                    )

            if rule.allowed_values is not None and val not in rule.allowed_values:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="PARAMETER_ENUM_VIOLATION",
                    message=f"Parameter '{param_name}' value '{val}' is not in allowed enum.",
                    details={"param": param_name, "value": val},
                )

        return PolicyDecision(
            allowed=True,
            layer=self.LAYER_NAME,
            reason_code="OK",
            message=f"Tool '{schema.name}' and parameters passed strict validation.",
        )
