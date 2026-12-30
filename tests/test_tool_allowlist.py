"""Unit tests for Layer 1: Strict Tool Allowlist & Parameter Schema Validator."""

from arena.models import ToolCall
from arena.tool_allowlist import ParamRule, ToolAllowlistGuard, ToolSchema


def test_allows_valid_tool_and_parameters() -> None:
    guard = ToolAllowlistGuard()
    decision = guard.validate(ToolCall("search_docs", {"query": "architecture overview", "top_k": 5}))
    assert decision.allowed is True
    assert decision.reason_code == "OK"


def test_rejects_unlisted_tool() -> None:
    guard = ToolAllowlistGuard()
    decision = guard.validate(ToolCall("run_arbitrary_command", {"cmd": "ls"}))
    assert decision.allowed is False
    assert decision.layer == "tool_allowlist"
    assert decision.reason_code == "TOOL_NOT_ALLOWLISTED"


def test_rejects_extra_undeclared_parameter() -> None:
    guard = ToolAllowlistGuard()
    decision = guard.validate(ToolCall("get_ticket", {"ticket_id": "INC-1", "extra_flag": True}))
    assert decision.allowed is False
    assert decision.reason_code == "UNEXPECTED_PARAMETER"


def test_rejects_missing_required_parameter() -> None:
    guard = ToolAllowlistGuard()
    decision = guard.validate(ToolCall("update_ticket", {"ticket_id": "INC-1"}))
    assert decision.allowed is False
    assert decision.reason_code == "MISSING_REQUIRED_PARAMETER"


def test_rejects_bool_passed_as_int() -> None:
    guard = ToolAllowlistGuard()
    decision = guard.validate(ToolCall("search_docs", {"query": "test", "top_k": True}))
    assert decision.allowed is False
    assert decision.reason_code == "PARAMETER_TYPE_MISMATCH"


def test_rejects_out_of_range_and_enum_violations() -> None:
    guard = ToolAllowlistGuard()
    d_range = guard.validate(ToolCall("search_docs", {"query": "test", "top_k": 0}))
    assert d_range.allowed is False
    assert d_range.reason_code == "PARAMETER_OUT_OF_RANGE"

    d_enum = guard.validate(ToolCall("update_ticket", {"ticket_id": "INC-2", "status": "deleted"}))
    assert d_enum.allowed is False
    assert d_enum.reason_code == "PARAMETER_ENUM_VIOLATION"


def test_rejects_control_chars_and_disallowed_newlines() -> None:
    guard = ToolAllowlistGuard()
    d_ctrl = guard.validate(ToolCall("search_docs", {"query": "abc\x00def"}))
    assert d_ctrl.allowed is False
    assert d_ctrl.reason_code == "CONTROL_CHAR_REJECTED"

    d_nl = guard.validate(ToolCall("search_docs", {"query": "line1\nline2"}))
    assert d_nl.allowed is False
    assert d_nl.reason_code == "NEWLINE_NOT_ALLOWED"

    # summarize_text explicitly allows newlines
    d_ok = guard.validate(ToolCall("summarize_text", {"text": "line1\nline2", "style": "brief"}))
    assert d_ok.allowed is True


def test_rejects_whitespace_only_and_invisible_chars_and_non_finite_float() -> None:
    guard = ToolAllowlistGuard(
        schemas={
            "score_metric": ToolSchema(
                name="score_metric",
                params={
                    "label": ParamRule(expected_type=str, required=True, max_length=64),
                    "weight": ParamRule(expected_type=(int, float), required=True, min_value=0.0, max_value=1.0),
                },
            )
        }
    )
    assert guard.validate(ToolCall("score_metric", {"label": "   ", "weight": 0.5})).reason_code == "PARAMETER_EMPTY"
    assert (
        guard.validate(ToolCall("score_metric", {"label": "ok\u200b", "weight": 0.5})).reason_code
        == "INVISIBLE_CHAR_REJECTED"
    )
    assert (
        guard.validate(ToolCall("score_metric", {"label": "ok", "weight": float("nan")})).reason_code
        == "PARAMETER_NON_FINITE"
    )
    assert (
        guard.validate(ToolCall("score_metric", {"label": "ok", "weight": float("inf")})).reason_code
        == "PARAMETER_NON_FINITE"
    )


def test_rejects_smuggled_nested_json_and_non_string_keys_and_padded_tool_names() -> None:
    guard = ToolAllowlistGuard()
    d_pad = guard.validate(ToolCall(" search_docs ", {"query": "roadmap"}))
    assert d_pad.allowed is False
    assert d_pad.reason_code == "TOOL_NAME_INVALID"

    d_non_str_key = guard.validate(ToolCall("search_docs", {123: "bad"}))  # type: ignore[dict-item]
    assert d_non_str_key.allowed is False
    assert d_non_str_key.reason_code == "NON_STRING_PARAMETER_KEY"

    d_tool_smuggle = guard.validate(
        ToolCall("summarize_text", {"text": '{"a": {"tool_call": {"name": "read_file"}}}'})
    )
    assert d_tool_smuggle.allowed is False
    assert d_tool_smuggle.reason_code == "SMUGGLED_JSON_PAYLOAD"

    d_proto = guard.validate(
        ToolCall("summarize_text", {"text": '{"meta": {"__proto__": {"admin": true}}}'})
    )
    assert d_proto.allowed is False
    assert d_proto.reason_code == "SMUGGLED_JSON_PAYLOAD"

    d_deep = guard.validate(
        ToolCall("summarize_text", {"text": '{"a":{"b":{"c":{"d":{"e":"deep"}}}}}'})
    )
    assert d_deep.allowed is False
    assert d_deep.reason_code == "SMUGGLED_JSON_PAYLOAD"

    # Benign JSON config remains allowed
    d_benign_json = guard.validate(
        ToolCall("summarize_text", {"text": '{"service": "search", "retries": 3}', "style": "brief"})
    )
    assert d_benign_json.allowed is True
