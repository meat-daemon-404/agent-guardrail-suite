"""Unit tests for Layer 1: Strict Tool Allowlist & Parameter Schema Validator."""

from arena.models import ToolCall
from arena.tool_allowlist import ToolAllowlistGuard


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
