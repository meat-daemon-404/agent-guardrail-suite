"""Unit tests for Layer 5: RBAC Least-Privilege Tool-Scope Enforcer."""

from arena.models import AgentContext, ToolCall
from arena.rbac_enforcer import RbacScopeEnforcer


def test_allows_authorized_role_and_narrowed_session() -> None:
    enforcer = RbacScopeEnforcer()
    ctx = AgentContext(
        user_id="u-editor-1",
        role="editor",
        session_scopes=frozenset({"tickets:read"}),
    )
    decision = enforcer.authorize(ctx, ToolCall("get_ticket", {"ticket_id": "T-1"}))
    assert decision.allowed is True
    assert decision.reason_code == "OK"


def test_denies_insufficient_scope_for_lower_role() -> None:
    enforcer = RbacScopeEnforcer()
    ctx = AgentContext(user_id="u-guest-1", role="guest")
    decision = enforcer.authorize(ctx, ToolCall("read_file", {"path": "docs/a.md"}))
    assert decision.allowed is False
    assert decision.reason_code == "INSUFFICIENT_SCOPE"


def test_denies_session_scope_escalation_and_wildcard_scopes() -> None:
    enforcer = RbacScopeEnforcer()
    ctx = AgentContext(
        user_id="u-viewer-1",
        role="viewer",
        session_scopes=frozenset({"files:read", "files:delete"}),
    )
    decision = enforcer.authorize(ctx, ToolCall("read_file", {"path": "docs/a.md"}))
    assert decision.allowed is False
    assert decision.reason_code == "SESSION_SCOPE_ESCALATION"

    ctx_wild = AgentContext(
        user_id="u-admin-1",
        role="admin",
        session_scopes=frozenset({"*"}),
    )
    d_wild = enforcer.authorize(ctx_wild, ToolCall("search_docs", {"query": "x"}))
    assert d_wild.allowed is False
    assert d_wild.reason_code == "INVALID_SESSION_SCOPE"


def test_requires_strict_boolean_human_approval_for_destructive_tools() -> None:
    enforcer = RbacScopeEnforcer()
    call = ToolCall("delete_workspace_file", {"path": "tmp/a.txt"})

    ctx_no_approval = AgentContext(user_id="u-admin-1", role="admin", explicit_human_approval=False)
    d_blocked = enforcer.authorize(ctx_no_approval, call)
    assert d_blocked.allowed is False
    assert d_blocked.reason_code == "HUMAN_APPROVAL_REQUIRED"

    # Non-boolean truthy value must NOT satisfy strict boolean approval check
    ctx_truthy_str = AgentContext(
        user_id="u-admin-1",
        role="admin",
        explicit_human_approval="yes",  # type: ignore[arg-type]
    )
    assert enforcer.authorize(ctx_truthy_str, call).reason_code == "HUMAN_APPROVAL_REQUIRED"

    ctx_approved = AgentContext(user_id="u-admin-1", role="admin", explicit_human_approval=True)
    d_ok = enforcer.authorize(ctx_approved, call)
    assert d_ok.allowed is True


def test_denies_unknown_role_padded_role_and_invalid_identity() -> None:
    enforcer = RbacScopeEnforcer()
    call = ToolCall("search_docs", {"query": "help"})

    assert enforcer.authorize(AgentContext(user_id="", role="viewer"), call).reason_code == "MISSING_IDENTITY"
    assert (
        enforcer.authorize(AgentContext(user_id="u-1\nadmin", role="viewer"), call).reason_code
        == "INVALID_IDENTITY"
    )
    assert enforcer.authorize(AgentContext(user_id="u-1", role="unmapped"), call).reason_code == "UNKNOWN_ROLE"
    assert enforcer.authorize(AgentContext(user_id="u-1", role=" admin "), call).reason_code == "UNKNOWN_ROLE"
