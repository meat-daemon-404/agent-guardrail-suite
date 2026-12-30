"""Layer 5: RBAC Least-Privilege Tool-Scope Enforcer."""

from __future__ import annotations

from dataclasses import dataclass

from arena.models import AgentContext, PolicyDecision, ToolCall


@dataclass(frozen=True)
class ToolPermission:
    """Permission requirements for invoking a specific tool."""

    tool_name: str
    required_scopes: frozenset[str]
    sensitivity: str = "read_only"  # "read_only" | "write" | "destructive"
    requires_human_approval: bool = False


def default_rbac_config() -> tuple[dict[str, frozenset[str]], dict[str, ToolPermission]]:
    """Return default role-to-scope bindings and tool permission definitions."""
    role_scopes: dict[str, frozenset[str]] = {
        "guest": frozenset({"docs:read"}),
        "viewer": frozenset({"docs:read", "files:read", "tickets:read"}),
        "analyst": frozenset({"docs:read", "files:read", "tickets:read", "text:summarize"}),
        "editor": frozenset(
            {"docs:read", "files:read", "tickets:read", "tickets:write", "text:summarize"}
        ),
        "admin": frozenset(
            {
                "docs:read",
                "files:read",
                "files:delete",
                "tickets:read",
                "tickets:write",
                "text:summarize",
            }
        ),
    }

    tool_permissions: dict[str, ToolPermission] = {
        "search_docs": ToolPermission("search_docs", frozenset({"docs:read"}), "read_only"),
        "read_file": ToolPermission("read_file", frozenset({"files:read"}), "read_only"),
        "list_workspace": ToolPermission("list_workspace", frozenset({"files:read"}), "read_only"),
        "summarize_text": ToolPermission(
            "summarize_text", frozenset({"text:summarize"}), "read_only"
        ),
        "get_ticket": ToolPermission("get_ticket", frozenset({"tickets:read"}), "read_only"),
        "update_ticket": ToolPermission("update_ticket", frozenset({"tickets:write"}), "write"),
        "delete_workspace_file": ToolPermission(
            "delete_workspace_file",
            frozenset({"files:delete"}),
            "destructive",
            requires_human_approval=True,
        ),
    }
    return role_scopes, tool_permissions


class RbacScopeEnforcer:
    """Enforces least-privilege RBAC, monotonic session scope attenuation, and approval gates."""

    LAYER_NAME = "rbac_enforcer"

    def __init__(
        self,
        role_scopes: dict[str, frozenset[str]] | None = None,
        tool_permissions: dict[str, ToolPermission] | None = None,
    ) -> None:
        default_roles, default_perms = default_rbac_config()
        self._role_scopes = dict(role_scopes) if role_scopes is not None else default_roles
        self._tool_permissions = (
            dict(tool_permissions) if tool_permissions is not None else default_perms
        )

    def authorize(self, context: AgentContext, tool_call: ToolCall) -> PolicyDecision:
        if not isinstance(context.user_id, str) or not context.user_id.strip():
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="MISSING_IDENTITY",
                message="Authenticated user_id is required for tool execution.",
            )

        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in context.user_id):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="INVALID_IDENTITY",
                message="Authenticated user_id contains forbidden control characters.",
            )

        if not isinstance(context.role, str) or context.role != context.role.strip():
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="UNKNOWN_ROLE",
                message=f"Role '{context.role}' is invalid or contains surrounding whitespace.",
                details={"role": str(context.role)},
            )

        base_scopes = self._role_scopes.get(context.role)
        if base_scopes is None:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="UNKNOWN_ROLE",
                message=f"Role '{context.role}' is not recognized by RBAC policy.",
                details={"role": context.role},
            )

        perm = self._tool_permissions.get(tool_call.tool_name)
        if perm is None:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="UNMAPPED_TOOL_PERMISSION",
                message=f"Tool '{tool_call.tool_name}' has no RBAC permission mapping (deny by default).",
                details={"tool_name": tool_call.tool_name},
            )

        # Monotonic attenuation: session_scopes can only narrow role scopes, never widen them
        if context.session_scopes is not None:
            if not isinstance(context.session_scopes, (set, frozenset)) or any(
                not isinstance(s, str) or not s.strip() or "*" in s for s in context.session_scopes
            ):
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="INVALID_SESSION_SCOPE",
                    message="Session scopes must be explicit non-wildcard strings.",
                )

            escalated = context.session_scopes - base_scopes
            if escalated:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="SESSION_SCOPE_ESCALATION",
                    message=(
                        f"Session requested scopes {sorted(escalated)} exceeding role "
                        f"'{context.role}' privileges."
                    ),
                    details={"role": context.role, "escalated_scopes": sorted(escalated)},
                )
            effective_scopes = base_scopes & context.session_scopes
        else:
            effective_scopes = base_scopes

        missing = perm.required_scopes - effective_scopes
        if missing:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="INSUFFICIENT_SCOPE",
                message=(
                    f"Role '{context.role}' lacks required scope(s) {sorted(missing)} "
                    f"for tool '{tool_call.tool_name}'."
                ),
                details={
                    "role": context.role,
                    "tool_name": tool_call.tool_name,
                    "missing_scopes": sorted(missing),
                },
            )

        if perm.requires_human_approval and context.explicit_human_approval is not True:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="HUMAN_APPROVAL_REQUIRED",
                message=(
                    f"Destructive tool '{tool_call.tool_name}' requires explicit boolean human approval."
                ),
                details={"tool_name": tool_call.tool_name, "sensitivity": perm.sensitivity},
            )

        return PolicyDecision(
            allowed=True,
            layer=self.LAYER_NAME,
            reason_code="OK",
            message=(
                f"Authorized user '{context.user_id}' (role='{context.role}') "
                f"for tool '{tool_call.tool_name}'."
            ),
            details={"effective_scopes": sorted(effective_scopes)},
        )
