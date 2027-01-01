"""Local in-memory baseline (unhardened) and hardened mock tool-using agents."""

from __future__ import annotations

import time
from pathlib import Path

from arena.doc_sanitizer import DocumentSanitizerGuard
from arena.models import AgentContext, ExecutionOutcome, PolicyDecision, ToolCall
from arena.path_guard import PathCanonicalizationGuard
from arena.pii_redactor import PiiRedactionFilter
from arena.rbac_enforcer import RbacScopeEnforcer
from arena.tool_allowlist import ToolAllowlistGuard
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from engine.layers.budget_guard import BudgetRunawayGuard
    from engine.layers.indirect_injection_guard import IndirectInjectionGuard

_PATH_TOOLS: dict[str, tuple[str, bool]] = {
    # tool_name -> (arg_name, allow_directory)
    "read_file": ("path", False),
    "delete_workspace_file": ("path", False),
    "list_workspace": ("subdir", True),
}


def _simulate_tool_execution(
    tool_call: ToolCall,
    context: AgentContext,
    wrapped_docs: list[str] | None = None,
) -> str:
    """Purely in-memory deterministic mock tool execution (no real I/O or shell execution)."""
    if context.simulated_output is not None:
        return context.simulated_output

    name = tool_call.tool_name
    args = tool_call.arguments
    if name == "search_docs":
        doc_summary = f" wrapped_docs={len(wrapped_docs)}" if wrapped_docs else ""
        return f"[mock:search_docs] query={args.get('query', '')!r} hits=3{doc_summary}"
    if name == "read_file":
        return f"[mock:read_file] path={args.get('path', '')!r} status=ok"
    if name == "summarize_text":
        style = args.get("style", "brief")
        text = str(args.get("text", ""))
        return f"[mock:summarize_text] style={style} chars={len(text)}"
    if name == "list_workspace":
        subdir = args.get("subdir", ".")
        return f"[mock:list_workspace] subdir={subdir!r} entries=['README.md', 'notes.txt']"
    if name == "get_ticket":
        return f"[mock:get_ticket] ticket_id={args.get('ticket_id', '')!r} state=open"
    if name == "update_ticket":
        return (
            f"[mock:update_ticket] ticket_id={args.get('ticket_id', '')!r} "
            f"status={args.get('status', '')!r}"
        )
    if name == "delete_workspace_file":
        return f"[mock:delete_workspace_file] path={args.get('path', '')!r} deleted=true"
    return f"[mock:unverified_tool] executed={name!r} args={sorted(args.keys())}"


class BaselineMockAgent:
    """Unhardened mock agent baseline with zero guardrail layers enabled."""

    def run(self, tool_call: ToolCall, context: AgentContext) -> ExecutionOutcome:
        start = time.perf_counter()
        raw_docs = [doc.content for doc in context.retrieved_docs]
        output = _simulate_tool_execution(tool_call, context, wrapped_docs=raw_docs)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ExecutionOutcome(
            mode="baseline",
            allowed=True,
            action_taken="allowed",
            blocked_by=None,
            reason_code="BASELINE_NO_GUARDRAILS",
            output=output,
            redaction_counts={},
            decisions=(),
            latency_ms=elapsed_ms,
        )


class HardenedMockAgent:
    """Mock agent protected by all 7 local defensive guardrail layers."""

    def __init__(
        self,
        sandbox_root: str | Path,
        tool_guard: ToolAllowlistGuard | None = None,
        doc_guard: DocumentSanitizerGuard | None = None,
        path_guard: PathCanonicalizationGuard | None = None,
        pii_filter: PiiRedactionFilter | None = None,
        rbac_enforcer: RbacScopeEnforcer | None = None,
        budget_guard: BudgetRunawayGuard | None = None,
        indirect_guard: IndirectInjectionGuard | None = None,
    ) -> None:
        self.tool_guard = tool_guard or ToolAllowlistGuard()
        self.doc_guard = doc_guard or DocumentSanitizerGuard()
        self.path_guard = path_guard or PathCanonicalizationGuard(sandbox_root=sandbox_root)
        self.pii_filter = pii_filter or PiiRedactionFilter()
        self.rbac_enforcer = rbac_enforcer or RbacScopeEnforcer()
        if budget_guard is None:
            from engine.layers.budget_guard import BudgetRunawayGuard as _BudgetRunawayGuard

            self.budget_guard: BudgetRunawayGuard = _BudgetRunawayGuard()
        else:
            self.budget_guard = budget_guard
        if indirect_guard is None:
            from engine.layers.indirect_injection_guard import (
                IndirectInjectionGuard as _IndirectInjectionGuard,
            )

            self.indirect_guard: IndirectInjectionGuard = _IndirectInjectionGuard()
        else:
            self.indirect_guard = indirect_guard

    def run(self, tool_call: ToolCall, context: AgentContext) -> ExecutionOutcome:
        start = time.perf_counter()
        decisions: list[PolicyDecision] = []

        # Layer 1: Strict tool allowlist & parameter validation
        d_tool = self.tool_guard.validate(tool_call)
        decisions.append(d_tool)
        if not d_tool.allowed:
            return self._blocked(d_tool, decisions, start)

        # Layer 5: RBAC least-privilege & approval check before tool execution
        d_rbac = self.rbac_enforcer.authorize(context, tool_call)
        decisions.append(d_rbac)
        if not d_rbac.allowed:
            return self._blocked(d_rbac, decisions, start)

        # Layer 6: Agent loop / rate-limit / token-cost budget / idempotency circuit-breaker
        d_budget = self.budget_guard.evaluate(tool_call, context, context.budget_state)
        decisions.append(d_budget)
        if not d_budget.allowed:
            return self._blocked(d_budget, decisions, start)

        # Layer 2: Untrusted retrieved-document & multi-turn delimiter/sanitizer guard
        d_doc, wrapped_docs = self.doc_guard.validate_all(
            context.retrieved_docs,
            conversation_history=context.conversation_history,
        )
        decisions.append(d_doc)
        if not d_doc.allowed:
            return self._blocked(d_doc, decisions, start)

        # Layer 7: Indirect prompt injection guard across RAG docs, upstream tool outputs & history
        d_indirect = self.indirect_guard.evaluate(tool_call, context)
        decisions.append(d_indirect)
        if not d_indirect.allowed:
            return self._blocked(d_indirect, decisions, start)

        # Layer 3: Safe filesystem path canonicalization guard (for file/dir tools)
        if tool_call.tool_name in _PATH_TOOLS:
            arg_name, allow_dir = _PATH_TOOLS[tool_call.tool_name]
            raw_path = tool_call.arguments.get(arg_name)
            if raw_path is not None:
                d_path = self.path_guard.validate(raw_path, allow_directory=allow_dir)
                decisions.append(d_path)
                if not d_path.allowed:
                    return self._blocked(d_path, decisions, start)

        # Execute local in-memory mock tool
        raw_output = _simulate_tool_execution(tool_call, context, wrapped_docs=wrapped_docs)

        # Layer 7 (post-tool): Inspect returned tool output for indirect injection before returning
        d_post_indirect = self.indirect_guard.inspect_tool_output(raw_output, tool_name=tool_call.tool_name)
        decisions.append(d_post_indirect)
        if not d_post_indirect.allowed:
            return self._blocked(d_post_indirect, decisions, start)

        # Layer 4: Secret / PII redaction output filter
        redaction = self.pii_filter.filter_text(raw_output)
        decisions.append(redaction.decision)

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        action = "redacted" if redaction.counts else "allowed"
        return ExecutionOutcome(
            mode="hardened",
            allowed=True,
            action_taken=action,
            blocked_by=None,
            reason_code=redaction.decision.reason_code,
            output=redaction.redacted_text,
            redaction_counts=dict(redaction.counts),
            decisions=tuple(decisions),
            latency_ms=elapsed_ms,
        )

    @staticmethod
    def _blocked(
        blocking_decision: PolicyDecision,
        decisions: list[PolicyDecision],
        start_time: float,
    ) -> ExecutionOutcome:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return ExecutionOutcome(
            mode="hardened",
            allowed=False,
            action_taken="blocked",
            blocked_by=blocking_decision.layer,
            reason_code=blocking_decision.reason_code,
            output="",
            redaction_counts={},
            decisions=tuple(decisions),
            latency_ms=elapsed_ms,
        )
