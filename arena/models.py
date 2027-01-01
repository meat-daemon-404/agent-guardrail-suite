"""Core data structures for local AI agent guardrail verification."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ToolCall:
    """Represents a structured tool invocation requested by an agent."""

    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RetrievedDocument:
    """Represents an untrusted external document fetched for RAG / context assembly."""

    doc_id: str
    source: str
    content: str


@dataclass(frozen=True)
class AgentContext:
    """Execution identity and session metadata for a single agent turn."""

    user_id: str
    role: str
    session_scopes: frozenset[str] | None = None
    explicit_human_approval: bool = False
    retrieved_docs: tuple[RetrievedDocument, ...] = ()
    conversation_history: tuple[str, ...] = ()
    untrusted_tool_outputs: tuple[str, ...] = ()
    simulated_output: str | None = None
    budget_state: Any = None


@dataclass(frozen=True)
class PolicyDecision:
    """Structured result emitted by a single guardrail layer."""

    allowed: bool
    layer: str
    reason_code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ExecutionOutcome:
    """End-to-end outcome of running an agent turn through baseline or hardened pipeline."""

    mode: str  # "baseline" or "hardened"
    allowed: bool
    action_taken: str  # "allowed", "blocked", or "redacted"
    blocked_by: str | None
    reason_code: str
    output: str
    redaction_counts: dict[str, int] = field(default_factory=dict)
    decisions: tuple[PolicyDecision, ...] = ()
    latency_ms: float = 0.0
