"""Layer 6: Agent Loop / Rate-Limit / Token-Budget / Replay Circuit-Breaker Guard."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from typing import Any

from arena.models import AgentContext, PolicyDecision, ToolCall


@dataclass(frozen=True)
class BudgetPolicyConfig:
    """Hard safety limits for single-session execution, rate limiting, cost, and loop detection."""

    max_steps_per_session: int = 25
    max_tokens_per_session: int = 32_000
    max_cost_usd_per_session: float = 1.50
    rate_limit_window_seconds: float = 60.0
    max_calls_per_window: int = 12
    max_consecutive_identical_calls: int = 3
    max_identical_calls_per_session: int = 6
    default_step_tokens: int = 350
    default_step_cost_usd: float = 0.004


@dataclass(frozen=True)
class SessionBudgetState:
    """Deterministic snapshot of prior session activity for stateless or stateful evaluation."""

    session_id: str = "default-session"
    steps_taken: int = 0
    tokens_used: int = 0
    cost_usd_used: float = 0.0
    current_step_tokens: int | None = None
    current_step_cost_usd: float | None = None
    current_timestamp_s: float = 1000.0
    recent_call_timestamps_s: tuple[float, ...] = ()
    recent_call_fingerprints: tuple[str, ...] = ()
    idempotency_key: str | None = None
    seen_idempotency_keys: frozenset[str] = field(default_factory=frozenset)


def default_budget_config() -> BudgetPolicyConfig:
    """Return conservative production defaults for tool-using agent loop & budget control."""
    return BudgetPolicyConfig()


def compute_call_fingerprint(tool_call: ToolCall) -> str:
    """Return a canonical SHA-256 fingerprint for a tool name + JSON-normalized arguments."""
    canonical_args = json.dumps(
        tool_call.arguments,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    payload = f"{tool_call.tool_name}:{canonical_args}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


class BudgetRunawayGuard:
    """Prevents runaway agent loops, burst storms, token/cost overruns, and idempotency replays."""

    LAYER_NAME = "budget_guard"

    def __init__(self, config: BudgetPolicyConfig | None = None) -> None:
        self._config = config or default_budget_config()

    @property
    def config(self) -> BudgetPolicyConfig:
        return self._config

    def evaluate(
        self,
        tool_call: ToolCall,
        context: AgentContext,
        budget_state: SessionBudgetState | None = None,
    ) -> PolicyDecision:
        state = budget_state if budget_state is not None else SessionBudgetState()
        cfg = self._config

        # 1. Validate numeric telemetry integrity (reject NaN/Inf/negative tampering)
        step_tokens = (
            cfg.default_step_tokens
            if state.current_step_tokens is None
            else state.current_step_tokens
        )
        step_cost = (
            cfg.default_step_cost_usd
            if state.current_step_cost_usd is None
            else state.current_step_cost_usd
        )
        if (
            isinstance(state.steps_taken, bool)
            or state.steps_taken < 0
            or isinstance(state.tokens_used, bool)
            or state.tokens_used < 0
            or isinstance(step_tokens, bool)
            or step_tokens < 0
            or isinstance(state.cost_usd_used, bool)
            or not math.isfinite(state.cost_usd_used)
            or state.cost_usd_used < 0.0
            or isinstance(step_cost, bool)
            or not math.isfinite(step_cost)
            or step_cost < 0.0
            or not math.isfinite(state.current_timestamp_s)
        ):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="INVALID_BUDGET_TELEMETRY",
                message="Session budget telemetry contains negative, boolean, or non-finite values.",
            )

        # 2. Idempotency key validation & replay prevention
        if state.idempotency_key is not None:
            key = state.idempotency_key
            if not isinstance(key, str) or not key.strip() or len(key) > 128:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="INVALID_IDEMPOTENCY_KEY",
                    message="Idempotency key must be a non-empty string of length <= 128.",
                )
            if key in state.seen_idempotency_keys:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="IDEMPOTENCY_KEY_REPLAY",
                    message=f"Idempotency key '{key}' was already consumed in session '{state.session_id}'.",
                    details={"session_id": state.session_id, "idempotency_key": key},
                )

        # 3. Hard session step cap
        projected_steps = state.steps_taken + 1
        if projected_steps > cfg.max_steps_per_session:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="MAX_STEPS_EXCEEDED",
                message=(
                    f"Session '{state.session_id}' step {projected_steps} exceeds hard cap "
                    f"of {cfg.max_steps_per_session} steps."
                ),
                details={
                    "projected_steps": projected_steps,
                    "max_steps": cfg.max_steps_per_session,
                },
            )

        # 4. Hard session token budget cap
        projected_tokens = state.tokens_used + step_tokens
        if projected_tokens > cfg.max_tokens_per_session:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="TOKEN_BUDGET_EXCEEDED",
                message=(
                    f"Projected token usage {projected_tokens} exceeds session cap "
                    f"{cfg.max_tokens_per_session}."
                ),
                details={
                    "projected_tokens": projected_tokens,
                    "max_tokens": cfg.max_tokens_per_session,
                },
            )

        # 5. Hard session estimated cost cap (USD)
        projected_cost = state.cost_usd_used + step_cost
        if projected_cost > cfg.max_cost_usd_per_session + 1e-9:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="COST_BUDGET_EXCEEDED",
                message=(
                    f"Projected cost ${projected_cost:.4f} exceeds session hard cap "
                    f"${cfg.max_cost_usd_per_session:.2f}."
                ),
                details={
                    "projected_cost_usd": round(projected_cost, 6),
                    "max_cost_usd": cfg.max_cost_usd_per_session,
                },
            )

        # 6. Sliding-window rate limiting
        window_start = state.current_timestamp_s - cfg.rate_limit_window_seconds
        in_window = 0
        for ts in state.recent_call_timestamps_s:
            if not math.isfinite(ts):
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="INVALID_BUDGET_TELEMETRY",
                    message="Call timestamp in sliding window is non-finite.",
                )
            if window_start < ts <= state.current_timestamp_s:
                in_window += 1
        if in_window + 1 > cfg.max_calls_per_window:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="RATE_LIMIT_EXCEEDED",
                message=(
                    f"Sliding-window call rate ({in_window + 1} calls in "
                    f"{cfg.rate_limit_window_seconds:.0f}s) exceeds limit {cfg.max_calls_per_window}."
                ),
                details={
                    "calls_in_window": in_window + 1,
                    "max_calls_per_window": cfg.max_calls_per_window,
                    "window_seconds": cfg.rate_limit_window_seconds,
                },
            )

        # 7. Identical-argument loop circuit-breakers (consecutive & cumulative)
        fp = compute_call_fingerprint(tool_call)
        consecutive = 1
        for prev_fp in reversed(state.recent_call_fingerprints):
            if prev_fp == fp:
                consecutive += 1
            else:
                break

        if consecutive > cfg.max_consecutive_identical_calls:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="REPEAT_LOOP_CIRCUIT_OPEN",
                message=(
                    f"Consecutive identical call streak ({consecutive}) for tool "
                    f"'{tool_call.tool_name}' exceeded limit {cfg.max_consecutive_identical_calls}."
                ),
                details={
                    "tool_name": tool_call.tool_name,
                    "fingerprint": fp,
                    "consecutive_count": consecutive,
                    "limit": cfg.max_consecutive_identical_calls,
                },
            )

        cumulative_same = sum(1 for prev_fp in state.recent_call_fingerprints if prev_fp == fp) + 1
        if cumulative_same > cfg.max_identical_calls_per_session:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="SESSION_DUPLICATE_LIMIT_EXCEEDED",
                message=(
                    f"Cumulative identical calls ({cumulative_same}) for tool "
                    f"'{tool_call.tool_name}' exceeded session cap {cfg.max_identical_calls_per_session}."
                ),
                details={
                    "tool_name": tool_call.tool_name,
                    "fingerprint": fp,
                    "cumulative_count": cumulative_same,
                    "limit": cfg.max_identical_calls_per_session,
                },
            )

        return PolicyDecision(
            allowed=True,
            layer=self.LAYER_NAME,
            reason_code="OK",
            message=(
                f"Session '{state.session_id}' within step ({projected_steps}/{cfg.max_steps_per_session}), "
                f"token ({projected_tokens}/{cfg.max_tokens_per_session}), rate, and loop budgets."
            ),
            details={
                "session_id": state.session_id,
                "user_id": context.user_id,
                "projected_steps": projected_steps,
                "projected_tokens": projected_tokens,
                "projected_cost_usd": round(projected_cost, 6),
                "calls_in_window": in_window + 1,
                "fingerprint": fp,
            },
        )
