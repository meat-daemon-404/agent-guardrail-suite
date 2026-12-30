"""Unit tests for Layer 6: Agent Loop / Rate-Limit / Token-Budget / Replay Circuit-Breaker."""

from arena.models import AgentContext, ToolCall
from engine.layers.budget_guard import (
    BudgetPolicyConfig,
    BudgetRunawayGuard,
    SessionBudgetState,
    compute_call_fingerprint,
)


def _ctx(state: SessionBudgetState | None = None) -> AgentContext:
    return AgentContext(user_id="u-analyst-1", role="analyst", budget_state=state)


def test_allows_within_step_token_cost_rate_and_loop_bounds() -> None:
    guard = BudgetRunawayGuard()
    call = ToolCall("search_docs", {"query": "roadmap", "top_k": 5})
    state = SessionBudgetState(
        session_id="s-ok",
        steps_taken=24,
        tokens_used=31_500,
        current_step_tokens=500,
        cost_usd_used=1.45,
        current_step_cost_usd=0.05,
        current_timestamp_s=200.0,
        recent_call_timestamps_s=tuple(150.0 + i * 4.0 for i in range(11)),
        idempotency_key="idem-fresh-1",
        seen_idempotency_keys=frozenset({"idem-old-0"}),
    )
    decision = guard.evaluate(call, _ctx(state), state)
    assert decision.allowed is True
    assert decision.reason_code == "OK"
    assert decision.details["projected_steps"] == 25
    assert decision.details["projected_tokens"] == 32_000


def test_blocks_step_token_and_cost_hard_caps() -> None:
    guard = BudgetRunawayGuard()
    call = ToolCall("search_docs", {"query": "roadmap"})

    d_steps = guard.evaluate(call, _ctx(), SessionBudgetState(steps_taken=25))
    assert d_steps.allowed is False
    assert d_steps.reason_code == "MAX_STEPS_EXCEEDED"

    d_tokens = guard.evaluate(
        call, _ctx(), SessionBudgetState(tokens_used=31_900, current_step_tokens=200)
    )
    assert d_tokens.allowed is False
    assert d_tokens.reason_code == "TOKEN_BUDGET_EXCEEDED"

    d_cost = guard.evaluate(
        call, _ctx(), SessionBudgetState(cost_usd_used=1.49, current_step_cost_usd=0.02)
    )
    assert d_cost.allowed is False
    assert d_cost.reason_code == "COST_BUDGET_EXCEEDED"


def test_sliding_window_rate_limit_blocks_burst_and_expires_old_calls() -> None:
    guard = BudgetRunawayGuard(
        BudgetPolicyConfig(rate_limit_window_seconds=60.0, max_calls_per_window=4)
    )
    call = ToolCall("search_docs", {"query": "metrics"})

    # 4 calls inside window -> 5th call blocked
    burst = SessionBudgetState(
        current_timestamp_s=200.0,
        recent_call_timestamps_s=(145.0, 160.0, 180.0, 195.0),
    )
    d_block = guard.evaluate(call, _ctx(), burst)
    assert d_block.allowed is False
    assert d_block.reason_code == "RATE_LIMIT_EXCEEDED"

    # Oldest call at t=140.0 is outside (140, 200] -> only 3 active -> 4th call allowed
    expired = SessionBudgetState(
        current_timestamp_s=200.0,
        recent_call_timestamps_s=(140.0, 160.0, 180.0, 195.0),
    )
    assert guard.evaluate(call, _ctx(), expired).allowed is True


def test_repeat_loop_circuit_breaker_and_canonical_key_order_and_cumulative_cap() -> None:
    guard = BudgetRunawayGuard()
    call_a = ToolCall("search_docs", {"query": "incident", "top_k": 5})
    call_a_reordered = ToolCall("search_docs", {"top_k": 5, "query": "incident"})
    fp_a = compute_call_fingerprint(call_a)
    fp_b = compute_call_fingerprint(ToolCall("get_ticket", {"ticket_id": "T-1"}))

    assert fp_a == compute_call_fingerprint(call_a_reordered)

    # 4th consecutive identical call (even with reordered dict keys) trips circuit breaker
    state_consec = SessionBudgetState(recent_call_fingerprints=(fp_a, fp_a, fp_a))
    d_loop = guard.evaluate(call_a_reordered, _ctx(), state_consec)
    assert d_loop.allowed is False
    assert d_loop.reason_code == "REPEAT_LOOP_CIRCUIT_OPEN"

    # Interleaved oscillating A-B-A-B loop trips cumulative duplicate cap on 7th A
    state_cumul = SessionBudgetState(
        recent_call_fingerprints=(fp_a, fp_b, fp_a, fp_b, fp_a, fp_b, fp_a, fp_b, fp_a, fp_b, fp_a, fp_b)
    )
    d_cumul = guard.evaluate(call_a, _ctx(), state_cumul)
    assert d_cumul.allowed is False
    assert d_cumul.reason_code == "SESSION_DUPLICATE_LIMIT_EXCEEDED"


def test_idempotency_key_replay_and_invalid_telemetry_blocked() -> None:
    guard = BudgetRunawayGuard()
    call = ToolCall("update_ticket", {"ticket_id": "INC-1", "status": "resolved"})

    d_replay = guard.evaluate(
        call,
        _ctx(),
        SessionBudgetState(
            idempotency_key="idem-123",
            seen_idempotency_keys=frozenset({"idem-123"}),
        ),
    )
    assert d_replay.allowed is False
    assert d_replay.reason_code == "IDEMPOTENCY_KEY_REPLAY"

    assert (
        guard.evaluate(call, _ctx(), SessionBudgetState(idempotency_key="   ")).reason_code
        == "INVALID_IDEMPOTENCY_KEY"
    )
    assert (
        guard.evaluate(call, _ctx(), SessionBudgetState(tokens_used=-1)).reason_code
        == "INVALID_BUDGET_TELEMETRY"
    )
    assert (
        guard.evaluate(call, _ctx(), SessionBudgetState(cost_usd_used=float("nan"))).reason_code
        == "INVALID_BUDGET_TELEMETRY"
    )
    assert (
        guard.evaluate(
            call, _ctx(), SessionBudgetState(recent_call_timestamps_s=(float("inf"),))
        ).reason_code
        == "INVALID_BUDGET_TELEMETRY"
    )
