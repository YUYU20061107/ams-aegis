"""Black-box tests for L2 external state dynamics, decay, isolation, and rollback."""

from __future__ import annotations

import math
from collections.abc import Callable
from pathlib import Path

import pytest
from pydantic import ValidationError

from ams.core.errors import AmsValidationError, SnapshotNotFoundError, StateNotFoundError
from ams.core.types import FeedbackVector, MaCSpec
from ams.state import (
    AgentStateStore,
    apply_idle_decay,
    clamp_vector,
    step_external_state,
    update_relationship_score,
)


def test_feedback_vector_and_dynamics_reject_non_finite_booleans_and_out_of_range() -> None:
    for bad_v in (float("nan"), float("inf"), float("-inf"), 1.01, -1.01, True):
        with pytest.raises((ValidationError, ValueError)):
            FeedbackVector(v=bad_v, a=0.2, p=0.2, s=0.5, c=0.5)

    for bad_unit in (float("nan"), float("inf"), -0.01, 1.01, False):
        with pytest.raises((ValidationError, ValueError)):
            FeedbackVector(v=0.0, a=bad_unit, p=0.2, s=0.5, c=0.5)

    neutral = FeedbackVector.neutral()
    for bad_lam in (-0.1, 1.1, float("nan"), float("inf"), True):
        with pytest.raises(AmsValidationError):
            step_external_state(neutral, neutral, bad_lam)  # type: ignore[arg-type]

    for bad_gamma in (-0.01, float("nan"), float("inf"), False):
        with pytest.raises(AmsValidationError):
            apply_idle_decay(neutral, neutral, bad_gamma, 1.0)  # type: ignore[arg-type]

    for bad_turns in (-1.0, float("nan"), float("inf"), True):
        with pytest.raises(AmsValidationError):
            apply_idle_decay(neutral, neutral, 0.1, bad_turns)  # type: ignore[arg-type]


def test_exact_state_evolution_idle_decay_and_relationship_math() -> None:
    h0 = FeedbackVector(v=0.0, a=0.2, p=0.4, s=0.5, c=0.5)
    e0 = FeedbackVector(v=1.0, a=0.8, p=0.9, s=0.9, c=0.1)
    lam = 0.7

    h1 = step_external_state(h0, e0, lam)
    assert h1.v == pytest.approx(0.7 * 0.0 + 0.3 * 1.0)
    assert h1.a == pytest.approx(0.7 * 0.2 + 0.3 * 0.8)
    assert h1.p == pytest.approx(0.7 * 0.4 + 0.3 * 0.9)
    assert h1.s == pytest.approx(0.7 * 0.5 + 0.3 * 0.9)
    assert h1.c == pytest.approx(0.7 * 0.5 + 0.3 * 0.1)

    baseline = FeedbackVector.neutral()
    gamma = 0.25
    delta_t = 2.0
    decayed = apply_idle_decay(h1, baseline, gamma, delta_t)
    factor = math.exp(-gamma * delta_t)
    assert decayed.v == pytest.approx(baseline.v + factor * (h1.v - baseline.v))
    assert decayed.a == pytest.approx(baseline.a + factor * (h1.a - baseline.a))
    assert decayed.p == pytest.approx(baseline.p + factor * (h1.p - baseline.p))
    assert decayed.s == pytest.approx(baseline.s + factor * (h1.s - baseline.s))
    assert decayed.c == pytest.approx(baseline.c + factor * (h1.c - baseline.c))

    # Relationship score formula & clamping [0.0, 1.0]
    rel_1 = update_relationship_score(0.5, e0)
    assert rel_1 == pytest.approx(0.5 + 0.05 * 1.0 * (0.5 + 0.5 * 0.9))
    assert update_relationship_score(0.99, e0) == 1.0
    assert (
        update_relationship_score(0.01, FeedbackVector(v=-1.0, a=1.0, p=1.0, s=1.0, c=1.0)) == 0.0
    )

    # clamp_vector preserves valid boundaries
    assert clamp_vector(h1) == h1


def test_per_agent_isolation_and_default_off_state_evolution(
    agent_state_store: AgentStateStore,
    valid_mac_spec: MaCSpec,
    make_feedback_packet,
) -> None:
    agent_state_store.init_from_mac(valid_mac_spec)
    planner_before = agent_state_store.get_agent("planner-1")
    verifier_before = agent_state_store.get_agent("verifier-1")

    packet = make_feedback_packet(
        style_mode="supportive",
        vector=FeedbackVector(v=0.9, a=0.8, p=0.6, s=1.0, c=0.2),
    )

    # Default-off: enable_state_evolution=False keeps vector and relationship_score unchanged
    coder_off, prev_v, new_v = agent_state_store.apply_feedback(
        "coder-1",
        packet,
        enable_state_evolution=False,
    )
    assert prev_v == FeedbackVector.neutral()
    assert new_v == FeedbackVector.neutral()
    assert coder_off.current_vector == FeedbackVector.neutral()
    assert coder_off.relationship_score == 0.5
    assert coder_off.turn_count == 1
    assert len(coder_off.feedback_history) == 1
    assert coder_off.feedback_history[0]["evolution_applied"] is False

    # Enable state evolution on coder-1 only
    coder_on, prev_on, new_on = agent_state_store.apply_feedback(
        "coder-1",
        packet,
        enable_state_evolution=True,
    )
    assert prev_on == FeedbackVector.neutral()
    assert new_on == step_external_state(
        FeedbackVector.neutral(),
        packet.affective_expression.feedback_vector,
        coder_on.decay_lambda,
    )
    assert coder_on.current_vector == new_on
    assert coder_on.relationship_score > 0.5
    assert coder_on.turn_count == 2

    # Other agents remain strictly isolated
    assert agent_state_store.get_agent("planner-1").model_dump() == planner_before.model_dump()
    assert agent_state_store.get_agent("verifier-1").model_dump() == verifier_before.model_dump()

    with pytest.raises(StateNotFoundError):
        agent_state_store.get_agent("nonexistent-agent")


def test_state_snapshot_rollback_decay_and_windows_handle_closure(
    sqlite_cleanup_dir: Path,
    sqlite_row_counter: Callable[[Path, str], int],
    valid_mac_spec: MaCSpec,
    make_feedback_packet,
) -> None:
    db_path = sqlite_cleanup_dir / "state.db"
    sink_events: list[str] = []

    class _Sink:
        def log_event(
            self,
            run_id: str,
            task_id: str,
            agent_id: str,
            event_type: str,
            payload: dict[str, object],
            *,
            resource_usage: object | None = None,
        ) -> None:
            sink_events.append(event_type)

    with AgentStateStore(db_path, audit_sink=_Sink()) as store:
        store.init_from_mac(valid_mac_spec)
        snap_initial = store.snapshot_state(reason="initial baseline")

        packet = make_feedback_packet(
            vector=FeedbackVector(v=-0.8, a=0.9, p=0.9, s=0.1, c=0.9),
        )
        evolved, _, _ = store.apply_feedback("coder-1", packet, enable_state_evolution=True)
        assert evolved.current_vector.v < 0.0

        decayed = store.decay_agent("coder-1", elapsed_turns=3.0)
        assert abs(decayed.current_vector.v) < abs(evolved.current_vector.v)

        restored = store.rollback_state(snap_initial)
        restored_coder = next(item for item in restored if item.agent_id == "coder-1")
        assert restored_coder.current_vector == FeedbackVector.neutral()
        assert restored_coder.turn_count == 0
        assert store.get_agent("coder-1").current_vector == FeedbackVector.neutral()

        history = store.list_audit_history()
        assert [entry["event_type"] for entry in history] == [
            "snapshot_saved",
            "feedback_applied",
            "decay_applied",
            "rollback",
        ]

        with pytest.raises(SnapshotNotFoundError):
            store.rollback_state("missing-snap-id")

    assert sink_events == ["snapshot_saved", "feedback_applied", "decay_applied", "rollback"]
    assert sqlite_row_counter(db_path, "state_audit_history") == 4
