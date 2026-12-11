"""Dynamical laws for external management state h(t) and relationship tracking (L2)."""

from __future__ import annotations

import math
from typing import Any

from ams.core.errors import AmsValidationError
from ams.core.types import FeedbackVector


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _validate_finite_float(
    value: Any,
    *,
    field_path: str,
    invariant_id: str = "P1-1",
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AmsValidationError(
            f"Expected finite numeric value for '{field_path}', got {type(value).__name__}",
            field_path=field_path,
            reason="Non-numeric or boolean value",
            invariant_id=invariant_id,
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise AmsValidationError(
            f"Non-finite numeric value for '{field_path}': {value!r}",
            field_path=field_path,
            reason="Value must be finite (NaN/Inf rejected)",
            invariant_id=invariant_id,
        )
    return numeric


def clamp_vector(vec: FeedbackVector) -> FeedbackVector:
    """Clamp a 5D FeedbackVector strictly into [-1, 1] x [0, 1]^4."""
    return FeedbackVector(
        v=_clamp(float(vec.v), -1.0, 1.0),
        a=_clamp(float(vec.a), 0.0, 1.0),
        p=_clamp(float(vec.p), 0.0, 1.0),
        s=_clamp(float(vec.s), 0.0, 1.0),
        c=_clamp(float(vec.c), 0.0, 1.0),
    )


def step_external_state(
    current: FeedbackVector,
    feedback: FeedbackVector,
    lam: float,
) -> FeedbackVector:
    """Apply exponential external state update h(t+1) = lam * h(t) + (1 - lam) * e(t)."""
    lam_f = _validate_finite_float(lam, field_path="decay_lambda")
    if lam_f < 0.0 or lam_f > 1.0:
        raise AmsValidationError(
            f"decay_lambda must be in [0.0, 1.0], got {lam_f}",
            field_path="decay_lambda",
            reason="decay_lambda out of [0.0, 1.0] bounds",
            invariant_id="P1-1",
        )
    one_minus_lam = 1.0 - lam_f
    return FeedbackVector(
        v=_clamp(lam_f * current.v + one_minus_lam * feedback.v, -1.0, 1.0),
        a=_clamp(lam_f * current.a + one_minus_lam * feedback.a, 0.0, 1.0),
        p=_clamp(lam_f * current.p + one_minus_lam * feedback.p, 0.0, 1.0),
        s=_clamp(lam_f * current.s + one_minus_lam * feedback.s, 0.0, 1.0),
        c=_clamp(lam_f * current.c + one_minus_lam * feedback.c, 0.0, 1.0),
    )


def apply_idle_decay(
    current: FeedbackVector,
    baseline: FeedbackVector,
    gamma: float,
    elapsed_turns: float,
) -> FeedbackVector:
    """Apply idle decay h_eq + exp(-gamma * elapsed_turns) * (h - h_eq)."""
    gamma_f = _validate_finite_float(gamma, field_path="idle_decay_gamma")
    if gamma_f < 0.0:
        raise AmsValidationError(
            f"idle_decay_gamma must be >= 0.0, got {gamma_f}",
            field_path="idle_decay_gamma",
            reason="Negative idle_decay_gamma is invalid",
            invariant_id="P1-1",
        )

    elapsed_f = _validate_finite_float(elapsed_turns, field_path="elapsed_turns")
    if elapsed_f < 0.0:
        raise AmsValidationError(
            f"elapsed_turns must be >= 0.0, got {elapsed_f}",
            field_path="elapsed_turns",
            reason="Negative elapsed_turns is invalid",
            invariant_id="P1-1",
        )

    decay_factor = math.exp(-gamma_f * elapsed_f)
    return FeedbackVector(
        v=_clamp(baseline.v + decay_factor * (current.v - baseline.v), -1.0, 1.0),
        a=_clamp(baseline.a + decay_factor * (current.a - baseline.a), 0.0, 1.0),
        p=_clamp(baseline.p + decay_factor * (current.p - baseline.p), 0.0, 1.0),
        s=_clamp(baseline.s + decay_factor * (current.s - baseline.s), 0.0, 1.0),
        c=_clamp(baseline.c + decay_factor * (current.c - baseline.c), 0.0, 1.0),
    )


def update_relationship_score(current_score: float, feedback: FeedbackVector) -> float:
    """Deterministic bounded relationship update clamped to [0.0, 1.0]."""
    score_f = _validate_finite_float(current_score, field_path="relationship_score")
    delta = 0.05 * feedback.v * (0.5 + 0.5 * feedback.s)
    return _clamp(score_f + delta, 0.0, 1.0)


__all__ = [
    "apply_idle_decay",
    "clamp_vector",
    "step_external_state",
    "update_relationship_score",
]
