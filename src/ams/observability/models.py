"""Trace event models for cross-layer append-only observability (I8)."""

from __future__ import annotations

from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field

from ams.core.types import ResourceUsage

EVENT_TYPE_MODEL_CALL: Final[str] = "model_call"
EVENT_TYPE_POLICY_VIOLATION: Final[str] = "policy_violation"


class PolicyViolationPayload(BaseModel):
    """Structured payload for ``event_type='policy_violation'`` audit events (I3/I4/L0)."""

    model_config = ConfigDict(extra="allow", allow_inf_nan=False)

    invariant_id: str | None = None
    code: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    field_path: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class TraceEvent(BaseModel):
    """Immutable hash-chained audit trace event."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(ge=1)
    event_id: str = Field(min_length=1)
    timestamp_utc: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    resource_usage: ResourceUsage | None = None
    prev_event_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    event_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


__all__ = [
    "EVENT_TYPE_MODEL_CALL",
    "EVENT_TYPE_POLICY_VIOLATION",
    "PolicyViolationPayload",
    "TraceEvent",
]
