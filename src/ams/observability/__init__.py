"""Cross-layer append-only observability and audit tracing."""

from ams.observability.logger import AuditTraceLogger, compute_event_hash
from ams.observability.models import (
    EVENT_TYPE_MODEL_CALL,
    EVENT_TYPE_POLICY_VIOLATION,
    PolicyViolationPayload,
    TraceEvent,
)

__all__ = [
    "AuditTraceLogger",
    "EVENT_TYPE_MODEL_CALL",
    "EVENT_TYPE_POLICY_VIOLATION",
    "PolicyViolationPayload",
    "TraceEvent",
    "compute_event_hash",
]
