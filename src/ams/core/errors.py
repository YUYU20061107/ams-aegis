"""Structured error hierarchy for AMS-AEGIS."""

from __future__ import annotations

from pathlib import Path
from typing import Any


class AmsError(Exception):
    """Base exception for all AMS-AEGIS domain errors."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "AMS_ERROR",
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.context: dict[str, Any] = dict(context) if context is not None else {}


class AmsConfigError(AmsError):
    """Raised when a MaC YAML/JSON configuration file cannot be parsed or loaded."""

    def __init__(
        self,
        message: str,
        *,
        path: str | Path | None = None,
        field_path: str | None = None,
        reason: str | None = None,
        code: str = "AMS_CONFIG_ERROR",
        context: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(context) if context is not None else {}
        path_str = str(path) if path is not None else merged.get("path")
        resolved_field = field_path if field_path is not None else merged.get("field_path")
        resolved_reason = reason if reason is not None else merged.get("reason", message)
        merged["path"] = path_str
        merged["field_path"] = resolved_field
        merged["reason"] = resolved_reason
        super().__init__(message, code=code, context=merged)
        self.path: str | None = path_str
        self.field_path: str | None = resolved_field
        self.reason: str = str(resolved_reason)


class AmsValidationError(AmsError):
    """Raised when schema, semantic, or dynamical invariants fail validation."""

    def __init__(
        self,
        message: str,
        *,
        path: str | Path | None = None,
        field_path: str | None = None,
        reason: str | None = None,
        invariant_id: str | None = None,
        code: str = "AMS_VALIDATION_ERROR",
        context: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(context) if context is not None else {}
        path_str = str(path) if path is not None else merged.get("path")
        resolved_field = field_path if field_path is not None else merged.get("field_path")
        resolved_reason = reason if reason is not None else merged.get("reason", message)
        resolved_inv = invariant_id if invariant_id is not None else merged.get("invariant_id")
        if path_str is not None:
            merged["path"] = path_str
        merged["field_path"] = resolved_field
        merged["reason"] = resolved_reason
        if resolved_inv is not None:
            merged["invariant_id"] = resolved_inv
        super().__init__(message, code=code, context=merged)
        self.path: str | None = path_str
        self.field_path: str | None = resolved_field
        self.reason: str = str(resolved_reason)
        self.invariant_id: str | None = resolved_inv


class PolicyLeakageError(AmsValidationError):
    """Raised on I4 / P0-1 policy smuggling inside non-directive channels."""

    def __init__(
        self,
        message: str,
        *,
        path: str | Path | None = None,
        field_path: str | None = None,
        reason: str | None = None,
        invariant_id: str | None = "I4",
        code: str = "POLICY_LEAKAGE",
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            path=path,
            field_path=field_path,
            reason=reason,
            invariant_id=invariant_id,
            code=code,
            context=context,
        )


class AegisViolationError(AmsError):
    """Raised on L0 AEGIS governance invariant violations (I1, I2, I3, I7)."""

    def __init__(
        self,
        message: str,
        *,
        invariant_id: str | None = None,
        field_path: str | None = None,
        reason: str | None = None,
        code: str = "AEGIS_VIOLATION",
        context: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(context) if context is not None else {}
        if invariant_id is not None:
            merged["invariant_id"] = invariant_id
        if field_path is not None:
            merged["field_path"] = field_path
        if reason is not None:
            merged["reason"] = reason
        super().__init__(message, code=code, context=merged)
        self.invariant_id: str | None = merged.get("invariant_id")
        self.field_path: str | None = merged.get("field_path")
        self.reason: str = str(merged.get("reason", message))


class CapabilityUnsupportedError(AmsError):
    """Raised on I6 / P0-2 unsupported C0-C3 or Native track capability requests."""

    def __init__(
        self,
        message: str,
        *,
        missing_capabilities: list[str] | None = None,
        invariant_id: str | None = "I6",
        code: str = "CAPABILITY_UNSUPPORTED",
        context: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(context) if context is not None else {}
        missing = list(missing_capabilities) if missing_capabilities is not None else []
        merged["missing_capabilities"] = missing
        if invariant_id is not None:
            merged["invariant_id"] = invariant_id
        super().__init__(message, code=code, context=merged)
        self.missing_capabilities: list[str] = missing
        self.invariant_id: str | None = merged.get("invariant_id")


class StateNotFoundError(AmsError):
    """Raised when an agent's external state record does not exist."""

    def __init__(
        self,
        message: str,
        *,
        agent_id: str | None = None,
        code: str = "STATE_NOT_FOUND",
        context: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(context) if context is not None else {}
        if agent_id is not None:
            merged["agent_id"] = agent_id
        super().__init__(message, code=code, context=merged)
        self.agent_id: str | None = merged.get("agent_id")


class SnapshotNotFoundError(AmsError):
    """Raised when a requested MaC or state snapshot ID does not exist."""

    def __init__(
        self,
        message: str,
        *,
        snapshot_id: str | None = None,
        code: str = "SNAPSHOT_NOT_FOUND",
        context: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(context) if context is not None else {}
        if snapshot_id is not None:
            merged["snapshot_id"] = snapshot_id
        super().__init__(message, code=code, context=merged)
        self.snapshot_id: str | None = merged.get("snapshot_id")


__all__ = [
    "AegisViolationError",
    "AmsConfigError",
    "AmsError",
    "AmsValidationError",
    "CapabilityUnsupportedError",
    "PolicyLeakageError",
    "SnapshotNotFoundError",
    "StateNotFoundError",
]
