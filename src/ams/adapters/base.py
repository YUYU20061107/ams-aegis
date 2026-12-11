"""Dual-track Compat/Native Harness adapter contracts and capability negotiation (I6)."""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ams.aegis.gate import BudgetDecision, ToolAuthDecision
from ams.compiler.compiler import CompiledFeedback
from ams.core.errors import CapabilityUnsupportedError
from ams.core.types import (
    AegisEnvelope,
    ContextSlot,
    FeedbackPacket,
    HarnessLevel,
    InterventionOverride,
    InterventionToggles,
    ResourceUsage,
    TrackKind,
)

_HARNESS_LEVEL_RANK: dict[HarnessLevel, int] = {
    "C0": 0,
    "C1": 1,
    "C2": 2,
    "C3": 3,
}


class CapabilityMatrix(BaseModel):
    """Exact capability declaration for a Harness adapter (I6)."""

    model_config = ConfigDict(extra="forbid")

    adapter_name: str = Field(min_length=1)
    track: TrackKind
    harness_level: HarnessLevel
    supports_system_prompt_injection: bool
    supports_lifecycle_hooks: bool
    supports_request_proxy: bool
    supports_tool_interception: bool
    supports_l0_kernel_enforcement: bool
    supports_activation_steering: bool
    allowed_context_slots: list[ContextSlot] = Field(default_factory=list)
    supports_streaming: bool = False
    streaming_mode: Literal["none", "buffered_c2_governed"] = "none"
    capability_notes: list[str] = Field(default_factory=list)


class CapabilityRequirements(BaseModel):
    """Caller capability requirements for negotiation against a Harness adapter."""

    model_config = ConfigDict(extra="forbid")

    track: TrackKind = "compat"
    min_level: HarnessLevel = "C0"
    require_request_proxy: bool = False
    require_tool_interception: bool = False
    require_l0_kernel_enforcement: bool = False
    require_activation_steering: bool = False
    required_context_slot: ContextSlot | None = None


class NegotiationResult(BaseModel):
    """Explicit capability negotiation outcome (SUPPORTED, DEGRADED, or REJECTED)."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["SUPPORTED", "DEGRADED", "REJECTED"]
    declared_level: HarnessLevel
    missing_capabilities: list[str] = Field(default_factory=list)
    degraded_notes: list[str] = Field(default_factory=list)
    effective_capabilities: CapabilityMatrix


def _ensure_json_finite(value: Any, *, field_name: str) -> Any:
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{field_name} must not contain NaN or Inf values")
        return value
    if isinstance(value, dict):
        for key, item in value.items():
            _ensure_json_finite(key, field_name=field_name)
            _ensure_json_finite(item, field_name=field_name)
        return value
    if isinstance(value, (list, tuple)):
        for item in value:
            _ensure_json_finite(item, field_name=field_name)
        return value
    return value


class HarnessTurnRequest(BaseModel):
    """Unified turn execution request passed to a HarnessAdapter."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    run_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    model: str = Field(min_length=1)
    messages: list[dict[str, Any]]
    tools: list[dict[str, Any]] | None = None
    max_tokens: int | None = Field(default=None, gt=0)
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    top_p: float | None = Field(default=None, ge=0.0, le=1.0)
    seed: int | None = None
    tool_choice: str | dict[str, Any] | None = None
    response_format: dict[str, Any] | None = None
    stop: str | list[str] | None = None
    presence_penalty: float | None = Field(default=None, ge=-2.0, le=2.0)
    frequency_penalty: float | None = Field(default=None, ge=-2.0, le=2.0)
    extra_body: dict[str, Any] | None = None
    stream_options: dict[str, Any] | None = None
    ignored_unknown_fields: list[str] = Field(default_factory=list)
    aegis_envelope: AegisEnvelope
    feedback_packet: FeedbackPacket | None = None
    toggles: InterventionToggles = Field(default_factory=InterventionToggles)
    toggle_override: InterventionOverride | None = None
    context_slot: ContextSlot = "system_append"

    @field_validator("max_tokens", "seed", mode="before")
    @classmethod
    def _validate_strict_int(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"Expected integer value for {info.field_name}")
        return value

    @field_validator(
        "temperature",
        "top_p",
        "presence_penalty",
        "frequency_penalty",
        mode="before",
    )
    @classmethod
    def _validate_strict_float(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"Expected finite number for {info.field_name}")
        fval = float(value)
        if not math.isfinite(fval):
            raise ValueError(f"Numeric value for {info.field_name} must be finite")
        return fval

    @field_validator("stop", mode="before")
    @classmethod
    def _validate_stop(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            return value
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return value
        raise ValueError("stop must be a string or a list of strings")

    @field_validator("tool_choice", mode="before")
    @classmethod
    def _validate_tool_choice(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            return value
        if isinstance(value, dict):
            return _ensure_json_finite(value, field_name="tool_choice")
        raise ValueError("tool_choice must be a string or JSON object")

    @field_validator("response_format", "extra_body", "stream_options", mode="before")
    @classmethod
    def _validate_mapping_fields(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError(f"{info.field_name} must be a JSON object")
        return _ensure_json_finite(value, field_name=str(info.field_name))


class HarnessTurnResponse(BaseModel):
    """Unified turn execution response returned by a HarnessAdapter."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    task_id: str
    agent_id: str
    model: str
    assistant_message: dict[str, Any]
    compiled_feedback: CompiledFeedback | None = None
    advisory_tool_decisions: list[ToolAuthDecision] = Field(default_factory=list)
    resource_usage: ResourceUsage
    cumulative_usage: ResourceUsage | None = None
    cost_source: str | None = None
    budget_decision: BudgetDecision
    enforcement_scope: Literal["c2_proxy_advisory_not_l0_kernel"] = (
        "c2_proxy_advisory_not_l0_kernel"
    )
    raw_upstream_id: str | None = None


class HarnessAdapter(ABC):
    """Abstract base contract for Compat and Native Harness adapters."""

    @abstractmethod
    def declared_capabilities(self) -> CapabilityMatrix:
        """Return the adapter's honest capability declaration."""

    def negotiate_capabilities(
        self,
        requirements: CapabilityRequirements,
        *,
        strict: bool = True,
    ) -> NegotiationResult:
        """Negotiate caller requirements against declared capabilities (I6)."""
        caps = self.declared_capabilities()

        # Native steering cannot silently degrade into Compat.
        if requirements.track == "native" or requirements.require_activation_steering:
            if caps.track != "native" or not caps.supports_activation_steering:
                missing = ["native_activation_steering"]
                notes = [
                    "Native hidden-layer activation steering is unsupported in Phase 1 Compat MVP "
                    "and cannot silently degrade."
                ]
                if strict:
                    raise CapabilityUnsupportedError(
                        "Requested Native activation steering capability is unsupported",
                        missing_capabilities=missing,
                        context={"status": "REJECTED", "declared_level": caps.harness_level},
                    )
                return NegotiationResult(
                    status="REJECTED",
                    declared_level=caps.harness_level,
                    missing_capabilities=missing,
                    degraded_notes=notes,
                    effective_capabilities=caps,
                )

        if requirements.track != caps.track:
            missing = [f"track:{requirements.track}"]
            notes = [f"Adapter track '{caps.track}' does not match '{requirements.track}'."]
            if strict:
                raise CapabilityUnsupportedError(
                    f"Adapter track '{caps.track}' cannot satisfy track '{requirements.track}'",
                    missing_capabilities=missing,
                    context={"status": "REJECTED", "declared_level": caps.harness_level},
                )
            return NegotiationResult(
                status="REJECTED",
                declared_level=caps.harness_level,
                missing_capabilities=missing,
                degraded_notes=notes,
                effective_capabilities=caps,
            )

        missing_caps: list[str] = []
        notes: list[str] = []

        if _HARNESS_LEVEL_RANK[caps.harness_level] < _HARNESS_LEVEL_RANK[requirements.min_level]:
            missing_caps.append(f"harness_level>={requirements.min_level}")
            notes.append(
                f"Declared level {caps.harness_level} is below required {requirements.min_level}."
            )

        if requirements.require_request_proxy and not caps.supports_request_proxy:
            missing_caps.append("request_proxy")
            notes.append("Model request proxy is not supported by this adapter.")

        if requirements.require_tool_interception and not caps.supports_tool_interception:
            missing_caps.append("tool_interception")
            notes.append(
                "Host-level tool execution interception is unavailable; "
                "proxy checks are advisory only."
            )

        if requirements.require_l0_kernel_enforcement and not caps.supports_l0_kernel_enforcement:
            missing_caps.append("l0_kernel_enforcement")
            notes.append(
                "Unbypassable L0 kernel enforcement is unavailable in this Harness integration."
            )

        if (
            requirements.required_context_slot is not None
            and requirements.required_context_slot not in caps.allowed_context_slots
        ):
            missing_caps.append(f"context_slot:{requirements.required_context_slot}")
            notes.append(
                f"Context slot '{requirements.required_context_slot}' is not supported; "
                f"allowed slots: {caps.allowed_context_slots}."
            )

        if missing_caps:
            if strict:
                raise CapabilityUnsupportedError(
                    f"Adapter '{caps.adapter_name}' lacks required capabilities: "
                    f"{', '.join(missing_caps)}",
                    missing_capabilities=missing_caps,
                    context={"status": "DEGRADED", "declared_level": caps.harness_level},
                )
            return NegotiationResult(
                status="DEGRADED",
                declared_level=caps.harness_level,
                missing_capabilities=missing_caps,
                degraded_notes=notes,
                effective_capabilities=caps,
            )

        return NegotiationResult(
            status="SUPPORTED",
            declared_level=caps.harness_level,
            missing_capabilities=[],
            degraded_notes=[],
            effective_capabilities=caps,
        )

    @abstractmethod
    def execute_turn(self, request: HarnessTurnRequest) -> HarnessTurnResponse:
        """Execute a single model turn under AEGIS governance boundaries."""


class NativeStubAdapter(HarnessAdapter):
    """Explicit Native-track boundary stub rejecting Phase 1 steering requests (I6)."""

    def declared_capabilities(self) -> CapabilityMatrix:
        return CapabilityMatrix(
            adapter_name="native_stub",
            track="native",
            harness_level="C3",
            supports_system_prompt_injection=False,
            supports_lifecycle_hooks=False,
            supports_request_proxy=False,
            supports_tool_interception=False,
            supports_l0_kernel_enforcement=False,
            supports_activation_steering=False,
            allowed_context_slots=[],
            supports_streaming=False,
        )

    def execute_turn(self, request: HarnessTurnRequest) -> HarnessTurnResponse:
        _ = request
        raise CapabilityUnsupportedError(
            "NativeStubAdapter cannot execute turns in Phase 1 Compat MVP; "
            "native hidden-layer steering is not implemented.",
            missing_capabilities=["native_activation_steering"],
        )


__all__ = [
    "CapabilityMatrix",
    "CapabilityRequirements",
    "HarnessAdapter",
    "HarnessTurnRequest",
    "HarnessTurnResponse",
    "NativeStubAdapter",
    "NegotiationResult",
]
