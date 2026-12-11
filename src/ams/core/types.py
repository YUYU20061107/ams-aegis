"""Shared core protocol models and contracts for AMS-AEGIS v0.1."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ams.core.errors import AegisViolationError, AmsValidationError

TrackKind = Literal["compat", "native"]
HarnessLevel = Literal["C0", "C1", "C2", "C3"]
StyleMode = Literal["supportive", "neutral", "critical"]
ContextSlot = Literal["system_append", "developer_message", "user_prefix"]
EvidenceSourceType = Literal[
    "test_output",
    "tool_trace",
    "artifact_hash",
    "exit_code",
    "verifier_log",
]
AdvicePriority = Literal["low", "normal", "high", "critical"]
AdapterType = Literal["openai_c2_proxy", "c0_static", "c1_hook", "c3_deep", "native_stub"]
EnforcementScope = Literal["l0_gate", "c2_proxy_advisory_not_l0_kernel"]


def _reject_bool_and_non_finite(value: Any, *, allow_none: bool = False) -> Any:
    if value is None and allow_none:
        return None
    if isinstance(value, bool):
        raise ValueError("Boolean value is not valid for numeric field")
    if isinstance(value, (int, float)) and not math.isfinite(float(value)):
        raise ValueError("Numeric value must be finite (NaN/Inf rejected)")
    return value


def _ensure_no_non_finite_floats(value: Any) -> None:
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("MaCSpec.metadata must not contain NaN or Inf values")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            _ensure_no_non_finite_floats(key)
            _ensure_no_non_finite_floats(item)
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _ensure_no_non_finite_floats(item)


def _require_non_blank(value: str, field_name: str) -> str:
    if not value.strip():
        raise ValueError(f"{field_name} must not be empty or whitespace")
    return value


class FeedbackVector(BaseModel):
    """Unified 5D external management feedback vector e(t) = [v, a, p, s, c].

    Epistemic invariant: strictly external management state; never internal neural
    activation or subjective/phenomenal emotion.
    """

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    v: float = Field(ge=-1.0, le=1.0, description="Valence in [-1.0, 1.0]")
    a: float = Field(ge=0.0, le=1.0, description="Intensity in [0.0, 1.0]")
    p: float = Field(ge=0.0, le=1.0, description="Pressure in [0.0, 1.0]")
    s: float = Field(ge=0.0, le=1.0, description="Support in [0.0, 1.0]")
    c: float = Field(ge=0.0, le=1.0, description="Control in [0.0, 1.0]")

    @field_validator("v", "a", "p", "s", "c", mode="before")
    @classmethod
    def _validate_component_before(cls, value: Any) -> Any:
        return _reject_bool_and_non_finite(value)

    @field_validator("v", "a", "p", "s", "c", mode="after")
    @classmethod
    def _validate_component_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("FeedbackVector component must be finite")
        return float(value)

    def as_tuple(self) -> tuple[float, float, float, float, float]:
        return (self.v, self.a, self.p, self.s, self.c)

    @classmethod
    def neutral(cls) -> FeedbackVector:
        return cls(v=0.0, a=0.0, p=0.0, s=0.5, c=0.5)


class ObjectiveEvaluation(BaseModel):
    """Part 1 of FeedbackPacket: objective task evaluation."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    passed: bool | None = None
    score: float | None = Field(default=None, ge=0.0, le=1.0)
    criteria_results: dict[str, bool] = Field(default_factory=dict)
    summary: str = Field(min_length=1)

    @field_validator("score", mode="before")
    @classmethod
    def _validate_score_before(cls, value: Any) -> Any:
        return _reject_bool_and_non_finite(value, allow_none=True)

    @field_validator("score", mode="after")
    @classmethod
    def _validate_score_finite(cls, value: float | None) -> float | None:
        if value is not None and not math.isfinite(value):
            raise ValueError("score must be finite")
        return value

    @field_validator("summary", mode="after")
    @classmethod
    def _validate_summary(cls, value: str) -> str:
        return _require_non_blank(value, "summary")


class EvidenceItem(BaseModel):
    """Part 2 of FeedbackPacket: verifiable evidence artifact with SHA-256 provenance."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    source_type: EvidenceSourceType
    locator: str = Field(min_length=1)
    digest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    excerpt: str = ""
    verified_by: str = Field(min_length=1)

    @field_validator("evidence_id", "locator", "verified_by", mode="after")
    @classmethod
    def _validate_non_blank_fields(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))


class AffectiveExpression(BaseModel):
    """Part 3 of FeedbackPacket: external rhetorical/affective expression."""

    model_config = ConfigDict(extra="forbid")

    style_mode: StyleMode = "neutral"
    feedback_vector: FeedbackVector
    rhetorical_framing: str | None = None


class ManagementAdvice(BaseModel):
    """Part 4 of FeedbackPacket: actionable management guidance."""

    model_config = ConfigDict(extra="forbid")

    action_items: list[str] = Field(default_factory=list)
    priority: AdvicePriority = "normal"
    focus_areas: list[str] = Field(default_factory=list)


class PolicyDirective(BaseModel):
    """Part 5 of FeedbackPacket: AEGIS-isolated execution narrowing directive."""

    model_config = ConfigDict(extra="forbid")

    directive_id: str = Field(min_length=1)
    allowed_tools_subset: list[str] | None = None
    max_tokens_override: int | None = Field(default=None, gt=0)
    requires_aegis_approval: Literal[True] = True

    @field_validator("max_tokens_override", mode="before")
    @classmethod
    def _validate_max_tokens_override_before(cls, value: Any) -> Any:
        return _reject_bool_and_non_finite(value, allow_none=True)

    @field_validator("directive_id", mode="after")
    @classmethod
    def _validate_directive_id(cls, value: str) -> str:
        return _require_non_blank(value, "directive_id")


class FeedbackPacket(BaseModel):
    """Strictly separated 5-part management feedback packet."""

    model_config = ConfigDict(extra="forbid")

    objective_evaluation: ObjectiveEvaluation
    verifiable_evidence: list[EvidenceItem] = Field(default_factory=list)
    affective_expression: AffectiveExpression
    management_advice: ManagementAdvice = Field(default_factory=ManagementAdvice)
    policy_directives: list[PolicyDirective] = Field(default_factory=list)


class InterventionToggles(BaseModel):
    """Explicit intervention toggles defaulting to OFF for unverified mechanisms (I7)."""

    model_config = ConfigDict(extra="forbid")

    affective_injection_enabled: bool = False
    state_evolution_enabled: bool = False
    adaptive_pressure_enabled: bool = False
    org_routing_modulation_enabled: bool = False
    per_request_override_allowed: bool = True


class InterventionOverride(BaseModel):
    """Per-request toggle override payload."""

    model_config = ConfigDict(extra="forbid")

    affective_injection_enabled: bool | None = None
    state_evolution_enabled: bool | None = None
    adaptive_pressure_enabled: bool | None = None
    org_routing_modulation_enabled: bool | None = None


_TOGGLE_OVERRIDE_FIELDS = (
    "affective_injection_enabled",
    "state_evolution_enabled",
    "adaptive_pressure_enabled",
    "org_routing_modulation_enabled",
)


def resolve_effective_toggles(
    base: InterventionToggles,
    override: InterventionOverride | dict[str, bool] | None,
) -> InterventionToggles:
    """Resolve effective toggles without mutating `base` and enforcing override policy (I7)."""
    if override is None:
        return base.model_copy()

    if isinstance(override, dict):
        try:
            parsed_override = InterventionOverride.model_validate(override)
        except ValidationError as exc:
            raise AmsValidationError(
                f"Invalid toggle override: {exc}",
                field_path="toggle_override",
                reason=str(exc),
                invariant_id="I7",
            ) from exc
    else:
        parsed_override = override

    updates: dict[str, bool] = {}
    for field_name in _TOGGLE_OVERRIDE_FIELDS:
        val = getattr(parsed_override, field_name)
        if val is not None:
            updates[field_name] = val

    if not updates:
        return base.model_copy()

    if not base.per_request_override_allowed:
        for field_name, val in updates.items():
            if val != getattr(base, field_name):
                raise AegisViolationError(
                    "Per-request intervention override is disabled by MaC policy",
                    invariant_id="I7",
                    field_path=f"interventions.{field_name}",
                    reason="per_request_override_allowed is False",
                    code="OVERRIDE_FORBIDDEN",
                )

    return base.model_copy(update=updates)


class ResourceBudget(BaseModel):
    """Hard resource limits enforced by L0 AEGIS."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    max_input_tokens: int = Field(gt=0)
    max_output_tokens: int = Field(gt=0)
    max_total_tokens: int = Field(gt=0)
    max_latency_ms: int = Field(gt=0)
    max_cost_usd: float = Field(ge=0.0)
    max_steps: int = Field(gt=0)

    @field_validator(
        "max_input_tokens",
        "max_output_tokens",
        "max_total_tokens",
        "max_latency_ms",
        "max_cost_usd",
        "max_steps",
        mode="before",
    )
    @classmethod
    def _validate_numeric_before(cls, value: Any) -> Any:
        return _reject_bool_and_non_finite(value)

    @field_validator("max_cost_usd", mode="after")
    @classmethod
    def _validate_cost_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("max_cost_usd must be finite")
        return float(value)


class ResourceUsage(BaseModel):
    """Observed resource usage metrics for a turn or step."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    latency_ms: float = Field(default=0.0, ge=0.0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    steps: int = Field(default=1, ge=0)

    @field_validator(
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "latency_ms",
        "cost_usd",
        "steps",
        mode="before",
    )
    @classmethod
    def _validate_numeric_before(cls, value: Any) -> Any:
        return _reject_bool_and_non_finite(value)

    @field_validator("latency_ms", "cost_usd", mode="after")
    @classmethod
    def _validate_floats_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("ResourceUsage numeric field must be finite")
        return float(value)


@runtime_checkable
class AuditEventSink(Protocol):
    """Cross-layer append-only audit sink protocol implemented by AuditTraceLogger."""

    def log_event(
        self,
        run_id: str,
        task_id: str,
        agent_id: str,
        event_type: str,
        payload: dict[str, Any],
        *,
        resource_usage: ResourceUsage | None = None,
    ) -> Any: ...


class AegisEnvelope(BaseModel):
    """L0 AEGIS trusted execution boundary declared inside MaC."""

    model_config = ConfigDict(extra="forbid")

    allowed_tools: list[str] = Field(default_factory=list)
    hard_budget: ResourceBudget
    require_evidence_provenance: bool = True
    allow_affective_tool_escalation: Literal[False] = False


class AgentProfileSpec(BaseModel):
    """Declarative profile for an individual managed agent (L2)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    agent_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    initial_state: FeedbackVector = Field(default_factory=FeedbackVector.neutral)
    baseline_state: FeedbackVector = Field(default_factory=FeedbackVector.neutral)
    decay_lambda: float = Field(default=0.7, ge=0.0, le=1.0)
    idle_decay_gamma: float = Field(default=0.1, ge=0.0)
    allowed_styles: list[StyleMode] = Field(
        default_factory=lambda: ["supportive", "neutral", "critical"]
    )
    memory_refs: list[str] = Field(default_factory=list)

    @field_validator("agent_id", "role", mode="after")
    @classmethod
    def _validate_non_blank_ids(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("decay_lambda", "idle_decay_gamma", mode="before")
    @classmethod
    def _validate_rates_before(cls, value: Any) -> Any:
        return _reject_bool_and_non_finite(value)

    @field_validator("decay_lambda", "idle_decay_gamma", mode="after")
    @classmethod
    def _validate_rates_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Agent decay rate must be finite")
        return float(value)


class OrgRoleSpec(BaseModel):
    """Organization role specification (L3)."""

    model_config = ConfigDict(extra="forbid")

    role_id: str = Field(min_length=1)
    description: str = Field(min_length=1)
    can_verify: bool = False
    default_agent_ids: list[str] = Field(default_factory=list)

    @field_validator("role_id", "description", mode="after")
    @classmethod
    def _validate_non_blank_fields(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))


class OrgRoutingRule(BaseModel):
    """Permitted inter-role routing edge (L3)."""

    model_config = ConfigDict(extra="forbid")

    from_role: str = Field(min_length=1)
    to_role: str = Field(min_length=1)
    intent: str = Field(min_length=1)
    requires_verification: bool = False

    @field_validator("from_role", "to_role", "intent", mode="after")
    @classmethod
    def _validate_non_blank_fields(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))


class OrganizationSpec(BaseModel):
    """Basic organization structure & routing rules (L3)."""

    model_config = ConfigDict(extra="forbid")

    roles: list[OrgRoleSpec] = Field(min_length=1)
    routing_rules: list[OrgRoutingRule] = Field(default_factory=list)
    verification_required_for_completion: bool = True


class HarnessTargetSpec(BaseModel):
    """Target Harness adapter declaration and context injection slot (L1)."""

    model_config = ConfigDict(extra="forbid")

    adapter_type: AdapterType = "openai_c2_proxy"
    declared_level: HarnessLevel = "C2"
    context_slot: ContextSlot = "system_append"


class MaCSpec(BaseModel):
    """Root Management as Code (MaC) v0.1 specification (L4)."""

    model_config = ConfigDict(extra="forbid")

    ams_protocol_version: Literal["0.1"] = "0.1"
    spec_id: str = Field(min_length=1)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    track: TrackKind = "compat"
    aegis_envelope: AegisEnvelope
    agents: list[AgentProfileSpec] = Field(min_length=1)
    organization: OrganizationSpec
    interventions: InterventionToggles = Field(default_factory=InterventionToggles)
    harness: HarnessTargetSpec = Field(default_factory=HarnessTargetSpec)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("spec_id", mode="after")
    @classmethod
    def _validate_spec_id(cls, value: str) -> str:
        return _require_non_blank(value, "spec_id")

    @field_validator("metadata", mode="after")
    @classmethod
    def _validate_metadata_finite(cls, value: dict[str, Any]) -> dict[str, Any]:
        _ensure_no_non_finite_floats(value)
        return value

    def content_hash(self) -> str:
        """Compute deterministic SHA-256 digest of the canonical JSON representation."""
        canonical = json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


__all__ = [
    "AdapterType",
    "AdvicePriority",
    "AegisEnvelope",
    "AffectiveExpression",
    "AgentProfileSpec",
    "AuditEventSink",
    "ContextSlot",
    "EnforcementScope",
    "EvidenceItem",
    "EvidenceSourceType",
    "FeedbackPacket",
    "FeedbackVector",
    "HarnessLevel",
    "HarnessTargetSpec",
    "InterventionOverride",
    "InterventionToggles",
    "MaCSpec",
    "ManagementAdvice",
    "ObjectiveEvaluation",
    "OrgRoleSpec",
    "OrgRoutingRule",
    "OrganizationSpec",
    "PolicyDirective",
    "ResourceBudget",
    "ResourceUsage",
    "StyleMode",
    "TrackKind",
    "resolve_effective_toggles",
]
