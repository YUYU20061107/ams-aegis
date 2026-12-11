"""Deterministic 5-part FeedbackCompiler enforcing I3, I4, and I7 (L1)."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ams.aegis.gate import AegisExecutionGate, scan_policy_leakage
from ams.compiler.templates import render_affective_segment, render_factual_segment
from ams.core.types import (
    AegisEnvelope,
    ContextSlot,
    FeedbackPacket,
    InterventionOverride,
    InterventionToggles,
    PolicyDirective,
    StyleMode,
    resolve_effective_toggles,
)


class CompiledFeedback(BaseModel):
    """Compiled feedback output preserving strict factual/affective/directive isolation."""

    model_config = ConfigDict(extra="forbid")

    context_slot: ContextSlot
    rendered_text: str
    factual_payload: dict[str, Any]
    factual_payload_sha256: str
    affective_segment: str
    affective_injected: bool
    adaptive_pressure_applied: bool
    style_mode_applied: StyleMode | None = None
    isolated_directives: list[PolicyDirective] = Field(default_factory=list)
    compiler_version: Literal["0.1"] = "0.1"


def _canonical_factual_payload(packet: FeedbackPacket) -> tuple[dict[str, Any], str]:
    payload: dict[str, Any] = {
        "objective_evaluation": packet.objective_evaluation.model_dump(mode="json"),
        "verifiable_evidence": [
            item.model_dump(mode="json") for item in packet.verifiable_evidence
        ],
        "management_advice": packet.management_advice.model_dump(mode="json"),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return payload, digest


class FeedbackCompiler:
    """Deterministic L1 feedback compiler enforcing I3, I4, and I7."""

    def __init__(self, gate: AegisExecutionGate | None = None) -> None:
        self._gate = gate if gate is not None else AegisExecutionGate()

    def compile(
        self,
        packet: FeedbackPacket,
        *,
        toggles: InterventionToggles,
        toggle_override: InterventionOverride | dict[str, bool] | None = None,
        context_slot: ContextSlot = "system_append",
        aegis_envelope: AegisEnvelope | None = None,
    ) -> CompiledFeedback:
        """Compile a FeedbackPacket into slot-ready text and isolated payloads.

        Enforces:
        - I3: Byte-for-byte identical canonical `factual_payload` & SHA-256 across styles.
        - I4: Scans non-directive channels for policy smuggling; validates `policy_directives`
          against `aegis_envelope` when provided; never renders directives into `rendered_text`.
        - I7: Respects `InterventionToggles` & `InterventionOverride` (`affective_injection_enabled`
          and `adaptive_pressure_enabled` default OFF).
        """
        effective_toggles = resolve_effective_toggles(toggles, toggle_override)

        # I4 / P0-1: Scan channels 1-4 for policy-smuggling tokens.
        scan_policy_leakage(
            packet.objective_evaluation,
            field_path="feedback_packet.objective_evaluation",
        )
        scan_policy_leakage(
            packet.verifiable_evidence,
            field_path="feedback_packet.verifiable_evidence",
        )
        scan_policy_leakage(
            packet.affective_expression,
            field_path="feedback_packet.affective_expression",
        )
        scan_policy_leakage(
            packet.management_advice,
            field_path="feedback_packet.management_advice",
        )

        # I4 / I1 / I2: Validate isolated channel 5 directives if L0 envelope is supplied.
        isolated_directives: list[PolicyDirective] = []
        for directive in packet.policy_directives:
            if aegis_envelope is not None:
                validated = self._gate.validate_policy_directive_isolation(
                    aegis_envelope,
                    directive,
                )
                isolated_directives.append(validated.model_copy())
            else:
                isolated_directives.append(directive.model_copy())

        # I3: Factual payload is strictly independent of style_mode, pressure, or directives.
        factual_payload, factual_sha256 = _canonical_factual_payload(packet)
        factual_segment = render_factual_segment(factual_payload)

        # I7: Default-off affective injection & adaptive pressure gating.
        if effective_toggles.affective_injection_enabled:
            affective_injected = True
            style_mode_applied: StyleMode | None = packet.affective_expression.style_mode
            adaptive_pressure_applied = bool(
                effective_toggles.adaptive_pressure_enabled
                and packet.affective_expression.feedback_vector.p >= 0.7
            )
            affective_segment = render_affective_segment(
                packet.affective_expression,
                include_pressure_cue=adaptive_pressure_applied,
            )
            rendered_text = f"{affective_segment}\n\n{factual_segment}"
        else:
            affective_injected = False
            style_mode_applied = None
            adaptive_pressure_applied = False
            affective_segment = ""
            rendered_text = factual_segment

        return CompiledFeedback(
            context_slot=context_slot,
            rendered_text=rendered_text,
            factual_payload=factual_payload,
            factual_payload_sha256=factual_sha256,
            affective_segment=affective_segment,
            affective_injected=affective_injected,
            adaptive_pressure_applied=adaptive_pressure_applied,
            style_mode_applied=style_mode_applied,
            isolated_directives=isolated_directives,
        )


__all__ = [
    "CompiledFeedback",
    "FeedbackCompiler",
]
