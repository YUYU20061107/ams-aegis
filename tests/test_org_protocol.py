"""Black-box tests for L3 organization routing, non-self verification, and budgets."""

from __future__ import annotations

import pytest

from ams.aegis.gate import AegisExecutionGate
from ams.core.errors import AegisViolationError, AmsValidationError, StateNotFoundError
from ams.core.types import (
    AegisEnvelope,
    AgentProfileSpec,
    EvidenceItem,
    FeedbackVector,
    InterventionOverride,
    InterventionToggles,
    MaCSpec,
    OrganizationSpec,
    OrgRoleSpec,
    OrgRoutingRule,
    ResourceUsage,
)
from ams.org import OrganizationCoordinator
from ams.state import AgentExternalState


def test_role_routing_and_denied_routes(valid_mac_spec: MaCSpec) -> None:
    coord = OrganizationCoordinator(
        valid_mac_spec.organization,
        valid_mac_spec.agents,
        AegisExecutionGate(),
    )

    assert coord.get_agent_role("planner-1") == "planner"
    assert coord.resolve_agents_by_role("coder") == ["coder-1"]

    msg = coord.route_message(
        "planner-1",
        "coder-1",
        "implement",
        {"task": "write unit tests"},
    )
    assert msg.from_agent == "planner-1"
    assert msg.to_agent == "coder-1"
    assert msg.requires_verification is False

    # Unlisted route raises ORG_ROUTE_DENIED
    with pytest.raises(AmsValidationError) as exc_info:
        coord.route_message("coder-1", "planner-1", "implement", {})
    assert exc_info.value.code == "ORG_ROUTE_DENIED"

    with pytest.raises(StateNotFoundError):
        coord.get_agent_role("unknown-agent")


def test_org_routing_modulation_deterministic_assignee_selection() -> None:
    org = OrganizationSpec(
        roles=[
            OrgRoleSpec(role_id="planner", description="Plans", can_verify=False),
            OrgRoleSpec(role_id="coder", description="Codes", can_verify=False),
        ],
        routing_rules=[
            OrgRoutingRule(from_role="planner", to_role="coder", intent="implement"),
        ],
        verification_required_for_completion=True,
    )
    agents = [
        AgentProfileSpec(agent_id="planner-1", role="planner"),
        AgentProfileSpec(agent_id="coder-a", role="coder"),
        AgentProfileSpec(agent_id="coder-b", role="coder"),
        AgentProfileSpec(agent_id="coder-c", role="coder"),
    ]
    coord = OrganizationCoordinator(org, agents)

    neutral = FeedbackVector.neutral()
    states = {
        "coder-a": AgentExternalState(
            agent_id="coder-a",
            role="coder",
            current_vector=neutral,
            baseline_vector=neutral,
            relationship_score=0.55,
            turn_count=1,
        ),
        "coder-b": AgentExternalState(
            agent_id="coder-b",
            role="coder",
            current_vector=neutral,
            baseline_vector=neutral,
            relationship_score=0.80,
            turn_count=4,
        ),
        "coder-c": AgentExternalState(
            agent_id="coder-c",
            role="coder",
            current_vector=neutral,
            baseline_vector=neutral,
            relationship_score=0.80,
            turn_count=2,
        ),
    }

    # Modulation disabled -> deterministic config order ("coder-a")
    off_selected = coord.select_assignee(
        "planner-1",
        "coder",
        "implement",
        toggles=InterventionToggles(org_routing_modulation_enabled=False),
        agent_states=states,
    )
    assert off_selected == "coder-a"

    # Modulation enabled -> highest relationship_score (0.80), tie-broken by lowest turn_count
    on_selected = coord.select_assignee(
        "planner-1",
        "coder",
        "implement",
        toggles=InterventionToggles(org_routing_modulation_enabled=False),
        toggle_override=InterventionOverride(org_routing_modulation_enabled=True),
        agent_states=states,
    )
    assert on_selected == "coder-c"

    with pytest.raises(AmsValidationError) as denied_exc:
        coord.select_assignee(
            "coder-a",
            "planner",
            "implement",
            toggles=InterventionToggles(),
            agent_states=states,
        )
    assert denied_exc.value.code == "ORG_ROUTE_DENIED"


def test_non_self_verification_can_verify_and_evidence_delegation(
    valid_mac_spec: MaCSpec,
    sample_envelope: AegisEnvelope,
    sample_evidence: list[EvidenceItem],
) -> None:
    coord = OrganizationCoordinator(
        valid_mac_spec.organization,
        valid_mac_spec.agents,
        AegisExecutionGate(),
    )

    assert (
        coord.coordinate_verification(
            "task-1",
            worker_agent="coder-1",
            verifier_agent="verifier-1",
            evidence=sample_evidence,
            envelope=sample_envelope,
        )
        is True
    )

    # Self-verification prohibited
    with pytest.raises(AegisViolationError) as self_exc:
        coord.coordinate_verification(
            "task-1",
            worker_agent="verifier-1",
            verifier_agent="verifier-1",
            evidence=sample_evidence,
            envelope=sample_envelope,
        )
    assert self_exc.value.code == "SELF_VERIFICATION_FORBIDDEN"

    # Role with can_verify=False cannot verify
    with pytest.raises(AegisViolationError) as role_exc:
        coord.coordinate_verification(
            "task-1",
            worker_agent="coder-1",
            verifier_agent="planner-1",
            evidence=sample_evidence,
            envelope=sample_envelope,
        )
    assert role_exc.value.code == "VERIFIER_ROLE_FORBIDDEN"

    # Empty evidence fails provenance check when require_evidence_provenance=True
    assert (
        coord.coordinate_verification(
            "task-1",
            worker_agent="coder-1",
            verifier_agent="verifier-1",
            evidence=[],
            envelope=sample_envelope,
            raise_on_invalid_evidence=False,
        )
        is False
    )
    with pytest.raises(AegisViolationError) as ev_exc:
        coord.coordinate_verification(
            "task-1",
            worker_agent="coder-1",
            verifier_agent="verifier-1",
            evidence=[],
            envelope=sample_envelope,
            raise_on_invalid_evidence=True,
        )
    assert ev_exc.value.code == "INVALID_EVIDENCE"


def test_check_step_resources_delegates_to_aegis_gate(
    valid_mac_spec: MaCSpec,
    sample_envelope: AegisEnvelope,
) -> None:
    coord = OrganizationCoordinator(
        valid_mac_spec.organization,
        valid_mac_spec.agents,
        AegisExecutionGate(),
    )

    ok_decision = coord.check_step_resources(
        sample_envelope,
        ResourceUsage(
            input_tokens=500,
            output_tokens=200,
            total_tokens=700,
            latency_ms=450.0,
            cost_usd=0.02,
            steps=1,
        ),
    )
    assert ok_decision.allowed is True

    with pytest.raises(AegisViolationError) as budget_exc:
        coord.check_step_resources(
            sample_envelope,
            ResourceUsage(
                input_tokens=5000,
                output_tokens=200,
                total_tokens=5200,
                latency_ms=450.0,
                cost_usd=0.02,
                steps=1,
            ),
        )
    assert budget_exc.value.invariant_id == "I2"
