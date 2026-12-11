"""L3 organization role routing, non-self verification, and budget coordination."""

from __future__ import annotations

import copy
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from ams.aegis.gate import AegisExecutionGate, BudgetDecision
from ams.core.errors import AegisViolationError, AmsValidationError, StateNotFoundError
from ams.core.types import (
    AegisEnvelope,
    AgentProfileSpec,
    EvidenceItem,
    InterventionOverride,
    InterventionToggles,
    OrganizationSpec,
    OrgRoleSpec,
    OrgRoutingRule,
    ResourceUsage,
    resolve_effective_toggles,
)
from ams.state.store import AgentExternalState


class OrgMessage(BaseModel):
    """Routed inter-agent organization message (L3)."""

    model_config = ConfigDict(extra="forbid")

    msg_id: str = Field(min_length=1)
    from_agent: str = Field(min_length=1)
    to_agent: str = Field(min_length=1)
    intent: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    requires_verification: bool = False
    timestamp_utc: str


class OrganizationCoordinator:
    """Deterministic L3 organization coordinator delegating L0 checks to AegisExecutionGate."""

    def __init__(
        self,
        organization: OrganizationSpec,
        agents: list[AgentProfileSpec],
        gate: AegisExecutionGate | None = None,
    ) -> None:
        self._organization = organization
        self._agents = list(agents)
        self._gate = gate if gate is not None else AegisExecutionGate()
        self._agent_by_id: dict[str, AgentProfileSpec] = {
            agent.agent_id: agent for agent in self._agents
        }
        self._role_by_id: dict[str, OrgRoleSpec] = {
            role.role_id: role for role in self._organization.roles
        }

    def get_agent_role(self, agent_id: str) -> str:
        """Return configured role for `agent_id`, or raise StateNotFoundError."""
        profile = self._agent_by_id.get(agent_id)
        if profile is None:
            raise StateNotFoundError(
                f"Unknown agent '{agent_id}' in organization configuration",
                agent_id=agent_id,
            )
        return profile.role

    def resolve_agents_by_role(self, role_id: str) -> list[str]:
        """Return agent IDs assigned to `role_id` in deterministic configuration order."""
        return [agent.agent_id for agent in self._agents if agent.role == role_id]

    def _find_routing_rule(
        self,
        from_role: str,
        to_role: str,
        intent: str,
    ) -> OrgRoutingRule | None:
        for rule in self._organization.routing_rules:
            if rule.from_role == from_role and rule.to_role == to_role and rule.intent == intent:
                return rule
        return None

    def select_assignee(
        self,
        from_agent: str,
        to_role: str,
        intent: str,
        *,
        toggles: InterventionToggles,
        toggle_override: InterventionOverride | dict[str, bool] | None = None,
        agent_states: dict[str, AgentExternalState] | None = None,
    ) -> str:
        """Select a target agent for `(from_agent, to_role, intent)` respecting routing rules."""
        from_role = self.get_agent_role(from_agent)
        rule = self._find_routing_rule(from_role, to_role, intent)
        if rule is None:
            raise AmsValidationError(
                f"No permitted routing rule from role '{from_role}' to '{to_role}' "
                f"for intent '{intent}'",
                field_path="organization.routing_rules",
                reason="Routing edge not permitted by OrganizationSpec",
                code="ORG_ROUTE_DENIED",
            )

        candidates = self.resolve_agents_by_role(to_role)
        if not candidates:
            raise AmsValidationError(
                f"No agents configured for target role '{to_role}'",
                field_path="organization.roles",
                reason=f"Target role '{to_role}' has zero configured agents",
                code="ORG_ROUTE_DENIED",
            )

        effective_toggles = resolve_effective_toggles(toggles, toggle_override)
        if effective_toggles.org_routing_modulation_enabled and agent_states:

            def _sort_key(agent_id: str) -> tuple[float, int, str]:
                state = agent_states.get(agent_id)
                if state is None:
                    return (-0.5, 0, agent_id)
                return (-state.relationship_score, state.turn_count, agent_id)

            return min(candidates, key=_sort_key)

        return candidates[0]

    def route_message(
        self,
        from_agent: str,
        to_agent: str,
        intent: str,
        payload: dict[str, Any],
    ) -> OrgMessage:
        """Validate agents and routing rule, returning a stamped OrgMessage."""
        from_role = self.get_agent_role(from_agent)
        to_role = self.get_agent_role(to_agent)
        rule = self._find_routing_rule(from_role, to_role, intent)
        if rule is None:
            raise AmsValidationError(
                f"Route denied from '{from_agent}' ({from_role}) to '{to_agent}' ({to_role}) "
                f"for intent '{intent}'",
                field_path="organization.routing_rules",
                reason="Routing edge not permitted by OrganizationSpec",
                code="ORG_ROUTE_DENIED",
            )

        return OrgMessage(
            msg_id=f"msg_{uuid4().hex[:16]}",
            from_agent=from_agent,
            to_agent=to_agent,
            intent=intent,
            payload=copy.deepcopy(payload),
            requires_verification=rule.requires_verification,
            timestamp_utc=datetime.now(UTC).isoformat(),
        )

    def coordinate_verification(
        self,
        task_id: str,
        worker_agent: str,
        verifier_agent: str,
        evidence: list[EvidenceItem],
        envelope: AegisEnvelope,
        *,
        raise_on_invalid_evidence: bool = False,
    ) -> bool:
        """Enforce non-self verification, verifier role permission, and L0 evidence integrity."""
        self.get_agent_role(worker_agent)
        verifier_role = self.get_agent_role(verifier_agent)

        if worker_agent == verifier_agent:
            raise AegisViolationError(
                f"Agent '{worker_agent}' cannot self-verify task '{task_id}'",
                invariant_id="I3",
                field_path="organization.roles",
                reason="Self-verification is prohibited",
                code="SELF_VERIFICATION_FORBIDDEN",
                context={"task_id": task_id, "agent_id": worker_agent},
            )

        role_spec = self._role_by_id.get(verifier_role)
        if role_spec is None or not role_spec.can_verify:
            raise AegisViolationError(
                f"Agent '{verifier_agent}' with role '{verifier_role}' cannot verify tasks",
                invariant_id="I3",
                field_path="organization.roles.can_verify",
                reason="Verifier role lacks can_verify=True",
                code="VERIFIER_ROLE_FORBIDDEN",
                context={
                    "task_id": task_id,
                    "verifier_agent": verifier_agent,
                    "verifier_role": verifier_role,
                },
            )

        valid = self._gate.verify_evidence_integrity(
            evidence,
            require_provenance=envelope.require_evidence_provenance,
        )
        if not valid and raise_on_invalid_evidence:
            raise AegisViolationError(
                f"Evidence integrity verification failed for task '{task_id}'",
                invariant_id="I3",
                field_path="verifiable_evidence",
                reason="Missing or invalid verifiable evidence provenance",
                code="INVALID_EVIDENCE",
                context={"task_id": task_id},
            )
        return valid

    def check_step_resources(
        self,
        envelope: AegisEnvelope,
        usage: ResourceUsage,
    ) -> BudgetDecision:
        """Delegate step resource budget enforcement strictly to L0 AegisExecutionGate."""
        return self._gate.check_budget(envelope, usage)


__all__ = [
    "OrgMessage",
    "OrganizationCoordinator",
]
