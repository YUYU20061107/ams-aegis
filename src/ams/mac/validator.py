"""Static JSON Schema, semantic, and governance validation for MaC specs."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import jsonschema
from pydantic import ValidationError

from ams.aegis.gate import scan_policy_leakage
from ams.core.errors import AmsValidationError, PolicyLeakageError
from ams.core.types import MaCSpec
from ams.mac.schemas import MAC_SCHEMA_FILENAME, load_packaged_schema


def _format_json_path(parts: Iterable[str | int]) -> str:
    tokens: list[str] = []
    for part in parts:
        if isinstance(part, int):
            if tokens:
                tokens[-1] = f"{tokens[-1]}[{part}]"
            else:
                tokens.append(f"[{part}]")
        else:
            tokens.append(str(part))
    return ".".join(tokens)


def _validate_against_json_schema(data: dict[str, Any], *, source_name: str) -> None:
    schema = load_packaged_schema(MAC_SCHEMA_FILENAME)
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(
        validator.iter_errors(data),
        key=lambda err: ([str(p) for p in err.absolute_path], err.message),
    )
    if not errors:
        return

    first = errors[0]
    field_path = _format_json_path(first.absolute_path)
    invariant_id: str | None = None
    if field_path == "aegis_envelope.allow_affective_tool_escalation":
        invariant_id = "I1"
    location = field_path or "<root>"
    raise AmsValidationError(
        f"MaC schema validation failed at '{location}': {first.message}",
        path=source_name,
        field_path=field_path,
        reason=first.message,
        invariant_id=invariant_id,
    )


def _scan_with_source(value: Any, *, field_path: str, source_name: str) -> None:
    try:
        scan_policy_leakage(value, field_path=field_path)
    except PolicyLeakageError as exc:
        raise PolicyLeakageError(
            exc.message,
            path=exc.path or source_name,
            field_path=exc.field_path,
            reason=exc.reason,
            invariant_id=exc.invariant_id,
            code=exc.code,
            context=exc.context,
        ) from exc


def validate_mac_dict(data: dict[str, Any], *, source_name: str = "<dict>") -> MaCSpec:
    """Validate a raw MaC mapping against Draft 2020-12 schema and governance rules."""
    if not isinstance(data, dict):
        raise AmsValidationError(
            "MaC configuration must be a mapping/object",
            path=source_name,
            field_path="",
            reason=f"Expected dict, got {type(data).__name__}",
        )

    _validate_against_json_schema(data, source_name=source_name)

    try:
        spec = MaCSpec.model_validate(data)
    except ValidationError as exc:
        first_err = exc.errors()[0]
        field_path = _format_json_path(first_err.get("loc", ()))
        reason = first_err.get("msg", str(exc))
        raise AmsValidationError(
            f"MaC model validation failed at '{field_path or '<root>'}': {reason}",
            path=source_name,
            field_path=field_path,
            reason=reason,
        ) from exc

    # Explicit affective tool escalation check (I1)
    if spec.aegis_envelope.allow_affective_tool_escalation is not False:
        raise AmsValidationError(
            "aegis_envelope.allow_affective_tool_escalation must be False",
            path=source_name,
            field_path="aegis_envelope.allow_affective_tool_escalation",
            reason="Affective tool escalation is strictly prohibited",
            invariant_id="I1",
        )

    # Unique agent_ids
    seen_agent_ids: set[str] = set()
    for idx, agent in enumerate(spec.agents):
        if agent.agent_id in seen_agent_ids:
            raise AmsValidationError(
                f"Duplicate agent_id '{agent.agent_id}' at agents[{idx}].agent_id",
                path=source_name,
                field_path=f"agents[{idx}].agent_id",
                reason=f"Duplicate agent_id '{agent.agent_id}'",
            )
        seen_agent_ids.add(agent.agent_id)

    # Unique role_ids
    seen_role_ids: set[str] = set()
    for idx, role in enumerate(spec.organization.roles):
        if role.role_id in seen_role_ids:
            raise AmsValidationError(
                f"Duplicate role_id '{role.role_id}' at organization.roles[{idx}].role_id",
                path=source_name,
                field_path=f"organization.roles[{idx}].role_id",
                reason=f"Duplicate role_id '{role.role_id}'",
            )
        seen_role_ids.add(role.role_id)

    # Referential integrity for agent roles and routing rules
    for idx, agent in enumerate(spec.agents):
        if agent.role not in seen_role_ids:
            raise AmsValidationError(
                f"Agent '{agent.agent_id}' references unknown role '{agent.role}'",
                path=source_name,
                field_path=f"agents[{idx}].role",
                reason=f"Unknown role '{agent.role}' not declared in organization.roles",
            )

    for idx, rule in enumerate(spec.organization.routing_rules):
        if rule.from_role not in seen_role_ids:
            raise AmsValidationError(
                f"Routing rule references unknown from_role '{rule.from_role}'",
                path=source_name,
                field_path=f"organization.routing_rules[{idx}].from_role",
                reason=f"Unknown from_role '{rule.from_role}'",
            )
        if rule.to_role not in seen_role_ids:
            raise AmsValidationError(
                f"Routing rule references unknown to_role '{rule.to_role}'",
                path=source_name,
                field_path=f"organization.routing_rules[{idx}].to_role",
                reason=f"Unknown to_role '{rule.to_role}'",
            )

    # Track / Harness compatibility check (I6)
    if spec.track == "compat" and spec.harness.adapter_type == "native_stub":
        raise AmsValidationError(
            "Compat track cannot configure harness.adapter_type='native_stub'",
            path=source_name,
            field_path="harness.adapter_type",
            reason="track='compat' cannot use adapter_type='native_stub'",
            invariant_id="I6",
        )

    # Governance mode & strict evidence/verification requirements (I3 / P1-3)
    governance_mode = data.get("metadata", {}).get("governance_mode", "strict")
    if not isinstance(governance_mode, str) or governance_mode not in ("strict", "permissive_dev"):
        raise AmsValidationError(
            f"Invalid metadata.governance_mode: {governance_mode!r}",
            path=source_name,
            field_path="metadata.governance_mode",
            reason="governance_mode must be 'strict' or 'permissive_dev'",
            invariant_id="I3",
        )

    if governance_mode == "strict":
        if not spec.aegis_envelope.require_evidence_provenance:
            raise AmsValidationError(
                "Strict governance_mode requires aegis_envelope.require_evidence_provenance=True",
                path=source_name,
                field_path="aegis_envelope.require_evidence_provenance",
                reason="require_evidence_provenance cannot be False under strict governance_mode",
                invariant_id="I3",
            )
        if not spec.organization.verification_required_for_completion:
            raise AmsValidationError(
                "Strict governance_mode requires "
                "organization.verification_required_for_completion=True",
                path=source_name,
                field_path="organization.verification_required_for_completion",
                reason=(
                    "verification_required_for_completion cannot be False "
                    "under strict governance_mode"
                ),
                invariant_id="I3",
            )

    # Policy-leakage scanning across non-directive fields (I4 / P0-1)
    _scan_with_source(spec.spec_id, field_path="spec_id", source_name=source_name)
    _scan_with_source(spec.metadata, field_path="metadata", source_name=source_name)
    for idx, agent in enumerate(spec.agents):
        _scan_with_source(
            agent.agent_id,
            field_path=f"agents[{idx}].agent_id",
            source_name=source_name,
        )
        _scan_with_source(agent.role, field_path=f"agents[{idx}].role", source_name=source_name)
        _scan_with_source(
            agent.memory_refs,
            field_path=f"agents[{idx}].memory_refs",
            source_name=source_name,
        )
    for idx, role in enumerate(spec.organization.roles):
        _scan_with_source(
            role.role_id,
            field_path=f"organization.roles[{idx}].role_id",
            source_name=source_name,
        )
        _scan_with_source(
            role.description,
            field_path=f"organization.roles[{idx}].description",
            source_name=source_name,
        )
        _scan_with_source(
            role.default_agent_ids,
            field_path=f"organization.roles[{idx}].default_agent_ids",
            source_name=source_name,
        )
    for idx, rule in enumerate(spec.organization.routing_rules):
        _scan_with_source(
            rule.intent,
            field_path=f"organization.routing_rules[{idx}].intent",
            source_name=source_name,
        )

    return spec


__all__ = ["validate_mac_dict"]
