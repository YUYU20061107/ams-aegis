"""Structural diff and security-impact classification for MaC specifications."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ams.core.types import MaCSpec

DiffKind = Literal["added", "removed", "changed"]
SecurityImpact = Literal["none", "narrowing", "widening"]

_SECURITY_HANDLED_PATHS: frozenset[str] = frozenset(
    {
        "aegis_envelope.allowed_tools",
        "aegis_envelope.hard_budget",
        "aegis_envelope.require_evidence_provenance",
        "organization.verification_required_for_completion",
        "interventions",
    }
)


class DiffEntry(BaseModel):
    """Single structural difference between two MaCSpec versions."""

    model_config = ConfigDict(extra="forbid")

    field_path: str
    kind: DiffKind
    old_value: Any = None
    new_value: Any = None
    security_impact: SecurityImpact = "none"


class MaCDiff(BaseModel):
    """Complete structural diff report between two MaCSpec instances."""

    model_config = ConfigDict(extra="forbid")

    old_version: str
    new_version: str
    old_hash: str
    new_hash: str
    entries: list[DiffEntry] = Field(default_factory=list)
    has_privilege_widening: bool = False


def _diff_generic(
    old_val: Any,
    new_val: Any,
    path: str,
    entries: list[DiffEntry],
) -> None:
    if path in _SECURITY_HANDLED_PATHS:
        return
    if old_val == new_val:
        return

    if isinstance(old_val, dict) and isinstance(new_val, dict):
        all_keys = sorted(set(old_val.keys()) | set(new_val.keys()))
        for key in all_keys:
            child_path = f"{path}.{key}" if path else str(key)
            if child_path in _SECURITY_HANDLED_PATHS:
                continue
            if key not in old_val:
                entries.append(
                    DiffEntry(
                        field_path=child_path,
                        kind="added",
                        old_value=None,
                        new_value=new_val[key],
                        security_impact="none",
                    )
                )
            elif key not in new_val:
                entries.append(
                    DiffEntry(
                        field_path=child_path,
                        kind="removed",
                        old_value=old_val[key],
                        new_value=None,
                        security_impact="none",
                    )
                )
            else:
                _diff_generic(old_val[key], new_val[key], child_path, entries)
        return

    if isinstance(old_val, list) and isinstance(new_val, list):
        common_len = min(len(old_val), len(new_val))
        for idx in range(common_len):
            _diff_generic(old_val[idx], new_val[idx], f"{path}[{idx}]", entries)
        for idx in range(common_len, len(new_val)):
            entries.append(
                DiffEntry(
                    field_path=f"{path}[{idx}]",
                    kind="added",
                    old_value=None,
                    new_value=new_val[idx],
                    security_impact="none",
                )
            )
        for idx in range(common_len, len(old_val)):
            entries.append(
                DiffEntry(
                    field_path=f"{path}[{idx}]",
                    kind="removed",
                    old_value=old_val[idx],
                    new_value=None,
                    security_impact="none",
                )
            )
        return

    entries.append(
        DiffEntry(
            field_path=path,
            kind="changed",
            old_value=old_val,
            new_value=new_val,
            security_impact="none",
        )
    )


def diff_mac_specs(old: MaCSpec, new: MaCSpec) -> MaCDiff:
    """Compute a structural diff and security-impact classification between two MaCSpecs."""
    entries: list[DiffEntry] = []

    # 1. Tool allowlist additions (widening) / removals (narrowing)
    old_tools = set(old.aegis_envelope.allowed_tools)
    new_tools = set(new.aegis_envelope.allowed_tools)
    for added_tool in sorted(new_tools - old_tools):
        entries.append(
            DiffEntry(
                field_path="aegis_envelope.allowed_tools",
                kind="added",
                old_value=None,
                new_value=added_tool,
                security_impact="widening",
            )
        )
    for removed_tool in sorted(old_tools - new_tools):
        entries.append(
            DiffEntry(
                field_path="aegis_envelope.allowed_tools",
                kind="removed",
                old_value=removed_tool,
                new_value=None,
                security_impact="narrowing",
            )
        )
    if (
        old_tools == new_tools
        and old.aegis_envelope.allowed_tools != new.aegis_envelope.allowed_tools
    ):
        entries.append(
            DiffEntry(
                field_path="aegis_envelope.allowed_tools",
                kind="changed",
                old_value=list(old.aegis_envelope.allowed_tools),
                new_value=list(new.aegis_envelope.allowed_tools),
                security_impact="none",
            )
        )

    # 2. Hard resource budget limits
    old_budget = old.aegis_envelope.hard_budget.model_dump(mode="json")
    new_budget = new.aegis_envelope.hard_budget.model_dump(mode="json")
    for field_name in sorted(old_budget.keys()):
        old_num = old_budget[field_name]
        new_num = new_budget[field_name]
        if old_num != new_num:
            impact: SecurityImpact = "widening" if new_num > old_num else "narrowing"
            entries.append(
                DiffEntry(
                    field_path=f"aegis_envelope.hard_budget.{field_name}",
                    kind="changed",
                    old_value=old_num,
                    new_value=new_num,
                    security_impact=impact,
                )
            )

    # 3. Evidence provenance requirement
    old_prov = old.aegis_envelope.require_evidence_provenance
    new_prov = new.aegis_envelope.require_evidence_provenance
    if old_prov != new_prov:
        entries.append(
            DiffEntry(
                field_path="aegis_envelope.require_evidence_provenance",
                kind="changed",
                old_value=old_prov,
                new_value=new_prov,
                security_impact="widening" if (old_prov and not new_prov) else "narrowing",
            )
        )

    # 4. Organization verification requirement
    old_verif = old.organization.verification_required_for_completion
    new_verif = new.organization.verification_required_for_completion
    if old_verif != new_verif:
        entries.append(
            DiffEntry(
                field_path="organization.verification_required_for_completion",
                kind="changed",
                old_value=old_verif,
                new_value=new_verif,
                security_impact="widening" if (old_verif and not new_verif) else "narrowing",
            )
        )

    # 5. Intervention toggles (False -> True is widening; True -> False is narrowing)
    old_toggles = old.interventions.model_dump(mode="json")
    new_toggles = new.interventions.model_dump(mode="json")
    for field_name in sorted(old_toggles.keys()):
        old_flag = old_toggles[field_name]
        new_flag = new_toggles[field_name]
        if old_flag != new_flag:
            entries.append(
                DiffEntry(
                    field_path=f"interventions.{field_name}",
                    kind="changed",
                    old_value=old_flag,
                    new_value=new_flag,
                    security_impact="widening" if (not old_flag and new_flag) else "narrowing",
                )
            )

    # 6. All remaining fields (security_impact="none")
    _diff_generic(
        old.model_dump(mode="json"),
        new.model_dump(mode="json"),
        "",
        entries,
    )

    has_widening = any(entry.security_impact == "widening" for entry in entries)
    return MaCDiff(
        old_version=old.version,
        new_version=new.version,
        old_hash=old.content_hash(),
        new_hash=new.content_hash(),
        entries=entries,
        has_privilege_widening=has_widening,
    )


__all__ = ["DiffEntry", "DiffKind", "MaCDiff", "SecurityImpact", "diff_mac_specs"]
