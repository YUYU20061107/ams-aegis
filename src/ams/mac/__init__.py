"""L4 Management as Code (MaC) package for AMS-AEGIS."""

from __future__ import annotations

from ams.mac.diff import DiffEntry, DiffKind, MaCDiff, SecurityImpact, diff_mac_specs
from ams.mac.loader import (
    dump_mac_json,
    dump_mac_yaml,
    export_json_schemas,
    load_mac_file,
    load_mac_string,
)
from ams.mac.models import (
    AdapterType,
    AegisEnvelope,
    AgentProfileSpec,
    ContextSlot,
    FeedbackPacket,
    FeedbackVector,
    HarnessLevel,
    HarnessTargetSpec,
    InterventionOverride,
    InterventionToggles,
    MaCSpec,
    OrganizationSpec,
    OrgRoleSpec,
    OrgRoutingRule,
    ResourceBudget,
    StyleMode,
    TrackKind,
    resolve_effective_toggles,
)
from ams.mac.snapshot import MaCSnapshotRecord, MaCSnapshotStore
from ams.mac.validator import validate_mac_dict

__all__ = [
    "AdapterType",
    "AegisEnvelope",
    "AgentProfileSpec",
    "ContextSlot",
    "DiffEntry",
    "DiffKind",
    "FeedbackPacket",
    "FeedbackVector",
    "HarnessLevel",
    "HarnessTargetSpec",
    "InterventionOverride",
    "InterventionToggles",
    "MaCDiff",
    "MaCSnapshotRecord",
    "MaCSnapshotStore",
    "MaCSpec",
    "OrgRoleSpec",
    "OrgRoutingRule",
    "OrganizationSpec",
    "ResourceBudget",
    "SecurityImpact",
    "StyleMode",
    "TrackKind",
    "diff_mac_specs",
    "dump_mac_json",
    "dump_mac_yaml",
    "export_json_schemas",
    "load_mac_file",
    "load_mac_string",
    "resolve_effective_toggles",
    "validate_mac_dict",
]
