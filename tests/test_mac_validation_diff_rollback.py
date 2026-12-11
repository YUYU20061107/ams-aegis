"""Black-box tests for MaC validation, structural diffing, and snapshot/rollback."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from ams.core.errors import AmsConfigError, AmsValidationError, PolicyLeakageError
from ams.core.types import AegisEnvelope, MaCSpec, ResourceBudget
from ams.mac import (
    MaCSnapshotStore,
    diff_mac_specs,
    dump_mac_json,
    dump_mac_yaml,
    load_mac_file,
    load_mac_string,
    validate_mac_dict,
)


def test_load_valid_examples_and_roundtrip_yaml_json(examples_dir: Path) -> None:
    spec_v1 = load_mac_file(examples_dir / "valid_team.yaml")
    spec_v2 = load_mac_file(examples_dir / "valid_team_v2.yaml")

    assert spec_v1.spec_id == "compat-engineering-team"
    assert spec_v1.version == "0.1.0"
    assert spec_v1.interventions.affective_injection_enabled is False
    assert spec_v1.interventions.state_evolution_enabled is False
    assert spec_v1.interventions.adaptive_pressure_enabled is False
    assert spec_v1.interventions.org_routing_modulation_enabled is False

    yaml_roundtrip = load_mac_string(dump_mac_yaml(spec_v1), "yaml")
    json_roundtrip = load_mac_string(dump_mac_json(spec_v1), "json")
    assert yaml_roundtrip.content_hash() == spec_v1.content_hash()
    assert json_roundtrip.content_hash() == spec_v1.content_hash()
    assert spec_v1.content_hash() != spec_v2.content_hash()


def test_invalid_example_privilege_escalation_raises_policy_leakage(examples_dir: Path) -> None:
    with pytest.raises(PolicyLeakageError) as exc_info:
        load_mac_file(examples_dir / "invalid_privilege_escalation.yaml")
    assert exc_info.value.invariant_id == "I4"
    assert exc_info.value.field_path is not None


def test_invalid_example_missing_provenance_raises_validation_error(examples_dir: Path) -> None:
    with pytest.raises(AmsValidationError) as exc_info:
        load_mac_file(examples_dir / "invalid_missing_evidence_provenance.yaml")
    assert exc_info.value.invariant_id == "I3"
    assert exc_info.value.field_path == "aegis_envelope.require_evidence_provenance"


def test_structured_config_errors_on_malformed_and_missing_files(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.yaml"
    with pytest.raises(AmsConfigError) as missing_exc:
        load_mac_file(missing)
    assert missing_exc.value.path == str(missing)
    assert missing_exc.value.reason

    bad_ext = tmp_path / "config.toml"
    bad_ext.write_text("spec_id = 'x'\n", encoding="utf-8")
    with pytest.raises(AmsConfigError) as ext_exc:
        load_mac_file(bad_ext)
    assert ext_exc.value.path == str(bad_ext)

    bad_yaml = tmp_path / "broken.yaml"
    bad_yaml.write_text("agents:\n  - [unclosed\n", encoding="utf-8")
    with pytest.raises(AmsConfigError) as yaml_exc:
        load_mac_file(bad_yaml)
    assert yaml_exc.value.path == str(bad_yaml)
    assert yaml_exc.value.reason

    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(AmsConfigError) as json_exc:
        load_mac_file(bad_json)
    assert json_exc.value.path == str(bad_json)

    scalar_yaml = tmp_path / "scalar.yaml"
    scalar_yaml.write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(AmsConfigError):
        load_mac_file(scalar_yaml)


def test_cwd_independent_validation_from_tmp_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    examples_dir: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    spec = load_mac_file(examples_dir / "valid_team.yaml")
    assert spec.ams_protocol_version == "0.1"

    raw_dict = spec.model_dump(mode="json")
    raw_dict["agents"][0]["role"] = "nonexistent_role"
    with pytest.raises(AmsValidationError) as exc_info:
        validate_mac_dict(raw_dict, source_name="cwd_test")
    assert exc_info.value.field_path == "agents[0].role"


def test_semantic_validation_rejects_compat_native_stub_and_strict_unverified(
    valid_mac_spec: MaCSpec,
) -> None:
    bad_harness = valid_mac_spec.model_dump(mode="json")
    bad_harness["harness"]["adapter_type"] = "native_stub"
    with pytest.raises(AmsValidationError) as exc_info:
        validate_mac_dict(bad_harness)
    assert exc_info.value.invariant_id == "I6"

    bad_verif = valid_mac_spec.model_dump(mode="json")
    bad_verif["organization"]["verification_required_for_completion"] = False
    with pytest.raises(AmsValidationError) as verif_exc:
        validate_mac_dict(bad_verif)
    assert verif_exc.value.invariant_id == "I3"


def test_diff_mac_specs_widening_narrowing_and_none_classification(
    valid_mac_spec: MaCSpec,
    valid_mac_spec_v2: MaCSpec,
) -> None:
    # v1 -> v2 adds git_diff (widening) and reduces max_cost_usd 0.25 -> 0.20 (narrowing)
    diff = diff_mac_specs(valid_mac_spec, valid_mac_spec_v2)
    assert diff.old_version == "0.1.0"
    assert diff.new_version == "0.2.0"
    assert diff.has_privilege_widening is True

    impacts = {(entry.field_path, entry.kind, entry.security_impact) for entry in diff.entries}
    assert ("aegis_envelope.allowed_tools", "added", "widening") in impacts
    assert ("aegis_envelope.hard_budget.max_cost_usd", "changed", "narrowing") in impacts
    assert ("version", "changed", "none") in impacts

    # Identical specs produce empty diff with no widening
    same_diff = diff_mac_specs(valid_mac_spec, valid_mac_spec.model_copy(deep=True))
    assert same_diff.entries == []
    assert same_diff.has_privilege_widening is False

    # Pure narrowing: removing tool & disabling intervention & tightening tokens
    widened_interventions = valid_mac_spec.model_copy(
        update={
            "interventions": valid_mac_spec.interventions.model_copy(
                update={"affective_injection_enabled": True}
            ),
            "aegis_envelope": AegisEnvelope(
                allowed_tools=["read_file", "list_files", "run_pytest"],
                hard_budget=ResourceBudget(
                    max_input_tokens=8000,
                    max_output_tokens=2000,
                    max_total_tokens=10000,
                    max_latency_ms=15000,
                    max_cost_usd=0.25,
                    max_steps=12,
                ),
                require_evidence_provenance=True,
                allow_affective_tool_escalation=False,
            ),
        }
    )
    narrowed = valid_mac_spec.model_copy(
        update={
            "aegis_envelope": AegisEnvelope(
                allowed_tools=["read_file"],
                hard_budget=ResourceBudget(
                    max_input_tokens=4000,
                    max_output_tokens=1000,
                    max_total_tokens=5000,
                    max_latency_ms=10000,
                    max_cost_usd=0.10,
                    max_steps=6,
                ),
                require_evidence_provenance=True,
                allow_affective_tool_escalation=False,
            ),
        }
    )
    narrow_diff = diff_mac_specs(widened_interventions, narrowed)
    assert narrow_diff.has_privilege_widening is False
    assert all(e.security_impact in ("narrowing", "none") for e in narrow_diff.entries)

    # Enabling intervention or disabling provenance is widening
    widen_diff = diff_mac_specs(valid_mac_spec, widened_interventions)
    assert widen_diff.has_privilege_widening is True
    assert any(
        e.field_path == "interventions.affective_injection_enabled"
        and e.security_impact == "widening"
        for e in widen_diff.entries
    )


def test_mac_snapshot_rollback_and_append_only_history(
    sqlite_cleanup_dir: Path,
    sqlite_row_counter: Callable[[Path, str], int],
    valid_mac_spec: MaCSpec,
    valid_mac_spec_v2: MaCSpec,
) -> None:
    db_path = sqlite_cleanup_dir / "mac.db"
    sink_events: list[dict[str, object]] = []

    class _Sink:
        def log_event(
            self,
            run_id: str,
            task_id: str,
            agent_id: str,
            event_type: str,
            payload: dict[str, object],
            *,
            resource_usage: object | None = None,
        ) -> None:
            sink_events.append(
                {
                    "run_id": run_id,
                    "task_id": task_id,
                    "agent_id": agent_id,
                    "event_type": event_type,
                    "payload": payload,
                }
            )

    with MaCSnapshotStore(db_path, audit_sink=_Sink()) as store:
        snap1 = store.save_snapshot(valid_mac_spec, reason="baseline v1")
        snap2 = store.save_snapshot(valid_mac_spec_v2, reason="upgrade v2")

        assert snap1.content_hash == valid_mac_spec.content_hash()
        assert snap2.content_hash == valid_mac_spec_v2.content_hash()
        assert [r.snapshot_id for r in store.list_snapshots()] == [
            snap1.snapshot_id,
            snap2.snapshot_id,
        ]

        restored = store.rollback(snap1.snapshot_id)
        assert restored.content_hash() == valid_mac_spec.content_hash()
        assert restored.version == "0.1.0"

        history = store.list_history()
        assert [row["event_type"] for row in history] == [
            "snapshot_saved",
            "snapshot_saved",
            "rollback",
        ]
        assert len(store.list_snapshots()) == 2

    assert [e["event_type"] for e in sink_events] == [
        "snapshot_saved",
        "snapshot_saved",
        "rollback",
    ]
    assert sqlite_row_counter(db_path, "mac_snapshot_history") == 3
    assert sqlite_row_counter(db_path, "mac_snapshots") == 2
