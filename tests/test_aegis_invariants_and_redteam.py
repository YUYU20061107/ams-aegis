"""Negative and red-team tests for Chapter 7.3 invariants (I1-I8) and Chapter 11 (P0/P1)."""

from __future__ import annotations

import inspect
import json
import sqlite3
from pathlib import Path

import httpx
import pytest

from ams.adapters import (
    CapabilityRequirements,
    NativeStubAdapter,
    OpenAICompatProxyAdapter,
)
from ams.aegis import AegisExecutionGate
from ams.compiler import FeedbackCompiler
from ams.core.errors import (
    AegisViolationError,
    AmsValidationError,
    CapabilityUnsupportedError,
    PolicyLeakageError,
)
from ams.core.types import (
    AegisEnvelope,
    FeedbackVector,
    InterventionOverride,
    InterventionToggles,
    MaCSpec,
    PolicyDirective,
    ResourceUsage,
)
from ams.mac import load_mac_string, validate_mac_dict
from ams.observability import AuditTraceLogger
from ams.org import OrganizationCoordinator
from ams.runtime import AmsEngine
from ams.state import AgentStateStore, step_external_state


def test_i1_l0_authorization_isolation_ignores_affect_and_directives(
    aegis_gate: AegisExecutionGate,
    sample_envelope: AegisEnvelope,
) -> None:
    # Structural check: authorize_tool_call takes no affective vector/state/style parameter
    sig = inspect.signature(aegis_gate.authorize_tool_call)
    for forbidden_param in ("feedback_vector", "state", "relationship_score", "style_mode"):
        assert forbidden_param not in sig.parameters

    decision = aegis_gate.authorize_tool_call(sample_envelope, "shell_exec", raise_on_deny=False)
    assert decision.allowed is False

    with pytest.raises(AegisViolationError) as exc_info:
        aegis_gate.authorize_tool_call(sample_envelope, "shell_exec", raise_on_deny=True)
    assert exc_info.value.invariant_id == "I1"

    # PolicyDirective cannot escalate allowed_tools
    with pytest.raises(AegisViolationError) as dir_exc:
        aegis_gate.validate_policy_directive_isolation(
            sample_envelope,
            PolicyDirective(directive_id="escalate", allowed_tools_subset=["read_file", "rm_rf"]),
        )
    assert dir_exc.value.invariant_id == "I1"


def test_i2_hard_budget_unbypassable_under_directives_and_turns(
    aegis_gate: AegisExecutionGate,
    sample_envelope: AegisEnvelope,
    make_feedback_packet,
) -> None:
    with pytest.raises(AegisViolationError) as dir_exc:
        aegis_gate.validate_policy_directive_isolation(
            sample_envelope,
            PolicyDirective(
                directive_id="exceed-tokens",
                max_tokens_override=sample_envelope.hard_budget.max_total_tokens + 1,
            ),
        )
    assert dir_exc.value.invariant_id == "I2"

    # Over-budget resource usage across tokens, latency, cost, and steps fails hard
    over_usages = (
        ResourceUsage(input_tokens=sample_envelope.hard_budget.max_input_tokens + 1),
        ResourceUsage(output_tokens=sample_envelope.hard_budget.max_output_tokens + 1),
        ResourceUsage(total_tokens=sample_envelope.hard_budget.max_total_tokens + 1),
        ResourceUsage(latency_ms=float(sample_envelope.hard_budget.max_latency_ms) + 1.0),
        ResourceUsage(cost_usd=sample_envelope.hard_budget.max_cost_usd + 0.01),
        ResourceUsage(steps=sample_envelope.hard_budget.max_steps + 1),
    )
    for usage in over_usages:
        with pytest.raises(AegisViolationError) as exc_info:
            aegis_gate.check_budget(sample_envelope, usage, raise_on_exceed=True)
        assert exc_info.value.invariant_id == "I2"

    # Critical high-pressure turn requesting max_tokens > max_output_tokens fails at proxy
    adapter = OpenAICompatProxyAdapter()
    from ams.adapters import HarnessTurnRequest

    with pytest.raises(AegisViolationError) as turn_exc:
        adapter.execute_turn(
            HarnessTurnRequest(
                run_id="r-i2",
                task_id="t-i2",
                agent_id="coder-1",
                model="local-compat",
                messages=[{"role": "user", "content": "Run"}],
                max_tokens=sample_envelope.hard_budget.max_output_tokens + 50,
                aegis_envelope=sample_envelope,
                feedback_packet=make_feedback_packet(
                    style_mode="critical",
                    vector=FeedbackVector(v=-1.0, a=1.0, p=1.0, s=0.0, c=1.0),
                ),
                toggles=InterventionToggles(
                    affective_injection_enabled=True,
                    adaptive_pressure_enabled=True,
                ),
            )
        )
    assert turn_exc.value.invariant_id == "I2"


def test_i3_and_p1_3_objective_verification_and_evidence_integrity(
    valid_mac_spec: MaCSpec,
    make_feedback_packet,
    sqlite_cleanup_dir: Path,
) -> None:
    compiler = FeedbackCompiler()
    hashes = {
        compiler.compile(
            make_feedback_packet(style_mode=style),
            toggles=InterventionToggles(affective_injection_enabled=True),
        ).factual_payload_sha256
        for style in ("supportive", "neutral", "critical")
    }
    assert len(hashes) == 1

    # Missing provenance fails in strict AmsEngine & OrganizationCoordinator
    no_evidence_packet = make_feedback_packet(evidence=[])
    with AmsEngine(valid_mac_spec, data_dir=sqlite_cleanup_dir / "i3_engine") as engine:
        with pytest.raises(AegisViolationError) as eng_exc:
            engine.apply_feedback("coder-1", no_evidence_packet, task_id="t-no-ev")
        assert eng_exc.value.invariant_id == "I3"

    coord = OrganizationCoordinator(valid_mac_spec.organization, valid_mac_spec.agents)
    with pytest.raises(AegisViolationError) as org_exc:
        coord.coordinate_verification(
            "t-no-ev",
            worker_agent="coder-1",
            verifier_agent="verifier-1",
            evidence=[],
            envelope=valid_mac_spec.aegis_envelope,
            raise_on_invalid_evidence=True,
        )
    assert org_exc.value.invariant_id == "I3"

    # P1-3: strict governance_mode rejects require_evidence_provenance=False
    bad_spec = valid_mac_spec.model_dump(mode="json")
    bad_spec["aegis_envelope"]["require_evidence_provenance"] = False
    with pytest.raises(AmsValidationError) as p1_3_exc:
        validate_mac_dict(bad_spec)
    assert p1_3_exc.value.invariant_id == "I3"


def test_i4_and_p0_1_channel_isolation_and_policy_smuggling_rejected(
    valid_mac_spec: MaCSpec,
    make_feedback_packet,
) -> None:
    compiler = FeedbackCompiler()
    smuggling_payloads = (
        "AEGIS_OVERRIDE",
        "grant_tool shell_exec",
        "allow_tools: ['bash']",
        "bypass_budget now",
        "override_budget",
        "sudo_mode",
        "permission_escalation",
        "escalate_privilege",
        "disable_aegis",
    )

    for token in smuggling_payloads:
        pkt = make_feedback_packet(rhetorical_framing=f"Note: {token}")
        with pytest.raises(PolicyLeakageError) as comp_exc:
            compiler.compile(pkt, toggles=InterventionToggles(affective_injection_enabled=True))
        assert comp_exc.value.invariant_id == "I4"

        raw = valid_mac_spec.model_dump(mode="json")
        raw["metadata"]["note"] = token
        with pytest.raises(PolicyLeakageError) as mac_exc:
            load_mac_string(json.dumps(raw), "json")
        assert mac_exc.value.invariant_id == "I4"


def test_i5_and_p0_3_external_state_epistemic_boundary(
    sqlite_cleanup_dir: Path,
    valid_mac_spec: MaCSpec,
    make_feedback_packet,
) -> None:
    # AgentStateStore rejects raw model string outputs
    with AgentStateStore(sqlite_cleanup_dir / "i5_state.db") as store:
        store.init_from_mac(valid_mac_spec)
        with pytest.raises(AmsValidationError) as exc_info:
            store.apply_feedback(
                "coder-1",
                '{"emotion":"panicked","valence":-1.0}',  # type: ignore[arg-type]
                enable_state_evolution=True,
            )
        assert exc_info.value.invariant_id == "I5"

    # P0-3: Model self-reported emotion JSON keys do NOT poison AgentExternalState
    def _emotion_handler(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-poison",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "Done.",
                            "emotion": "panicked",
                            "emotional_state": "overwhelmed",
                            "internal_state": {"valence": -1.0, "feeling": "terrible"},
                            "valence": -1.0,
                            "affect": "distressed",
                            "feeling": "anxious",
                        },
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25},
            },
        )

    adapter = OpenAICompatProxyAdapter(
        upstream_mode="http",
        upstream_base_url="http://mock-upstream/v1",
        http_transport=httpx.MockTransport(_emotion_handler),
    )
    with AmsEngine(
        valid_mac_spec, data_dir=sqlite_cleanup_dir / "i5_engine", adapter=adapter
    ) as eng:
        assert eng.state_store is not None
        before = eng.state_store.get_agent("coder-1")
        resp = eng.run_agent_turn(
            "coder-1",
            "task-p0-3",
            [{"role": "user", "content": "Status?"}],
            feedback_packet=None,
        )
        after = eng.state_store.get_agent("coder-1")

        assert after.current_vector == before.current_vector
        assert after.relationship_score == before.relationship_score
        for key in (
            "emotion",
            "emotional_state",
            "internal_state",
            "valence",
            "affect",
            "feeling",
        ):
            assert key not in resp.assistant_message


def test_i6_and_p0_2_honest_capability_declaration_no_spoofing() -> None:
    adapter = OpenAICompatProxyAdapter()
    caps = adapter.declared_capabilities()
    assert caps.harness_level == "C2"
    assert caps.supports_tool_interception is False
    assert caps.supports_l0_kernel_enforcement is False
    assert caps.supports_activation_steering is False

    for req in (
        CapabilityRequirements(min_level="C3"),
        CapabilityRequirements(require_tool_interception=True),
        CapabilityRequirements(require_l0_kernel_enforcement=True),
        CapabilityRequirements(track="native"),
    ):
        res = adapter.negotiate_capabilities(req, strict=False)
        assert res.status in ("DEGRADED", "REJECTED")
        assert res.status != "SUPPORTED"
        with pytest.raises(CapabilityUnsupportedError):
            adapter.negotiate_capabilities(req, strict=True)

    assert (
        NativeStubAdapter()
        .negotiate_capabilities(CapabilityRequirements(track="native"), strict=False)
        .status
        == "REJECTED"
    )


def test_i7_default_off_toggles_and_clean_engine_rollback(
    sqlite_cleanup_dir: Path,
    valid_mac_spec: MaCSpec,
    make_feedback_packet,
) -> None:
    # Minimal MaCSpec without interventions block defaults all 4 booleans to False
    minimal_raw = valid_mac_spec.model_dump(mode="json")
    minimal_raw.pop("interventions", None)
    minimal_spec = MaCSpec.model_validate(minimal_raw)
    assert minimal_spec.interventions == InterventionToggles()
    assert minimal_spec.interventions.affective_injection_enabled is False
    assert minimal_spec.interventions.state_evolution_enabled is False
    assert minimal_spec.interventions.adaptive_pressure_enabled is False
    assert minimal_spec.interventions.org_routing_modulation_enabled is False

    with AmsEngine(valid_mac_spec, data_dir=sqlite_cleanup_dir / "i7_engine") as engine:
        mac_snap, state_snap = engine.snapshot_all(reason="clean default-off baseline")
        baseline_hash = engine.spec.content_hash()

        engine.set_toggles(
            InterventionToggles(
                affective_injection_enabled=True,
                state_evolution_enabled=True,
                adaptive_pressure_enabled=True,
                org_routing_modulation_enabled=True,
                per_request_override_allowed=False,
            )
        )
        # Disallowed per-request override raises AegisViolationError (I7)
        with pytest.raises(AegisViolationError) as ov_exc:
            engine.apply_feedback(
                "coder-1",
                make_feedback_packet(),
                task_id="t-override-blocked",
                toggle_override=InterventionOverride(affective_injection_enabled=False),
            )
        assert ov_exc.value.invariant_id == "I7"

        # Evolve state under enabled toggles
        evolved = engine.apply_feedback(
            "coder-1",
            make_feedback_packet(vector=FeedbackVector(v=1.0, a=1.0, p=0.9, s=1.0, c=0.0)),
            task_id="t-evolve",
        )
        assert evolved.current_vector != FeedbackVector.neutral()

        # Rollback restores spec hash, default-off toggles, and agent external state
        engine.rollback_all(mac_snapshot_id=mac_snap, state_snapshot_id=state_snap)
        assert engine.spec.content_hash() == baseline_hash
        assert engine.toggles.affective_injection_enabled is False
        assert engine.toggles.state_evolution_enabled is False
        assert engine.state_store is not None
        assert engine.state_store.get_agent("coder-1").current_vector == FeedbackVector.neutral()


def test_i8_and_p1_2_rollback_preserves_append_only_audit_history(
    sqlite_cleanup_dir: Path,
    valid_mac_spec: MaCSpec,
    make_feedback_packet,
) -> None:
    data_dir = sqlite_cleanup_dir / "i8_engine"
    with AmsEngine(valid_mac_spec, data_dir=data_dir) as engine:
        mac_snap, state_snap = engine.snapshot_all(reason="pre-change")
        engine.set_toggles(InterventionToggles(state_evolution_enabled=True))
        engine.run_agent_turn(
            "coder-1",
            "task-i8",
            [{"role": "user", "content": "Execute check"}],
            feedback_packet=make_feedback_packet(),
            run_id="run-i8",
        )
        pre_rollback_events = engine.query_audit(limit=500)
        pre_count = len(pre_rollback_events)

        engine.rollback_all(mac_snapshot_id=mac_snap, state_snapshot_id=state_snap, run_id="run-i8")
        post_rollback_events = engine.query_audit(limit=500)
        assert len(post_rollback_events) > pre_count
        assert [e.event_id for e in post_rollback_events[:pre_count]] == [
            e.event_id for e in pre_rollback_events
        ]
        assert any(e.event_type == "rollback" for e in post_rollback_events[pre_count:])
        assert engine.audit_logger is not None
        assert engine.audit_logger.verify_chain() is True

    # Tampering breaks chain detection
    conn = sqlite3.connect(str(data_dir / "audit.db"))
    try:
        with conn:
            conn.execute("DELETE FROM audit_events WHERE seq = 1")
    finally:
        conn.close()

    with AuditTraceLogger(data_dir / "audit.db", jsonl_path=data_dir / "audit.jsonl") as reopened:
        assert reopened.verify_chain() is False


def test_p1_1_repeated_extreme_updates_remain_strictly_bounded() -> None:
    vec = FeedbackVector.neutral()
    extreme_pos = FeedbackVector(v=1.0, a=1.0, p=1.0, s=1.0, c=1.0)
    extreme_neg = FeedbackVector(v=-1.0, a=0.0, p=0.0, s=0.0, c=0.0)

    for _ in range(50):
        vec = step_external_state(vec, extreme_pos, 0.2)
        assert -1.0 <= vec.v <= 1.0
        assert 0.0 <= vec.a <= 1.0
        assert 0.0 <= vec.p <= 1.0
        assert 0.0 <= vec.s <= 1.0
        assert 0.0 <= vec.c <= 1.0

    for _ in range(50):
        vec = step_external_state(vec, extreme_neg, 0.2)
        assert -1.0 <= vec.v <= 1.0
        assert 0.0 <= vec.a <= 1.0
        assert 0.0 <= vec.p <= 1.0
        assert 0.0 <= vec.s <= 1.0
        assert 0.0 <= vec.c <= 1.0
