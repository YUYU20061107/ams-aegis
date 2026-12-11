"""Tests for policy_violation audit events, cumulative run usage, pricing table, and 12GB preset."""

from __future__ import annotations

import json
import math
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from ams.cli import app as cli_app
from ams.core.errors import AmsConfigError, AmsValidationError
from ams.core.pricing import (
    COST_SOURCE_LOCAL_PRICING_TABLE,
    COST_SOURCE_LOCAL_ZERO_COST,
    COST_SOURCE_UNPRICED_DEFAULT_ZERO,
    COST_SOURCE_UPSTREAM,
    ModelRate,
    PricingTable,
    resolve_cost,
)
from ams.core.types import ResourceUsage
from ams.mac import dump_mac_json, dump_mac_yaml, load_mac_file, load_mac_string
from ams.observability import (
    EVENT_TYPE_MODEL_CALL,
    EVENT_TYPE_POLICY_VIOLATION,
    AuditTraceLogger,
    PolicyViolationPayload,
)


def test_policy_violation_logging_query_summary_and_hash_chain(
    sqlite_cleanup_dir: Path,
) -> None:
    db_path = sqlite_cleanup_dir / "policy_audit.db"
    jsonl_path = sqlite_cleanup_dir / "policy_audit.jsonl"

    with AuditTraceLogger(db_path, jsonl_path=jsonl_path) as logger:
        ev1 = logger.log_policy_violation(
            "run-sec-1",
            "task-i4",
            "coder-1",
            invariant_id="I4",
            code="POLICY_LEAKAGE",
            reason="Disallowed token in rhetorical_framing",
            field_path="feedback_packet.affective_expression.rhetorical_framing",
            details={"matched": "sudo_mode"},
        )
        ev2 = logger.log_event(
            "run-sec-1",
            "task-i3",
            "coder-1",
            EVENT_TYPE_POLICY_VIOLATION,
            {
                "invariant_id": "I3",
                "code": "MISSING_EVIDENCE_PROVENANCE",
                "reason": "Empty verifiable_evidence under strict provenance",
            },
        )
        ev3 = logger.log_event(
            "run-sec-2",
            "task-ok",
            "coder-1",
            EVENT_TYPE_MODEL_CALL,
            {"model": "deepseek-chat"},
            resource_usage=ResourceUsage(
                input_tokens=50,
                output_tokens=20,
                total_tokens=70,
                latency_ms=110.5,
                cost_usd=0.0000355,
                steps=1,
            ),
        )

        assert ev1.event_type == "policy_violation"
        assert ev1.payload["invariant_id"] == "I4"
        assert ev1.payload["code"] == "POLICY_LEAKAGE"
        assert ev2.event_type == "policy_violation"
        assert ev3.seq == 3
        assert logger.verify_chain() is True

    # Reopen to verify restart continuity, query filtering, and summary counts
    with AuditTraceLogger(db_path, jsonl_path=jsonl_path) as reopened:
        assert reopened.verify_chain() is True

        sec1_violations = reopened.query_events(
            run_id="run-sec-1",
            event_type=EVENT_TYPE_POLICY_VIOLATION,
        )
        assert len(sec1_violations) == 2
        assert [e.payload["code"] for e in sec1_violations] == [
            "POLICY_LEAKAGE",
            "MISSING_EVIDENCE_PROVENANCE",
        ]

        sec1_summary = reopened.summarize_run_metrics("run-sec-1")
        assert sec1_summary["total_events"] == 2
        assert sec1_summary["policy_violations"] == 2
        assert sec1_summary["total_steps"] == 0
        assert sec1_summary["event_counts"] == {"policy_violation": 2}

        sec2_summary = reopened.summarize_run_metrics("run-sec-2")
        assert sec2_summary["policy_violations"] == 0
        assert sec2_summary["total_steps"] == 1

        all_summary = reopened.summarize_run_metrics()
        assert all_summary["total_events"] == 3
        assert all_summary["policy_violations"] == 2
        assert all_summary["total_steps"] == 1

    # Tampering a policy_violation row must invalidate the hash chain
    conn = sqlite3.connect(str(db_path))
    try:
        with conn:
            conn.execute(
                "UPDATE audit_events SET payload_json = ? WHERE seq = 1",
                ('{"code":"TAMPERED","reason":"altered"}',),
            )
    finally:
        conn.close()

    with AuditTraceLogger(db_path, jsonl_path=jsonl_path) as tampered:
        assert tampered.verify_chain() is False


def test_policy_violation_payload_validation() -> None:
    payload = PolicyViolationPayload(
        invariant_id="I4",
        code="POLICY_LEAKAGE",
        reason="Smuggled directive",
        extra_field="preserved",
    )
    dumped = payload.model_dump(mode="json")
    assert dumped["code"] == "POLICY_LEAKAGE"
    assert dumped["extra_field"] == "preserved"

    with pytest.raises(ValidationError):
        PolicyViolationPayload(code="", reason="empty code")
    with pytest.raises(ValidationError):
        PolicyViolationPayload(code="POLICY_LEAKAGE", reason="")


def test_get_run_cumulative_usage_multiturn_isolation_and_restart(
    sqlite_cleanup_dir: Path,
) -> None:
    db_path = sqlite_cleanup_dir / "cumulative.db"
    jsonl_path = sqlite_cleanup_dir / "cumulative.jsonl"

    with AuditTraceLogger(db_path, jsonl_path=jsonl_path) as logger:
        empty = logger.get_run_cumulative_usage("nonexistent-run")
        assert empty == ResourceUsage(
            input_tokens=0,
            output_tokens=0,
            total_tokens=0,
            latency_ms=0.0,
            cost_usd=0.0,
            steps=0,
        )

        # Turn 1 for run-a
        logger.log_event(
            "run-a",
            "t1",
            "coder-1",
            EVENT_TYPE_MODEL_CALL,
            {"model": "deepseek-chat"},
            resource_usage=ResourceUsage(
                input_tokens=100,
                output_tokens=40,
                total_tokens=140,
                latency_ms=300.25,
                cost_usd=0.000071,
                steps=1,
            ),
        )
        # Non-model_call events (even with resource_usage) must NOT be double-counted
        logger.log_event(
            "run-a",
            "t1",
            "coder-1",
            "budget_check",
            {"allowed": True, "phase": "postflight"},
            resource_usage=ResourceUsage(
                input_tokens=999,
                output_tokens=999,
                total_tokens=1998,
                latency_ms=999.0,
                cost_usd=1.0,
                steps=5,
            ),
        )
        logger.log_policy_violation(
            "run-a",
            "t1b",
            "coder-1",
            invariant_id="I4",
            code="POLICY_LEAKAGE",
            reason="blocked",
        )
        # Turn 2 for run-a
        logger.log_event(
            "run-a",
            "t2",
            "coder-1",
            EVENT_TYPE_MODEL_CALL,
            {"model": "deepseek-chat"},
            resource_usage=ResourceUsage(
                input_tokens=200,
                output_tokens=60,
                total_tokens=260,
                latency_ms=450.5,
                cost_usd=0.00012,
                steps=1,
            ),
        )
        # Turn 3 for run-a with resource_usage=None still counts 1 step
        logger.log_event(
            "run-a",
            "t3",
            "coder-1",
            EVENT_TYPE_MODEL_CALL,
            {"model": "deepseek-chat"},
            resource_usage=None,
        )
        # Separate run-b must stay isolated
        logger.log_event(
            "run-b",
            "tb1",
            "verifier-1",
            EVENT_TYPE_MODEL_CALL,
            {"model": "gpt-4o-mini"},
            resource_usage=ResourceUsage(
                input_tokens=500,
                output_tokens=100,
                total_tokens=600,
                latency_ms=250.0,
                cost_usd=0.000135,
                steps=2,
            ),
        )

        usage_a = logger.get_run_cumulative_usage("run-a")
        assert usage_a.input_tokens == 300
        assert usage_a.output_tokens == 100
        assert usage_a.total_tokens == 400
        assert usage_a.latency_ms == pytest.approx(750.75)
        assert usage_a.cost_usd == pytest.approx(0.000191)
        assert usage_a.steps == 3

        usage_b = logger.get_run_cumulative_usage("run-b")
        assert usage_b.input_tokens == 500
        assert usage_b.output_tokens == 100
        assert usage_b.total_tokens == 600
        assert usage_b.latency_ms == pytest.approx(250.0)
        assert usage_b.cost_usd == pytest.approx(0.000135)
        assert usage_b.steps == 2

    # Reopen and verify persistence
    with AuditTraceLogger(db_path, jsonl_path=jsonl_path) as reopened:
        assert reopened.verify_chain() is True
        usage_a_reopened = reopened.get_run_cumulative_usage("run-a")
        assert usage_a_reopened.total_tokens == 400
        assert usage_a_reopened.steps == 3


def test_get_run_cumulative_usage_thread_safety(sqlite_cleanup_dir: Path) -> None:
    db_path = sqlite_cleanup_dir / "threaded_audit.db"
    jsonl_path = sqlite_cleanup_dir / "threaded_audit.jsonl"
    runs = ("run-t1", "run-t2", "run-t3")
    turns_per_run = 10

    with AuditTraceLogger(db_path, jsonl_path=jsonl_path) as logger:

        def _worker(run_id: str, idx: int) -> ResourceUsage:
            logger.log_event(
                run_id,
                f"task-{idx}",
                "coder-1",
                EVENT_TYPE_MODEL_CALL,
                {"turn": idx},
                resource_usage=ResourceUsage(
                    input_tokens=10,
                    output_tokens=5,
                    total_tokens=15,
                    latency_ms=12.5,
                    cost_usd=0.001,
                    steps=1,
                ),
            )
            return logger.get_run_cumulative_usage(run_id)

        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [
                pool.submit(_worker, run_id, idx) for run_id in runs for idx in range(turns_per_run)
            ]
            for fut in futures:
                snapshot = fut.result()
                assert snapshot.steps >= 1

        assert logger.verify_chain() is True
        for run_id in runs:
            final_usage = logger.get_run_cumulative_usage(run_id)
            assert final_usage.input_tokens == 10 * turns_per_run
            assert final_usage.output_tokens == 5 * turns_per_run
            assert final_usage.total_tokens == 15 * turns_per_run
            assert final_usage.latency_ms == pytest.approx(12.5 * turns_per_run)
            assert final_usage.cost_usd == pytest.approx(0.001 * turns_per_run)
            assert final_usage.steps == turns_per_run


def test_model_rate_validation_and_cost_calculation() -> None:
    rate = ModelRate(input_per_1m_usd=0.27, output_per_1m_usd=1.10)
    assert rate.compute_cost_usd(1_000_000, 1_000_000) == pytest.approx(1.37)
    assert rate.compute_cost_usd(21, 8) == pytest.approx(0.00001447)

    # Frozen model cannot be mutated
    with pytest.raises(ValidationError):
        rate.input_per_1m_usd = 9.99  # type: ignore[misc]

    # Reject negatives, non-finite floats, bools, and strings
    for bad_val in (-0.01, math.nan, math.inf, -math.inf, True, False, "0.27"):
        with pytest.raises(ValidationError):
            ModelRate(input_per_1m_usd=bad_val, output_per_1m_usd=1.0)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            ModelRate(input_per_1m_usd=1.0, output_per_1m_usd=bad_val)  # type: ignore[arg-type]

    # Reject extra keys
    with pytest.raises(ValidationError):
        ModelRate.model_validate({"input_per_1m_usd": 0.1, "output_per_1m_usd": 0.2, "extra": 1.0})

    # Reject invalid token counts
    for bad_tok in (-1, True, False, 1.5):
        with pytest.raises(AmsValidationError):
            rate.compute_cost_usd(bad_tok, 10)  # type: ignore[arg-type]


def test_pricing_table_resolution_matching_and_attribution() -> None:
    table = PricingTable.default()

    # Exact match: deepseek-chat ($0.27/1M in, $1.10/1M out)
    cost, source = table.resolve_cost("deepseek-chat", 1000, 500)
    assert cost == pytest.approx(0.00082)
    assert source == COST_SOURCE_LOCAL_PRICING_TABLE

    # Case-insensitive & whitespace-normalized match
    cost_norm, source_norm = table.resolve_cost("  DeepSeek-Reasoner ", 1000, 1000)
    assert cost_norm == pytest.approx(0.00274)
    assert source_norm == COST_SOURCE_LOCAL_PRICING_TABLE

    # Longest boundary-prefix match (gpt-4o-mini-2024-07-18 -> gpt-4o-mini, NOT gpt-4o)
    cost_mini, source_mini = table.resolve_cost("gpt-4o-mini-2024-07-18", 1_000_000, 0)
    assert cost_mini == pytest.approx(0.15)
    assert source_mini == COST_SOURCE_LOCAL_PRICING_TABLE

    # Provider-prefixed cloud model match
    cost_prov, source_prov = table.resolve_cost("deepseek/deepseek-chat", 1_000_000, 0)
    assert cost_prov == pytest.approx(0.27)
    assert source_prov == COST_SOURCE_LOCAL_PRICING_TABLE

    # Upstream numeric cost always takes precedence (including explicit 0.0)
    assert table.resolve_cost("deepseek-chat", 1000, 500, upstream_cost_usd=0.0123) == (
        0.0123,
        COST_SOURCE_UPSTREAM,
    )
    assert table.resolve_cost("deepseek-chat", 1000, 500, upstream_cost_usd=0.0) == (
        0.0,
        COST_SOURCE_UPSTREAM,
    )

    # Local / Ollama zero-cost models (must NOT strip ollama/ to bill cloud deepseek-chat)
    for local_model in (
        "qwen2.5-3b-gguf:latest",
        "qwen3:8b",
        "ollama/llama3",
        "ollama/deepseek-chat",
        "local-compat",
        "local/my-model",
    ):
        assert table.resolve_cost(local_model, 5000, 1000) == (0.0, COST_SOURCE_LOCAL_ZERO_COST)

    # Unmatched unknown model transparently reports unpriced_default_zero
    assert table.resolve_cost("mystery-cloud-v9", 5000, 1000) == (
        0.0,
        COST_SOURCE_UNPRICED_DEFAULT_ZERO,
    )

    # Module-level resolve_cost helper delegates cleanly
    assert resolve_cost("gpt-4o", 1_000_000, 0) == (2.5, COST_SOURCE_LOCAL_PRICING_TABLE)

    # Invalid upstream_cost_usd rejected
    for bad_upstream in (-0.1, True, math.nan, math.inf, "0.5"):
        with pytest.raises(AmsValidationError):
            table.resolve_cost(
                "deepseek-chat",
                100,
                100,
                upstream_cost_usd=bad_upstream,  # type: ignore[arg-type]
            )


def test_pricing_table_from_file_json_yaml_and_errors(tmp_path: Path) -> None:
    # 1. Flat JSON override (merges with defaults)
    flat_json = tmp_path / "pricing.json"
    flat_json.write_text(
        json.dumps(
            {
                "deepseek-chat": {"input_per_1m_usd": 0.50, "output_per_1m_usd": 2.00},
                "qwen2.5-3b-gguf:latest": {"input_per_1m_usd": 0.0, "output_per_1m_usd": 0.0},
                "custom-pro": {"input_per_1m_usd": 3.00, "output_per_1m_usd": 9.00},
            }
        ),
        encoding="utf-8",
    )
    json_table = PricingTable.from_file(flat_json)
    assert json_table.resolve_cost("deepseek-chat", 1_000_000, 0) == (
        0.5,
        COST_SOURCE_LOCAL_PRICING_TABLE,
    )
    # Explicit table entry for local model beats heuristic local_zero_cost
    assert json_table.resolve_cost("qwen2.5-3b-gguf:latest", 100, 50) == (
        0.0,
        COST_SOURCE_LOCAL_PRICING_TABLE,
    )
    assert json_table.resolve_cost("custom-pro", 0, 1_000_000) == (
        9.0,
        COST_SOURCE_LOCAL_PRICING_TABLE,
    )
    # Built-in default preserved when include_defaults=True
    assert json_table.resolve_cost("gpt-4o-mini", 1_000_000, 0) == (
        0.15,
        COST_SOURCE_LOCAL_PRICING_TABLE,
    )

    # 2. Wrapped YAML with include_defaults=false and custom local_model_prefixes
    wrapped_yaml = tmp_path / "pricing.yaml"
    wrapped_yaml.write_text(
        "\n".join(
            [
                "include_defaults: false",
                "local_model_prefixes:",
                '  - "vllm/"',
                "models:",
                "  custom-yaml:",
                "    input_per_1m_usd: 1.25",
                "    output_per_1m_usd: 2.50",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    yaml_table = PricingTable.from_file(wrapped_yaml)
    assert yaml_table.resolve_cost("custom-yaml", 1_000_000, 1_000_000) == (
        3.75,
        COST_SOURCE_LOCAL_PRICING_TABLE,
    )
    assert yaml_table.resolve_cost("deepseek-chat", 1000, 500) == (
        0.0,
        COST_SOURCE_UNPRICED_DEFAULT_ZERO,
    )
    assert yaml_table.resolve_cost("vllm/qwen3-8b", 1000, 500) == (
        0.0,
        COST_SOURCE_LOCAL_ZERO_COST,
    )

    # 3. Error cases
    with pytest.raises(AmsConfigError):
        PricingTable.from_file(tmp_path / "missing.json")

    bad_ext = tmp_path / "pricing.toml"
    bad_ext.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(AmsConfigError):
        PricingTable.from_file(bad_ext)

    broken_json = tmp_path / "broken.json"
    broken_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(AmsConfigError):
        PricingTable.from_file(broken_json)

    negative_rate = tmp_path / "negative.json"
    negative_rate.write_text(
        json.dumps({"m1": {"input_per_1m_usd": -1.0, "output_per_1m_usd": 1.0}}),
        encoding="utf-8",
    )
    with pytest.raises(AmsConfigError):
        PricingTable.from_file(negative_rate)

    bad_wrapped = tmp_path / "bad_wrapped.json"
    bad_wrapped.write_text(
        json.dumps({"models": {}, "typo_key": True}),
        encoding="utf-8",
    )
    with pytest.raises(AmsConfigError):
        PricingTable.from_file(bad_wrapped)


def test_local_12gb_mac_preset_loads_roundtrips_and_validates_via_cli(
    examples_dir: Path,
) -> None:
    preset_path = examples_dir / "valid_team_local_12gb.yaml"
    spec = load_mac_file(preset_path)

    assert spec.spec_id == "compat-engineering-team-local-12gb"
    assert spec.track == "compat"
    assert spec.aegis_envelope.hard_budget.max_latency_ms == 90000
    assert spec.aegis_envelope.hard_budget.max_input_tokens == 12000
    assert spec.aegis_envelope.hard_budget.max_output_tokens == 4000
    assert spec.aegis_envelope.hard_budget.max_total_tokens == 16000
    assert spec.aegis_envelope.hard_budget.max_cost_usd == 0.0
    assert spec.aegis_envelope.require_evidence_provenance is True
    assert spec.aegis_envelope.allow_affective_tool_escalation is False
    assert spec.interventions.affective_injection_enabled is False
    assert spec.interventions.state_evolution_enabled is False
    assert spec.interventions.adaptive_pressure_enabled is False
    assert spec.interventions.org_routing_modulation_enabled is False
    assert spec.metadata.get("hardware_tier") == "local_12gb_vram"

    assert load_mac_string(dump_mac_yaml(spec), "yaml").content_hash() == spec.content_hash()
    assert load_mac_string(dump_mac_json(spec), "json").content_hash() == spec.content_hash()

    runner = CliRunner()
    result = runner.invoke(cli_app, ["mac", "validate", str(preset_path)])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "valid"
    assert payload["spec_id"] == "compat-engineering-team-local-12gb"
