"""Black-box tests for append-only observability, metric summaries, and SHA-256 chain parity."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ams.core.types import FeedbackVector, MaCSpec, ResourceUsage
from ams.observability import AuditTraceLogger
from ams.runtime import AmsEngine


def test_audit_logger_lifecycle_summary_and_restart_continuity(
    sqlite_cleanup_dir: Path,
) -> None:
    db_path = sqlite_cleanup_dir / "audit.db"
    jsonl_path = sqlite_cleanup_dir / "audit.jsonl"

    with AuditTraceLogger(db_path, jsonl_path=jsonl_path) as logger:
        e1 = logger.log_event(
            "run-alpha",
            "task-1",
            "coder-1",
            "prompt_compiled",
            {"context_slot": "system_append"},
        )
        e2 = logger.log_event(
            "run-alpha",
            "task-1",
            "coder-1",
            "model_call",
            {"model": "local-compat"},
            resource_usage=ResourceUsage(
                input_tokens=120,
                output_tokens=45,
                total_tokens=165,
                latency_ms=12.5,
                cost_usd=0.005,
                steps=1,
            ),
        )
        e3 = logger.log_event(
            "run-beta",
            "task-2",
            "verifier-1",
            "model_call",
            {"model": "local-compat"},
            resource_usage=ResourceUsage(
                input_tokens=80,
                output_tokens=20,
                total_tokens=100,
                latency_ms=8.0,
                cost_usd=0.002,
                steps=1,
            ),
        )

        assert e1.seq == 1
        assert e1.prev_event_hash == "0" * 64
        assert e2.seq == 2
        assert e2.prev_event_hash == e1.event_hash
        assert e3.seq == 3
        assert e3.prev_event_hash == e2.event_hash
        assert logger.verify_chain() is True

    # Reopen across simulated process restart and append a 4th event
    with AuditTraceLogger(db_path, jsonl_path=jsonl_path) as reopened:
        e4 = reopened.log_event(
            "run-alpha",
            "task-3",
            "coder-1",
            "budget_check",
            {"allowed": True},
        )
        assert e4.seq == 4
        assert e4.prev_event_hash == e3.event_hash
        assert reopened.verify_chain() is True

        alpha_summary = reopened.summarize_run_metrics("run-alpha")
        assert alpha_summary["total_events"] == 3
        assert alpha_summary["input_tokens"] == 120
        assert alpha_summary["output_tokens"] == 45
        assert alpha_summary["total_tokens"] == 165
        assert alpha_summary["total_latency_ms"] == 12.5
        assert alpha_summary["total_cost_usd"] == 0.005
        assert alpha_summary["event_counts"] == {
            "prompt_compiled": 1,
            "model_call": 1,
            "budget_check": 1,
        }

        all_summary = reopened.summarize_run_metrics()
        assert all_summary["total_events"] == 4
        assert all_summary["total_tokens"] == 265

        coder_events = reopened.query_events(run_id="run-alpha", agent_id="coder-1")
        assert len(coder_events) == 3


def test_audit_logger_exposes_no_delete_and_detects_tampering_or_deletion(
    sqlite_cleanup_dir: Path,
) -> None:
    # No delete/truncate API on AuditTraceLogger
    for forbidden_attr in ("delete_event", "delete_events", "truncate", "clear"):
        assert not hasattr(AuditTraceLogger, forbidden_attr)

    # Case 1: SQLite payload tampering
    db_tamper = sqlite_cleanup_dir / "tamper.db"
    jsonl_tamper = sqlite_cleanup_dir / "tamper.jsonl"
    with AuditTraceLogger(db_tamper, jsonl_path=jsonl_tamper) as logger:
        logger.log_event("r1", "t1", "a1", "evt_a", {"ok": True})
        logger.log_event("r1", "t2", "a1", "evt_b", {"ok": True})
        assert logger.verify_chain() is True

    conn = sqlite3.connect(str(db_tamper))
    try:
        with conn:
            conn.execute(
                "UPDATE audit_events SET payload_json = ? WHERE seq = 1",
                ('{"ok":false}',),
            )
    finally:
        conn.close()

    with AuditTraceLogger(db_tamper, jsonl_path=jsonl_tamper) as logger:
        assert logger.verify_chain() is False

    # Case 2: SQLite row deletion (sequence gap)
    db_delete = sqlite_cleanup_dir / "delete.db"
    jsonl_delete = sqlite_cleanup_dir / "delete.jsonl"
    with AuditTraceLogger(db_delete, jsonl_path=jsonl_delete) as logger:
        logger.log_event("r1", "t1", "a1", "evt_a", {"step": 1})
        logger.log_event("r1", "t2", "a1", "evt_b", {"step": 2})
        logger.log_event("r1", "t3", "a1", "evt_c", {"step": 3})

    conn2 = sqlite3.connect(str(db_delete))
    try:
        with conn2:
            conn2.execute("DELETE FROM audit_events WHERE seq = 2")
    finally:
        conn2.close()

    with AuditTraceLogger(db_delete, jsonl_path=jsonl_delete) as logger:
        assert logger.verify_chain() is False

    # Case 3: JSONL mismatch / tampering
    db_jsonl = sqlite_cleanup_dir / "jsonl_mismatch.db"
    jsonl_file = sqlite_cleanup_dir / "jsonl_mismatch.jsonl"
    with AuditTraceLogger(db_jsonl, jsonl_path=jsonl_file) as logger:
        logger.log_event("r1", "t1", "a1", "evt_a", {"v": 1})
        logger.log_event("r1", "t2", "a1", "evt_b", {"v": 2})

    lines = jsonl_file.read_text(encoding="utf-8").splitlines()
    first_obj = json.loads(lines[0])
    first_obj["payload"] = {"v": 999}
    lines[0] = json.dumps(first_obj)
    jsonl_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with AuditTraceLogger(db_jsonl, jsonl_path=jsonl_file) as logger:
        assert logger.verify_chain() is False


def test_engine_turn_records_full_lifecycle_trace_and_parity(
    sqlite_cleanup_dir: Path,
    valid_mac_spec: MaCSpec,
    make_feedback_packet,
) -> None:
    data_dir = sqlite_cleanup_dir / "engine_data"
    packet = make_feedback_packet(
        style_mode="neutral",
        vector=FeedbackVector(v=0.2, a=0.3, p=0.4, s=0.6, c=0.5),
    )

    with AmsEngine(valid_mac_spec, data_dir=data_dir) as engine:
        resp = engine.run_agent_turn(
            "coder-1",
            "task-obs-1",
            [{"role": "user", "content": "Run unit checks."}],
            feedback_packet=packet,
            run_id="run-obs-1",
        )
        assert resp.resource_usage.total_tokens > 0

        events = engine.query_audit(run_id="run-obs-1")
        event_types = [e.event_type for e in events]
        assert "prompt_compiled" in event_types
        assert "model_call" in event_types
        assert "budget_check" in event_types
        assert "feedback_applied" in event_types

        summary = engine.summarize_run("run-obs-1")
        assert summary["total_tokens"] == resp.resource_usage.total_tokens
        assert engine.audit_logger is not None
        assert engine.audit_logger.verify_chain() is True
