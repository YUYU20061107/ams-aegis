"""Append-only SHA-256 hash-chained SQLite + JSONL audit trace logger (I8)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from ams.core.errors import AmsValidationError
from ams.core.types import ResourceUsage
from ams.observability.models import (
    EVENT_TYPE_MODEL_CALL,
    EVENT_TYPE_POLICY_VIOLATION,
    PolicyViolationPayload,
    TraceEvent,
)

_GENESIS_PREV_HASH = "0" * 64


def compute_event_hash(
    *,
    seq: int,
    run_id: str,
    task_id: str,
    agent_id: str,
    event_type: str,
    timestamp_utc: str,
    payload: dict[str, Any],
    resource_usage: ResourceUsage | None,
    prev_event_hash: str,
) -> str:
    """Compute canonical SHA-256 event hash over all trace event fields."""
    preimage = json.dumps(
        {
            "seq": seq,
            "run_id": run_id,
            "task_id": task_id,
            "agent_id": agent_id,
            "event_type": event_type,
            "timestamp_utc": timestamp_utc,
            "payload": payload,
            "resource_usage": resource_usage.model_dump(mode="json") if resource_usage else None,
            "prev_event_hash": prev_event_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


class AuditTraceLogger:
    """Append-only hash-chained SQLite and optional JSONL audit logger (I8 / P1-2).

    Exposes NO delete or truncate API. Supports clean restart continuity across
    process restarts and verifies SQLite <-> JSONL parity.
    """

    def __init__(
        self,
        db_path: Path | str,
        jsonl_path: Path | str | None = None,
    ) -> None:
        self._db_path_str = str(db_path)
        if self._db_path_str != ":memory:":
            Path(self._db_path_str).parent.mkdir(parents=True, exist_ok=True)
        self.db_path = Path(self._db_path_str) if self._db_path_str != ":memory:" else None

        self.jsonl_path: Path | None = Path(jsonl_path) if jsonl_path is not None else None
        if self.jsonl_path is not None:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        # Never construct file:// URIs so `#` in Windows paths (e.g. d:\#2) is safe.
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            self._db_path_str,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._last_seq, self._last_event_hash = self._load_chain_head()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("AuditTraceLogger is closed")
        return self._conn

    def _init_schema(self) -> None:
        conn = self._require_conn()
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp_utc TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    resource_usage_json TEXT,
                    prev_event_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audit_events_run_type_seq
                ON audit_events (run_id, event_type, seq)
                """
            )

    def _load_chain_head(self) -> tuple[int, str | None]:
        conn = self._require_conn()
        row = conn.execute(
            "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is not None:
            return int(row["seq"]), str(row["event_hash"])

        if self.jsonl_path is not None and self.jsonl_path.exists():
            lines = [
                line
                for line in self.jsonl_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            if lines:
                last_event = TraceEvent.model_validate_json(lines[-1])
                return last_event.seq, last_event.event_hash

        return 0, None

    def close(self) -> None:
        """Close the underlying SQLite connection cleanly."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> AuditTraceLogger:
        self._require_conn()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def log_event(
        self,
        run_id: str,
        task_id: str,
        agent_id: str,
        event_type: str,
        payload: dict[str, Any],
        *,
        resource_usage: ResourceUsage | None = None,
    ) -> TraceEvent:
        """Append a hash-chained TraceEvent to SQLite and optional JSONL."""
        # Normalize payload through JSON round-trip so preimage and stored JSON agree exactly.
        try:
            normalized_payload_json = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        except ValueError as exc:
            raise AmsValidationError(
                "Audit event payload contains non-finite float (NaN/Inf)",
                field_path="payload",
                reason=str(exc),
                invariant_id="I8",
                code="NON_FINITE_AUDIT_PAYLOAD",
            ) from exc

        normalized_payload: dict[str, Any] = json.loads(normalized_payload_json)
        validated_usage = (
            ResourceUsage.model_validate(resource_usage) if resource_usage is not None else None
        )

        with self._lock:
            conn = self._require_conn()
            seq = self._last_seq + 1
            prev_hash = self._last_event_hash or _GENESIS_PREV_HASH
            timestamp_utc = datetime.now(UTC).isoformat()
            event_id = f"evt_{uuid4().hex[:16]}"

            event_hash = compute_event_hash(
                seq=seq,
                run_id=run_id,
                task_id=task_id,
                agent_id=agent_id,
                event_type=event_type,
                timestamp_utc=timestamp_utc,
                payload=normalized_payload,
                resource_usage=validated_usage,
                prev_event_hash=prev_hash,
            )

            event = TraceEvent(
                seq=seq,
                event_id=event_id,
                timestamp_utc=timestamp_utc,
                run_id=run_id,
                task_id=task_id,
                agent_id=agent_id,
                event_type=event_type,
                payload=normalized_payload,
                resource_usage=validated_usage,
                prev_event_hash=prev_hash,
                event_hash=event_hash,
            )

            payload_json = json.dumps(
                normalized_payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
            usage_json = validated_usage.model_dump_json() if validated_usage is not None else None

            with conn:
                conn.execute(
                    """
                    INSERT INTO audit_events (
                        seq, event_id, timestamp_utc, run_id, task_id, agent_id,
                        event_type, payload_json, resource_usage_json, prev_event_hash, event_hash
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.seq,
                        event.event_id,
                        event.timestamp_utc,
                        event.run_id,
                        event.task_id,
                        event.agent_id,
                        event.event_type,
                        payload_json,
                        usage_json,
                        event.prev_event_hash,
                        event.event_hash,
                    ),
                )

            if self.jsonl_path is not None:
                self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with self.jsonl_path.open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(event.model_dump_json() + "\n")
                    handle.flush()

            self._last_seq = event.seq
            self._last_event_hash = event.event_hash
            return event

    def log_policy_violation(
        self,
        run_id: str,
        task_id: str,
        agent_id: str,
        *,
        code: str,
        reason: str,
        invariant_id: str | None = None,
        field_path: str | None = None,
        details: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> TraceEvent:
        """Append a structured ``policy_violation`` TraceEvent to the audit chain."""
        payload_data: dict[str, Any] = {
            "invariant_id": invariant_id,
            "code": code,
            "reason": reason,
            "field_path": field_path,
            "details": dict(details) if details is not None else {},
        }
        if extra:
            for key, value in extra.items():
                if key not in payload_data:
                    payload_data[key] = value
        validated = PolicyViolationPayload.model_validate(payload_data)
        return self.log_event(
            run_id,
            task_id,
            agent_id,
            EVENT_TYPE_POLICY_VIOLATION,
            validated.model_dump(mode="json", exclude_none=True),
        )

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> TraceEvent:
        usage_raw = row["resource_usage_json"]
        usage = ResourceUsage.model_validate_json(usage_raw) if usage_raw is not None else None
        return TraceEvent(
            seq=int(row["seq"]),
            event_id=str(row["event_id"]),
            timestamp_utc=str(row["timestamp_utc"]),
            run_id=str(row["run_id"]),
            task_id=str(row["task_id"]),
            agent_id=str(row["agent_id"]),
            event_type=str(row["event_type"]),
            payload=json.loads(row["payload_json"]),
            resource_usage=usage,
            prev_event_hash=str(row["prev_event_hash"]),
            event_hash=str(row["event_hash"]),
        )

    def query_events(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        event_type: str | None = None,
        limit: int = 200,
    ) -> list[TraceEvent]:
        """Query persisted audit events filtered by run_id, agent_id, and/or event_type."""
        if limit <= 0:
            return []

        clauses: list[str] = []
        params: list[Any] = []
        if run_id is not None:
            clauses.append("run_id = ?")
            params.append(run_id)
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT seq, event_id, timestamp_utc, run_id, task_id, agent_id,
                   event_type, payload_json, resource_usage_json, prev_event_hash, event_hash
            FROM audit_events
            {where_sql}
            ORDER BY seq ASC
            LIMIT ?
        """
        params.append(limit)

        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [self._row_to_event(row) for row in rows]

    def get_run_cumulative_usage(self, run_id: str) -> ResourceUsage:
        """Aggregate cumulative usage across persisted ``model_call`` events for ``run_id``.

        Thread-safe (protected by ``self._lock``).

        Note:
            ``latency_ms`` in the returned ``ResourceUsage`` is cumulative across
            persisted ``model_call`` turns and is informational only; per-turn
            ``max_latency_ms`` enforcement must evaluate individual turn latency
            separately. Returns a zeroed ``ResourceUsage(steps=0)`` when ``run_id``
            has no persisted ``model_call`` events.
        """
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT resource_usage_json
                FROM audit_events
                WHERE run_id = ? AND event_type = ?
                ORDER BY seq ASC
                """,
                (run_id, EVENT_TYPE_MODEL_CALL),
            ).fetchall()

        input_tokens = 0
        output_tokens = 0
        total_tokens = 0
        total_latency_ms = 0.0
        total_cost_usd = 0.0
        total_steps = 0

        for row in rows:
            usage_raw = row["resource_usage_json"]
            if usage_raw is not None:
                usage = ResourceUsage.model_validate_json(usage_raw)
                input_tokens += usage.input_tokens
                output_tokens += usage.output_tokens
                total_tokens += usage.total_tokens
                total_latency_ms += usage.latency_ms
                total_cost_usd += usage.cost_usd
                total_steps += usage.steps
            else:
                total_steps += 1

        return ResourceUsage(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=total_tokens,
            latency_ms=round(total_latency_ms, 6),
            cost_usd=round(total_cost_usd, 8),
            steps=total_steps,
        )

    def summarize_run_metrics(self, run_id: str | None = None) -> dict[str, Any]:
        """Aggregate token, latency, cost, step, and event-type counts for a run (or all runs)."""
        with self._lock:
            conn = self._require_conn()
            if run_id is not None:
                rows = conn.execute(
                    """
                    SELECT event_type, resource_usage_json
                    FROM audit_events
                    WHERE run_id = ?
                    ORDER BY seq ASC
                    """,
                    (run_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT event_type, resource_usage_json
                    FROM audit_events
                    ORDER BY seq ASC
                    """
                ).fetchall()

        input_tokens = 0
        output_tokens = 0
        total_tokens = 0
        total_latency_ms = 0.0
        total_cost_usd = 0.0
        total_steps = 0
        event_counts: dict[str, int] = {}

        for row in rows:
            evt_type = str(row["event_type"])
            event_counts[evt_type] = event_counts.get(evt_type, 0) + 1
            usage_raw = row["resource_usage_json"]
            if usage_raw is not None:
                usage = ResourceUsage.model_validate_json(usage_raw)
                input_tokens += usage.input_tokens
                output_tokens += usage.output_tokens
                total_tokens += usage.total_tokens
                total_latency_ms += usage.latency_ms
                total_cost_usd += usage.cost_usd
                total_steps += usage.steps
            elif evt_type == EVENT_TYPE_MODEL_CALL:
                total_steps += 1

        return {
            "run_id": run_id,
            "total_events": len(rows),
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": total_tokens,
            "total_latency_ms": round(total_latency_ms, 6),
            "total_cost_usd": round(total_cost_usd, 8),
            "total_steps": total_steps,
            "policy_violations": event_counts.get(EVENT_TYPE_POLICY_VIOLATION, 0),
            "event_counts": event_counts,
        }

    def verify_chain(self) -> bool:
        """Verify contiguous seq=1..N, SHA-256 chain hashes, and SQLite/JSONL parity."""
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT seq, event_id, timestamp_utc, run_id, task_id, agent_id,
                       event_type, payload_json, resource_usage_json, prev_event_hash, event_hash
                FROM audit_events
                ORDER BY seq ASC
                """
            ).fetchall()

            events: list[TraceEvent] = []
            expected_seq = 1
            expected_prev_hash = _GENESIS_PREV_HASH

            for row in rows:
                try:
                    event = self._row_to_event(row)
                except Exception:
                    return False

                if event.seq != expected_seq:
                    return False
                if event.prev_event_hash != expected_prev_hash:
                    return False

                recomputed = compute_event_hash(
                    seq=event.seq,
                    run_id=event.run_id,
                    task_id=event.task_id,
                    agent_id=event.agent_id,
                    event_type=event.event_type,
                    timestamp_utc=event.timestamp_utc,
                    payload=event.payload,
                    resource_usage=event.resource_usage,
                    prev_event_hash=event.prev_event_hash,
                )
                if recomputed != event.event_hash:
                    return False

                events.append(event)
                expected_seq += 1
                expected_prev_hash = event.event_hash

            if self.jsonl_path is not None:
                if not self.jsonl_path.exists():
                    return len(events) == 0
                raw_lines = [
                    line
                    for line in self.jsonl_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                if len(raw_lines) != len(events):
                    return False
                for line, sql_event in zip(raw_lines, events, strict=True):
                    try:
                        jsonl_event = TraceEvent.model_validate_json(line)
                    except Exception:
                        return False
                    if jsonl_event.seq != sql_event.seq:
                        return False
                    if jsonl_event.event_hash != sql_event.event_hash:
                        return False
                    if jsonl_event.prev_event_hash != sql_event.prev_event_hash:
                        return False
                    recomputed_jsonl = compute_event_hash(
                        seq=jsonl_event.seq,
                        run_id=jsonl_event.run_id,
                        task_id=jsonl_event.task_id,
                        agent_id=jsonl_event.agent_id,
                        event_type=jsonl_event.event_type,
                        timestamp_utc=jsonl_event.timestamp_utc,
                        payload=jsonl_event.payload,
                        resource_usage=jsonl_event.resource_usage,
                        prev_event_hash=jsonl_event.prev_event_hash,
                    )
                    if recomputed_jsonl != jsonl_event.event_hash:
                        return False

            return True


__all__ = ["AuditTraceLogger", "compute_event_hash"]
