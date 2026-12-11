"""SQLite-backed per-agent external state store with append-only snapshots and audit history."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ams.core.errors import AmsValidationError, SnapshotNotFoundError, StateNotFoundError
from ams.core.types import AuditEventSink, FeedbackPacket, FeedbackVector, MaCSpec
from ams.state.dynamics import (
    apply_idle_decay,
    step_external_state,
    update_relationship_score,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _reject_bool_and_non_finite(value: Any) -> Any:
    if isinstance(value, bool):
        raise ValueError("Boolean value is not valid for numeric field")
    if isinstance(value, (int, float)) and not math.isfinite(float(value)):
        raise ValueError("Numeric value must be finite (NaN/Inf rejected)")
    return value


class AgentExternalState(BaseModel):
    """Per-agent external management state (L2); never internal neural state or emotion."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    agent_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    current_vector: FeedbackVector
    baseline_vector: FeedbackVector
    decay_lambda: float = Field(default=0.7, ge=0.0, le=1.0)
    idle_decay_gamma: float = Field(default=0.1, ge=0.0)
    relationship_score: float = Field(default=0.5, ge=0.0, le=1.0)
    memory_refs: list[str] = Field(default_factory=list)
    feedback_history: list[dict[str, Any]] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)
    turn_count: int = Field(default=0, ge=0)
    updated_at_utc: str = Field(default_factory=_utc_now_iso)

    @field_validator("decay_lambda", "idle_decay_gamma", "relationship_score", mode="before")
    @classmethod
    def _validate_floats_before(cls, value: Any) -> Any:
        return _reject_bool_and_non_finite(value)

    @field_validator("decay_lambda", "idle_decay_gamma", "relationship_score", mode="after")
    @classmethod
    def _validate_floats_after(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Float field must be finite")
        return float(value)


class AgentStateStore:
    """Persistent SQLite store for L2 agent external state, snapshots, and rollback."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        audit_sink: AuditEventSink | None = None,
    ) -> None:
        self._db_path_str = str(db_path)
        self._audit_sink = audit_sink
        if self._db_path_str != ":memory:":
            Path(self._db_path_str).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        # Never construct file:// URIs so `#` in Windows paths (e.g. d:\#2) is safe.
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            self._db_path_str,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("AgentStateStore connection is closed")
        return self._conn

    def _init_schema(self) -> None:
        conn = self._require_conn()
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_states (
                    agent_id TEXT PRIMARY KEY,
                    role TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS state_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    created_at_utc TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    target_agent_id TEXT,
                    states_json TEXT NOT NULL,
                    content_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS state_audit_history (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> AgentStateStore:
        self._require_conn()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _append_audit_history(
        self,
        conn: sqlite3.Connection,
        *,
        agent_id: str,
        event_type: str,
        payload: dict[str, Any],
        timestamp_utc: str | None = None,
    ) -> None:
        ts = timestamp_utc or _utc_now_iso()
        event_id = f"st_evt_{uuid4().hex[:16]}"
        conn.execute(
            """
            INSERT INTO state_audit_history (
                event_id, timestamp_utc, agent_id, event_type, payload_json
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                event_id,
                ts,
                agent_id,
                event_type,
                json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
            ),
        )

    def _emit_audit_sink(
        self,
        *,
        run_id: str,
        task_id: str,
        agent_id: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        if self._audit_sink is not None:
            self._audit_sink.log_event(
                run_id,
                task_id,
                agent_id,
                event_type,
                payload,
            )

    def init_from_mac(
        self,
        spec: MaCSpec,
        *,
        overwrite: bool = False,
    ) -> list[AgentExternalState]:
        """Initialize agent states from a validated MaCSpec.

        By default (`overwrite=False`), preserves already-persisted agent state across
        engine restarts while creating entries for newly declared agents.
        """
        with self._lock:
            initialized: list[AgentExternalState] = []
            conn = self._require_conn()
            for profile in spec.agents:
                row = conn.execute(
                    "SELECT state_json FROM agent_states WHERE agent_id = ?",
                    (profile.agent_id,),
                ).fetchone()
                if row is not None and not overwrite:
                    initialized.append(AgentExternalState.model_validate_json(row["state_json"]))
                    continue

                state = AgentExternalState(
                    agent_id=profile.agent_id,
                    role=profile.role,
                    current_vector=profile.initial_state.model_copy(),
                    baseline_vector=profile.baseline_state.model_copy(),
                    decay_lambda=profile.decay_lambda,
                    idle_decay_gamma=profile.idle_decay_gamma,
                    relationship_score=0.5,
                    memory_refs=list(profile.memory_refs),
                    feedback_history=[],
                    metrics={},
                    turn_count=0,
                    updated_at_utc=_utc_now_iso(),
                )
                self.upsert_agent(state)
                initialized.append(state)
            return initialized

    def upsert_agent(self, state: AgentExternalState) -> AgentExternalState:
        """Insert or update an agent's external state record."""
        with self._lock:
            conn = self._require_conn()
            validated = AgentExternalState.model_validate(state)
            serialized = validated.model_dump_json()
            with conn:
                conn.execute(
                    """
                    INSERT INTO agent_states (agent_id, role, state_json, updated_at_utc)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(agent_id) DO UPDATE SET
                        role = excluded.role,
                        state_json = excluded.state_json,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    (validated.agent_id, validated.role, serialized, validated.updated_at_utc),
                )
            return validated

    def get_agent(self, agent_id: str) -> AgentExternalState:
        """Retrieve a single agent's external state or raise StateNotFoundError."""
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                "SELECT state_json FROM agent_states WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            if row is None:
                raise StateNotFoundError(
                    f"Agent external state not found for '{agent_id}'",
                    agent_id=agent_id,
                )
            return AgentExternalState.model_validate_json(row["state_json"])

    def list_agents(self) -> list[AgentExternalState]:
        """List all persisted agent external states deterministically by agent_id."""
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                "SELECT state_json FROM agent_states ORDER BY agent_id ASC"
            ).fetchall()
            return [AgentExternalState.model_validate_json(row["state_json"]) for row in rows]

    def apply_feedback(
        self,
        agent_id: str,
        packet: FeedbackPacket,
        *,
        enable_state_evolution: bool,
        run_id: str = "state",
        task_id: str = "apply_feedback",
    ) -> tuple[AgentExternalState, FeedbackVector, FeedbackVector]:
        """Apply a validated FeedbackPacket to an agent's external state (I5 / I7).

        Only accepts typed `FeedbackPacket` instances—never raw model output strings.
        When `enable_state_evolution` is False, `current_vector` and `relationship_score`
        remain unchanged while feedback history is still recorded (`evolution_applied=False`).
        """
        with self._lock:
            if not isinstance(packet, FeedbackPacket):
                raise AmsValidationError(
                    "AgentStateStore.apply_feedback requires a validated FeedbackPacket",
                    field_path="packet",
                    reason=f"Invalid packet type: {type(packet).__name__}",
                    invariant_id="I5",
                )

            state = self.get_agent(agent_id)
            prev_vector = state.current_vector.model_copy()
            feedback_vec = packet.affective_expression.feedback_vector

            if enable_state_evolution:
                new_vector = step_external_state(prev_vector, feedback_vec, state.decay_lambda)
                new_rel_score = update_relationship_score(state.relationship_score, feedback_vec)
            else:
                new_vector = prev_vector.model_copy()
                new_rel_score = state.relationship_score

            now_utc = _utc_now_iso()
            history_entry: dict[str, Any] = {
                "timestamp_utc": now_utc,
                "style_mode": packet.affective_expression.style_mode,
                "feedback_vector": feedback_vec.model_dump(mode="json"),
                "prev_vector": prev_vector.model_dump(mode="json"),
                "new_vector": new_vector.model_dump(mode="json"),
                "evolution_applied": enable_state_evolution,
                "passed": packet.objective_evaluation.passed,
                "score": packet.objective_evaluation.score,
                "summary": packet.objective_evaluation.summary,
                "evidence_ids": [item.evidence_id for item in packet.verifiable_evidence],
            }

            updated_history = [*state.feedback_history, history_entry]
            updated_metrics = dict(state.metrics)
            updated_metrics["feedback_count"] = int(updated_metrics.get("feedback_count", 0)) + 1
            updated_metrics["last_style_mode"] = packet.affective_expression.style_mode
            if packet.objective_evaluation.score is not None:
                updated_metrics["last_objective_score"] = packet.objective_evaluation.score
            if packet.objective_evaluation.passed is not None:
                updated_metrics["last_objective_passed"] = packet.objective_evaluation.passed

            updated_state = state.model_copy(
                update={
                    "current_vector": new_vector,
                    "relationship_score": new_rel_score,
                    "feedback_history": updated_history,
                    "metrics": updated_metrics,
                    "turn_count": state.turn_count + 1,
                    "updated_at_utc": now_utc,
                }
            )

            audit_payload: dict[str, Any] = {
                "agent_id": agent_id,
                "enable_state_evolution": enable_state_evolution,
                "prev_vector": prev_vector.model_dump(mode="json"),
                "new_vector": new_vector.model_dump(mode="json"),
                "feedback_vector": feedback_vec.model_dump(mode="json"),
                "relationship_score": new_rel_score,
                "turn_count": updated_state.turn_count,
            }

            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO agent_states (agent_id, role, state_json, updated_at_utc)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(agent_id) DO UPDATE SET
                        role = excluded.role,
                        state_json = excluded.state_json,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    (
                        updated_state.agent_id,
                        updated_state.role,
                        updated_state.model_dump_json(),
                        updated_state.updated_at_utc,
                    ),
                )
                self._append_audit_history(
                    conn,
                    agent_id=agent_id,
                    event_type="feedback_applied",
                    payload=audit_payload,
                    timestamp_utc=now_utc,
                )

            self._emit_audit_sink(
                run_id=run_id,
                task_id=task_id,
                agent_id=agent_id,
                event_type="feedback_applied",
                payload=audit_payload,
            )
            return updated_state, prev_vector, new_vector

    def decay_agent(
        self,
        agent_id: str,
        elapsed_turns: float,
        *,
        run_id: str = "state",
        task_id: str = "decay_agent",
    ) -> AgentExternalState:
        """Decay an agent's external vector toward its baseline_vector."""
        with self._lock:
            state = self.get_agent(agent_id)
            prev_vector = state.current_vector.model_copy()
            new_vector = apply_idle_decay(
                prev_vector,
                state.baseline_vector,
                state.idle_decay_gamma,
                elapsed_turns,
            )
            now_utc = _utc_now_iso()
            updated_state = state.model_copy(
                update={
                    "current_vector": new_vector,
                    "updated_at_utc": now_utc,
                }
            )

            audit_payload: dict[str, Any] = {
                "agent_id": agent_id,
                "elapsed_turns": float(elapsed_turns),
                "idle_decay_gamma": state.idle_decay_gamma,
                "prev_vector": prev_vector.model_dump(mode="json"),
                "new_vector": new_vector.model_dump(mode="json"),
            }

            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    UPDATE agent_states
                    SET state_json = ?, updated_at_utc = ?
                    WHERE agent_id = ?
                    """,
                    (updated_state.model_dump_json(), now_utc, agent_id),
                )
                self._append_audit_history(
                    conn,
                    agent_id=agent_id,
                    event_type="decay_applied",
                    payload=audit_payload,
                    timestamp_utc=now_utc,
                )

            self._emit_audit_sink(
                run_id=run_id,
                task_id=task_id,
                agent_id=agent_id,
                event_type="decay_applied",
                payload=audit_payload,
            )
            return updated_state

    def snapshot_state(
        self,
        reason: str = "",
        agent_id: str | None = None,
        *,
        run_id: str = "state",
        task_id: str = "snapshot_state",
    ) -> str:
        """Persist an append-only snapshot of one or all agents' external states."""
        with self._lock:
            if agent_id is not None:
                states = [self.get_agent(agent_id)]
            else:
                states = self.list_agents()

            states_payload = [s.model_dump(mode="json") for s in states]
            states_json = json.dumps(
                states_payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
            content_hash = hashlib.sha256(states_json.encode("utf-8")).hexdigest()
            snapshot_id = f"state_snap_{uuid4().hex[:16]}"
            now_utc = _utc_now_iso()

            audit_payload: dict[str, Any] = {
                "snapshot_id": snapshot_id,
                "reason": reason,
                "target_agent_id": agent_id,
                "agent_count": len(states),
                "content_hash": content_hash,
            }

            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO state_snapshots (
                        snapshot_id, created_at_utc, reason,
                        target_agent_id, states_json, content_hash
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (snapshot_id, now_utc, reason, agent_id, states_json, content_hash),
                )
                self._append_audit_history(
                    conn,
                    agent_id=agent_id or "__all__",
                    event_type="snapshot_saved",
                    payload=audit_payload,
                    timestamp_utc=now_utc,
                )

            self._emit_audit_sink(
                run_id=run_id,
                task_id=task_id,
                agent_id=agent_id or "__all__",
                event_type="snapshot_saved",
                payload=audit_payload,
            )
            return snapshot_id

    def rollback_state(
        self,
        snapshot_id: str,
        *,
        run_id: str = "state",
        task_id: str = "rollback_state",
    ) -> list[AgentExternalState]:
        """Restore agent states from `snapshot_id` without deleting append-only history (I7/I8)."""
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                """
                SELECT snapshot_id, target_agent_id, states_json, content_hash
                FROM state_snapshots
                WHERE snapshot_id = ?
                """,
                (snapshot_id,),
            ).fetchone()
            if row is None:
                raise SnapshotNotFoundError(
                    f"State snapshot '{snapshot_id}' not found",
                    snapshot_id=snapshot_id,
                )

            raw_states = json.loads(row["states_json"])
            restored = [AgentExternalState.model_validate(item) for item in raw_states]
            target_agent_id: str | None = row["target_agent_id"]
            now_utc = _utc_now_iso()

            audit_payload: dict[str, Any] = {
                "snapshot_id": snapshot_id,
                "target_agent_id": target_agent_id,
                "restored_agents": [s.agent_id for s in restored],
                "content_hash": row["content_hash"],
            }

            with conn:
                if target_agent_id is None:
                    conn.execute("DELETE FROM agent_states")
                for state in restored:
                    conn.execute(
                        """
                        INSERT INTO agent_states (agent_id, role, state_json, updated_at_utc)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(agent_id) DO UPDATE SET
                            role = excluded.role,
                            state_json = excluded.state_json,
                            updated_at_utc = excluded.updated_at_utc
                        """,
                        (state.agent_id, state.role, state.model_dump_json(), state.updated_at_utc),
                    )
                self._append_audit_history(
                    conn,
                    agent_id=target_agent_id or "__all__",
                    event_type="rollback",
                    payload=audit_payload,
                    timestamp_utc=now_utc,
                )

            self._emit_audit_sink(
                run_id=run_id,
                task_id=task_id,
                agent_id=target_agent_id or "__all__",
                event_type="rollback",
                payload=audit_payload,
            )
            return restored

    def list_audit_history(self, *, agent_id: str | None = None) -> list[dict[str, Any]]:
        """Read append-only state audit history entries in ascending sequence order."""
        with self._lock:
            conn = self._require_conn()
            if agent_id is not None:
                rows = conn.execute(
                    """
                    SELECT seq, event_id, timestamp_utc, agent_id, event_type, payload_json
                    FROM state_audit_history
                    WHERE agent_id = ?
                    ORDER BY seq ASC
                    """,
                    (agent_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT seq, event_id, timestamp_utc, agent_id, event_type, payload_json
                    FROM state_audit_history
                    ORDER BY seq ASC
                    """
                ).fetchall()
            return [
                {
                    "seq": row["seq"],
                    "event_id": row["event_id"],
                    "timestamp_utc": row["timestamp_utc"],
                    "agent_id": row["agent_id"],
                    "event_type": row["event_type"],
                    "payload": json.loads(row["payload_json"]),
                }
                for row in rows
            ]


__all__ = [
    "AgentExternalState",
    "AgentStateStore",
]
