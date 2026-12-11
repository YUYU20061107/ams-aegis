"""Append-only SQLite snapshot and rollback store for MaC specifications."""

from __future__ import annotations

import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from ams.core.errors import SnapshotNotFoundError
from ams.core.types import AuditEventSink, MaCSpec


class MaCSnapshotRecord(BaseModel):
    """Persisted MaC configuration snapshot record."""

    model_config = ConfigDict(extra="forbid")

    snapshot_id: str
    spec_id: str
    version: str
    content_hash: str
    reason: str
    created_at_utc: str
    spec: MaCSpec


class MaCSnapshotStore:
    """Append-only SQLite snapshot store supporting non-destructive MaC rollback (I7, I8)."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        audit_sink: AuditEventSink | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_sink = audit_sink
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("MaCSnapshotStore is closed")
        return self._conn

    def _init_schema(self) -> None:
        conn = self._require_conn()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS mac_snapshots (
                snapshot_id TEXT PRIMARY KEY,
                spec_id TEXT NOT NULL,
                version TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                reason TEXT NOT NULL,
                spec_json TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mac_snapshot_history (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                snapshot_id TEXT NOT NULL,
                spec_id TEXT NOT NULL,
                version TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            );
            """
        )
        conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection cleanly."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> MaCSnapshotStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def save_snapshot(self, spec: MaCSpec, reason: str = "") -> MaCSnapshotRecord:
        """Persist a MaC snapshot and append a 'snapshot_saved' history row."""
        with self._lock:
            conn = self._require_conn()
            snapshot_id = f"mac-{uuid4().hex[:12]}"
            created_at = datetime.now(UTC).isoformat()
            content_hash = spec.content_hash()
            spec_json = spec.model_dump_json()

            with conn:
                conn.execute(
                    """
                    INSERT INTO mac_snapshots (
                        snapshot_id, spec_id, version, content_hash,
                        reason, spec_json, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        snapshot_id,
                        spec.spec_id,
                        spec.version,
                        content_hash,
                        reason,
                        spec_json,
                        created_at,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO mac_snapshot_history (
                        event_type, snapshot_id, spec_id, version,
                        content_hash, reason, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "snapshot_saved",
                        snapshot_id,
                        spec.spec_id,
                        spec.version,
                        content_hash,
                        reason,
                        created_at,
                    ),
                )

            if self._audit_sink is not None:
                self._audit_sink.log_event(
                    run_id="system",
                    task_id=snapshot_id,
                    agent_id="mac_snapshot_store",
                    event_type="snapshot_saved",
                    payload={
                        "snapshot_id": snapshot_id,
                        "spec_id": spec.spec_id,
                        "version": spec.version,
                        "content_hash": content_hash,
                        "reason": reason,
                    },
                )

            return MaCSnapshotRecord(
                snapshot_id=snapshot_id,
                spec_id=spec.spec_id,
                version=spec.version,
                content_hash=content_hash,
                reason=reason,
                created_at_utc=created_at,
                spec=spec,
            )

    def get_snapshot(self, snapshot_id: str) -> MaCSnapshotRecord:
        """Fetch a persisted snapshot by ID or raise SnapshotNotFoundError."""
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                """
                SELECT snapshot_id, spec_id, version, content_hash,
                       reason, spec_json, created_at_utc
                FROM mac_snapshots
                WHERE snapshot_id = ?
                """,
                (snapshot_id,),
            ).fetchone()
            if row is None:
                raise SnapshotNotFoundError(
                    f"MaC snapshot '{snapshot_id}' not found",
                    snapshot_id=snapshot_id,
                )
            return MaCSnapshotRecord(
                snapshot_id=row["snapshot_id"],
                spec_id=row["spec_id"],
                version=row["version"],
                content_hash=row["content_hash"],
                reason=row["reason"],
                created_at_utc=row["created_at_utc"],
                spec=MaCSpec.model_validate_json(row["spec_json"]),
            )

    def list_snapshots(self, spec_id: str | None = None) -> list[MaCSnapshotRecord]:
        """List stored snapshots in chronological creation order."""
        with self._lock:
            conn = self._require_conn()
            if spec_id is None:
                rows = conn.execute(
                    """
                    SELECT snapshot_id, spec_id, version, content_hash, reason, spec_json,
                           created_at_utc
                    FROM mac_snapshots
                    ORDER BY rowid ASC
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT snapshot_id, spec_id, version, content_hash, reason, spec_json,
                           created_at_utc
                    FROM mac_snapshots
                    WHERE spec_id = ?
                    ORDER BY rowid ASC
                    """,
                    (spec_id,),
                ).fetchall()
            return [
                MaCSnapshotRecord(
                    snapshot_id=row["snapshot_id"],
                    spec_id=row["spec_id"],
                    version=row["version"],
                    content_hash=row["content_hash"],
                    reason=row["reason"],
                    created_at_utc=row["created_at_utc"],
                    spec=MaCSpec.model_validate_json(row["spec_json"]),
                )
                for row in rows
            ]

    def list_history(self, spec_id: str | None = None) -> list[dict[str, Any]]:
        """List append-only snapshot and rollback history records."""
        with self._lock:
            conn = self._require_conn()
            if spec_id is None:
                rows = conn.execute(
                    """
                    SELECT seq, event_type, snapshot_id, spec_id, version, content_hash, reason,
                           created_at_utc
                    FROM mac_snapshot_history
                    ORDER BY seq ASC
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT seq, event_type, snapshot_id, spec_id, version, content_hash, reason,
                           created_at_utc
                    FROM mac_snapshot_history
                    WHERE spec_id = ?
                    ORDER BY seq ASC
                    """,
                    (spec_id,),
                ).fetchall()
            return [dict(row) for row in rows]

    def rollback(self, snapshot_id: str) -> MaCSpec:
        """Restore a MaCSpec snapshot and append a 'rollback' event without deleting history."""
        with self._lock:
            record = self.get_snapshot(snapshot_id)
            conn = self._require_conn()
            rollback_at = datetime.now(UTC).isoformat()

            with conn:
                conn.execute(
                    """
                    INSERT INTO mac_snapshot_history (
                        event_type, snapshot_id, spec_id, version,
                        content_hash, reason, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "rollback",
                        record.snapshot_id,
                        record.spec_id,
                        record.version,
                        record.content_hash,
                        f"Rollback to {record.snapshot_id}",
                        rollback_at,
                    ),
                )

            if self._audit_sink is not None:
                self._audit_sink.log_event(
                    run_id="system",
                    task_id=record.snapshot_id,
                    agent_id="mac_snapshot_store",
                    event_type="rollback",
                    payload={
                        "snapshot_id": record.snapshot_id,
                        "spec_id": record.spec_id,
                        "version": record.version,
                        "content_hash": record.content_hash,
                    },
                )

            return record.spec


__all__ = ["MaCSnapshotRecord", "MaCSnapshotStore"]
