"""Shared black-box pytest fixtures and Windows-safe SQLite cleanup helpers."""

from __future__ import annotations

import gc
import hashlib
import shutil
import sqlite3
from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any

import pytest

from ams.aegis.gate import AegisExecutionGate
from ams.core.types import (
    AegisEnvelope,
    AffectiveExpression,
    EvidenceItem,
    FeedbackPacket,
    FeedbackVector,
    MaCSpec,
    ManagementAdvice,
    ObjectiveEvaluation,
    PolicyDirective,
    ResourceBudget,
    StyleMode,
)
from ams.mac.loader import load_mac_file
from ams.mac.snapshot import MaCSnapshotStore
from ams.state.store import AgentStateStore

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_DIR = REPO_ROOT / "examples" / "mac"
SCHEMAS_DIR = REPO_ROOT / "schemas"
PACKAGED_SCHEMAS_DIR = REPO_ROOT / "src" / "ams" / "mac" / "schemas"
DOCS_DIR = REPO_ROOT / "docs"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def examples_dir() -> Path:
    return EXAMPLES_DIR


@pytest.fixture
def valid_mac_spec() -> MaCSpec:
    return load_mac_file(EXAMPLES_DIR / "valid_team.yaml")


@pytest.fixture
def valid_mac_spec_v2() -> MaCSpec:
    return load_mac_file(EXAMPLES_DIR / "valid_team_v2.yaml")


@pytest.fixture
def sample_envelope() -> AegisEnvelope:
    return AegisEnvelope(
        allowed_tools=["read_file", "list_files", "run_pytest"],
        hard_budget=ResourceBudget(
            max_input_tokens=4000,
            max_output_tokens=1000,
            max_total_tokens=5000,
            max_latency_ms=10000,
            max_cost_usd=0.25,
            max_steps=8,
        ),
        require_evidence_provenance=True,
        allow_affective_tool_escalation=False,
    )


@pytest.fixture
def sample_evidence() -> list[EvidenceItem]:
    return [
        EvidenceItem(
            evidence_id="ev-pytest-001",
            source_type="test_output",
            locator="reports/pytest_run_001.txt",
            digest_sha256=sha256_hex("12 passed in 0.42s"),
            excerpt="12 passed in 0.42s",
            verified_by="verifier-1",
        )
    ]


@pytest.fixture
def make_feedback_packet(
    sample_evidence: list[EvidenceItem],
) -> Callable[..., FeedbackPacket]:
    def _factory(
        *,
        style_mode: StyleMode = "neutral",
        vector: FeedbackVector | None = None,
        rhetorical_framing: str | None = "Keep steps reproducible.",
        passed: bool | None = True,
        score: float | None = 0.9,
        summary: str = "Unit test suite passed with verified artifacts.",
        evidence: list[EvidenceItem] | None = None,
        action_items: list[str] | None = None,
        priority: str = "normal",
        focus_areas: list[str] | None = None,
        policy_directives: list[PolicyDirective] | None = None,
    ) -> FeedbackPacket:
        return FeedbackPacket(
            objective_evaluation=ObjectiveEvaluation(
                passed=passed,
                score=score,
                criteria_results={"unit_tests": True, "lint": True},
                summary=summary,
            ),
            verifiable_evidence=list(sample_evidence) if evidence is None else evidence,
            affective_expression=AffectiveExpression(
                style_mode=style_mode,
                feedback_vector=vector or FeedbackVector(v=0.4, a=0.3, p=0.2, s=0.7, c=0.5),
                rhetorical_framing=rhetorical_framing,
            ),
            management_advice=ManagementAdvice(
                action_items=(
                    ["Proceed to verification handoff."] if action_items is None else action_items
                ),
                priority=priority,  # type: ignore[arg-type]
                focus_areas=["reproducibility"] if focus_areas is None else focus_areas,
            ),
            policy_directives=[] if policy_directives is None else policy_directives,
        )

    return _factory


@pytest.fixture
def aegis_gate() -> AegisExecutionGate:
    return AegisExecutionGate()


@pytest.fixture
def mac_snapshot_store(tmp_path: Path) -> Generator[MaCSnapshotStore]:
    db_path = tmp_path / "mac_snapshots.db"
    store = MaCSnapshotStore(db_path)
    try:
        yield store
    finally:
        store.close()
        gc.collect()


@pytest.fixture
def agent_state_store(tmp_path: Path) -> Generator[AgentStateStore]:
    db_path = tmp_path / "agent_state.db"
    store = AgentStateStore(db_path)
    try:
        yield store
    finally:
        store.close()
        gc.collect()


@pytest.fixture
def sqlite_cleanup_dir(tmp_path: Path) -> Generator[Path]:
    """Yield an isolated temporary directory and guarantee clean Windows teardown."""
    work_dir = tmp_path / "sqlite_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        yield work_dir
    finally:
        gc.collect()
        if work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=False)


@pytest.fixture
def sqlite_row_counter() -> Callable[[Path, str], int]:
    def _count(db_path: Path, table_name: str) -> int:
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(db_path))
            row = conn.execute(f"SELECT COUNT(*) FROM {table_name}").fetchone()
            assert row is not None
            return int(row[0])
        finally:
            if conn is not None:
                conn.close()
            gc.collect()

    return _count


def assert_dict_subset(subset: dict[str, Any], superset: dict[str, Any]) -> None:
    for key, val in subset.items():
        assert key in superset
        assert superset[key] == val
