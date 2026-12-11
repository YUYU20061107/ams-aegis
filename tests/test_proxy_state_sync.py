"""Tests for HTTP C2 proxy L2 state synchronization and SQLite thread safety."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from ams.adapters import OpenAICompatProxyAdapter, create_proxy_app
from ams.core.types import FeedbackPacket
from ams.mac.loader import load_mac_file
from ams.mac.snapshot import MaCSnapshotStore
from ams.runtime.engine import AmsEngine
from ams.state.store import AgentStateStore


def _ok_upstream_response() -> dict[str, Any]:
    return {
        "id": "chatcmpl-sync-001",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "Acknowledged."},
            }
        ],
        "usage": {"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18},
    }


def test_proxy_syncs_feedback_to_engine_state_store(
    tmp_path: Path,
    make_feedback_packet: Callable[..., FeedbackPacket],
) -> None:
    spec = load_mac_file(Path("examples/mac/valid_team.yaml"))
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json=_ok_upstream_response())
    )
    adapter = OpenAICompatProxyAdapter(
        upstream_base_url="http://upstream.test/v1",
        http_transport=transport,
    )
    engine = AmsEngine(
        spec,
        data_dir=tmp_path,
        adapter=adapter,
    )
    app = create_proxy_app(adapter=adapter, engine=engine)
    client = TestClient(app)

    before = engine.state_store.get_agent("coder-1")
    assert before.turn_count == 0
    assert before.feedback_history == []
    assert before.current_vector == before.baseline_vector

    packet = make_feedback_packet(passed=True, score=0.95)
    resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "test-model",
            "messages": [{"role": "user", "content": "Fix the bug"}],
            "ams": {
                "run_id": "run-sync-1",
                "task_id": "task-sync-1",
                "agent_id": "coder-1",
                "toggle_override": {
                    "affective_injection_enabled": True,
                    "state_evolution_enabled": True,
                },
                "feedback_packet": packet.model_dump(mode="json"),
            },
        },
    )
    assert resp.status_code == 200, resp.text

    after = engine.state_store.get_agent("coder-1")
    assert after.turn_count == 1
    assert len(after.feedback_history) == 1
    assert after.current_vector != after.baseline_vector

    engine.close()


def test_sqlite_stores_thread_safety(
    tmp_path: Path,
    make_feedback_packet: Callable[..., FeedbackPacket],
) -> None:
    spec = load_mac_file(Path("examples/mac/valid_team.yaml"))
    state_store = AgentStateStore(tmp_path / "state.db")
    state_store.init_from_mac(spec)
    snapshot_store = MaCSnapshotStore(tmp_path / "mac_snapshots.db")

    packet = make_feedback_packet(passed=True, score=0.85)

    def _state_worker(idx: int) -> int:
        updated, _, _ = state_store.apply_feedback(
            "coder-1",
            packet,
            enable_state_evolution=True,
            run_id=f"run-thread-{idx}",
            task_id=f"task-thread-{idx}",
        )
        return updated.turn_count

    def _snapshot_worker(idx: int) -> str:
        rec = snapshot_store.save_snapshot(spec, reason=f"concurrent-{idx}")
        fetched = snapshot_store.get_snapshot(rec.snapshot_id)
        return fetched.snapshot_id

    with ThreadPoolExecutor(max_workers=4) as pool:
        state_results = list(pool.map(_state_worker, range(8)))
        snap_results = list(pool.map(_snapshot_worker, range(8)))

    assert len(state_results) == 8
    assert state_store.get_agent("coder-1").turn_count == 8
    assert len(snap_results) == 8

    state_store.close()
    snapshot_store.close()


def test_proxy_syncs_feedback_with_state_evolution_disabled(
    tmp_path: Path,
    make_feedback_packet: Callable[..., FeedbackPacket],
) -> None:
    spec = load_mac_file(Path("examples/mac/valid_team.yaml"))
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json=_ok_upstream_response())
    )
    adapter = OpenAICompatProxyAdapter(
        upstream_base_url="http://upstream.test/v1",
        http_transport=transport,
    )
    engine = AmsEngine(
        spec,
        data_dir=tmp_path,
        adapter=adapter,
    )
    app = create_proxy_app(adapter=adapter, engine=engine)
    client = TestClient(app)

    before = engine.state_store.get_agent("coder-1")
    packet = make_feedback_packet(passed=True, score=0.95)
    resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "test-model",
            "messages": [{"role": "user", "content": "Check status"}],
            "ams": {
                "run_id": "run-sync-2",
                "task_id": "task-sync-2",
                "agent_id": "coder-1",
                "toggle_override": {
                    "affective_injection_enabled": False,
                    "state_evolution_enabled": False,
                },
                "feedback_packet": packet.model_dump(mode="json"),
            },
        },
    )
    assert resp.status_code == 200, resp.text

    after = engine.state_store.get_agent("coder-1")
    assert after.turn_count == before.turn_count + 1
    assert len(after.feedback_history) == 1
    assert after.current_vector == after.baseline_vector

    engine.close()
