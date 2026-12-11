"""Black-box tests for C2 Harness adapter, capability negotiation, and FastAPI proxy."""

from __future__ import annotations

import copy
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from ams.adapters import (
    CapabilityRequirements,
    HarnessTurnRequest,
    NativeStubAdapter,
    OpenAICompatProxyAdapter,
    create_proxy_app,
)
from ams.core.errors import CapabilityUnsupportedError
from ams.core.types import AegisEnvelope, InterventionToggles


def test_c2_declared_capabilities_and_native_stub_rejection() -> None:
    adapter = OpenAICompatProxyAdapter()
    caps = adapter.declared_capabilities()

    assert caps.track == "compat"
    assert caps.harness_level == "C2"
    assert caps.supports_system_prompt_injection is True
    assert caps.supports_lifecycle_hooks is True
    assert caps.supports_request_proxy is True
    assert caps.supports_tool_interception is False
    assert caps.supports_l0_kernel_enforcement is False
    assert caps.supports_activation_steering is False
    assert caps.supports_streaming is True
    assert caps.streaming_mode == "buffered_c2_governed"
    assert any("buffered" in note.lower() for note in caps.capability_notes)
    assert caps.allowed_context_slots == ["system_append", "developer_message", "user_prefix"]

    # Supported negotiation
    supported = adapter.negotiate_capabilities(
        CapabilityRequirements(
            track="compat",
            min_level="C2",
            require_request_proxy=True,
            required_context_slot="developer_message",
        ),
        strict=True,
    )
    assert supported.status == "SUPPORTED"
    assert supported.missing_capabilities == []

    # C3 / tool interception / L0 kernel enforcement degrade or fail explicitly
    for req in (
        CapabilityRequirements(min_level="C3"),
        CapabilityRequirements(require_tool_interception=True),
        CapabilityRequirements(require_l0_kernel_enforcement=True),
    ):
        degraded = adapter.negotiate_capabilities(req, strict=False)
        assert degraded.status == "DEGRADED"
        assert len(degraded.missing_capabilities) >= 1

        with pytest.raises(CapabilityUnsupportedError):
            adapter.negotiate_capabilities(req, strict=True)

    # Native steering rejects explicitly, never degrades
    native_req = CapabilityRequirements(track="native", require_activation_steering=True)
    rejected = adapter.negotiate_capabilities(native_req, strict=False)
    assert rejected.status == "REJECTED"
    assert "native_activation_steering" in rejected.missing_capabilities
    with pytest.raises(CapabilityUnsupportedError):
        adapter.negotiate_capabilities(native_req, strict=True)

    # NativeStubAdapter also rejects Native activation steering and turn execution
    stub = NativeStubAdapter()
    stub_caps = stub.declared_capabilities()
    assert stub_caps.track == "native"
    assert stub_caps.harness_level == "C3"
    assert stub_caps.supports_activation_steering is False
    assert stub_caps.supports_streaming is False
    assert stub.negotiate_capabilities(native_req, strict=False).status == "REJECTED"


def test_native_stub_execute_turn_rejected(sample_envelope: AegisEnvelope) -> None:
    stub = NativeStubAdapter()
    req = HarnessTurnRequest(
        run_id="r-native",
        task_id="t-native",
        agent_id="coder-1",
        model="local-native",
        messages=[{"role": "user", "content": "hi"}],
        aegis_envelope=sample_envelope,
    )
    with pytest.raises(CapabilityUnsupportedError):
        stub.execute_turn(req)


def test_proxy_app_endpoints_slots_tool_filtering_and_emotion_stripping(
    sample_envelope: AegisEnvelope,
    make_feedback_packet,
) -> None:
    captured_requests: list[dict[str, object]] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append(body)
        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-mock-123",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "Verified output.",
                            "emotion": "panicked",
                            "valence": -0.95,
                            "internal_state": {"affect": "stressed"},
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "read_file",
                                        "arguments": '{"path":"README.md"}',
                                    },
                                },
                                {
                                    "id": "call_2",
                                    "type": "function",
                                    "function": {
                                        "name": "shell_exec",
                                        "arguments": '{"cmd":"whoami"}',
                                    },
                                },
                            ],
                        },
                    }
                ],
                "usage": {
                    "prompt_tokens": 110,
                    "completion_tokens": 35,
                    "total_tokens": 145,
                    "cost_usd": 0.01,
                },
            },
        )

    # 1. Offline echo FastAPI TestClient
    offline_adapter = OpenAICompatProxyAdapter(upstream_mode="offline_echo")
    offline_client = TestClient(create_proxy_app(offline_adapter))

    health_resp = offline_client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "ok", "harness_level": "C2"}

    cap_resp = offline_client.get("/v1/capabilities")
    assert cap_resp.status_code == 200
    assert cap_resp.json()["harness_level"] == "C2"
    assert cap_resp.json()["supports_l0_kernel_enforcement"] is False

    neg_ok = offline_client.post(
        "/v1/capabilities/negotiate",
        json={"track": "compat", "min_level": "C2", "strict": True},
    )
    assert neg_ok.status_code == 200
    assert neg_ok.json()["status"] == "SUPPORTED"

    neg_degraded = offline_client.post(
        "/v1/capabilities/negotiate",
        json={"track": "compat", "min_level": "C3", "strict": False},
    )
    assert neg_degraded.status_code == 200
    assert neg_degraded.json()["status"] == "DEGRADED"

    neg_strict_fail = offline_client.post(
        "/v1/capabilities/negotiate",
        json={"track": "compat", "require_tool_interception": True, "strict": True},
    )
    assert neg_strict_fail.status_code == 400

    # stream=True returns buffered C2-governed SSE chunks ending in [DONE]
    stream_ok = offline_client.post(
        "/v1/chat/completions",
        json={
            "model": "local-compat",
            "messages": [{"role": "user", "content": "Hello"}],
            "stream": True,
            "ams": {"aegis_envelope": sample_envelope.model_dump(mode="json")},
        },
    )
    assert stream_ok.status_code == 200
    assert stream_ok.headers["content-type"].startswith("text/event-stream")
    assert stream_ok.headers["x-ams-streaming-mode"] == "buffered-c2-governed"
    assert "data: [DONE]\n\n" in stream_ok.text

    offline_ok = offline_client.post(
        "/v1/chat/completions",
        json={
            "model": "local-compat",
            "messages": [{"role": "user", "content": "Ping offline"}],
            "ams": {
                "agent_id": "coder-1",
                "aegis_envelope": sample_envelope.model_dump(mode="json"),
            },
        },
    )
    assert offline_ok.status_code == 200
    assert (
        "[offline_echo:coder-1] Ping offline"
        in offline_ok.json()["choices"][0]["message"]["content"]
    )

    # 2. Mock HTTP transport testing all 3 ContextSlots, advisory tool filtering, emotion stripping
    http_adapter = OpenAICompatProxyAdapter(
        upstream_mode="http",
        upstream_base_url="http://mock-upstream/v1",
        http_transport=httpx.MockTransport(_mock_handler),
    )
    http_client = TestClient(create_proxy_app(http_adapter))

    packet = make_feedback_packet(style_mode="supportive")
    base_messages = [
        {"role": "system", "content": "Base system instruction."},
        {"role": "user", "content": "Check README."},
    ]
    caller_snapshot = copy.deepcopy(base_messages)

    for slot in ("system_append", "developer_message", "user_prefix"):
        captured_requests.clear()
        resp = http_client.post(
            "/v1/chat/completions",
            json={
                "model": "local-qwen",
                "messages": base_messages,
                "ams": {
                    "agent_id": "coder-1",
                    "context_slot": slot,
                    "aegis_envelope": sample_envelope.model_dump(mode="json"),
                    "feedback_packet": packet.model_dump(mode="json"),
                    "toggles": InterventionToggles(affective_injection_enabled=True).model_dump(
                        mode="json"
                    ),
                },
            },
        )
        assert resp.status_code == 200
        assert base_messages == caller_snapshot
        sent_messages = captured_requests[0]["messages"]
        assert isinstance(sent_messages, list)
        if slot == "system_append":
            assert sent_messages[0]["role"] == "system"
            assert "[AMS_FACTUAL_EVALUATION]" in sent_messages[0]["content"]
        elif slot == "developer_message":
            assert sent_messages[1]["role"] == "developer"
            assert "[AMS_FACTUAL_EVALUATION]" in sent_messages[1]["content"]
        elif slot == "user_prefix":
            assert sent_messages[-1]["role"] == "user"
            assert sent_messages[-1]["content"].startswith("[AMS_AFFECTIVE_FRAMING]")

        body = resp.json()
        msg = body["choices"][0]["message"]
        # Emotion keys stripped (I5 / P0-3)
        for forbidden_key in ("emotion", "valence", "internal_state"):
            assert forbidden_key not in msg
        # Disallowed tool call stripped and advisory decisions recorded (P0-2)
        assert [tc["function"]["name"] for tc in msg["tool_calls"]] == ["read_file"]
        meta = body["ams_metadata"]
        assert meta["enforcement_scope"] == "c2_proxy_advisory_not_l0_kernel"
        assert [(d["tool_name"], d["allowed"]) for d in meta["advisory_tool_decisions"]] == [
            ("read_file", True),
            ("shell_exec", False),
        ]
