"""Regression tests for M1 C2 proxy and CLI compatibility fixes."""

from __future__ import annotations

import gc
import json
import math
import os
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient
from typer.testing import CliRunner

import ams.cli as ams_cli
from ams.adapters import HarnessTurnRequest, OpenAICompatProxyAdapter, create_proxy_app
from ams.core.errors import AegisViolationError, AmsConfigError, AmsError
from ams.core.types import AegisEnvelope, PolicyDirective
from ams.observability.logger import AuditTraceLogger


def _make_turn_request(
    envelope: AegisEnvelope,
    *,
    run_id: str = "run-compat-1",
    task_id: str = "task-compat-1",
    agent_id: str = "coder-1",
    max_tokens: int | None = None,
    feedback_packet: Any = None,
) -> HarnessTurnRequest:
    return HarnessTurnRequest(
        run_id=run_id,
        task_id=task_id,
        agent_id=agent_id,
        model="compat-test-model",
        messages=[{"role": "user", "content": "Hello proxy"}],
        max_tokens=max_tokens,
        aegis_envelope=envelope,
        feedback_packet=feedback_packet,
    )


def _ok_upstream_response(
    *,
    content: str = "OK",
    tool_calls: list[dict[str, Any]] | None = None,
    usage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    return {
        "id": "chatcmpl-compat-001",
        "choices": [{"index": 0, "message": message}],
        "usage": (
            usage
            if usage is not None
            else {
                "prompt_tokens": 12,
                "completion_tokens": 8,
                "total_tokens": 20,
                "cost_usd": 0.0,
            }
        ),
    }


def test_cli_proxy_serve_api_key_precedence_and_timeout_propagation(
    tmp_path: Path,
    examples_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()
    config_path = examples_dir / "valid_team.yaml"
    captured_adapters: list[OpenAICompatProxyAdapter] = []
    captured_apps: list[Any] = []
    real_adapter_cls = OpenAICompatProxyAdapter

    def _spy_adapter(*args: Any, **kwargs: Any) -> OpenAICompatProxyAdapter:
        instance = real_adapter_cls(*args, **kwargs)
        captured_adapters.append(instance)
        return instance

    def _fake_uvicorn_run(fastapi_app: Any, host: str = "127.0.0.1", port: int = 8080) -> None:
        captured_apps.append((fastapi_app, host, port))

    monkeypatch.setattr(ams_cli, "OpenAICompatProxyAdapter", _spy_adapter)
    monkeypatch.setattr(uvicorn, "run", _fake_uvicorn_run)

    # 1. --upstream-api-key-env overrides AMS_UPSTREAM_API_KEY and strips whitespace
    captured_adapters.clear()
    captured_apps.clear()
    monkeypatch.setenv("AMS_UPSTREAM_API_KEY", "sk-test-fallback-2222")
    monkeypatch.setenv("AMS_TEST_CUSTOM_KEY", "  sk-test-override-1111  ")
    res_override = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(config_path),
            "--data-dir",
            str(tmp_path / "data_override"),
            "--upstream-url",
            "http://127.0.0.1:11434/v1",
            "--upstream-api-key-env",
            "AMS_TEST_CUSTOM_KEY",
            "--upstream-timeout",
            "18.5",
        ],
    )
    assert res_override.exit_code == 0, res_override.output
    assert len(captured_adapters) == 1
    assert captured_adapters[0].upstream_mode == "http"
    assert captured_adapters[0].upstream_api_key == "sk-test-override-1111"
    assert captured_adapters[0]._request_timeout_s == 18.5
    assert TestClient(captured_apps[0][0]).get("/health").status_code == 200

    # 2. Omitting --upstream-api-key-env falls back to AMS_UPSTREAM_API_KEY
    captured_adapters.clear()
    captured_apps.clear()
    monkeypatch.delenv("AMS_TEST_CUSTOM_KEY", raising=False)
    monkeypatch.setenv("AMS_UPSTREAM_API_KEY", "  sk-test-fallback-2222  ")
    res_fallback = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(config_path),
            "--data-dir",
            str(tmp_path / "data_fallback"),
            "--upstream-url",
            "http://127.0.0.1:11434/v1",
        ],
    )
    assert res_fallback.exit_code == 0, res_fallback.output
    assert captured_adapters[0].upstream_api_key == "sk-test-fallback-2222"
    assert captured_adapters[0]._request_timeout_s == 60.0

    # 3. Neither --upstream-api-key-env nor non-blank AMS_UPSTREAM_API_KEY -> None allowed
    captured_adapters.clear()
    captured_apps.clear()
    monkeypatch.setenv("AMS_UPSTREAM_API_KEY", "   \t ")
    res_unauth = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(config_path),
            "--data-dir",
            str(tmp_path / "data_unauth"),
            "--upstream-url",
            "http://127.0.0.1:11434/v1",
        ],
    )
    assert res_unauth.exit_code == 0, res_unauth.output
    assert captured_adapters[0].upstream_mode == "http"
    assert captured_adapters[0].upstream_api_key is None

    # 4. offline_echo mode ignores AMS_UPSTREAM_API_KEY and sets api key to None
    captured_adapters.clear()
    captured_apps.clear()
    monkeypatch.setenv("AMS_UPSTREAM_API_KEY", "sk-test-ignored-offline")
    res_offline = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(config_path),
            "--data-dir",
            str(tmp_path / "data_offline"),
        ],
    )
    assert res_offline.exit_code == 0, res_offline.output
    assert captured_adapters[0].upstream_mode == "offline_echo"
    assert captured_adapters[0].upstream_api_key is None


def test_cli_proxy_serve_fails_fast_on_invalid_api_key_env_config(
    tmp_path: Path,
    examples_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()
    config_path = examples_dir / "valid_team.yaml"

    def _never_run(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("uvicorn.run must not be called on config failure")

    monkeypatch.setattr(uvicorn, "run", _never_run)

    # 1. --upstream-api-key-env without --upstream-url (offline_echo)
    synthetic_secret = "sk-test-synthetic-0000"
    monkeypatch.setenv("AMS_TEST_KEY_OFFLINE", synthetic_secret)
    res_no_url = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(config_path),
            "--data-dir",
            str(tmp_path / "fail_no_url"),
            "--upstream-api-key-env",
            "AMS_TEST_KEY_OFFLINE",
        ],
    )
    assert res_no_url.exit_code == 1
    assert "AMS_CONFIG_ERROR" in res_no_url.output
    assert synthetic_secret not in res_no_url.output

    # 2. Blank/whitespace --upstream-api-key-env
    for blank_name in ("", "   "):
        res_blank_name = runner.invoke(
            ams_cli.app,
            [
                "proxy",
                "serve",
                "--config",
                str(config_path),
                "--data-dir",
                str(tmp_path / "fail_blank_name"),
                "--upstream-url",
                "http://127.0.0.1:11434/v1",
                "--upstream-api-key-env",
                blank_name,
            ],
        )
        assert res_blank_name.exit_code == 1
        assert "AMS_CONFIG_ERROR" in res_blank_name.output

    # 3. Named env var unset
    monkeypatch.delenv("AMS_TEST_MISSING_VAR", raising=False)
    res_missing = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(config_path),
            "--data-dir",
            str(tmp_path / "fail_missing"),
            "--upstream-url",
            "http://127.0.0.1:11434/v1",
            "--upstream-api-key-env",
            "AMS_TEST_MISSING_VAR",
        ],
    )
    assert res_missing.exit_code == 1
    assert "AMS_CONFIG_ERROR" in res_missing.output
    assert "AMS_TEST_MISSING_VAR" in res_missing.output

    # 4. Named env var whitespace-only
    monkeypatch.setenv("AMS_TEST_WHITESPACE_VAR", "  \t\n ")
    res_whitespace = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(config_path),
            "--data-dir",
            str(tmp_path / "fail_ws"),
            "--upstream-url",
            "http://127.0.0.1:11434/v1",
            "--upstream-api-key-env",
            "AMS_TEST_WHITESPACE_VAR",
        ],
    )
    assert res_whitespace.exit_code == 1
    assert "AMS_CONFIG_ERROR" in res_whitespace.output
    assert "AMS_TEST_WHITESPACE_VAR" in res_whitespace.output


@pytest.mark.parametrize("bad_timeout", ["0", "-1.5", "nan", "inf", "-inf"])
def test_cli_proxy_serve_fails_fast_on_non_positive_or_non_finite_timeout(
    tmp_path: Path,
    examples_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_timeout: str,
) -> None:
    runner = CliRunner()
    monkeypatch.setattr(
        uvicorn,
        "run",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("uvicorn.run should not run")),
    )
    res = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(examples_dir / "valid_team.yaml"),
            "--data-dir",
            str(tmp_path / "fail_timeout"),
            "--upstream-timeout",
            bad_timeout,
        ],
    )
    assert res.exit_code == 1
    assert "AMS_CONFIG_ERROR" in res.output


def test_cli_proxy_serve_invalid_timeout_syntax_and_subprocess_fail_fast(
    tmp_path: Path,
    examples_dir: Path,
) -> None:
    runner = CliRunner()
    res_bad_syntax = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(examples_dir / "valid_team.yaml"),
            "--data-dir",
            str(tmp_path / "fail_syntax"),
            "--upstream-timeout",
            "not-a-number",
        ],
    )
    assert res_bad_syntax.exit_code != 0

    clean_env = dict(os.environ)
    clean_env.pop("PYTHONPATH", None)
    clean_env["AMS_TEST_SUBPROC_KEY"] = "sk-test-synthetic-0000"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "ams",
            "proxy",
            "serve",
            "--config",
            str(examples_dir / "valid_team.yaml"),
            "--data-dir",
            str(tmp_path / "subproc_fail"),
            "--upstream-api-key-env",
            "AMS_TEST_SUBPROC_KEY",
        ],
        cwd=str(tmp_path),
        env=clean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=30,
    )
    assert proc.returncode == 1
    assert "AMS_CONFIG_ERROR" in proc.stderr
    assert "sk-test-synthetic-0000" not in proc.stdout
    assert "sk-test-synthetic-0000" not in proc.stderr


@pytest.mark.parametrize(
    "invalid_timeout",
    [0, 0.0, -5.0, True, False, math.nan, math.inf, -math.inf],
)
def test_adapter_request_timeout_validation(invalid_timeout: Any) -> None:
    with pytest.raises(AmsConfigError) as exc_info:
        OpenAICompatProxyAdapter(request_timeout_s=invalid_timeout)
    assert exc_info.value.field_path == "request_timeout_s"


def test_adapter_request_timeout_default_and_forwarding(sample_envelope: AegisEnvelope) -> None:
    default_adapter = OpenAICompatProxyAdapter()
    assert default_adapter._request_timeout_s == 60.0

    observed_timeouts: list[Any] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        observed_timeouts.append(request.extensions.get("timeout"))
        return httpx.Response(200, json=_ok_upstream_response())

    adapter = OpenAICompatProxyAdapter(
        upstream_mode="http",
        upstream_base_url="http://mock-upstream/v1",
        http_transport=httpx.MockTransport(_handler),
        request_timeout_s=12.5,
    )
    resp = adapter.execute_turn(_make_turn_request(sample_envelope))
    assert resp.assistant_message["content"] == "OK"
    assert observed_timeouts == [{"connect": 12.5, "read": 12.5, "write": 12.5, "pool": 12.5}]


def test_preflight_initial_budget_exceeded_persists_audit_event(
    tmp_path: Path,
    sample_envelope: AegisEnvelope,
) -> None:
    db_path = tmp_path / "audit.db"
    jsonl_path = tmp_path / "audit.jsonl"
    logger = AuditTraceLogger(db_path, jsonl_path=jsonl_path)
    try:
        adapter = OpenAICompatProxyAdapter(upstream_mode="offline_echo", audit_logger=logger)
        over_limit = sample_envelope.hard_budget.max_output_tokens + 1
        req = _make_turn_request(sample_envelope, run_id="run-preflight-1", max_tokens=over_limit)

        with pytest.raises(AegisViolationError) as exc_info:
            adapter.execute_turn(req)
        assert exc_info.value.code == "BUDGET_EXCEEDED"
        assert exc_info.value.invariant_id == "I2"

        events = logger.query_events(run_id="run-preflight-1")
        assert [e.event_type for e in events] == ["budget_check"]
        assert events[0].payload["allowed"] is False
        assert events[0].payload["phase"] == "preflight"
        assert len(events[0].payload["violations"]) >= 1
        assert logger.verify_chain() is True

        # HTTP endpoint maps this to 403 and also persists a preflight audit record
        app = create_proxy_app(adapter)
        client = TestClient(app)
        http_resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "compat-test-model",
                "messages": [{"role": "user", "content": "Too many tokens"}],
                "max_tokens": over_limit,
                "ams": {
                    "run_id": "run-preflight-http-1",
                    "aegis_envelope": sample_envelope.model_dump(mode="json"),
                },
            },
        )
        assert http_resp.status_code == 403
        assert http_resp.json()["code"] == "BUDGET_EXCEEDED"
        http_events = logger.query_events(run_id="run-preflight-http-1")
        assert [e.event_type for e in http_events] == ["budget_check"]
        assert http_events[0].payload["phase"] == "preflight"
        assert http_events[0].payload["allowed"] is False
        assert logger.verify_chain() is True
    finally:
        logger.close()
        gc.collect()


def test_preflight_narrowed_directive_budget_exceeded_persists_audit_event(
    tmp_path: Path,
    sample_envelope: AegisEnvelope,
    make_feedback_packet,
) -> None:
    db_path = tmp_path / "audit.db"
    jsonl_path = tmp_path / "audit.jsonl"
    logger = AuditTraceLogger(db_path, jsonl_path=jsonl_path)
    try:
        upstream_called = False

        def _fail_if_called(request: httpx.Request) -> httpx.Response:
            nonlocal upstream_called
            upstream_called = True
            return httpx.Response(200, json=_ok_upstream_response())

        adapter = OpenAICompatProxyAdapter(
            upstream_mode="http",
            upstream_base_url="http://mock-upstream/v1",
            http_transport=httpx.MockTransport(_fail_if_called),
            audit_logger=logger,
        )
        # Passes initial max_output_tokens=1000, fails narrowed max_tokens_override=150
        packet = make_feedback_packet(
            policy_directives=[PolicyDirective(directive_id="tight-cap", max_tokens_override=150)]
        )
        req = _make_turn_request(
            sample_envelope,
            run_id="run-preflight-narrow-1",
            max_tokens=300,
            feedback_packet=packet,
        )

        with pytest.raises(AegisViolationError) as exc_info:
            adapter.execute_turn(req)
        assert exc_info.value.code == "BUDGET_EXCEEDED"
        assert upstream_called is False

        events = logger.query_events(run_id="run-preflight-narrow-1")
        assert [e.event_type for e in events] == ["budget_check"]
        assert events[0].payload["allowed"] is False
        assert events[0].payload["phase"] == "preflight"
        assert len(events[0].payload["violations"]) >= 1
        assert logger.verify_chain() is True

        # Also verify via create_proxy_app HTTP 403
        client = TestClient(create_proxy_app(adapter))
        http_resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "compat-test-model",
                "messages": [{"role": "user", "content": "Narrowed preflight"}],
                "max_tokens": 300,
                "ams": {
                    "run_id": "run-preflight-narrow-http",
                    "aegis_envelope": sample_envelope.model_dump(mode="json"),
                    "feedback_packet": packet.model_dump(mode="json"),
                },
            },
        )
        assert http_resp.status_code == 403
        assert http_resp.json()["code"] == "BUDGET_EXCEEDED"
        assert upstream_called is False
        http_events = logger.query_events(run_id="run-preflight-narrow-http")
        assert [e.event_type for e in http_events] == ["budget_check"]
        assert http_events[0].payload["phase"] == "preflight"
        assert http_events[0].payload["allowed"] is False
        assert logger.verify_chain() is True
    finally:
        logger.close()
        gc.collect()


def test_postflight_budget_check_records_phase_postflight(
    tmp_path: Path,
    sample_envelope: AegisEnvelope,
) -> None:
    db_path = tmp_path / "audit.db"
    jsonl_path = tmp_path / "audit.jsonl"
    logger = AuditTraceLogger(db_path, jsonl_path=jsonl_path)
    try:
        # 1. Allowed post-flight
        ok_adapter = OpenAICompatProxyAdapter(upstream_mode="offline_echo", audit_logger=logger)
        ok_adapter.execute_turn(_make_turn_request(sample_envelope, run_id="run-post-ok"))
        ok_events = logger.query_events(run_id="run-post-ok")
        assert [e.event_type for e in ok_events] == ["model_call", "budget_check"]
        assert ok_events[1].payload["allowed"] is True
        assert ok_events[1].payload["phase"] == "postflight"
        assert ok_events[1].payload["violations"] == []

        # 2. Exceeded post-flight
        over_usage = {
            "prompt_tokens": 100,
            "completion_tokens": 50,
            "total_tokens": sample_envelope.hard_budget.max_total_tokens + 10,
            "cost_usd": 0.0,
        }
        over_adapter = OpenAICompatProxyAdapter(
            upstream_mode="http",
            upstream_base_url="http://mock-upstream/v1",
            http_transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json=_ok_upstream_response(usage=over_usage))
            ),
            audit_logger=logger,
        )
        with pytest.raises(AegisViolationError) as exc_info:
            over_adapter.execute_turn(_make_turn_request(sample_envelope, run_id="run-post-fail"))
        assert exc_info.value.code == "BUDGET_EXCEEDED"
        fail_events = logger.query_events(run_id="run-post-fail")
        assert [e.event_type for e in fail_events] == ["model_call", "budget_check"]
        assert fail_events[1].payload["allowed"] is False
        assert fail_events[1].payload["phase"] == "postflight"
        assert len(fail_events[1].payload["violations"]) >= 1
        assert logger.verify_chain() is True
    finally:
        logger.close()
        gc.collect()


def test_upstream_usage_cost_usd_null_normalized_to_zero(
    sample_envelope: AegisEnvelope,
) -> None:
    adapter = OpenAICompatProxyAdapter(
        upstream_mode="http",
        upstream_base_url="http://mock-upstream/v1",
        http_transport=httpx.MockTransport(
            lambda r: httpx.Response(
                200,
                json=_ok_upstream_response(
                    usage={
                        "prompt_tokens": 15,
                        "completion_tokens": 7,
                        "total_tokens": 22,
                        "cost_usd": None,
                    }
                ),
            )
        ),
    )
    turn_resp = adapter.execute_turn(_make_turn_request(sample_envelope))
    assert turn_resp.resource_usage.cost_usd == 0.0

    client = TestClient(create_proxy_app(adapter))
    http_resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "compat-test-model",
            "messages": [{"role": "user", "content": "Check null cost"}],
            "ams": {"aegis_envelope": sample_envelope.model_dump(mode="json")},
        },
    )
    assert http_resp.status_code == 200
    assert http_resp.json()["usage"]["total_tokens"] == 22


@pytest.mark.parametrize(
    "raw_cost_json",
    ["true", "false", '"0.01"', "-0.01", "NaN", "Infinity", "-Infinity"],
)
def test_upstream_usage_invalid_cost_usd_rejected(
    sample_envelope: AegisEnvelope,
    raw_cost_json: str,
) -> None:
    raw_body = (
        '{"id":"chatcmpl-bad-cost","choices":[{"index":0,"message":'
        '{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":5,'
        f'"completion_tokens":3,"total_tokens":8,"cost_usd":{raw_cost_json}'
        "}}"
    ).encode()

    adapter = OpenAICompatProxyAdapter(
        upstream_mode="http",
        upstream_base_url="http://mock-upstream/v1",
        http_transport=httpx.MockTransport(
            lambda r: httpx.Response(
                200,
                content=raw_body,
                headers={"Content-Type": "application/json"},
            )
        ),
    )
    with pytest.raises(AmsError) as exc_info:
        adapter.execute_turn(_make_turn_request(sample_envelope))
    assert exc_info.value.code == "UPSTREAM_MALFORMED_RESPONSE"

    client = TestClient(create_proxy_app(adapter))
    http_resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "compat-test-model",
            "messages": [{"role": "user", "content": "Check invalid cost"}],
            "ams": {"aegis_envelope": sample_envelope.model_dump(mode="json")},
        },
    )
    assert http_resp.status_code == 502
    assert http_resp.json()["code"] == "UPSTREAM_MALFORMED_RESPONSE"


def test_create_proxy_app_finish_reason_tool_calls_vs_stop(
    sample_envelope: AegisEnvelope,
) -> None:
    responses: list[dict[str, Any]] = [
        # 1. Mixed allowed + disallowed -> allowed remains -> finish_reason="tool_calls"
        _ok_upstream_response(
            content="",
            tool_calls=[
                {
                    "id": "call_allowed",
                    "type": "function",
                    "function": {"name": "read_file", "arguments": '{"path":"README.md"}'},
                },
                {
                    "id": "call_blocked",
                    "type": "function",
                    "function": {"name": "shell_exec", "arguments": '{"cmd":"id"}'},
                },
            ],
        ),
        # 2. Only disallowed -> all stripped -> tool_calls == [] -> finish_reason="stop"
        _ok_upstream_response(
            content="Blocked tool fallback",
            tool_calls=[
                {
                    "id": "call_only_blocked",
                    "type": "function",
                    "function": {"name": "shell_exec", "arguments": '{"cmd":"id"}'},
                }
            ],
        ),
        # 3. No tool_calls -> finish_reason="stop"
        _ok_upstream_response(content="Plain assistant reply"),
    ]

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=responses.pop(0))

    adapter = OpenAICompatProxyAdapter(
        upstream_mode="http",
        upstream_base_url="http://mock-upstream/v1",
        http_transport=httpx.MockTransport(_handler),
    )
    client = TestClient(create_proxy_app(adapter))
    req_payload = {
        "model": "compat-test-model",
        "messages": [{"role": "user", "content": "Run check"}],
        "ams": {"aegis_envelope": sample_envelope.model_dump(mode="json")},
    }

    r1 = client.post("/v1/chat/completions", json=req_payload)
    assert r1.status_code == 200
    c1 = r1.json()["choices"][0]
    assert c1["finish_reason"] == "tool_calls"
    assert [tc["function"]["name"] for tc in c1["message"]["tool_calls"]] == ["read_file"]

    r2 = client.post("/v1/chat/completions", json=req_payload)
    assert r2.status_code == 200
    c2 = r2.json()["choices"][0]
    assert c2["finish_reason"] == "stop"
    assert c2["message"]["tool_calls"] == []

    r3 = client.post("/v1/chat/completions", json=req_payload)
    assert r3.status_code == 200
    c3 = r3.json()["choices"][0]
    assert c3["finish_reason"] == "stop"
    assert "tool_calls" not in c3["message"]


def test_upstream_http_error_scrubs_api_key_from_exception_and_http_response(
    sample_envelope: AegisEnvelope,
) -> None:
    synthetic_key = "sk-test-synthetic-0000"

    def _transport_error_handler(request: httpx.Request) -> httpx.Response:
        auth_header = request.headers.get("authorization", "")
        raise httpx.ConnectError(f"Transport failure reflecting {auth_header}", request=request)

    adapter = OpenAICompatProxyAdapter(
        upstream_mode="http",
        upstream_base_url="http://mock-upstream/v1",
        upstream_api_key=synthetic_key,
        http_transport=httpx.MockTransport(_transport_error_handler),
    )

    with pytest.raises(AmsError) as exc_info:
        adapter.execute_turn(_make_turn_request(sample_envelope))
    assert exc_info.value.code == "UPSTREAM_HTTP_ERROR"
    assert synthetic_key not in exc_info.value.message
    assert "[REDACTED]" in exc_info.value.message
    assert synthetic_key not in json.dumps(exc_info.value.context)

    client = TestClient(create_proxy_app(adapter))
    http_resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "compat-test-model",
            "messages": [{"role": "user", "content": "Trigger transport error"}],
            "ams": {"aegis_envelope": sample_envelope.model_dump(mode="json")},
        },
    )
    assert http_resp.status_code == 502
    body = http_resp.json()
    assert body["code"] == "UPSTREAM_HTTP_ERROR"
    assert synthetic_key not in body["detail"]
    assert "[REDACTED]" in body["detail"]
    assert synthetic_key not in json.dumps(body["context"])


@pytest.mark.parametrize("blank_url", ["", "   ", "\t\n"])
def test_cli_proxy_serve_and_adapter_reject_blank_upstream_url(
    tmp_path: Path,
    examples_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    blank_url: str,
) -> None:
    with pytest.raises(AmsConfigError) as exc_info:
        OpenAICompatProxyAdapter(upstream_mode="http", upstream_base_url=blank_url)
    assert exc_info.value.field_path == "upstream_base_url"

    runner = CliRunner()
    monkeypatch.setattr(
        uvicorn,
        "run",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("uvicorn.run must not be called")),
    )
    res = runner.invoke(
        ams_cli.app,
        [
            "proxy",
            "serve",
            "--config",
            str(examples_dir / "valid_team.yaml"),
            "--data-dir",
            str(tmp_path / "fail_blank_url"),
            "--upstream-url",
            blank_url,
        ],
    )
    assert res.exit_code == 1
    assert "AMS_CONFIG_ERROR" in res.output


def test_upstream_http_error_scrubs_urlencoded_and_context_url_secrets(
    sample_envelope: AegisEnvelope,
) -> None:
    synthetic_key = "sk-challenger-secret+abc/123="
    encoded_key = urllib.parse.quote(synthetic_key, safe="")

    def _urlencoded_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"Upstream timeout token={encoded_key}", request=request)

    adapter_enc = OpenAICompatProxyAdapter(
        upstream_mode="http",
        upstream_base_url="http://mock-upstream/v1",
        upstream_api_key=synthetic_key,
        http_transport=httpx.MockTransport(_urlencoded_handler),
    )
    with pytest.raises(AmsError) as enc_exc:
        adapter_enc.execute_turn(_make_turn_request(sample_envelope))
    assert enc_exc.value.code == "UPSTREAM_HTTP_ERROR"
    assert synthetic_key not in enc_exc.value.message
    assert encoded_key not in enc_exc.value.message
    assert "[REDACTED]" in enc_exc.value.message

    def _url_secret_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    adapter_url = OpenAICompatProxyAdapter(
        upstream_mode="http",
        upstream_base_url=f"http://mock-upstream/v1?api_key={synthetic_key}",
        upstream_api_key=synthetic_key,
        http_transport=httpx.MockTransport(_url_secret_handler),
    )
    with pytest.raises(AmsError) as url_exc:
        adapter_url.execute_turn(_make_turn_request(sample_envelope))
    assert url_exc.value.code == "UPSTREAM_HTTP_ERROR"
    assert synthetic_key not in json.dumps(url_exc.value.context)

    client = TestClient(create_proxy_app(adapter_url))
    http_resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "compat-test-model",
            "messages": [{"role": "user", "content": "Trigger url secret leak"}],
            "ams": {"aegis_envelope": sample_envelope.model_dump(mode="json")},
        },
    )
    assert http_resp.status_code == 502
    assert synthetic_key not in http_resp.text


def test_create_proxy_app_empty_agent_id_without_engine_returns_422(
    sample_envelope: AegisEnvelope,
) -> None:
    adapter = OpenAICompatProxyAdapter(upstream_mode="offline_echo")
    client = TestClient(create_proxy_app(adapter), raise_server_exceptions=False)
    http_resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "compat-test-model",
            "messages": [{"role": "user", "content": "Empty agent_id"}],
            "ams": {
                "agent_id": "",
                "aegis_envelope": sample_envelope.model_dump(mode="json"),
            },
        },
    )
    assert http_resp.status_code == 422
    assert http_resp.json()["code"] == "AMS_VALIDATION_ERROR"
