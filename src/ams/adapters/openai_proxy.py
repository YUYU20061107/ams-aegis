"""C2 OpenAI-compatible HTTP proxy Harness adapter and FastAPI ASGI app (I1-I8)."""

from __future__ import annotations

import copy
import json
import math
import threading
import time
import urllib.parse
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any, Literal
from uuid import uuid4

import httpx
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ams.adapters.base import (
    CapabilityMatrix,
    CapabilityRequirements,
    HarnessAdapter,
    HarnessTurnRequest,
    HarnessTurnResponse,
    _ensure_json_finite,
)
from ams.aegis.gate import AegisExecutionGate, BudgetDecision, ToolAuthDecision
from ams.compiler.compiler import CompiledFeedback, FeedbackCompiler
from ams.core.errors import (
    AegisViolationError,
    AmsConfigError,
    AmsError,
    AmsValidationError,
    CapabilityUnsupportedError,
    PolicyLeakageError,
    StateNotFoundError,
)
from ams.core.pricing import PricingTable
from ams.core.types import (
    AegisEnvelope,
    AuditEventSink,
    ContextSlot,
    FeedbackPacket,
    InterventionOverride,
    InterventionToggles,
    PolicyDirective,
    ResourceUsage,
    resolve_effective_toggles,
)
from ams.observability.logger import AuditTraceLogger
from ams.observability.models import EVENT_TYPE_POLICY_VIOLATION

if TYPE_CHECKING:
    from ams.runtime.engine import AmsEngine

_WHITELISTED_SAMPLING_FIELDS: tuple[str, ...] = (
    "temperature",
    "top_p",
    "seed",
    "tool_choice",
    "response_format",
    "stop",
    "presence_penalty",
    "frequency_penalty",
)
_PROTECTED_GOVERNANCE_KEYS: frozenset[str] = frozenset(
    {
        "model",
        "messages",
        "tools",
        "max_tokens",
        "max_completion_tokens",
        "stream",
        "stream_options",
        "functions",
        "function_call",
        "n",
    }
)


def _inject_rendered_feedback(
    messages: list[dict[str, Any]],
    rendered_text: str,
    slot: ContextSlot,
) -> list[dict[str, Any]]:
    """Return a deep-copied message list with compiled feedback injected at `slot`."""
    outbound = copy.deepcopy(messages)
    if not rendered_text:
        return outbound

    if slot == "system_append":
        for msg in outbound:
            if msg.get("role") == "system":
                content = msg.get("content")
                if isinstance(content, str):
                    msg["content"] = f"{content}\n\n{rendered_text}" if content else rendered_text
                elif isinstance(content, list):
                    content.append({"type": "text", "text": rendered_text})
                else:
                    msg["content"] = rendered_text
                return outbound
        outbound.insert(0, {"role": "system", "content": rendered_text})
        return outbound

    if slot == "developer_message":
        insert_idx = 0
        while insert_idx < len(outbound) and outbound[insert_idx].get("role") == "system":
            insert_idx += 1
        outbound.insert(insert_idx, {"role": "developer", "content": rendered_text})
        return outbound

    if slot == "user_prefix":
        for msg in reversed(outbound):
            if msg.get("role") == "user":
                content = msg.get("content")
                if isinstance(content, str):
                    msg["content"] = f"{rendered_text}\n\n{content}" if content else rendered_text
                elif isinstance(content, list):
                    content.insert(0, {"type": "text", "text": rendered_text})
                else:
                    msg["content"] = rendered_text
                return outbound
        outbound.append({"role": "user", "content": rendered_text})
        return outbound

    raise AmsValidationError(
        f"Unsupported context slot '{slot}'",
        field_path="context_slot",
        reason=f"Unknown ContextSlot: {slot}",
    )


def _extract_last_user_text(messages: list[dict[str, Any]]) -> str:
    for msg in reversed(messages):
        if msg.get("role") == "user":
            content = msg.get("content")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                parts = [
                    str(item.get("text", ""))
                    for item in content
                    if isinstance(item, dict) and item.get("type") == "text"
                ]
                return " ".join(parts).strip()
    return ""


def _parse_tool_call(raw_call: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    func = raw_call.get("function")
    if isinstance(func, dict):
        name = str(func.get("name", ""))
        raw_args = func.get("arguments")
    else:
        name = str(raw_call.get("name", ""))
        raw_args = raw_call.get("arguments")

    parsed_args: dict[str, Any] | None = None
    if isinstance(raw_args, dict):
        parsed_args = raw_args
    elif isinstance(raw_args, str) and raw_args.strip():
        try:
            loaded = json.loads(raw_args)
            parsed_args = loaded if isinstance(loaded, dict) else {"value": loaded}
        except json.JSONDecodeError:
            parsed_args = {"raw": raw_args}
    return name, parsed_args


def _estimate_tokens(text: str) -> int:
    stripped = text.strip()
    if not stripped:
        return 1
    return max(1, (len(stripped) + 3) // 4)


def _narrow_envelope_with_directives(
    envelope: AegisEnvelope,
    directives: list[PolicyDirective],
) -> AegisEnvelope:
    """Return a narrowed AegisEnvelope reflecting all validated PolicyDirectives."""
    effective_tools = list(envelope.allowed_tools)
    effective_max_total = envelope.hard_budget.max_total_tokens

    for directive in directives:
        if directive.allowed_tools_subset is not None:
            subset = set(directive.allowed_tools_subset)
            effective_tools = [tool for tool in effective_tools if tool in subset]
        if directive.max_tokens_override is not None:
            effective_max_total = min(effective_max_total, directive.max_tokens_override)

    effective_max_output = min(envelope.hard_budget.max_output_tokens, effective_max_total)
    effective_budget = envelope.hard_budget.model_copy(
        update={
            "max_total_tokens": effective_max_total,
            "max_output_tokens": effective_max_output,
        }
    )
    return envelope.model_copy(
        update={
            "allowed_tools": effective_tools,
            "hard_budget": effective_budget,
        }
    )


def _scrub_secret(text: str, secret: str | None) -> str:
    """Replace raw, stripped, and URL-encoded forms of `secret` with `[REDACTED]`."""
    if not secret:
        return text
    variants: set[str] = set()
    for base in (secret, secret.strip()):
        if not base:
            continue
        variants.add(base)
        variants.add(urllib.parse.quote(base, safe=""))
        variants.add(urllib.parse.quote(base))
        variants.add(urllib.parse.quote_plus(base))
    sanitized = text
    for candidate in sorted(variants, key=len, reverse=True):
        if candidate in sanitized:
            sanitized = sanitized.replace(candidate, "[REDACTED]")
    return sanitized


def _scrub_secret_recursive(value: Any, secret: str | None) -> Any:
    """Recursively scrub `secret` from strings inside nested JSON-like structures."""
    if not secret:
        return copy.deepcopy(value)
    if isinstance(value, str):
        return _scrub_secret(value, secret)
    if isinstance(value, dict):
        return {
            _scrub_secret(str(k), secret): _scrub_secret_recursive(v, secret)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_scrub_secret_recursive(item, secret) for item in value]
    if isinstance(value, tuple):
        return [_scrub_secret_recursive(item, secret) for item in value]
    return copy.deepcopy(value)


def _format_sse_event(payload: dict[str, Any]) -> str:
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"


def _iter_buffered_sse_chunks(
    *,
    completion_id: str,
    created: int,
    model: str,
    assistant_message: dict[str, Any],
    finish_reason: str,
    usage: ResourceUsage,
    ams_metadata: dict[str, Any],
    include_usage: bool,
) -> Iterator[str]:
    """Yield OpenAI-compatible `chat.completion.chunk` SSE events from a C2-governed turn."""
    content = assistant_message.get("content")
    initial_delta: dict[str, Any] = {"role": "assistant"}
    if isinstance(content, str) and not content:
        initial_delta["content"] = ""
    elif content is None:
        initial_delta["content"] = None

    yield _format_sse_event(
        {
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "delta": initial_delta,
                    "finish_reason": None,
                }
            ],
        }
    )

    if isinstance(content, str) and content:
        yield _format_sse_event(
            {
                "id": completion_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"content": content},
                        "finish_reason": None,
                    }
                ],
            }
        )
    elif content is not None and not isinstance(content, str):
        yield _format_sse_event(
            {
                "id": completion_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"content": json.dumps(content, ensure_ascii=False)},
                        "finish_reason": None,
                    }
                ],
            }
        )

    tool_calls = assistant_message.get("tool_calls")
    if isinstance(tool_calls, list) and tool_calls:
        emitted_idx = 0
        for tc in tool_calls:
            if not isinstance(tc, dict):
                continue
            func = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            tc_id = str(tc.get("id") or f"call_{uuid4().hex[:12]}")
            tc_type = str(tc.get("type") or "function")
            tc_name = str(func.get("name", tc.get("name", "")))
            raw_args = func.get("arguments", tc.get("arguments", ""))
            if raw_args is None:
                tc_args = ""
            elif isinstance(raw_args, str):
                tc_args = raw_args
            else:
                tc_args = json.dumps(raw_args, ensure_ascii=False)
            yield _format_sse_event(
                {
                    "id": completion_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": emitted_idx,
                                        "id": tc_id,
                                        "type": tc_type,
                                        "function": {
                                            "name": tc_name,
                                            "arguments": tc_args,
                                        },
                                    }
                                ]
                            },
                            "finish_reason": None,
                        }
                    ],
                }
            )
            emitted_idx += 1

    func_call = assistant_message.get("function_call")
    if isinstance(func_call, dict):
        fn_name = str(func_call.get("name", ""))
        raw_fn_args = func_call.get("arguments", "")
        if raw_fn_args is None:
            fn_args = ""
        elif isinstance(raw_fn_args, str):
            fn_args = raw_fn_args
        else:
            fn_args = json.dumps(raw_fn_args, ensure_ascii=False)
        yield _format_sse_event(
            {
                "id": completion_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "function_call": {
                                "name": fn_name,
                                "arguments": fn_args,
                            }
                        },
                        "finish_reason": None,
                    }
                ],
            }
        )

    yield _format_sse_event(
        {
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "delta": {},
                    "finish_reason": finish_reason,
                }
            ],
            "ams_metadata": ams_metadata,
        }
    )

    if include_usage:
        yield _format_sse_event(
            {
                "id": completion_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [],
                "usage": {
                    "prompt_tokens": usage.input_tokens,
                    "completion_tokens": usage.output_tokens,
                    "total_tokens": usage.total_tokens,
                },
            }
        )

    yield "data: [DONE]\n\n"


def _extract_usage_int(
    raw_usage: dict[str, Any],
    primary_key: str,
    fallback_key: str | None = None,
    *,
    default: int,
) -> int:
    if primary_key in raw_usage:
        value = raw_usage[primary_key]
    elif fallback_key is not None and fallback_key in raw_usage:
        value = raw_usage[fallback_key]
    else:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise AmsError(
            f"Upstream returned invalid usage payload: '{primary_key}' must be an integer",
            code="UPSTREAM_MALFORMED_RESPONSE",
        )
    return value


class OpenAICompatProxyAdapter(HarnessAdapter):
    """C2 OpenAI-compatible HTTP model request proxy adapter (I1-I8, P0-2, P0-3)."""

    def __init__(
        self,
        upstream_mode: Literal["offline_echo", "http"] = "offline_echo",
        upstream_base_url: str | None = None,
        upstream_api_key: str | None = None,
        http_transport: httpx.BaseTransport | None = None,
        gate: AegisExecutionGate | None = None,
        compiler: FeedbackCompiler | None = None,
        audit_logger: AuditTraceLogger | AuditEventSink | None = None,
        block_disallowed_tool_calls: bool = True,
        request_timeout_s: float = 60.0,
        pricing_table: PricingTable | None = None,
    ) -> None:
        if upstream_mode not in ("offline_echo", "http"):
            raise AmsConfigError(
                f"Unsupported upstream_mode '{upstream_mode}'",
                field_path="upstream_mode",
                reason="Expected 'offline_echo' or 'http'",
            )
        if upstream_base_url is not None and not upstream_base_url.strip():
            raise AmsConfigError(
                "upstream_base_url must not be empty or whitespace",
                field_path="upstream_base_url",
                reason="Blank upstream_base_url",
            )
        if upstream_mode == "http" and upstream_base_url is None and http_transport is None:
            raise AmsConfigError(
                "upstream_base_url is required when upstream_mode='http'",
                field_path="upstream_base_url",
                reason="Missing upstream_base_url for HTTP mode",
            )
        if (
            isinstance(request_timeout_s, bool)
            or not isinstance(request_timeout_s, (int, float))
            or not math.isfinite(float(request_timeout_s))
            or float(request_timeout_s) <= 0
        ):
            raise AmsConfigError(
                "request_timeout_s must be a finite positive number",
                field_path="request_timeout_s",
                reason="Expected > 0",
            )
        self.upstream_mode = upstream_mode
        self.upstream_base_url = (
            upstream_base_url.strip().rstrip("/")
            if upstream_base_url is not None
            else ("http://mock-upstream/v1" if upstream_mode == "http" else None)
        )
        self.upstream_api_key = upstream_api_key
        self._http_transport = http_transport
        self._gate = gate if gate is not None else AegisExecutionGate()
        self._compiler = compiler if compiler is not None else FeedbackCompiler(gate=self._gate)
        self._audit_logger = audit_logger
        self._block_disallowed_tool_calls = block_disallowed_tool_calls
        self._request_timeout_s = float(request_timeout_s)
        self._pricing_table = pricing_table if pricing_table is not None else PricingTable.default()
        self._run_locks_guard = threading.Lock()
        self._run_locks: dict[str, threading.RLock] = {}
        self._fallback_usage_lock = threading.RLock()
        self._fallback_run_usage: dict[str, ResourceUsage] = {}

    def declared_capabilities(self) -> CapabilityMatrix:
        return CapabilityMatrix(
            adapter_name="openai_compat_proxy",
            track="compat",
            harness_level="C2",
            supports_system_prompt_injection=True,
            supports_lifecycle_hooks=True,
            supports_request_proxy=True,
            supports_tool_interception=False,
            supports_l0_kernel_enforcement=False,
            supports_activation_steering=False,
            allowed_context_slots=["system_append", "developer_message", "user_prefix"],
            supports_streaming=True,
            streaming_mode="buffered_c2_governed",
            capability_notes=[
                "Streaming uses buffered C2 governance: upstream is called non-streaming so "
                "AEGIS tool filtering, post-flight cumulative budget enforcement, L2 state sync, "
                "and audit logging complete before emitting OpenAI SSE chunks.",
                "Tool authorization checks remain C2 proxy advisory only (not unbypassable L0 "
                "kernel enforcement).",
            ],
        )

    def _get_run_lock(self, run_id: str) -> threading.RLock:
        with self._run_locks_guard:
            lock = self._run_locks.get(run_id)
            if lock is None:
                lock = threading.RLock()
                self._run_locks[run_id] = lock
            return lock

    def _get_prior_run_usage(self, run_id: str) -> ResourceUsage:
        if self._audit_logger is not None and hasattr(
            self._audit_logger, "get_run_cumulative_usage"
        ):
            return self._audit_logger.get_run_cumulative_usage(run_id)
        with self._fallback_usage_lock:
            existing = self._fallback_run_usage.get(run_id)
            if existing is None:
                return ResourceUsage(
                    input_tokens=0,
                    output_tokens=0,
                    total_tokens=0,
                    latency_ms=0.0,
                    cost_usd=0.0,
                    steps=0,
                )
            return existing.model_copy()

    def _record_fallback_run_usage(self, run_id: str, cumulative_usage: ResourceUsage) -> None:
        if self._audit_logger is not None and hasattr(
            self._audit_logger, "get_run_cumulative_usage"
        ):
            return
        with self._fallback_usage_lock:
            self._fallback_run_usage[run_id] = cumulative_usage.model_copy()

    def _audit(
        self,
        run_id: str,
        task_id: str,
        agent_id: str,
        event_type: str,
        payload: dict[str, Any],
        *,
        resource_usage: ResourceUsage | None = None,
    ) -> None:
        if self._audit_logger is not None:
            self._audit_logger.log_event(
                run_id,
                task_id,
                agent_id,
                event_type,
                payload,
                resource_usage=resource_usage,
            )

    def _audit_policy_violation(
        self,
        run_id: str,
        task_id: str,
        agent_id: str,
        *,
        invariant_id: str | None,
        code: str,
        reason: str,
        field_path: str | None = None,
        phase: str = "preflight",
        extra: dict[str, Any] | None = None,
    ) -> None:
        safe_reason = _scrub_secret(reason, self.upstream_api_key)
        payload: dict[str, Any] = {
            "invariant_id": invariant_id,
            "code": code,
            "reason": safe_reason,
            "field_path": field_path,
            "phase": phase,
            "run_id": run_id,
            "task_id": task_id,
            "agent_id": agent_id,
        }
        if extra is not None:
            safe_extra = _scrub_secret_recursive(extra, self.upstream_api_key)
            if isinstance(safe_extra, dict):
                payload.update(safe_extra)
        self._audit(run_id, task_id, agent_id, EVENT_TYPE_POLICY_VIOLATION, payload)

    def execute_turn(self, request: HarnessTurnRequest) -> HarnessTurnResponse:
        # Serialize concurrent turns sharing the same run_id so cumulative budget cannot race.
        with self._get_run_lock(request.run_id):
            return self._execute_turn_locked(request)

    def _execute_turn_locked(self, request: HarnessTurnRequest) -> HarnessTurnResponse:
        # 1. Pre-flight cumulative run-level L0 budget check (I2).
        prior_usage = self._get_prior_run_usage(request.run_id)
        preflight_output = request.max_tokens if request.max_tokens is not None else 0
        turn_preflight_usage = ResourceUsage(
            input_tokens=0,
            output_tokens=max(0, preflight_output),
            total_tokens=max(0, preflight_output),
            latency_ms=0.0,
            cost_usd=0.0,
            steps=1,
        )
        cumulative_preflight_usage = ResourceUsage(
            input_tokens=prior_usage.input_tokens,
            output_tokens=prior_usage.output_tokens + turn_preflight_usage.output_tokens,
            total_tokens=prior_usage.total_tokens + turn_preflight_usage.total_tokens,
            latency_ms=0.0,
            cost_usd=round(prior_usage.cost_usd, 10),
            steps=prior_usage.steps + 1,
        )
        preflight_decision = self._gate.check_budget(
            request.aegis_envelope, cumulative_preflight_usage, raise_on_exceed=False
        )
        if not preflight_decision.allowed:
            self._audit(
                request.run_id,
                request.task_id,
                request.agent_id,
                "budget_check",
                {
                    "allowed": False,
                    "phase": "preflight",
                    "violations": preflight_decision.violations,
                    "turn_usage": turn_preflight_usage.model_dump(mode="json"),
                    "cumulative_usage": cumulative_preflight_usage.model_dump(mode="json"),
                },
            )
            raise AegisViolationError(
                f"Hard resource budget exceeded: {'; '.join(preflight_decision.violations)}",
                invariant_id="I2",
                field_path="aegis_envelope.hard_budget",
                reason="; ".join(preflight_decision.violations),
                code="BUDGET_EXCEEDED",
                context={"violations": preflight_decision.violations},
            )

        # 2. Enforce toggle override policy even if no feedback_packet was provided (I7).
        try:
            resolve_effective_toggles(request.toggles, request.toggle_override)
        except AegisViolationError as exc:
            self._audit_policy_violation(
                request.run_id,
                request.task_id,
                request.agent_id,
                invariant_id=exc.invariant_id,
                code=exc.code,
                reason=exc.reason or exc.message,
                field_path=exc.field_path,
                phase="preflight",
            )
            raise

        # 3. Collect whitelisted sampling parameters & guard extra_body against protected keys.
        forwarded_sampling_params: dict[str, Any] = {}
        for field_name in _WHITELISTED_SAMPLING_FIELDS:
            val = getattr(request, field_name)
            if val is not None:
                forwarded_sampling_params[field_name] = copy.deepcopy(val)

        forwarded_extra_body: dict[str, Any] = {}
        if request.extra_body is not None:
            collisions = sorted(
                key for key in request.extra_body if key in _PROTECTED_GOVERNANCE_KEYS
            )
            if collisions:
                reason = (
                    f"extra_body attempted to overwrite protected governance keys: {collisions}"
                )
                self._audit_policy_violation(
                    request.run_id,
                    request.task_id,
                    request.agent_id,
                    invariant_id="I1",
                    code="PROTECTED_KEY_OVERRIDE",
                    reason=reason,
                    field_path="extra_body",
                    phase="preflight",
                    extra={"colliding_keys": collisions},
                )
                raise AegisViolationError(
                    reason,
                    invariant_id="I1",
                    field_path="extra_body",
                    reason=reason,
                    code="PROTECTED_KEY_OVERRIDE",
                    context={"colliding_keys": collisions},
                )
            forwarded_extra_body = copy.deepcopy(request.extra_body)

        # 4. Verify evidence provenance/integrity and compile FeedbackPacket (I3, I4, I7).
        compiled_feedback: CompiledFeedback | None = None
        effective_envelope = request.aegis_envelope
        if request.feedback_packet is not None:
            if not self._gate.verify_evidence_integrity(
                request.feedback_packet.verifiable_evidence,
                require_provenance=request.aegis_envelope.require_evidence_provenance,
            ):
                reason = "Missing or invalid verifiable evidence provenance"
                self._audit_policy_violation(
                    request.run_id,
                    request.task_id,
                    request.agent_id,
                    invariant_id="I3",
                    code="MISSING_EVIDENCE_PROVENANCE",
                    reason=reason,
                    field_path="feedback_packet.verifiable_evidence",
                    phase="preflight",
                )
                raise AegisViolationError(
                    "FeedbackPacket failed evidence provenance/integrity verification",
                    invariant_id="I3",
                    field_path="feedback_packet.verifiable_evidence",
                    reason=reason,
                    code="MISSING_EVIDENCE_PROVENANCE",
                )
            try:
                compiled_feedback = self._compiler.compile(
                    request.feedback_packet,
                    toggles=request.toggles,
                    toggle_override=request.toggle_override,
                    context_slot=request.context_slot,
                    aegis_envelope=request.aegis_envelope,
                )
            except (PolicyLeakageError, AegisViolationError) as exc:
                self._audit_policy_violation(
                    request.run_id,
                    request.task_id,
                    request.agent_id,
                    invariant_id=exc.invariant_id,
                    code=exc.code,
                    reason=exc.reason or exc.message,
                    field_path=exc.field_path,
                    phase="compile",
                )
                raise
            if compiled_feedback.isolated_directives:
                effective_envelope = _narrow_envelope_with_directives(
                    request.aegis_envelope,
                    compiled_feedback.isolated_directives,
                )
                if request.max_tokens is not None or prior_usage.steps > 0:
                    narrowed_preflight = self._gate.check_budget(
                        effective_envelope,
                        cumulative_preflight_usage,
                        raise_on_exceed=False,
                    )
                    if not narrowed_preflight.allowed:
                        self._audit(
                            request.run_id,
                            request.task_id,
                            request.agent_id,
                            "budget_check",
                            {
                                "allowed": False,
                                "phase": "preflight",
                                "violations": narrowed_preflight.violations,
                                "turn_usage": turn_preflight_usage.model_dump(mode="json"),
                                "cumulative_usage": cumulative_preflight_usage.model_dump(
                                    mode="json"
                                ),
                            },
                        )
                        raise AegisViolationError(
                            f"Hard resource budget exceeded: "
                            f"{'; '.join(narrowed_preflight.violations)}",
                            invariant_id="I2",
                            field_path="aegis_envelope.hard_budget",
                            reason="; ".join(narrowed_preflight.violations),
                            code="BUDGET_EXCEEDED",
                            context={"violations": narrowed_preflight.violations},
                        )
            outbound_messages = _inject_rendered_feedback(
                request.messages,
                compiled_feedback.rendered_text,
                request.context_slot,
            )
            self._audit(
                request.run_id,
                request.task_id,
                request.agent_id,
                "prompt_compiled",
                {
                    "context_slot": compiled_feedback.context_slot,
                    "factual_payload_sha256": compiled_feedback.factual_payload_sha256,
                    "affective_injected": compiled_feedback.affective_injected,
                    "adaptive_pressure_applied": compiled_feedback.adaptive_pressure_applied,
                    "style_mode_applied": compiled_feedback.style_mode_applied,
                    "isolated_directive_count": len(compiled_feedback.isolated_directives),
                },
            )
        else:
            outbound_messages = copy.deepcopy(request.messages)

        # 5. Forward to offline_echo or HTTP OpenAI-compatible upstream (always stream=False).
        start_perf = time.perf_counter()
        raw_upstream_id: str | None = None
        cost_source: str

        if self.upstream_mode == "offline_echo":
            prompt_chars = "".join(str(m.get("content", "")) for m in outbound_messages)
            input_tokens = _estimate_tokens(prompt_chars)
            last_user = _extract_last_user_text(request.messages)
            reply_content = f"[offline_echo:{request.agent_id}] {last_user}".strip()
            output_tokens = _estimate_tokens(reply_content)
            raw_assistant_msg: dict[str, Any] = {"role": "assistant", "content": reply_content}
            raw_upstream_id = f"chatcmpl-offline-{uuid4().hex[:12]}"
            elapsed_ms = max(0.1, (time.perf_counter() - start_perf) * 1000.0)
            resolved_cost, cost_source = self._pricing_table.resolve_cost(
                request.model,
                input_tokens,
                output_tokens,
                upstream_cost_usd=None,
            )
            usage = ResourceUsage(
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                total_tokens=input_tokens + output_tokens,
                latency_ms=round(elapsed_ms, 3),
                cost_usd=resolved_cost,
                steps=1,
            )
        else:
            assert self.upstream_base_url is not None
            # Buffered C2 governance: upstream is always invoked non-streaming so AEGIS
            # tool filtering and post-flight cumulative budget complete prior to SSE emission.
            upstream_body: dict[str, Any] = {}
            if forwarded_extra_body:
                upstream_body.update(forwarded_extra_body)
            if forwarded_sampling_params:
                upstream_body.update(forwarded_sampling_params)
            upstream_body["model"] = request.model
            upstream_body["messages"] = outbound_messages
            upstream_body["stream"] = False
            if request.tools is not None:
                upstream_body["tools"] = request.tools
            if request.max_tokens is not None:
                upstream_body["max_tokens"] = request.max_tokens

            headers = {"Content-Type": "application/json"}
            if self.upstream_api_key:
                headers["Authorization"] = f"Bearer {self.upstream_api_key}"

            url = f"{self.upstream_base_url}/chat/completions"
            safe_url = _scrub_secret(url, self.upstream_api_key)
            try:
                with httpx.Client(
                    transport=self._http_transport, timeout=self._request_timeout_s
                ) as client:
                    http_resp = client.post(url, json=upstream_body, headers=headers)
                    http_resp.raise_for_status()
                    data = http_resp.json()
            except httpx.HTTPError as exc:
                err_msg = _scrub_secret(
                    f"Upstream OpenAI-compatible request failed: {exc}",
                    self.upstream_api_key,
                )
                err_context: dict[str, Any] = {"url": safe_url}
                if isinstance(exc, httpx.HTTPStatusError):
                    err_context["status_code"] = exc.response.status_code
                raise AmsError(
                    err_msg,
                    code="UPSTREAM_HTTP_ERROR",
                    context=err_context,
                ) from exc
            except ValueError as exc:
                err_msg = _scrub_secret(
                    f"Upstream returned invalid JSON: {exc}",
                    self.upstream_api_key,
                )
                raise AmsError(
                    err_msg,
                    code="UPSTREAM_INVALID_JSON",
                    context={"url": safe_url},
                ) from exc

            elapsed_ms = max(0.1, (time.perf_counter() - start_perf) * 1000.0)
            if not isinstance(data, dict):
                raise AmsError(
                    "Upstream response must be a JSON object",
                    code="UPSTREAM_MALFORMED_RESPONSE",
                )
            raw_upstream_id = data.get("id")
            if raw_upstream_id is not None and not isinstance(raw_upstream_id, str):
                raise AmsError(
                    "Upstream response 'id' must be a string or null",
                    code="UPSTREAM_MALFORMED_RESPONSE",
                )
            choices = data.get("choices")
            if (
                not isinstance(choices, list)
                or len(choices) < 1
                or not isinstance(choices[0], dict)
            ):
                raise AmsError(
                    "Upstream response missing choices[0]",
                    code="UPSTREAM_MALFORMED_RESPONSE",
                )
            raw_msg_obj = choices[0].get("message")
            if raw_msg_obj is None:
                raw_assistant_msg = {"role": "assistant"}
            elif isinstance(raw_msg_obj, dict):
                raw_assistant_msg = dict(raw_msg_obj)
            else:
                raise AmsError(
                    "Upstream response choices[0].message must be a mapping",
                    code="UPSTREAM_MALFORMED_RESPONSE",
                )
            raw_usage = data.get("usage")
            if raw_usage is None:
                raw_usage = {}
            if not isinstance(raw_usage, dict):
                raise AmsError(
                    "Upstream returned invalid usage payload: expected mapping",
                    code="UPSTREAM_MALFORMED_RESPONSE",
                )
            in_tok = _extract_usage_int(raw_usage, "prompt_tokens", "input_tokens", default=0)
            out_tok = _extract_usage_int(
                raw_usage,
                "completion_tokens",
                "output_tokens",
                default=0,
            )
            tot_tok = _extract_usage_int(raw_usage, "total_tokens", default=in_tok + out_tok)
            raw_cost_val = raw_usage.get("cost_usd")
            explicit_upstream_cost: float | None = None
            if raw_cost_val is not None:
                if (
                    isinstance(raw_cost_val, bool)
                    or not isinstance(raw_cost_val, (int, float))
                    or not math.isfinite(float(raw_cost_val))
                    or float(raw_cost_val) < 0
                ):
                    raise AmsError(
                        "Upstream returned invalid usage payload: "
                        "'cost_usd' must be a finite non-negative number",
                        code="UPSTREAM_MALFORMED_RESPONSE",
                    )
                explicit_upstream_cost = float(raw_cost_val)
            try:
                resolved_cost, cost_source = self._pricing_table.resolve_cost(
                    request.model,
                    in_tok,
                    out_tok,
                    upstream_cost_usd=explicit_upstream_cost,
                )
                usage = ResourceUsage(
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    total_tokens=tot_tok,
                    latency_ms=round(elapsed_ms, 3),
                    cost_usd=resolved_cost,
                    steps=1,
                )
            except (TypeError, ValueError, ValidationError, AmsValidationError) as exc:
                raise AmsError(
                    f"Upstream returned invalid usage payload: {exc}",
                    code="UPSTREAM_MALFORMED_RESPONSE",
                ) from exc

        # 6. Strip any assistant self-reported emotion keys (I5 / P0-3).
        sanitized_message = self._gate.strip_model_self_reported_emotion(raw_assistant_msg)

        # 7. Advisory tool-call check (C2 proxy cannot enforce kernel tool isolation; P0-2).
        advisory_decisions: list[ToolAuthDecision] = []
        raw_tool_calls = sanitized_message.get("tool_calls")
        if isinstance(raw_tool_calls, list) and raw_tool_calls:
            allowed_calls: list[Any] = []
            for tool_call in raw_tool_calls:
                if not isinstance(tool_call, dict):
                    continue
                tool_name, tool_args = _parse_tool_call(tool_call)
                decision = self._gate.authorize_tool_call(
                    effective_envelope,
                    tool_name,
                    tool_args,
                    enforcement_scope="c2_proxy_advisory_not_l0_kernel",
                    raise_on_deny=False,
                )
                advisory_decisions.append(decision)
                if decision.allowed:
                    allowed_calls.append(tool_call)

            if self._block_disallowed_tool_calls:
                sanitized_message["tool_calls"] = allowed_calls

        raw_func_call = sanitized_message.get("function_call")
        if raw_func_call is not None:
            if isinstance(raw_func_call, dict):
                fn_name, fn_args = _parse_tool_call(raw_func_call)
                fn_decision = self._gate.authorize_tool_call(
                    effective_envelope,
                    fn_name,
                    fn_args,
                    enforcement_scope="c2_proxy_advisory_not_l0_kernel",
                    raise_on_deny=False,
                )
                advisory_decisions.append(fn_decision)
                if not fn_decision.allowed and self._block_disallowed_tool_calls:
                    sanitized_message.pop("function_call", None)
            elif self._block_disallowed_tool_calls:
                sanitized_message.pop("function_call", None)

        if advisory_decisions:
            self._audit(
                request.run_id,
                request.task_id,
                request.agent_id,
                "tool_auth",
                {
                    "enforcement_scope": "c2_proxy_advisory_not_l0_kernel",
                    "decisions": [d.model_dump(mode="json") for d in advisory_decisions],
                    "blocked_disallowed": self._block_disallowed_tool_calls,
                },
            )

        # 8. Compute cumulative run-level post-flight usage (latency stays per-turn).
        cumulative_postflight_usage = ResourceUsage(
            input_tokens=prior_usage.input_tokens + usage.input_tokens,
            output_tokens=prior_usage.output_tokens + usage.output_tokens,
            total_tokens=prior_usage.total_tokens + usage.total_tokens,
            latency_ms=usage.latency_ms,
            cost_usd=round(prior_usage.cost_usd + usage.cost_usd, 10),
            steps=prior_usage.steps + usage.steps,
        )

        # 9. Log model_call and check post-flight cumulative L0 budget (I2, I8).
        self._audit(
            request.run_id,
            request.task_id,
            request.agent_id,
            "model_call",
            {
                "model": request.model,
                "upstream_mode": self.upstream_mode,
                "raw_upstream_id": raw_upstream_id,
                "enforcement_scope": "c2_proxy_advisory_not_l0_kernel",
                "cost_source": cost_source,
                "client_requested_stream": request.stream,
                "streaming_mode": "buffered-c2-governed" if request.stream else "non-streaming",
                "forwarded_sampling_params": _scrub_secret_recursive(
                    forwarded_sampling_params, self.upstream_api_key
                ),
                "forwarded_extra_body": _scrub_secret_recursive(
                    forwarded_extra_body, self.upstream_api_key
                ),
                "ignored_unknown_fields": list(request.ignored_unknown_fields),
                "turn_usage": usage.model_dump(mode="json"),
                "cumulative_usage": cumulative_postflight_usage.model_dump(mode="json"),
            },
            resource_usage=usage,
        )
        self._record_fallback_run_usage(request.run_id, cumulative_postflight_usage)

        budget_decision: BudgetDecision = self._gate.check_budget(
            effective_envelope,
            cumulative_postflight_usage,
            raise_on_exceed=False,
        )
        self._audit(
            request.run_id,
            request.task_id,
            request.agent_id,
            "budget_check",
            {
                "allowed": budget_decision.allowed,
                "phase": "postflight",
                "violations": budget_decision.violations,
                "turn_usage": usage.model_dump(mode="json"),
                "cumulative_usage": cumulative_postflight_usage.model_dump(mode="json"),
            },
        )

        if not budget_decision.allowed:
            raise AegisViolationError(
                f"Hard resource budget exceeded: {'; '.join(budget_decision.violations)}",
                invariant_id="I2",
                field_path="aegis_envelope.hard_budget",
                reason="; ".join(budget_decision.violations),
                code="BUDGET_EXCEEDED",
                context={"violations": budget_decision.violations},
            )

        return HarnessTurnResponse(
            run_id=request.run_id,
            task_id=request.task_id,
            agent_id=request.agent_id,
            model=request.model,
            assistant_message=sanitized_message,
            compiled_feedback=compiled_feedback,
            advisory_tool_decisions=advisory_decisions,
            resource_usage=usage,
            cumulative_usage=cumulative_postflight_usage,
            cost_source=cost_source,
            budget_decision=budget_decision,
            enforcement_scope="c2_proxy_advisory_not_l0_kernel",
            raw_upstream_id=raw_upstream_id,
        )


class _NegotiatePayload(CapabilityRequirements):
    strict: bool = True


class _ChatCompletionsPayload(BaseModel):
    model_config = ConfigDict(extra="allow", allow_inf_nan=False)

    model: str = Field(min_length=1)
    messages: list[dict[str, Any]]
    tools: list[dict[str, Any]] | None = None
    max_tokens: int | None = Field(default=None, gt=0)
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    top_p: float | None = Field(default=None, ge=0.0, le=1.0)
    seed: int | None = None
    tool_choice: str | dict[str, Any] | None = None
    response_format: dict[str, Any] | None = None
    stop: str | list[str] | None = None
    presence_penalty: float | None = Field(default=None, ge=-2.0, le=2.0)
    frequency_penalty: float | None = Field(default=None, ge=-2.0, le=2.0)
    extra_body: dict[str, Any] | None = None
    stream_options: dict[str, Any] | None = None
    ams: dict[str, Any] | None = None

    @field_validator("max_tokens", "seed", mode="before")
    @classmethod
    def _validate_strict_int(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"Expected integer value for {info.field_name}")
        return value

    @field_validator(
        "temperature",
        "top_p",
        "presence_penalty",
        "frequency_penalty",
        mode="before",
    )
    @classmethod
    def _validate_strict_float(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"Expected finite number for {info.field_name}")
        fval = float(value)
        if not math.isfinite(fval):
            raise ValueError(f"Numeric value for {info.field_name} must be finite")
        return fval

    @field_validator("stop", mode="before")
    @classmethod
    def _validate_stop(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            return value
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return value
        raise ValueError("stop must be a string or a list of strings")

    @field_validator("tool_choice", mode="before")
    @classmethod
    def _validate_tool_choice(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            return value
        if isinstance(value, dict):
            return _ensure_json_finite(value, field_name="tool_choice")
        raise ValueError("tool_choice must be a string or JSON object")

    @field_validator("response_format", "extra_body", "stream_options", mode="before")
    @classmethod
    def _validate_mapping_fields(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError(f"{info.field_name} must be a JSON object")
        return _ensure_json_finite(value, field_name=str(info.field_name))


def _error_json(
    status_code: int,
    exc: AmsError,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "detail": exc.message,
            "code": exc.code,
            "context": exc.context,
        },
    )


def create_proxy_app(
    adapter: OpenAICompatProxyAdapter,
    engine: AmsEngine | None = None,
) -> FastAPI:
    """Create the OpenAI-compatible C2 proxy FastAPI application."""
    app = FastAPI(title="AMS-AEGIS C2 OpenAI-Compatible Proxy", version="0.1.0")

    @app.get("/health")
    def health() -> dict[str, str]:
        caps = adapter.declared_capabilities()
        return {"status": "ok", "harness_level": caps.harness_level}

    @app.get("/v1/capabilities")
    def capabilities() -> dict[str, Any]:
        return adapter.declared_capabilities().model_dump(mode="json")

    @app.post("/v1/capabilities/negotiate")
    def negotiate(body: _NegotiatePayload) -> Any:
        reqs = CapabilityRequirements(
            track=body.track,
            min_level=body.min_level,
            require_request_proxy=body.require_request_proxy,
            require_tool_interception=body.require_tool_interception,
            require_l0_kernel_enforcement=body.require_l0_kernel_enforcement,
            require_activation_steering=body.require_activation_steering,
            required_context_slot=body.required_context_slot,
        )
        try:
            result = adapter.negotiate_capabilities(reqs, strict=body.strict)
            return result.model_dump(mode="json")
        except CapabilityUnsupportedError as exc:
            return _error_json(400, exc)

    @app.post("/v1/chat/completions")
    def chat_completions(
        body: _ChatCompletionsPayload,
        x_ams_agent_id: str | None = Header(default=None, alias="X-AMS-Agent-Id"),
        x_ams_task_id: str | None = Header(default=None, alias="X-AMS-Task-Id"),
        x_ams_run_id: str | None = Header(default=None, alias="X-AMS-Run-Id"),
        x_ams_context_slot: str | None = Header(default=None, alias="X-AMS-Context-Slot"),
    ) -> Any:
        ams_cfg = dict(body.ams) if body.ams is not None else {}

        try:
            default_agent = engine.spec.agents[0].agent_id if engine is not None else "proxy-agent"
            raw_agent_id = ams_cfg.get("agent_id")
            if raw_agent_id is not None:
                agent_id = str(raw_agent_id)
            elif x_ams_agent_id is not None:
                agent_id = x_ams_agent_id
            else:
                agent_id = default_agent
            if engine is not None:
                declared_agents = {a.agent_id for a in engine.spec.agents}
                if not agent_id.strip() or agent_id not in declared_agents:
                    raise StateNotFoundError(
                        f"Agent '{agent_id}' is not declared in bound engine MaC spec",
                        agent_id=agent_id,
                    )
            elif not agent_id.strip():
                raise AmsValidationError(
                    "Invalid agent_id: must not be empty or whitespace",
                    field_path="ams.agent_id",
                    reason="agent_id must be a non-empty string",
                )
            task_id = str(ams_cfg.get("task_id") or x_ams_task_id or f"task_{uuid4().hex[:12]}")
            run_id = str(ams_cfg.get("run_id") or x_ams_run_id or f"run_{uuid4().hex[:12]}")

            raw_slot = (
                ams_cfg.get("context_slot")
                or x_ams_context_slot
                or (engine.spec.harness.context_slot if engine is not None else "system_append")
            )
            if raw_slot not in ("system_append", "developer_message", "user_prefix"):
                raise AmsValidationError(
                    f"Invalid context_slot '{raw_slot}'",
                    field_path="ams.context_slot",
                    reason="Expected 'system_append', 'developer_message', or 'user_prefix'",
                )
            context_slot: ContextSlot = raw_slot  # type: ignore[assignment]

            raw_envelope = ams_cfg.get("aegis_envelope")
            if engine is not None:
                if raw_envelope is not None:
                    reason = "Cannot override bound engine aegis_envelope via HTTP request"
                    adapter._audit_policy_violation(
                        run_id,
                        task_id,
                        agent_id,
                        invariant_id="I1",
                        code="ENGINE_ENVELOPE_LOCKED",
                        reason=reason,
                        field_path="ams.aegis_envelope",
                        phase="preflight",
                    )
                    raise AegisViolationError(
                        reason,
                        invariant_id="I1",
                        field_path="ams.aegis_envelope",
                        reason=reason,
                        code="ENGINE_ENVELOPE_LOCKED",
                    )
                aegis_envelope = engine.spec.aegis_envelope
            elif raw_envelope is not None:
                try:
                    aegis_envelope = AegisEnvelope.model_validate(raw_envelope)
                except ValidationError as exc:
                    raise AmsValidationError(
                        f"Invalid aegis_envelope: {exc}",
                        field_path="ams.aegis_envelope",
                        reason=str(exc),
                    ) from exc
            else:
                raise AmsValidationError(
                    "ams.aegis_envelope is required when proxy is not bound to an AmsEngine",
                    field_path="ams.aegis_envelope",
                    reason="Missing aegis_envelope",
                )

            feedback_packet: FeedbackPacket | None = None
            if ams_cfg.get("feedback_packet") is not None:
                try:
                    feedback_packet = FeedbackPacket.model_validate(ams_cfg["feedback_packet"])
                except ValidationError as exc:
                    raise AmsValidationError(
                        f"Invalid feedback_packet: {exc}",
                        field_path="ams.feedback_packet",
                        reason=str(exc),
                    ) from exc

            toggle_override: InterventionOverride | None = None
            if ams_cfg.get("toggle_override") is not None:
                try:
                    toggle_override = InterventionOverride.model_validate(
                        ams_cfg["toggle_override"]
                    )
                except ValidationError as exc:
                    raise AmsValidationError(
                        f"Invalid toggle_override: {exc}",
                        field_path="ams.toggle_override",
                        reason=str(exc),
                    ) from exc

            toggles: InterventionToggles
            if engine is not None:
                if ams_cfg.get("toggles") is not None:
                    reason = (
                        "Cannot replace bound engine toggles via HTTP request; "
                        "use ams.toggle_override"
                    )
                    adapter._audit_policy_violation(
                        run_id,
                        task_id,
                        agent_id,
                        invariant_id="I7",
                        code="ENGINE_TOGGLES_LOCKED",
                        reason=reason,
                        field_path="ams.toggles",
                        phase="preflight",
                    )
                    raise AegisViolationError(
                        reason,
                        invariant_id="I7",
                        field_path="ams.toggles",
                        reason=reason,
                        code="ENGINE_TOGGLES_LOCKED",
                    )
                toggles = engine.toggles
            elif ams_cfg.get("toggles") is not None:
                try:
                    toggles = InterventionToggles.model_validate(ams_cfg["toggles"])
                except ValidationError as exc:
                    raise AmsValidationError(
                        f"Invalid toggles: {exc}",
                        field_path="ams.toggles",
                        reason=str(exc),
                    ) from exc
            else:
                toggles = InterventionToggles()

            ignored_unknown_fields = sorted(body.model_extra.keys()) if body.model_extra else []

            try:
                turn_req = HarnessTurnRequest(
                    run_id=run_id,
                    task_id=task_id,
                    agent_id=agent_id,
                    model=body.model,
                    messages=body.messages,
                    tools=body.tools,
                    max_tokens=body.max_tokens,
                    stream=body.stream,
                    temperature=body.temperature,
                    top_p=body.top_p,
                    seed=body.seed,
                    tool_choice=body.tool_choice,
                    response_format=body.response_format,
                    stop=body.stop,
                    presence_penalty=body.presence_penalty,
                    frequency_penalty=body.frequency_penalty,
                    extra_body=body.extra_body,
                    stream_options=body.stream_options,
                    ignored_unknown_fields=ignored_unknown_fields,
                    aegis_envelope=aegis_envelope,
                    feedback_packet=feedback_packet,
                    toggles=toggles,
                    toggle_override=toggle_override,
                    context_slot=context_slot,
                )
            except ValidationError as exc:
                raise AmsValidationError(
                    f"Invalid turn request: {exc}",
                    field_path="ams",
                    reason=str(exc),
                ) from exc
            turn_resp = adapter.execute_turn(turn_req)
            state_snapshot: dict[str, Any] | None = None
            if (
                engine is not None
                and engine.state_store is not None
                and feedback_packet is not None
            ):
                effective_toggles = resolve_effective_toggles(toggles, toggle_override)
                updated_state, _, _ = engine.state_store.apply_feedback(
                    agent_id,
                    feedback_packet,
                    enable_state_evolution=effective_toggles.state_evolution_enabled,
                    run_id=run_id,
                    task_id=task_id,
                )
                state_snapshot = {
                    "agent_id": updated_state.agent_id,
                    "turn_count": updated_state.turn_count,
                    "current_vector": updated_state.current_vector.model_dump(mode="json"),
                    "relationship_score": updated_state.relationship_score,
                    "state_evolution_enabled": effective_toggles.state_evolution_enabled,
                }
        except CapabilityUnsupportedError as exc:
            return _error_json(400, exc)
        except (AegisViolationError, PolicyLeakageError) as exc:
            return _error_json(403, exc)
        except StateNotFoundError as exc:
            return _error_json(404, exc)
        except AmsValidationError as exc:
            return _error_json(422, exc)
        except AmsError as exc:
            return _error_json(502, exc)

        remaining_tool_calls = turn_resp.assistant_message.get("tool_calls")
        remaining_func_call = turn_resp.assistant_message.get("function_call")
        if isinstance(remaining_tool_calls, list) and len(remaining_tool_calls) > 0:
            finish_reason = "tool_calls"
        elif isinstance(remaining_func_call, dict):
            finish_reason = "function_call"
        else:
            finish_reason = "stop"
        completion_id = turn_resp.raw_upstream_id or f"chatcmpl-{uuid4().hex[:12]}"
        ams_metadata: dict[str, Any] = {
            "run_id": turn_resp.run_id,
            "task_id": turn_resp.task_id,
            "agent_id": turn_resp.agent_id,
            "enforcement_scope": turn_resp.enforcement_scope,
            "advisory_tool_decisions": [
                d.model_dump(mode="json") for d in turn_resp.advisory_tool_decisions
            ],
            "factual_payload_sha256": (
                turn_resp.compiled_feedback.factual_payload_sha256
                if turn_resp.compiled_feedback is not None
                else None
            ),
            "affective_injected": (
                turn_resp.compiled_feedback.affective_injected
                if turn_resp.compiled_feedback is not None
                else False
            ),
            "budget_decision": turn_resp.budget_decision.model_dump(mode="json"),
            "cost_usd": turn_resp.resource_usage.cost_usd,
            "cost_source": turn_resp.cost_source,
            "cumulative_usage": (
                turn_resp.cumulative_usage.model_dump(mode="json")
                if turn_resp.cumulative_usage is not None
                else None
            ),
            "state_snapshot": state_snapshot,
        }

        if body.stream:
            include_usage = bool(
                isinstance(body.stream_options, dict)
                and body.stream_options.get("include_usage") is True
            )
            return StreamingResponse(
                _iter_buffered_sse_chunks(
                    completion_id=completion_id,
                    created=int(time.time()),
                    model=turn_resp.model,
                    assistant_message=turn_resp.assistant_message,
                    finish_reason=finish_reason,
                    usage=turn_resp.resource_usage,
                    ams_metadata=ams_metadata,
                    include_usage=include_usage,
                ),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-AMS-Streaming-Mode": "buffered-c2-governed",
                    "X-AMS-Run-Id": turn_resp.run_id.replace("\r", "").replace("\n", ""),
                    "X-AMS-Task-Id": turn_resp.task_id.replace("\r", "").replace("\n", ""),
                },
            )

        return {
            "id": completion_id,
            "object": "chat.completion",
            "model": turn_resp.model,
            "choices": [
                {
                    "index": 0,
                    "message": turn_resp.assistant_message,
                    "finish_reason": finish_reason,
                }
            ],
            "usage": {
                "prompt_tokens": turn_resp.resource_usage.input_tokens,
                "completion_tokens": turn_resp.resource_usage.output_tokens,
                "total_tokens": turn_resp.resource_usage.total_tokens,
            },
            "ams_metadata": ams_metadata,
        }

    return app


__all__ = [
    "OpenAICompatProxyAdapter",
    "create_proxy_app",
]
