# ADR-0004: C0–C3 Harness Capability Grading and C2 OpenAI-Compatible Proxy

**Status:** Accepted  
**Date:** 2026-12-06  
**Scope:** Phase 0 + Phase 1 (`ams.adapters`)

## Context

Different agent hosts expose vastly different control surfaces: static rule files (C0), lifecycle hooks (C1), HTTP model request proxies (C2), or full runtime sandboxes (C3). Pretending a prompt-only or proxy-only integration enforces unbypassable OS tool sandboxing creates dangerous governance illusions (**P0-2**).

## Decision

1. Standardize four ordered Harness capability levels: `C0 < C1 < C2 < C3`.
2. Implement `OpenAICompatProxyAdapter` at level **C2** supporting both deterministic `offline_echo` mode (for offline CI/tests) and real OpenAI-compatible `http` upstreams.
3. Require `OpenAICompatProxyAdapter` to declare `supports_request_proxy=True`, `supports_tool_interception=False`, `supports_l0_kernel_enforcement=False`, `supports_activation_steering=False`, and `enforcement_scope="c2_proxy_advisory_not_l0_kernel"`.
4. Reject `stream=True`, `min_level="C3"`, `require_tool_interception=True`, or `require_l0_kernel_enforcement=True` with `CapabilityUnsupportedError` (`strict=True`) or `DEGRADED` (`strict=False`).

## Consequences

- Phase 1 delivers a runnable wire-level Harness adapter that compiles feedback into declared context slots, accounts exact token/latency/cost usage, and filters disallowed tool calls in advisory scope.
- Capability negotiation guarantees honest failure or explicit degradation when callers require C3/L0 kernel guarantees.
