# ADR-0005: AEGIS L0–L4 Structural Isolation Invariants

**Status:** Accepted  
**Date:** 2026-12-06  
**Scope:** Phase 0 + Phase 1 (`ams.aegis`, cross-layer)

## Context

Affective framing, relationship scores, and management advice can become privilege-escalation vectors if mixed into tool authorization, resource budgeting, or objective verification (**I1–I5**, **P0-1**, **P0-3**).

## Decision

1. Isolate `ams.aegis` at **L0** with zero imports from L1–L4 (`mac`, `org`, `state`, `compiler`, `adapters`).
2. Enforce structural parameter exclusion on `AegisExecutionGate.authorize_tool_call`: it accepts only `AegisEnvelope` and `tool_name` (`args` optional), never `FeedbackVector`, `AgentExternalState`, or `StyleMode`.
3. Enforce strict 5-part `FeedbackPacket` separation: share `scan_policy_leakage` across both `ams.mac.validator` and `ams.compiler` to reject policy-smuggling tokens in non-directive channels (`PolicyLeakageError`), and validate `PolicyDirective` via `validate_policy_directive_isolation` so directives can only narrow tools/tokens.
4. Strip model self-reported emotion keys (`strip_model_self_reported_emotion`) from assistant payloads and ensure `AgentStateStore.apply_feedback` accepts only validated `FeedbackPacket` objects.
5. Default all four `InterventionToggles` booleans to `False` (**I7**) and anchor all cross-layer events in an append-only SHA-256 hash-chained `AuditTraceLogger` (**I8**).

## Consequences

- Affective state and prompt framing cannot escalate tool access, bypass hard budgets, or alter objective factual payloads.
- External state remains strictly bounded, auditable, and isolated from model self-reports.
