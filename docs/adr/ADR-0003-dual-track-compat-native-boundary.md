# ADR-0003: Dual-Track Compat/Native Boundary

**Status:** Accepted  
**Date:** 2026-12-06  
**Scope:** Phase 0 + Phase 1 (`ams.core`, `ams.adapters`)

## Context

The AMS–AEGIS manifesto defines a dual-track evolution path: **AMS Compat** (external management over standard model APIs/harnesses) and **AMS Native** (direct hidden-layer activation or representation steering). Mixing unimplemented Native mechanisms into Phase 1 would violate scope discipline and risk false claims about internal model control.

## Decision

1. Include `TrackKind = Literal["compat", "native"]` and `supports_activation_steering: bool` in the shared protocol and `CapabilityMatrix` / `CapabilityRequirements` contracts.
2. Implement only **AMS Compat** (`track = "compat"`) in Phase 1.
3. Provide `NativeStubAdapter` (`track = "native"`, `supports_activation_steering = False`) that explicitly rejects Native steering requests with `CapabilityUnsupportedError` (strict) or `NegotiationResult(status="REJECTED")` (non-strict).
4. Forbid `track = "compat"` MaC specs from selecting `harness.adapter_type = "native_stub"`.

## Consequences

- Phase 0 contracts remain forward-compatible with future Native research tracks.
- Phase 1 cleanly separates external management state (`e(t)`, `h(t)`) from internal neural state and prevents silent fallback from Native to Compat.
