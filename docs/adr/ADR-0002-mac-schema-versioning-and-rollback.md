# ADR-0002: MaC Schema Versioning, Structural Diff, and Append-Only Rollback

**Status:** Accepted  
**Date:** 2026-12-06  
**Scope:** Phase 0 + Phase 1 (`ams.mac`)

## Context

Management as Code (MaC) treats agent team roles, AEGIS envelopes, intervention toggles, and harness targets as versioned, auditable artifacts. Changes to management policies can accidentally widen permissions or weaken verification rules.

## Decision

1. Require `ams_protocol_version = "0.1"`, strict SemVer `version` (`^\d+\.\d+\.\d+$`), and deterministic `MaCSpec.content_hash()` (SHA-256 over canonical sorted JSON).
2. Validate MaC files against Draft 2020-12 JSON Schema (`mac-v0.1.schema.json`) AND semantic/governance rules (referential integrity, strict-mode provenance/verification enforcement, `scan_policy_leakage`).
3. Implement `diff_mac_specs(old, new)` with explicit `security_impact` classification: `"widening"`, `"narrowing"`, or `"none"`.
4. Store snapshots in append-only SQLite tables (`mac_snapshots`, `mac_snapshot_history`). Rollback restores the target `MaCSpec` while appending a `"rollback"` history event and notifying `AuditEventSink`; prior history rows are never deleted.

## Consequences

- Privilege-widening edits are surfaced programmatically before deployment.
- Rollback is deterministic and non-destructive to the audit trail (Invariant **I8** / **P1-2**).
