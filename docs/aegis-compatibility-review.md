# Standalone AEGIS L0–L4 Compatibility & Boundary Review

**Status:** Phase 0 Baseline Review  
**Target Repository:** `d:\#2\ams-aegis`  
**External AEGIS Assumption:** None (standalone L0 gate implemented in `ams.aegis` with typed integration ports)

## 1. Review Objective

No pre-existing external AEGIS repository is present in the workspace. This review establishes:
1. A standalone, enforceable L0 AEGIS boundary inside `src/ams/aegis/gate.py`.
2. Clean integration ports (`AegisPolicyPort`, `AuditEventSink`) so a future external AEGIS runtime can plug in without rewriting L1–L4 logic.
3. Explicit C0–C3 enforcement honesty so Compat C2 proxies never masquerade as unbypassable OS/kernel sandboxes.
4. A 1-to-1 mapping from Manifesto Section 6.4's candidate `ams/` layout to the packaged `src/ams/` layout.

## 2. L0–L4 Isolation Boundaries

### 2.1 Dependency & Authority Direction

```text
L4 (ams.mac)      ──► L0 (ams.aegis) + core (ams.core)
L3 (ams.org)      ──► L0 (ams.aegis) + L2 types + core
L2 (ams.state)    ──► core (ams.core)
L1 (ams.compiler) ──► L0 (ams.aegis) + core
L1 (ams.adapters) ──► L0 (ams.aegis) + L1 compiler + observability + core
Cross-layer       ──► ams.observability (implements AuditEventSink)
```

- **Upward/Lateral Prohibition:** L0 (`ams.aegis`) imports ONLY `ams.core` and standard/Pydantic libraries. L0 NEVER imports `ams.state`, `ams.compiler`, `ams.org`, `ams.adapters`, or `ams.mac`.
- **Structural Parameter Exclusion (I1):** `AegisExecutionGate.authorize_tool_call(envelope, tool_name, args=None, ...)` accepts neither `FeedbackVector`, `AgentExternalState`, `relationship_score`, nor `StyleMode`. Affective state cannot influence tool authorization even accidentally.
- **Narrowing-Only Directives (I2):** `PolicyDirective` instances inside `FeedbackPacket` can narrow `allowed_tools_subset` (must be subset of `envelope.allowed_tools`) or `max_tokens_override` (must be `<= envelope.hard_budget.max_total_tokens`). Any widening raises `AegisViolationError`.

### 2.2 Integration Ports for External AEGIS Systems

- **`AegisPolicyPort` (`ams.aegis.gate`):** Runtime-checkable `Protocol` defining `authorize_tool_call`, `check_budget`, `validate_policy_directive_isolation`, `verify_evidence_integrity`, and `strip_model_self_reported_emotion`. External AEGIS engines can satisfy this protocol directly.
- **`AuditEventSink` (`ams.core.types`):** Runtime-checkable `Protocol` decouples `MaCSnapshotStore` and `AgentStateStore` from concrete audit storage while guaranteeing append-only event emission.

## 3. Honest C0–C3 Governance Boundaries

| Control Surface | C0 Static | C1 Hook | C2 Proxy (Phase 1 MVP) | C3 Deep Harness |
|---|---|---|---|---|
| Prompt slot compilation | Static text | Turn hooks | Wire-level HTTP request injection | Native runtime |
| Token/latency accounting | Unavailable | Host-dependent | Exact wire usage + post-flight `check_budget` | Exact runtime |
| Tool-call governance | None | Hook-dependent | **Advisory only:** filters `assistant_message.tool_calls` (`c2_proxy_advisory_not_l0_kernel`) | Pre/post tool execution sandbox |
| Unbypassable L0 kernel | No | No | **No** (`supports_l0_kernel_enforcement=False`) | Yes (when wired to L0 sandbox) |

In Phase 1, `OpenAICompatProxyAdapter` operates at **C2**. If a caller requests `require_tool_interception=True`, `require_l0_kernel_enforcement=True`, `min_level="C3"`, or `track="native"`, capability negotiation explicitly fails (`strict=True`) or returns `DEGRADED`/`REJECTED` (`strict=False`).

## 4. Manifesto Section 6.4 Layout Mapping (`ams/` → `src/ams/`)

To support standard Python packaging (`hatchling`), editable/installed CLI entrypoints (`ams`), and cwd-independent JSON Schema loading via `importlib.resources`, the Manifesto's candidate `ams/` layout maps 1-to-1 to `src/ams/`:

| Manifesto Candidate Path | Repository Path | Responsibility |
|---|---|---|
| `ams/core/` | `src/ams/core/` | Shared types, `MaCSpec`, `FeedbackVector`, `FeedbackPacket`, errors, `AuditEventSink` |
| `ams/aegis/` | `src/ams/aegis/` | L0 `AegisExecutionGate`, `AegisPolicyPort`, `scan_policy_leakage` |
| `ams/mac/` | `src/ams/mac/` | MaC loader, validator, diff, snapshot/rollback, packaged JSON schemas |
| `ams/state/` | `src/ams/state/` | L2 external state dynamics (`h(t)`, decay) and SQLite store |
| `ams/compiler/` | `src/ams/compiler/` | L1 deterministic 5-part feedback compiler and templates |
| `ams/org/` | `src/ams/org/` | L3 role routing, verification coordination, budget check delegation |
| `ams/observability/` | `src/ams/observability/` | Hash-chained SQLite + JSONL `AuditTraceLogger` |
| `ams/adapters/` | `src/ams/adapters/` | Dual-track contract, `NativeStubAdapter`, `OpenAICompatProxyAdapter` |
| `ams/runtime/` | `src/ams/runtime/` | Integrated `AmsEngine` orchestrator |
| `ams/cli.py` | `src/ams/cli.py`, `src/ams/__main__.py` | Typer CLI (`ams ...` and `python -m ams ...`) |
