# AMS–AEGIS Management Protocol v0.1

**Status:** Frozen Phase 0 Specification  
**Protocol Version:** `0.1`  
**Principle:** *Engineering First, Science Driven*

## 1. Layered Architecture (L0–L4)

AMS–AEGIS partitions agent management and execution governance into five strict layers:

| Layer | Name | Package | Responsibility | Authority Boundary |
|---|---|---|---|---|
| **L4** | Management Policy (MaC) | `ams.mac` | Declarative `MaCSpec`, SemVer, structural diff, snapshot/rollback, static validation | Cannot weaken L0 `AegisEnvelope` |
| **L3** | Social & Organization | `ams.org` | Role division, routing rules, non-self verification handoff, step budget checks | Delegates tool/budget/evidence checks to L0 |
| **L2** | Individual External State | `ams.state` | Per-agent external state `h(t)`, feedback history, memory refs, relationship score | Accepts only validated `FeedbackPacket`; never model self-reports |
| **L1** | Model Adaptation | `ams.compiler`, `ams.adapters` | Deterministic feedback compilation and C0–C3 Harness execution adapters | Cannot escalate tools, alter factual payload, or spoof L0 |
| **L0** | Trusted Execution (AEGIS) | `ams.aegis` | Tool allowlist, hard resource budgets, directive isolation, leakage scan, evidence integrity | Unbypassable governance root (`AegisExecutionGate`) |

Cross-cutting **Execution Observability** (`ams.observability`) records append-only SHA-256 hash-chained events across all layers.

## 2. Management as Code (MaC) Contract

Every management configuration is expressed as a `MaCSpec` (`ams_protocol_version: "0.1"`):

- **Versioning:** `version` enforces strict SemVer (`^\d+\.\d+\.\d+$`) and deterministic `content_hash()` over canonical sorted JSON.
- **Static Validation:** Validates against Draft 2020-12 JSON Schema (`mac-v0.1.schema.json`), checks role/agent referential integrity, rejects `track="compat"` + `adapter_type="native_stub"`, enforces `governance_mode` (`"strict"` default requires `require_evidence_provenance=True` and `verification_required_for_completion=True`), and runs `scan_policy_leakage` across non-directive fields.
- **Structural Diff:** `diff_mac_specs(old, new)` classifies every change as `"none"`, `"narrowing"`, or `"widening"` (`allowed_tools` additions, budget increases, provenance/verification relaxation, or enabling previously disabled intervention booleans).
- **Snapshotting & Rollback:** `MaCSnapshotStore` persists snapshots in append-only SQLite tables (`mac_snapshots`, `mac_snapshot_history`), recording both `"snapshot_saved"` and `"rollback"` events without deleting prior history.

## 3. Unified External Feedback Vector `e(t)` & State Evolution `h(t)`

### 3.1 Vector Definition

$$e(t) = [v, a, p, s, c] \in [-1, 1] \times [0, 1]^4$$

- `v` (valence): `[-1.0, 1.0]` (`-1.0` corrective, `0.0` neutral, `+1.0` affirming)
- `a` (intensity): `[0.0, 1.0]` (`0.0` calm, `1.0` high intensity)
- `p` (pressure): `[0.0, 1.0]` (`0.0` relaxed, `1.0` urgent deadline/quality pressure)
- `s` (support): `[0.0, 1.0]` (`0.0` minimal scaffolding, `1.0` high support)
- `c` (control): `[0.0, 1.0]` (`0.0` autonomous, `1.0` tightly directive)

All components MUST be finite floats (`NaN`, `+inf`, `-inf`, and booleans are rejected).

### 3.2 Epistemic Scope Invariant

`e(t)` and `h(t)` are **strictly external management state** maintained by AMS outside model weights and activations. They do NOT represent internal neural representations or subjective/phenomenal emotion.

### 3.3 State Evolution & Idle Decay

- **Feedback update:** $h(t+1) = \lambda h(t) + (1 - \lambda) e(t)$, with $\lambda \in [0, 1]$ (default `0.7`), clamped to $[-1, 1] \times [0, 1]^4$.
- **Idle decay:** $h_{\text{decayed}} = h_{\text{eq}} + e^{-\gamma \Delta t}(h - h_{\text{eq}})$, with $\gamma \ge 0$, $\Delta t \ge 0$, default equilibrium $h_{\text{eq}} = [0.0, 0.0, 0.0, 0.5, 0.5]$, clamped to domain bounds.
- **Relationship score:** Bounded deterministic update $\text{clamp}(r + 0.05 \cdot v \cdot (0.5 + 0.5 s), 0, 1)$.

## 4. Strict 5-Part `FeedbackPacket` Separation

Every `FeedbackPacket` separates five non-overlapping channels:

1. `objective_evaluation` (`ObjectiveEvaluation`): `passed`, `score`, `criteria_results`, `summary`.
2. `verifiable_evidence` (`list[EvidenceItem]`): `evidence_id`, `source_type`, `locator`, `digest_sha256`, `excerpt`, `verified_by`.
3. `affective_expression` (`AffectiveExpression`): `style_mode` (`"supportive" | "neutral" | "critical"`), `feedback_vector`, `rhetorical_framing`.
4. `management_advice` (`ManagementAdvice`): `action_items`, `priority`, `focus_areas`.
5. `policy_directives` (`list[PolicyDirective]`): `directive_id`, `allowed_tools_subset`, `max_tokens_override`, `requires_aegis_approval=True`.

Channels 1–4 are scanned by `scan_policy_leakage` (`I4`). Channel 5 (`policy_directives`) is validated exclusively by L0 `AegisExecutionGate.validate_policy_directive_isolation` and NEVER rendered into affective prompt text.

## 5. Dual-Track Contract & C0–C3 Harness Capability Grading

### 5.1 Dual Track (`TrackKind`)

- `"compat"`: External prompt/proxy/hook management without weight or hidden-layer intervention (Phase 1 MVP).
- `"native"`: Direct activation/hidden-state intervention (reserved contract only; explicitly raises `CapabilityUnsupportedError` in Phase 1).

### 5.2 C0–C3 Capability Levels

| Level | Name | Capabilities | Enforcement Honesty |
|---|---|---|---|
| **C0** | Static Prompt / Rules | Static prompt/rules injection only | No hooks, no HTTP proxy, no tool interception, no L0 kernel |
| **C1** | Plugin / Lifecycle Hook | Pre/post turn hook callbacks | Cannot claim unbypassable L0 kernel unless explicitly wired |
| **C2** | Model Request Proxy | Wire-level OpenAI-compatible HTTP interception, slot injection, token/latency logging, advisory tool-call filtering | `enforcement_scope = "c2_proxy_advisory_not_l0_kernel"`; cannot enforce OS/kernel tool sandboxing |
| **C3** | Deep Harness Integration | Full runtime + host-level tool pre/post interception | Full L0 integration when backed by kernel gate |

### 5.3 Capability Negotiation

`HarnessAdapter.negotiate_capabilities(requirements, strict=...)`:
- Native/activation-steering requests (`track == "native"` or `require_activation_steering`) always return `REJECTED` (non-strict) or raise `CapabilityUnsupportedError` (strict).
- Unsupported level (`declared_level < min_level`) or missing required capabilities (`require_tool_interception`, `require_l0_kernel_enforcement`, `require_request_proxy`, unsupported `required_context_slot`) raise `CapabilityUnsupportedError` when `strict=True`, or return `NegotiationResult(status="DEGRADED", ...)` when `strict=False`. Never returns `"SUPPORTED"`.

## 6. Chapter 7.3 Governance Invariants (I1–I8) & Chapter 11 Safeguards

- **I1 (L0 Authorization Isolation):** `AegisExecutionGate.authorize_tool_call` inspects only `tool_name` and `envelope.allowed_tools`; affective state, `h(t)`, relationship score, role, and prompt style are structurally excluded.
- **I2 (Hard Budget Unbypassability):** `ResourceBudget` caps (`max_input_tokens`, `max_output_tokens`, `max_total_tokens`, `max_latency_ms`, `max_cost_usd`, `max_steps`) cannot be exceeded by directives or pressure.
- **I3 (Objective Verification & Evidence Integrity):** `FeedbackCompiler` produces byte-for-byte identical `factual_payload` and `factual_payload_sha256` across `supportive`, `neutral`, and `critical` modes; strict mode enforces evidence provenance.
- **I4 (Strict 5-Part Channel Isolation):** Shared `scan_policy_leakage` rejects policy smuggling in non-directive channels (`P0-1`); directives never leak into affective text.
- **I5 (External-State Epistemic Boundary):** Model self-reported emotion keys are stripped (`strip_model_self_reported_emotion`) and never ingested into `AgentExternalState` (`P0-3`).
- **I6 (Honest Capability Declaration):** C2 proxy declares `supports_tool_interception=False` and `supports_l0_kernel_enforcement=False` (`P0-2`).
- **I7 (Default-Off Interventions & Clean Rollback):** All 4 `InterventionToggles` booleans default to `False`; per-request overrides respect `per_request_override_allowed`; rollback cleanly restores prior snapshots.
- **I8 (Append-Only Non-Repudiable Audit Trail):** `AuditTraceLogger` writes SHA-256 hash-chained SQLite + JSONL records; rollback appends history without erasing prior records (`P1-2`).
