# AMS–AEGIS (Phase 0 + Phase 1 Compat MVP)

**AMS–AEGIS** is the foundation of an Agent Management System (AMS) governed by an L0–L4 AEGIS trusted execution boundary. This repository implements **Phase 0** (Management Protocol v0.1, Management as Code [MaC] schemas, dual-track Compat/Native adapter contracts, C0–C3 Harness capability grading, Architecture Decision Records, and standalone AEGIS L0–L4 compatibility review) and **Phase 1 Compat MVP** (external state dynamics, deterministic 5-part feedback compiler, basic organization coordination, hash-chained observability, C2 OpenAI-compatible proxy Harness adapter, and CLI).

> **Scope Boundary:** This release implements **AMS Compat** only (`track = "compat"`). **AMS Native** hidden-layer activation steering (`track = "native"`) is explicitly unsupported in Phase 1 and fails/rejects with `CapabilityUnsupportedError`.

## Architecture Overview (L0–L4)

- **L4 Management Policy (`ams.mac`)**: Declarative MaC v0.1 YAML/JSON specs, SemVer, Draft 2020-12 JSON Schema + semantic validation, structural privilege-widening diff, SQLite snapshotting and rollback.
- **L3 Social & Organization (`ams.org`)**: Role definitions, deterministic inter-role message routing, non-self verification coordination, and L0 budget checks.
- **L2 Individual External State (`ams.state`)**: Per-agent external management state `h(t)`, feedback history, relationship score, exponential idle decay, and append-only snapshot/rollback.
- **L1 Model Adaptation (`ams.compiler`, `ams.adapters`)**: Deterministic 5-part `FeedbackPacket` compiler (byte-identical factual payload across `supportive`/`neutral`/`critical` modes) and a runnable `C2` OpenAI-compatible HTTP/offline proxy adapter (`OpenAICompatProxyAdapter`).
- **L0 Trusted Execution / AEGIS (`ams.aegis`)**: Structural isolation of tool authorization, hard resource/token/latency/cost/step budgets, policy-directive subset containment, shared policy-leakage scanning, evidence provenance checks, and self-reported emotion stripping.
- **Cross-Layer Observability (`ams.observability`)**: Append-only SHA-256 hash-chained SQLite + JSONL audit trail with chain verification.

## Quick Start

Requires Python `>=3.13` and `uv`.

```powershell
uv sync
```

### Verify Lint, Format, and Test Suite

```powershell
uv run ruff check src tests
uv run ruff format --check src tests
uv run pytest -q
```

### CLI Commands

```powershell
# Inspect CLI help
uv run ams --help
uv run python -m ams --help

# Validate MaC specs (cwd-independent via packaged JSON schemas)
uv run ams mac validate examples/mac/valid_team.yaml
uv run ams mac validate examples/mac/invalid_privilege_escalation.yaml

# Diff two MaC versions with security impact classification
uv run ams mac diff examples/mac/valid_team.yaml examples/mac/valid_team_v2.yaml

# Export packaged JSON Schemas (Draft 2020-12)
uv run ams mac export-schemas --out-dir schemas

# Snapshot and rollback MaC specs
uv run ams mac snapshot examples/mac/valid_team.yaml --data-dir .ams_data --reason "baseline"
uv run ams mac rollback <snapshot_id> --data-dir .ams_data

# Inspect and snapshot per-agent external state
uv run ams state show worker_1 --data-dir .ams_data
uv run ams state snapshot --data-dir .ams_data --reason "checkpoint"
uv run ams state rollback <snapshot_id> --data-dir .ams_data

# Inspect declared adapter capabilities
uv run ams capabilities --adapter c2-proxy
uv run ams capabilities --adapter native-stub

# Verify and summarize append-only audit logs
uv run ams audit verify --data-dir .ams_data
uv run ams audit summary --data-dir .ams_data --run-id <run_id>

# Serve the C2 OpenAI-compatible proxy locally
uv run ams proxy serve --config examples/mac/valid_team.yaml --data-dir .ams_data --host 127.0.0.1 --port 8080
```

## Documentation

- [Management Protocol v0.1](docs/protocol/management-protocol-v0.1.md)
- [Standalone AEGIS Compatibility & Boundary Review](docs/aegis-compatibility-review.md)
- [ADR-0001: Python + uv Compat Stack](docs/adr/ADR-0001-python-uv-compat-stack.md)
- [ADR-0002: MaC Schema Versioning and Rollback](docs/adr/ADR-0002-mac-schema-versioning-and-rollback.md)
- [ADR-0003: Dual-Track Compat/Native Boundary](docs/adr/ADR-0003-dual-track-compat-native-boundary.md)
- [ADR-0004: C0–C3 Harness Grading and C2 Proxy](docs/adr/ADR-0004-c0-c3-harness-grading-and-c2-proxy.md)
- [ADR-0005: AEGIS L0–L4 Isolation Invariants](docs/adr/ADR-0005-aegis-l0-l4-isolation-invariants.md)

## License

MIT — see [LICENSE](LICENSE).
