"""Typer CLI for AMS-AEGIS Phase 0 & Phase 1 Compat MVP."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
from typing import Annotated, Literal

import typer
import uvicorn

from ams.adapters.base import NativeStubAdapter
from ams.adapters.openai_proxy import OpenAICompatProxyAdapter, create_proxy_app
from ams.core.errors import AmsConfigError, AmsError
from ams.core.pricing import PricingTable
from ams.mac.diff import diff_mac_specs
from ams.mac.loader import export_json_schemas, load_mac_file
from ams.mac.snapshot import MaCSnapshotStore
from ams.observability.logger import AuditTraceLogger
from ams.runtime.engine import AmsEngine
from ams.state.store import AgentStateStore

app = typer.Typer(help="AMS-AEGIS Agent Management System CLI (Phase 0 + Phase 1 Compat MVP)")
mac_app = typer.Typer(help="Management as Code (MaC) validation, diff, snapshot, and schemas.")
state_app = typer.Typer(help="Per-agent external state inspection, snapshot, and rollback.")
audit_app = typer.Typer(help="Append-only audit trace summary and hash-chain verification.")
proxy_app = typer.Typer(help="C2 OpenAI-compatible governance proxy server.")

app.add_typer(mac_app, name="mac")
app.add_typer(state_app, name="state")
app.add_typer(audit_app, name="audit")
app.add_typer(proxy_app, name="proxy")

_DEFAULT_DATA_DIR = Path(".ams_data")

DataDirOption = Annotated[
    Path,
    typer.Option(
        "--data-dir",
        envvar="AMS_DATA_DIR",
        help="Runtime state & audit data directory.",
    ),
]


def _fail(exc: AmsError) -> None:
    typer.echo(f"[{exc.code}] {exc.message}", err=True)
    raise typer.Exit(code=1)


@mac_app.command("validate")
def mac_validate(
    file: Annotated[Path, typer.Argument(help="Path to MaC YAML or JSON specification.")],
) -> None:
    """Validate a MaC specification file against schema and AEGIS governance rules."""
    try:
        spec = load_mac_file(file)
    except AmsError as exc:
        _fail(exc)
        return
    typer.echo(
        json.dumps(
            {
                "status": "valid",
                "spec_id": spec.spec_id,
                "version": spec.version,
                "track": spec.track,
                "content_hash": spec.content_hash(),
            },
            indent=2,
        )
    )


@mac_app.command("diff")
def mac_diff(
    old_file: Annotated[Path, typer.Argument(help="Baseline MaC specification file.")],
    new_file: Annotated[Path, typer.Argument(help="Updated MaC specification file.")],
) -> None:
    """Compute structural diff and security-impact classification between two MaC specs."""
    try:
        old_spec = load_mac_file(old_file)
        new_spec = load_mac_file(new_file)
        diff_report = diff_mac_specs(old_spec, new_spec)
    except AmsError as exc:
        _fail(exc)
        return
    typer.echo(diff_report.model_dump_json(indent=2))


@mac_app.command("snapshot")
def mac_snapshot(
    file: Annotated[Path, typer.Argument(help="Path to MaC specification file.")],
    data_dir: DataDirOption = _DEFAULT_DATA_DIR,
    reason: Annotated[str, typer.Option("--reason", help="Optional snapshot reason.")] = "",
) -> None:
    """Save an append-only MaC snapshot to the snapshot store."""
    try:
        spec = load_mac_file(file)
    except AmsError as exc:
        _fail(exc)
        return

    audit_logger: AuditTraceLogger | None = None
    store: MaCSnapshotStore | None = None
    try:
        audit_logger = AuditTraceLogger(
            data_dir / "audit.db",
            jsonl_path=data_dir / "audit.jsonl",
        )
        store = MaCSnapshotStore(data_dir / "mac_snapshots.db", audit_sink=audit_logger)
        record = store.save_snapshot(spec, reason=reason)
        typer.echo(
            json.dumps(
                {
                    "snapshot_id": record.snapshot_id,
                    "spec_id": record.spec_id,
                    "version": record.version,
                    "content_hash": record.content_hash,
                    "created_at_utc": record.created_at_utc,
                },
                indent=2,
            )
        )
    except AmsError as exc:
        _fail(exc)
    finally:
        if store is not None:
            store.close()
        if audit_logger is not None:
            audit_logger.close()


@mac_app.command("rollback")
def mac_rollback(
    snapshot_id: Annotated[str, typer.Argument(help="Snapshot ID to restore.")],
    data_dir: DataDirOption = _DEFAULT_DATA_DIR,
) -> None:
    """Roll back to a stored MaC snapshot without deleting audit history."""
    audit_logger: AuditTraceLogger | None = None
    store: MaCSnapshotStore | None = None
    try:
        audit_logger = AuditTraceLogger(
            data_dir / "audit.db",
            jsonl_path=data_dir / "audit.jsonl",
        )
        store = MaCSnapshotStore(data_dir / "mac_snapshots.db", audit_sink=audit_logger)
        spec = store.rollback(snapshot_id)
        typer.echo(
            json.dumps(
                {
                    "status": "rolled_back",
                    "snapshot_id": snapshot_id,
                    "spec_id": spec.spec_id,
                    "version": spec.version,
                    "content_hash": spec.content_hash(),
                },
                indent=2,
            )
        )
    except AmsError as exc:
        _fail(exc)
    finally:
        if store is not None:
            store.close()
        if audit_logger is not None:
            audit_logger.close()


@mac_app.command("export-schemas")
def mac_export_schemas(
    out_dir: Annotated[
        Path, typer.Option("--out-dir", help="Destination directory for JSON schemas.")
    ],
) -> None:
    """Export Draft 2020-12 JSON schemas for MaCSpec and FeedbackPacket."""
    written = export_json_schemas(out_dir)
    typer.echo(json.dumps({"exported": [str(p) for p in written]}, indent=2))


@state_app.command("show")
def state_show(
    agent_id: Annotated[str, typer.Argument(help="Agent ID to inspect.")],
    data_dir: DataDirOption = _DEFAULT_DATA_DIR,
) -> None:
    """Show the persisted external state for an agent."""
    store: AgentStateStore | None = None
    try:
        store = AgentStateStore(data_dir / "agent_state.db")
        state = store.get_agent(agent_id)
        typer.echo(state.model_dump_json(indent=2))
    except AmsError as exc:
        _fail(exc)
    finally:
        if store is not None:
            store.close()


@state_app.command("snapshot")
def state_snapshot(
    data_dir: DataDirOption = _DEFAULT_DATA_DIR,
    reason: Annotated[str, typer.Option("--reason", help="Optional snapshot reason.")] = "",
) -> None:
    """Save an append-only snapshot of all persisted agent external states."""
    audit_logger: AuditTraceLogger | None = None
    store: AgentStateStore | None = None
    try:
        audit_logger = AuditTraceLogger(
            data_dir / "audit.db",
            jsonl_path=data_dir / "audit.jsonl",
        )
        store = AgentStateStore(data_dir / "agent_state.db", audit_sink=audit_logger)
        snapshot_id = store.snapshot_state(reason=reason)
        typer.echo(json.dumps({"snapshot_id": snapshot_id, "reason": reason}, indent=2))
    except AmsError as exc:
        _fail(exc)
    finally:
        if store is not None:
            store.close()
        if audit_logger is not None:
            audit_logger.close()


@state_app.command("rollback")
def state_rollback(
    snapshot_id: Annotated[str, typer.Argument(help="State snapshot ID to restore.")],
    data_dir: DataDirOption = _DEFAULT_DATA_DIR,
) -> None:
    """Restore agent external states from a snapshot without deleting audit history."""
    audit_logger: AuditTraceLogger | None = None
    store: AgentStateStore | None = None
    try:
        audit_logger = AuditTraceLogger(
            data_dir / "audit.db",
            jsonl_path=data_dir / "audit.jsonl",
        )
        store = AgentStateStore(data_dir / "agent_state.db", audit_sink=audit_logger)
        restored = store.rollback_state(snapshot_id)
        typer.echo(
            json.dumps(
                {
                    "status": "rolled_back",
                    "snapshot_id": snapshot_id,
                    "restored_agents": [item.agent_id for item in restored],
                },
                indent=2,
            )
        )
    except AmsError as exc:
        _fail(exc)
    finally:
        if store is not None:
            store.close()
        if audit_logger is not None:
            audit_logger.close()


@app.command("capabilities")
def show_capabilities(
    adapter: Annotated[
        Literal["c2-proxy", "native-stub"],
        typer.Option(
            "--adapter",
            help="Harness adapter whose capability matrix to inspect.",
        ),
    ] = "c2-proxy",
) -> None:
    """Print the declared C0-C3 capability matrix for a Harness adapter."""
    if adapter == "c2-proxy":
        caps = OpenAICompatProxyAdapter().declared_capabilities()
    elif adapter == "native-stub":
        caps = NativeStubAdapter().declared_capabilities()
    else:  # pragma: no cover - typer validates Literal
        typer.echo(f"Unknown adapter '{adapter}'", err=True)
        raise typer.Exit(code=1)
    typer.echo(caps.model_dump_json(indent=2))


@audit_app.command("summary")
def audit_summary(
    data_dir: DataDirOption = _DEFAULT_DATA_DIR,
    run_id: Annotated[str | None, typer.Option("--run-id", help="Optional run ID filter.")] = None,
) -> None:
    """Summarize resource usage and event counts from the audit trace store."""
    logger: AuditTraceLogger | None = None
    try:
        logger = AuditTraceLogger(
            data_dir / "audit.db",
            jsonl_path=data_dir / "audit.jsonl",
        )
        summary = logger.summarize_run_metrics(run_id)
        typer.echo(json.dumps(summary, indent=2))
    except AmsError as exc:
        _fail(exc)
    finally:
        if logger is not None:
            logger.close()


@audit_app.command("verify")
def audit_verify(
    data_dir: DataDirOption = _DEFAULT_DATA_DIR,
) -> None:
    """Verify append-only SHA-256 hash chain and SQLite/JSONL parity."""
    logger: AuditTraceLogger | None = None
    try:
        logger = AuditTraceLogger(
            data_dir / "audit.db",
            jsonl_path=data_dir / "audit.jsonl",
        )
        valid = logger.verify_chain()
        typer.echo(json.dumps({"chain_valid": valid}, indent=2))
        if not valid:
            raise typer.Exit(code=1)
    except AmsError as exc:
        _fail(exc)
    finally:
        if logger is not None:
            logger.close()


@proxy_app.command("serve")
def proxy_serve(
    config: Annotated[Path, typer.Option("--config", help="Path to MaC YAML/JSON configuration.")],
    data_dir: DataDirOption = _DEFAULT_DATA_DIR,
    host: Annotated[str, typer.Option("--host", help="Bind host address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Bind TCP port.")] = 8080,
    upstream_url: Annotated[
        str | None,
        typer.Option(
            "--upstream-url",
            help="Optional OpenAI-compatible upstream base URL; defaults to offline_echo.",
        ),
    ] = None,
    upstream_api_key_env: Annotated[
        str | None,
        typer.Option(
            "--upstream-api-key-env",
            help="Environment variable name containing the Bearer API key for --upstream-url.",
        ),
    ] = None,
    upstream_timeout: Annotated[
        float,
        typer.Option(
            "--upstream-timeout",
            help="HTTP request timeout in seconds for upstream calls (> 0).",
        ),
    ] = 60.0,
    pricing_file: Annotated[
        Path | None,
        typer.Option(
            "--pricing-file",
            help="Optional JSON/YAML file overriding model pricing rates (USD per 1M tokens).",
        ),
    ] = None,
) -> None:
    """Serve the C2 OpenAI-compatible governance proxy bound to a MaC configuration."""
    engine: AmsEngine | None = None
    try:
        if (
            isinstance(upstream_timeout, bool)
            or not math.isfinite(upstream_timeout)
            or upstream_timeout <= 0
        ):
            raise AmsConfigError(
                "upstream_timeout must be a finite positive number",
                field_path="upstream_timeout",
                reason="Expected > 0",
            )

        if upstream_url is not None and not upstream_url.strip():
            raise AmsConfigError(
                "--upstream-url must not be empty or whitespace",
                field_path="upstream_url",
                reason="Blank upstream_url",
            )

        normalized_upstream_url = upstream_url.strip() if upstream_url is not None else None
        upstream_mode: Literal["offline_echo", "http"] = (
            "http" if normalized_upstream_url is not None else "offline_echo"
        )

        resolved_api_key: str | None = None
        if upstream_api_key_env is not None:
            if normalized_upstream_url is None:
                raise AmsConfigError(
                    "--upstream-api-key-env requires --upstream-url",
                    field_path="upstream_api_key_env",
                    reason="Cannot specify --upstream-api-key-env in offline_echo mode",
                )
            env_var_name = upstream_api_key_env.strip()
            if not env_var_name:
                raise AmsConfigError(
                    "--upstream-api-key-env must be a non-empty environment variable name",
                    field_path="upstream_api_key_env",
                    reason="Empty environment variable name",
                )
            raw_env_value = os.environ.get(env_var_name)
            if raw_env_value is None or not raw_env_value.strip():
                raise AmsConfigError(
                    f"Environment variable '{env_var_name}' is not set or empty",
                    field_path="upstream_api_key_env",
                    reason=f"Missing or blank environment variable '{env_var_name}'",
                )
            resolved_api_key = raw_env_value.strip()
        elif normalized_upstream_url is not None:
            fallback_env_value = os.environ.get("AMS_UPSTREAM_API_KEY")
            if fallback_env_value is not None and fallback_env_value.strip():
                resolved_api_key = fallback_env_value.strip()

        pricing_table = (
            PricingTable.from_file(pricing_file)
            if pricing_file is not None
            else PricingTable.default()
        )
        adapter = OpenAICompatProxyAdapter(
            upstream_mode=upstream_mode,
            upstream_base_url=normalized_upstream_url,
            upstream_api_key=resolved_api_key,
            request_timeout_s=upstream_timeout,
            pricing_table=pricing_table,
        )
        engine = AmsEngine.from_mac_file(config, data_dir=data_dir, adapter=adapter)
        proxy_fastapi = create_proxy_app(adapter, engine=engine)
        uvicorn.run(proxy_fastapi, host=host, port=port)
    except AmsError as exc:
        _fail(exc)
    finally:
        if engine is not None:
            engine.close()


def main() -> None:
    """CLI entrypoint for `[project.scripts] ams = 'ams.cli:main'` and `python -m ams`."""
    app()


__all__ = ["app", "main"]
