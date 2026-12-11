"""Integrated AMS-AEGIS runtime orchestration engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

from ams.adapters.base import HarnessTurnRequest, HarnessTurnResponse
from ams.adapters.openai_proxy import OpenAICompatProxyAdapter, _scrub_secret
from ams.aegis.gate import AegisExecutionGate
from ams.compiler.compiler import FeedbackCompiler
from ams.core.errors import AegisViolationError, PolicyLeakageError
from ams.core.types import (
    FeedbackPacket,
    InterventionOverride,
    InterventionToggles,
    MaCSpec,
    resolve_effective_toggles,
)
from ams.mac.loader import load_mac_file
from ams.mac.snapshot import MaCSnapshotStore
from ams.observability.logger import AuditTraceLogger
from ams.observability.models import TraceEvent
from ams.org.protocol import OrganizationCoordinator
from ams.state.store import AgentExternalState, AgentStateStore


class AmsEngine:
    """Integrated Phase 1 Compat MVP runtime coordinating L0-L4 components."""

    def __init__(
        self,
        spec: MaCSpec,
        *,
        data_dir: Path | str,
        adapter: OpenAICompatProxyAdapter | None = None,
    ) -> None:
        self.spec = spec
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.gate = AegisExecutionGate()
        self.compiler = FeedbackCompiler(gate=self.gate)
        self.toggles: InterventionToggles = spec.interventions.model_copy()

        self.audit_logger: AuditTraceLogger | None = None
        self.mac_store: MaCSnapshotStore | None = None
        self.state_store: AgentStateStore | None = None

        try:
            self.audit_logger = AuditTraceLogger(
                self.data_dir / "audit.db",
                jsonl_path=self.data_dir / "audit.jsonl",
            )
            self.mac_store = MaCSnapshotStore(
                self.data_dir / "mac_snapshots.db",
                audit_sink=self.audit_logger,
            )
            self.state_store = AgentStateStore(
                self.data_dir / "agent_state.db",
                audit_sink=self.audit_logger,
            )
            self.org = OrganizationCoordinator(
                spec.organization,
                spec.agents,
                gate=self.gate,
            )
            if adapter is None:
                self.adapter = OpenAICompatProxyAdapter(
                    upstream_mode="offline_echo",
                    gate=self.gate,
                    compiler=self.compiler,
                    audit_logger=self.audit_logger,
                )
            else:
                self.adapter = adapter
                if self.adapter._audit_logger is None:
                    self.adapter._audit_logger = self.audit_logger

            self.state_store.init_from_mac(spec)
        except Exception:
            self.close()
            raise

    @classmethod
    def from_mac_file(
        cls,
        mac_path: Path | str,
        *,
        data_dir: Path | str,
        adapter: OpenAICompatProxyAdapter | None = None,
    ) -> AmsEngine:
        """Load a validated MaCSpec from disk and instantiate AmsEngine."""
        spec = load_mac_file(mac_path)
        return cls(spec, data_dir=data_dir, adapter=adapter)

    def close(self) -> None:
        """Close all SQLite and file resources deterministically."""
        errors: list[Exception] = []
        for resource in (self.state_store, self.mac_store, self.audit_logger):
            if resource is not None:
                try:
                    resource.close()
                except Exception as exc:  # pragma: no cover - defensive teardown
                    errors.append(exc)
        self.state_store = None
        self.mac_store = None
        self.audit_logger = None
        if errors:
            raise errors[0]

    def __enter__(self) -> AmsEngine:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _require_audit(self) -> AuditTraceLogger:
        if self.audit_logger is None:
            raise RuntimeError("AmsEngine is closed")
        return self.audit_logger

    def _require_mac_store(self) -> MaCSnapshotStore:
        if self.mac_store is None:
            raise RuntimeError("AmsEngine is closed")
        return self.mac_store

    def _require_state_store(self) -> AgentStateStore:
        if self.state_store is None:
            raise RuntimeError("AmsEngine is closed")
        return self.state_store

    def _audit_policy_violation(
        self,
        *,
        run_id: str,
        task_id: str,
        agent_id: str,
        invariant_id: str | None,
        code: str,
        reason: str,
        field_path: str | None = None,
        phase: str = "engine",
    ) -> None:
        if self.audit_logger is None:
            return
        api_key = getattr(self.adapter, "upstream_api_key", None)
        safe_reason = _scrub_secret(reason, api_key)
        self.audit_logger.log_event(
            run_id,
            task_id,
            agent_id,
            "policy_violation",
            {
                "invariant_id": invariant_id,
                "code": code,
                "reason": safe_reason,
                "field_path": field_path,
                "phase": phase,
                "run_id": run_id,
                "task_id": task_id,
                "agent_id": agent_id,
            },
        )

    def apply_feedback(
        self,
        agent_id: str,
        packet: FeedbackPacket,
        *,
        task_id: str,
        run_id: str | None = None,
        toggle_override: InterventionOverride | None = None,
    ) -> AgentExternalState:
        """Validate evidence, directives, leakage, and apply feedback to agent state."""
        state_store = self._require_state_store()
        resolved_run_id = run_id or "engine"
        if not self.gate.verify_evidence_integrity(
            packet.verifiable_evidence,
            require_provenance=self.spec.aegis_envelope.require_evidence_provenance,
        ):
            reason = "Missing or invalid verifiable evidence provenance"
            self._audit_policy_violation(
                run_id=resolved_run_id,
                task_id=task_id,
                agent_id=agent_id,
                invariant_id="I3",
                code="INVALID_EVIDENCE",
                reason=reason,
                field_path="verifiable_evidence",
                phase="apply_feedback",
            )
            raise AegisViolationError(
                "Evidence integrity verification failed for FeedbackPacket",
                invariant_id="I3",
                field_path="verifiable_evidence",
                reason=reason,
                code="INVALID_EVIDENCE",
            )

        try:
            effective_toggles = resolve_effective_toggles(self.toggles, toggle_override)
        except AegisViolationError as exc:
            self._audit_policy_violation(
                run_id=resolved_run_id,
                task_id=task_id,
                agent_id=agent_id,
                invariant_id=exc.invariant_id,
                code=exc.code,
                reason=exc.reason or exc.message,
                field_path=exc.field_path,
                phase="apply_feedback",
            )
            raise

        # Enforce I4/I1/I2 channel & directive isolation on the packet prior to state mutation.
        try:
            self.compiler.compile(
                packet,
                toggles=self.toggles,
                toggle_override=toggle_override,
                context_slot=self.spec.harness.context_slot,
                aegis_envelope=self.spec.aegis_envelope,
            )
        except (PolicyLeakageError, AegisViolationError) as exc:
            self._audit_policy_violation(
                run_id=resolved_run_id,
                task_id=task_id,
                agent_id=agent_id,
                invariant_id=exc.invariant_id,
                code=exc.code,
                reason=exc.reason or exc.message,
                field_path=exc.field_path,
                phase="apply_feedback",
            )
            raise

        updated_state, _, _ = state_store.apply_feedback(
            agent_id,
            packet,
            enable_state_evolution=effective_toggles.state_evolution_enabled,
            run_id=resolved_run_id,
            task_id=task_id,
        )
        return updated_state

    def run_agent_turn(
        self,
        agent_id: str,
        task_id: str,
        messages: list[dict[str, Any]],
        *,
        model: str = "local-compat",
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int | None = None,
        feedback_packet: FeedbackPacket | None = None,
        toggle_override: InterventionOverride | None = None,
        run_id: str | None = None,
    ) -> HarnessTurnResponse:
        """Execute a governed agent turn through the configured HarnessAdapter."""
        state_store = self._require_state_store()
        state_store.get_agent(agent_id)

        resolved_run_id = run_id or f"run_{uuid4().hex[:12]}"
        try:
            effective_toggles = resolve_effective_toggles(self.toggles, toggle_override)
        except AegisViolationError as exc:
            self._audit_policy_violation(
                run_id=resolved_run_id,
                task_id=task_id,
                agent_id=agent_id,
                invariant_id=exc.invariant_id,
                code=exc.code,
                reason=exc.reason or exc.message,
                field_path=exc.field_path,
                phase="preflight",
            )
            raise

        if feedback_packet is not None and not self.gate.verify_evidence_integrity(
            feedback_packet.verifiable_evidence,
            require_provenance=self.spec.aegis_envelope.require_evidence_provenance,
        ):
            reason = "Missing or invalid verifiable evidence provenance"
            self._audit_policy_violation(
                run_id=resolved_run_id,
                task_id=task_id,
                agent_id=agent_id,
                invariant_id="I3",
                code="INVALID_EVIDENCE",
                reason=reason,
                field_path="verifiable_evidence",
                phase="preflight",
            )
            raise AegisViolationError(
                "Evidence integrity verification failed for FeedbackPacket",
                invariant_id="I3",
                field_path="verifiable_evidence",
                reason=reason,
                code="INVALID_EVIDENCE",
            )

        request = HarnessTurnRequest(
            run_id=resolved_run_id,
            task_id=task_id,
            agent_id=agent_id,
            model=model,
            messages=messages,
            tools=tools,
            max_tokens=max_tokens,
            stream=False,
            aegis_envelope=self.spec.aegis_envelope,
            feedback_packet=feedback_packet,
            toggles=self.toggles,
            toggle_override=toggle_override,
            context_slot=self.spec.harness.context_slot,
        )
        response = self.adapter.execute_turn(request)

        if feedback_packet is not None:
            state_store.apply_feedback(
                agent_id,
                feedback_packet,
                enable_state_evolution=effective_toggles.state_evolution_enabled,
                run_id=resolved_run_id,
                task_id=task_id,
            )

        return response

    def set_toggles(
        self,
        new_toggles: InterventionToggles,
        *,
        run_id: str = "system",
    ) -> InterventionToggles:
        """Update active intervention toggles and record an append-only audit event."""
        audit = self._require_audit()
        prev = self.toggles.model_copy()
        self.toggles = new_toggles.model_copy()
        self.spec = self.spec.model_copy(update={"interventions": self.toggles})
        audit.log_event(
            run_id,
            "set_toggles",
            "ams_engine",
            "toggles_updated",
            {
                "previous": prev.model_dump(mode="json"),
                "current": self.toggles.model_dump(mode="json"),
            },
        )
        return self.toggles.model_copy()

    def snapshot_all(self, reason: str = "") -> tuple[str, str]:
        """Persist snapshots of both MaCSpec and all agent external states."""
        mac_store = self._require_mac_store()
        state_store = self._require_state_store()
        mac_rec = mac_store.save_snapshot(self.spec, reason=reason)
        state_snap_id = state_store.snapshot_state(reason=reason)
        return mac_rec.snapshot_id, state_snap_id

    def rollback_all(
        self,
        *,
        mac_snapshot_id: str | None = None,
        state_snapshot_id: str | None = None,
        run_id: str = "system",
    ) -> None:
        """Roll back MaC and/or agent states non-destructively (I7, I8)."""
        if mac_snapshot_id is not None:
            mac_store = self._require_mac_store()
            restored_spec = mac_store.rollback(mac_snapshot_id)
            self.spec = restored_spec
            self.toggles = restored_spec.interventions.model_copy()
            self.org = OrganizationCoordinator(
                restored_spec.organization,
                restored_spec.agents,
                gate=self.gate,
            )
        if state_snapshot_id is not None:
            state_store = self._require_state_store()
            state_store.rollback_state(
                state_snapshot_id,
                run_id=run_id,
                task_id=state_snapshot_id,
            )

    def query_audit(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        event_type: str | None = None,
        limit: int = 200,
    ) -> list[TraceEvent]:
        """Query append-only audit trace events."""
        return self._require_audit().query_events(
            run_id=run_id,
            agent_id=agent_id,
            event_type=event_type,
            limit=limit,
        )

    def summarize_run(self, run_id: str) -> dict[str, Any]:
        """Summarize token, latency, cost, and event counts for a run."""
        return self._require_audit().summarize_run_metrics(run_id)


__all__ = ["AmsEngine"]
