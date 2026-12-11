"""End-to-end black-box CLI tests via subprocess from non-repo cwd without PYTHONPATH."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

from ams.core.types import FeedbackVector
from ams.mac import load_mac_file
from ams.runtime import AmsEngine


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    return env


def _resolve_ams_executable() -> list[str]:
    scripts_dir = Path(sys.executable).parent
    for candidate in ("ams.exe", "ams"):
        exe_path = scripts_dir / candidate
        if exe_path.is_file():
            return [str(exe_path)]
    found = shutil.which("ams")
    if found:
        return [found]
    return [sys.executable, "-m", "ams"]


def _run_cli(
    cmd_prefix: list[str], args: list[str], *, cwd: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*cmd_prefix, *args],
        cwd=str(cwd),
        env=_clean_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=30,
    )


def test_cli_mac_and_capabilities_from_external_cwd(
    tmp_path: Path,
    examples_dir: Path,
) -> None:
    outside_cwd = tmp_path / "outside_workdir"
    outside_cwd.mkdir(parents=True, exist_ok=True)
    data_dir = tmp_path / "cli_data"
    schema_out = tmp_path / "exported_schemas"

    module_cmd = [sys.executable, "-m", "ams"]
    script_cmd = _resolve_ams_executable()

    # --help via both `python -m ams` and `ams` console script from non-repo cwd
    for cmd in (module_cmd, script_cmd):
        help_res = _run_cli(cmd, ["--help"], cwd=outside_cwd)
        assert help_res.returncode == 0, help_res.stderr
        assert "AMS-AEGIS" in help_res.stdout

    # mac validate (valid)
    val_ok = _run_cli(
        script_cmd,
        ["mac", "validate", str(examples_dir / "valid_team.yaml")],
        cwd=outside_cwd,
    )
    assert val_ok.returncode == 0, val_ok.stderr
    val_json = json.loads(val_ok.stdout)
    assert val_json["status"] == "valid"
    assert val_json["spec_id"] == "compat-engineering-team"

    # mac validate (invalid privilege escalation -> non-zero exit)
    val_bad = _run_cli(
        module_cmd,
        ["mac", "validate", str(examples_dir / "invalid_privilege_escalation.yaml")],
        cwd=outside_cwd,
    )
    assert val_bad.returncode != 0
    assert "POLICY_LEAKAGE" in val_bad.stderr

    # mac diff
    diff_res = _run_cli(
        script_cmd,
        [
            "mac",
            "diff",
            str(examples_dir / "valid_team.yaml"),
            str(examples_dir / "valid_team_v2.yaml"),
        ],
        cwd=outside_cwd,
    )
    assert diff_res.returncode == 0, diff_res.stderr
    diff_json = json.loads(diff_res.stdout)
    assert diff_json["has_privilege_widening"] is True

    # mac snapshot + mac rollback
    snap_v1 = _run_cli(
        script_cmd,
        [
            "mac",
            "snapshot",
            str(examples_dir / "valid_team.yaml"),
            "--data-dir",
            str(data_dir),
            "--reason",
            "cli-baseline",
        ],
        cwd=outside_cwd,
    )
    assert snap_v1.returncode == 0, snap_v1.stderr
    snap_v1_json = json.loads(snap_v1.stdout)

    snap_v2 = _run_cli(
        script_cmd,
        [
            "mac",
            "snapshot",
            str(examples_dir / "valid_team_v2.yaml"),
            "--data-dir",
            str(data_dir),
            "--reason",
            "cli-v2",
        ],
        cwd=outside_cwd,
    )
    assert snap_v2.returncode == 0, snap_v2.stderr

    rb_mac = _run_cli(
        module_cmd,
        ["mac", "rollback", snap_v1_json["snapshot_id"], "--data-dir", str(data_dir)],
        cwd=outside_cwd,
    )
    assert rb_mac.returncode == 0, rb_mac.stderr
    rb_mac_json = json.loads(rb_mac.stdout)
    assert rb_mac_json["status"] == "rolled_back"
    assert rb_mac_json["content_hash"] == snap_v1_json["content_hash"]

    # mac export-schemas
    exp_res = _run_cli(
        script_cmd,
        ["mac", "export-schemas", "--out-dir", str(schema_out)],
        cwd=outside_cwd,
    )
    assert exp_res.returncode == 0, exp_res.stderr
    assert (schema_out / "mac-v0.1.schema.json").is_file()
    assert (schema_out / "feedback-packet-v0.1.schema.json").is_file()

    # capabilities
    cap_c2 = _run_cli(script_cmd, ["capabilities", "--adapter", "c2-proxy"], cwd=outside_cwd)
    assert cap_c2.returncode == 0, cap_c2.stderr
    assert json.loads(cap_c2.stdout)["harness_level"] == "C2"

    cap_native = _run_cli(
        module_cmd,
        ["capabilities", "--adapter", "native-stub"],
        cwd=outside_cwd,
    )
    assert cap_native.returncode == 0, cap_native.stderr
    assert json.loads(cap_native.stdout)["track"] == "native"


def test_cli_state_and_audit_commands_and_tamper_detection(
    tmp_path: Path,
    examples_dir: Path,
    make_feedback_packet,
) -> None:
    outside_cwd = tmp_path / "outside_state"
    outside_cwd.mkdir(parents=True, exist_ok=True)
    data_dir = tmp_path / "runtime_data"

    spec = load_mac_file(examples_dir / "valid_team.yaml")
    spec_evolve = spec.model_copy(
        update={
            "interventions": spec.interventions.model_copy(update={"state_evolution_enabled": True})
        }
    )

    with AmsEngine(spec_evolve, data_dir=data_dir) as engine:
        engine.run_agent_turn(
            "coder-1",
            "cli-task-1",
            [{"role": "user", "content": "Check CLI audit"}],
            feedback_packet=make_feedback_packet(
                vector=FeedbackVector(v=0.8, a=0.6, p=0.3, s=0.9, c=0.2)
            ),
            run_id="cli-run-1",
        )

    script_cmd = _resolve_ams_executable()

    # state show -> snapshot -> mutate via engine -> rollback -> show restored
    show_before = _run_cli(
        script_cmd,
        ["state", "show", "coder-1", "--data-dir", str(data_dir)],
        cwd=outside_cwd,
    )
    assert show_before.returncode == 0, show_before.stderr
    before_json = json.loads(show_before.stdout)
    assert before_json["turn_count"] == 1

    snap_res = _run_cli(
        script_cmd,
        ["state", "snapshot", "--data-dir", str(data_dir), "--reason", "cli-state-snap"],
        cwd=outside_cwd,
    )
    assert snap_res.returncode == 0, snap_res.stderr
    snap_id = json.loads(snap_res.stdout)["snapshot_id"]

    with AmsEngine(spec_evolve, data_dir=data_dir) as engine:
        engine.apply_feedback(
            "coder-1",
            make_feedback_packet(vector=FeedbackVector(v=-1.0, a=1.0, p=1.0, s=0.0, c=1.0)),
            task_id="cli-task-2",
            run_id="cli-run-2",
        )

    rb_res = _run_cli(
        script_cmd,
        ["state", "rollback", snap_id, "--data-dir", str(data_dir)],
        cwd=outside_cwd,
    )
    assert rb_res.returncode == 0, rb_res.stderr
    assert json.loads(rb_res.stdout)["status"] == "rolled_back"

    show_after = _run_cli(
        script_cmd,
        ["state", "show", "coder-1", "--data-dir", str(data_dir)],
        cwd=outside_cwd,
    )
    assert show_after.returncode == 0, show_after.stderr
    after_json = json.loads(show_after.stdout)
    assert after_json["current_vector"] == before_json["current_vector"]
    assert after_json["turn_count"] == 1

    # audit summary
    sum_res = _run_cli(
        script_cmd,
        ["audit", "summary", "--data-dir", str(data_dir), "--run-id", "cli-run-1"],
        cwd=outside_cwd,
    )
    assert sum_res.returncode == 0, sum_res.stderr
    sum_json = json.loads(sum_res.stdout)
    assert sum_json["run_id"] == "cli-run-1"
    assert sum_json["total_tokens"] > 0

    # audit verify (valid)
    ver_ok = _run_cli(
        script_cmd,
        ["audit", "verify", "--data-dir", str(data_dir)],
        cwd=outside_cwd,
    )
    assert ver_ok.returncode == 0, ver_ok.stderr
    assert json.loads(ver_ok.stdout)["chain_valid"] is True

    # Tamper audit.db -> audit verify must exit non-zero with chain_valid=false
    conn = sqlite3.connect(str(data_dir / "audit.db"))
    try:
        with conn:
            conn.execute(
                "UPDATE audit_events SET payload_json = '{\"tampered\":true}' WHERE seq = 1"
            )
    finally:
        conn.close()

    ver_bad = _run_cli(
        script_cmd,
        ["audit", "verify", "--data-dir", str(data_dir)],
        cwd=outside_cwd,
    )
    assert ver_bad.returncode != 0
    assert json.loads(ver_bad.stdout)["chain_valid"] is False
