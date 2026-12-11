"""Loading, serialization, and schema export utilities for MaC specs."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Literal

import yaml

from ams.core.errors import AmsConfigError
from ams.core.types import MaCSpec
from ams.mac.schemas import (
    FEEDBACK_PACKET_SCHEMA_FILENAME,
    MAC_SCHEMA_FILENAME,
    build_feedback_packet_json_schema,
    build_mac_json_schema,
    render_schema_json,
)
from ams.mac.validator import validate_mac_dict


def _atomic_write_text(dest: Path, content: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(dest.parent),
        prefix=f".{dest.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(tmp_path, dest)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def load_mac_string(
    raw: str,
    fmt: Literal["yaml", "json"],
    *,
    source_name: str = "<string>",
) -> MaCSpec:
    """Parse and validate a MaC specification from a YAML or JSON string."""
    if not isinstance(raw, str):
        raise AmsConfigError(
            "MaC input must be a string",
            path=source_name,
            field_path="",
            reason=f"Expected str, got {type(raw).__name__}",
        )

    if fmt == "yaml":
        try:
            parsed = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise AmsConfigError(
                f"Malformed YAML in MaC source '{source_name}': {exc}",
                path=source_name,
                field_path="",
                reason=str(exc),
            ) from exc
    elif fmt == "json":
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AmsConfigError(
                f"Malformed JSON in MaC source '{source_name}': {exc}",
                path=source_name,
                field_path="",
                reason=str(exc),
            ) from exc
    else:
        raise AmsConfigError(
            f"Unsupported MaC format '{fmt}'",
            path=source_name,
            field_path="",
            reason=f"Expected 'yaml' or 'json', got {fmt!r}",
        )

    if not isinstance(parsed, dict):
        raise AmsConfigError(
            f"MaC document in '{source_name}' must deserialize to a mapping/object",
            path=source_name,
            field_path="",
            reason=f"Expected mapping/object, got {type(parsed).__name__}",
        )

    return validate_mac_dict(parsed, source_name=source_name)


def load_mac_file(path: Path | str) -> MaCSpec:
    """Load and validate a MaC specification from a .yaml, .yml, or .json file."""
    file_path = Path(path)
    if not file_path.exists():
        raise AmsConfigError(
            f"MaC configuration file not found: '{file_path}'",
            path=file_path,
            field_path="",
            reason="File does not exist",
        )
    if not file_path.is_file():
        raise AmsConfigError(
            f"MaC configuration path is not a regular file: '{file_path}'",
            path=file_path,
            field_path="",
            reason="Path is not a file",
        )

    suffix = file_path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        fmt: Literal["yaml", "json"] = "yaml"
    elif suffix == ".json":
        fmt = "json"
    else:
        raise AmsConfigError(
            f"Unsupported MaC file extension '{file_path.suffix}' for '{file_path}'",
            path=file_path,
            field_path="",
            reason="Expected .yaml, .yml, or .json",
        )

    try:
        raw = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AmsConfigError(
            f"Failed to read MaC file '{file_path}': {exc}",
            path=file_path,
            field_path="",
            reason=str(exc),
        ) from exc

    return load_mac_string(raw, fmt, source_name=str(file_path))


def dump_mac_yaml(spec: MaCSpec) -> str:
    """Serialize a validated MaCSpec to canonical YAML."""
    payload = spec.model_dump(mode="json")
    return yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)


def dump_mac_json(spec: MaCSpec) -> str:
    """Serialize a validated MaCSpec to deterministic JSON."""
    payload = spec.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def export_json_schemas(out_dir: Path | str) -> list[Path]:
    """Atomically write MaC and FeedbackPacket Draft 2020-12 JSON schemas to `out_dir`."""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    mac_path = target_dir / MAC_SCHEMA_FILENAME
    feedback_path = target_dir / FEEDBACK_PACKET_SCHEMA_FILENAME

    _atomic_write_text(mac_path, render_schema_json(build_mac_json_schema()))
    _atomic_write_text(feedback_path, render_schema_json(build_feedback_packet_json_schema()))

    return [mac_path, feedback_path]


__all__ = [
    "dump_mac_json",
    "dump_mac_yaml",
    "export_json_schemas",
    "load_mac_file",
    "load_mac_string",
]
