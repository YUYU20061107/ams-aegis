"""Packaged JSON Schema definitions for MaC v0.1 and FeedbackPacket v0.1."""

from __future__ import annotations

import importlib.resources
import json
from typing import Any

from ams.core.types import FeedbackPacket, MaCSpec

JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
MAC_SCHEMA_FILENAME = "mac-v0.1.schema.json"
FEEDBACK_PACKET_SCHEMA_FILENAME = "feedback-packet-v0.1.schema.json"


def build_mac_json_schema() -> dict[str, Any]:
    """Generate the canonical Draft 2020-12 JSON Schema for MaCSpec."""
    schema = MaCSpec.model_json_schema()
    schema["$schema"] = JSON_SCHEMA_DRAFT_2020_12
    return schema


def build_feedback_packet_json_schema() -> dict[str, Any]:
    """Generate the canonical Draft 2020-12 JSON Schema for FeedbackPacket."""
    schema = FeedbackPacket.model_json_schema()
    schema["$schema"] = JSON_SCHEMA_DRAFT_2020_12
    return schema


def render_schema_json(schema: dict[str, Any]) -> str:
    """Serialize a JSON Schema deterministically."""
    return json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def load_packaged_schema(filename: str) -> dict[str, Any]:
    """Load a packaged JSON Schema resource independent of current working directory."""
    resource = importlib.resources.files("ams.mac.schemas").joinpath(filename)
    raw = resource.read_text(encoding="utf-8")
    loaded = json.loads(raw)
    if not isinstance(loaded, dict):
        raise ValueError(f"Packaged schema '{filename}' did not deserialize to an object")
    return loaded


__all__ = [
    "FEEDBACK_PACKET_SCHEMA_FILENAME",
    "JSON_SCHEMA_DRAFT_2020_12",
    "MAC_SCHEMA_FILENAME",
    "build_feedback_packet_json_schema",
    "build_mac_json_schema",
    "load_packaged_schema",
    "render_schema_json",
]
