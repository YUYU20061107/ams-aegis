"""Black-box checks for Phase 0 specifications, ADRs, compatibility review, and schemas."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from ams.core.types import FeedbackPacket, MaCSpec
from ams.mac.schemas import (
    FEEDBACK_PACKET_SCHEMA_FILENAME,
    JSON_SCHEMA_DRAFT_2020_12,
    MAC_SCHEMA_FILENAME,
    build_feedback_packet_json_schema,
    build_mac_json_schema,
    load_packaged_schema,
    render_schema_json,
)

EXPECTED_ADRS = (
    "ADR-0001-python-uv-compat-stack.md",
    "ADR-0002-mac-schema-versioning-and-rollback.md",
    "ADR-0003-dual-track-compat-native-boundary.md",
    "ADR-0004-c0-c3-harness-grading-and-c2-proxy.md",
    "ADR-0005-aegis-l0-l4-isolation-invariants.md",
)


def test_phase0_protocol_and_review_documents_exist_and_cover_core_sections(
    repo_root: Path,
) -> None:
    protocol_path = repo_root / "docs" / "protocol" / "management-protocol-v0.1.md"
    review_path = repo_root / "docs" / "aegis-compatibility-review.md"
    readme_path = repo_root / "README.md"

    assert protocol_path.is_file()
    assert review_path.is_file()
    assert readme_path.is_file()

    protocol_text = protocol_path.read_text(encoding="utf-8")
    for required_token in (
        "L0",
        "L4",
        "e(t)",
        "h(t+1)",
        "FeedbackPacket",
        "C0",
        "C1",
        "C2",
        "C3",
        "I1",
        "I8",
    ):
        assert required_token in protocol_text

    review_text = review_path.read_text(encoding="utf-8")
    for required_token in (
        "L0",
        "AegisExecutionGate",
        "AegisPolicyPort",
        "src/ams/",
        "C2",
        "c2_proxy_advisory_not_l0_kernel",
    ):
        assert required_token in review_text
    assert "compat" in review_text.lower()
    assert "native" in review_text.lower()


def test_phase0_adrs_exist_and_have_standard_sections(repo_root: Path) -> None:
    adr_dir = repo_root / "docs" / "adr"
    assert adr_dir.is_dir()

    for adr_name in EXPECTED_ADRS:
        adr_path = adr_dir / adr_name
        assert adr_path.is_file(), f"Missing ADR: {adr_path}"
        content = adr_path.read_text(encoding="utf-8")
        assert len(content.strip()) > 100
        assert "## Context" in content
        assert "## Decision" in content
        assert "## Consequences" in content


def test_json_schemas_valid_draft_2020_12_and_exact_sync(repo_root: Path) -> None:
    root_schemas_dir = repo_root / "schemas"
    packaged_schemas_dir = repo_root / "src" / "ams" / "mac" / "schemas"

    schema_specs = [
        (MAC_SCHEMA_FILENAME, MaCSpec, build_mac_json_schema()),
        (FEEDBACK_PACKET_SCHEMA_FILENAME, FeedbackPacket, build_feedback_packet_json_schema()),
    ]

    for filename, model_cls, built_schema in schema_specs:
        root_file = root_schemas_dir / filename
        packaged_file = packaged_schemas_dir / filename
        assert root_file.is_file(), f"Missing root schema: {root_file}"
        assert packaged_file.is_file(), f"Missing packaged schema: {packaged_file}"

        root_text = root_file.read_text(encoding="utf-8")
        packaged_text = packaged_file.read_text(encoding="utf-8")
        assert root_text == packaged_text

        expected_text = render_schema_json(built_schema)
        assert root_text == expected_text

        loaded_root = json.loads(root_text)
        loaded_packaged = load_packaged_schema(filename)
        assert loaded_root == loaded_packaged
        assert loaded_root.get("$schema") == JSON_SCHEMA_DRAFT_2020_12

        # Must be a valid JSON Schema Draft 2020-12 document
        jsonschema.Draft202012Validator.check_schema(loaded_root)

        # Verify sync with Pydantic model_json_schema()
        pydantic_schema = model_cls.model_json_schema()
        pydantic_schema["$schema"] = JSON_SCHEMA_DRAFT_2020_12
        assert loaded_root == pydantic_schema
