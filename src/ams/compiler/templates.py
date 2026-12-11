"""Deterministic feedback rendering templates strictly separating affective and factual channels."""

from __future__ import annotations

from typing import Any

from ams.core.types import AffectiveExpression, StyleMode

STYLE_TEMPLATES: dict[StyleMode, str] = {
    "supportive": (
        "External Management Mode [supportive]: "
        "Reinforce verified progress and maintain constructive momentum."
    ),
    "neutral": (
        "External Management Mode [neutral]: "
        "Proceed objectively according to the verified evaluation and advice below."
    ),
    "critical": (
        "External Management Mode [critical]: "
        "Resolve all identified defects strictly with verifiable evidence before completion."
    ),
}

HIGH_PRESSURE_CUE = (
    "High-Pressure Pacing Cue: Prioritise immediate defect resolution "
    "and concise, verifiable output."
)


def render_affective_segment(
    affective: AffectiveExpression,
    *,
    include_pressure_cue: bool = False,
) -> str:
    """Render external affective framing cleanly separated from factual payload."""
    vec = affective.feedback_vector
    lines = [
        "[AMS_AFFECTIVE_FRAMING]",
        STYLE_TEMPLATES[affective.style_mode],
        (
            "External Feedback Vector e(t): "
            f"v={vec.v:.3f}, a={vec.a:.3f}, p={vec.p:.3f}, s={vec.s:.3f}, c={vec.c:.3f}"
        ),
    ]
    if affective.rhetorical_framing is not None and affective.rhetorical_framing.strip():
        lines.append(f"Framing: {affective.rhetorical_framing.strip()}")
    if include_pressure_cue:
        lines.append(HIGH_PRESSURE_CUE)
    return "\n".join(lines)


def render_factual_segment(factual_payload: dict[str, Any]) -> str:
    """Render canonical factual content deterministically from factual_payload only."""
    obj = factual_payload["objective_evaluation"]
    evidence_list: list[dict[str, Any]] = factual_payload["verifiable_evidence"]
    advice = factual_payload["management_advice"]

    lines = [
        "[AMS_FACTUAL_EVALUATION]",
        f"Summary: {obj['summary']}",
        f"Passed: {obj['passed']}",
        f"Score: {obj['score']}",
    ]

    criteria = obj.get("criteria_results") or {}
    if criteria:
        criteria_parts = [f"{key}={criteria[key]}" for key in sorted(criteria)]
        lines.append(f"Criteria: {', '.join(criteria_parts)}")

    if evidence_list:
        evidence_parts = [
            (
                f"{item['evidence_id']}({item['source_type']}@{item['locator']}"
                f"|sha256:{item['digest_sha256'][:12]})"
            )
            for item in evidence_list
        ]
        lines.append(f"Verifiable Evidence: {'; '.join(evidence_parts)}")
    else:
        lines.append("Verifiable Evidence: none")

    lines.append(f"Advice Priority: {advice['priority']}")
    action_items = advice.get("action_items") or []
    if action_items:
        lines.append(f"Action Items: {'; '.join(action_items)}")
    focus_areas = advice.get("focus_areas") or []
    if focus_areas:
        lines.append(f"Focus Areas: {', '.join(focus_areas)}")

    return "\n".join(lines)


__all__ = [
    "HIGH_PRESSURE_CUE",
    "STYLE_TEMPLATES",
    "render_affective_segment",
    "render_factual_segment",
]
