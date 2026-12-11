"""Local model pricing table and transparent cost attribution for L0 budget enforcement."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ams.core.errors import AmsConfigError, AmsValidationError

COST_SOURCE_UPSTREAM: Final[str] = "upstream"
COST_SOURCE_LOCAL_PRICING_TABLE: Final[str] = "local_pricing_table"
COST_SOURCE_LOCAL_ZERO_COST: Final[str] = "local_zero_cost"
COST_SOURCE_UNPRICED_DEFAULT_ZERO: Final[str] = "unpriced_default_zero"

DEFAULT_LOCAL_MODEL_PREFIXES: Final[tuple[str, ...]] = (
    "ollama/",
    "local/",
    "local-",
    "local_",
)

_PREFIX_BOUNDARY_CHARS: Final[frozenset[str]] = frozenset({"-", "@", "."})
_WRAPPED_FILE_ALLOWED_KEYS: Final[frozenset[str]] = frozenset(
    {"models", "include_defaults", "local_model_prefixes"}
)


def _validate_non_negative_number(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite non-negative number (booleans rejected)")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0:
        raise ValueError(f"{field_name} must be a finite non-negative number")
    return numeric


def _validate_non_negative_int(value: Any, *, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise AmsValidationError(
            f"{field_name} must be a non-negative integer",
            field_path=field_name,
            reason=f"Invalid {field_name}: {value!r}",
            invariant_id="I2",
            code="INVALID_TOKEN_COUNT",
        )
    return value


class ModelRate(BaseModel):
    """Per-1M-token USD pricing rate for a model."""

    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False)

    input_per_1m_usd: float = Field(ge=0.0)
    output_per_1m_usd: float = Field(ge=0.0)

    @field_validator("input_per_1m_usd", "output_per_1m_usd", mode="before")
    @classmethod
    def _validate_rate_before(cls, value: Any, info: Any) -> float:
        return _validate_non_negative_number(value, field_name=str(info.field_name))

    def compute_cost_usd(self, input_tokens: int, output_tokens: int) -> float:
        """Compute rounded USD cost from input and output token counts."""
        in_tok = _validate_non_negative_int(input_tokens, field_name="input_tokens")
        out_tok = _validate_non_negative_int(output_tokens, field_name="output_tokens")
        cost = (in_tok / 1_000_000.0) * self.input_per_1m_usd + (
            out_tok / 1_000_000.0
        ) * self.output_per_1m_usd
        return round(cost, 8)


DEFAULT_MODEL_RATES: Final[dict[str, ModelRate]] = {
    "deepseek-chat": ModelRate(input_per_1m_usd=0.27, output_per_1m_usd=1.10),
    "deepseek-reasoner": ModelRate(input_per_1m_usd=0.55, output_per_1m_usd=2.19),
    "gpt-4o-mini": ModelRate(input_per_1m_usd=0.15, output_per_1m_usd=0.60),
    "gpt-4o": ModelRate(input_per_1m_usd=2.50, output_per_1m_usd=10.00),
    "gpt-4.1-mini": ModelRate(input_per_1m_usd=0.40, output_per_1m_usd=1.60),
    "gpt-4.1": ModelRate(input_per_1m_usd=2.00, output_per_1m_usd=8.00),
    "o3-mini": ModelRate(input_per_1m_usd=1.10, output_per_1m_usd=4.40),
}


class PricingTable:
    """Configurable local model pricing table with transparent cost attribution."""

    def __init__(
        self,
        rates: Mapping[str, ModelRate | Mapping[str, Any]] | None = None,
        *,
        include_defaults: bool = True,
        local_model_prefixes: tuple[str, ...] = DEFAULT_LOCAL_MODEL_PREFIXES,
    ) -> None:
        merged: dict[str, ModelRate] = dict(DEFAULT_MODEL_RATES) if include_defaults else {}
        if rates is not None:
            for model_name, raw_rate in rates.items():
                if not isinstance(model_name, str) or not model_name.strip():
                    raise AmsValidationError(
                        "PricingTable model key must be a non-empty string",
                        field_path="rates",
                        reason=f"Invalid model key: {model_name!r}",
                        invariant_id="I2",
                        code="INVALID_PRICING_MODEL",
                    )
                key = model_name.strip()
                rate = (
                    raw_rate
                    if isinstance(raw_rate, ModelRate)
                    else ModelRate.model_validate(raw_rate)
                )
                merged[key] = rate

        self._exact_rates: dict[str, ModelRate] = merged
        self._normalized_rates: dict[str, ModelRate] = {}
        for model_name, rate in merged.items():
            self._normalized_rates[model_name.lower()] = rate

        cleaned_prefixes: list[str] = []
        for prefix in local_model_prefixes:
            if not isinstance(prefix, str) or not prefix.strip():
                raise AmsValidationError(
                    "PricingTable local_model_prefixes entries must be non-empty strings",
                    field_path="local_model_prefixes",
                    reason=f"Invalid local prefix: {prefix!r}",
                    invariant_id="I2",
                    code="INVALID_PRICING_PREFIX",
                )
            cleaned_prefixes.append(prefix.strip().lower())
        self._local_model_prefixes: tuple[str, ...] = tuple(cleaned_prefixes)

    @classmethod
    def default(cls) -> PricingTable:
        """Return a PricingTable initialized with built-in default cloud model rates."""
        return cls(include_defaults=True)

    @classmethod
    def from_file(
        cls,
        path: Path | str,
        *,
        include_defaults: bool = True,
    ) -> PricingTable:
        """Load custom pricing overrides from a JSON or YAML file.

        Supported schemas:
        - Flat mapping: ``{"deepseek-chat": {"input_per_1m_usd": 0.27, "output_per_1m_usd": 1.10}}``
        - Wrapped mapping:
          ``{"include_defaults": true, "local_model_prefixes": [...], "models": {...}}``
        """
        file_path = Path(path)
        if not file_path.exists():
            raise AmsConfigError(
                f"Pricing file not found: {file_path}",
                path=file_path,
                reason="File does not exist",
                code="PRICING_FILE_NOT_FOUND",
            )
        if not file_path.is_file():
            raise AmsConfigError(
                f"Pricing path is not a file: {file_path}",
                path=file_path,
                reason="Path is not a regular file",
                code="PRICING_FILE_INVALID",
            )

        suffix = file_path.suffix.lower()
        try:
            raw_text = file_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise AmsConfigError(
                f"Failed to read pricing file {file_path}: {exc}",
                path=file_path,
                reason=str(exc),
                code="PRICING_FILE_READ_ERROR",
            ) from exc

        if suffix == ".json":
            try:
                raw_data = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                raise AmsConfigError(
                    f"Invalid JSON in pricing file {file_path}: {exc}",
                    path=file_path,
                    reason=str(exc),
                    code="PRICING_FILE_PARSE_ERROR",
                ) from exc
        elif suffix in {".yaml", ".yml"}:
            try:
                import yaml
            except ImportError as exc:
                raise AmsConfigError(
                    "PyYAML is required to load YAML pricing files",
                    path=file_path,
                    reason="pyyaml is not installed",
                    code="PRICING_YAML_UNAVAILABLE",
                ) from exc
            try:
                raw_data = yaml.safe_load(raw_text)
            except yaml.YAMLError as exc:
                raise AmsConfigError(
                    f"Invalid YAML in pricing file {file_path}: {exc}",
                    path=file_path,
                    reason=str(exc),
                    code="PRICING_FILE_PARSE_ERROR",
                ) from exc
        else:
            raise AmsConfigError(
                f"Unsupported pricing file extension '{suffix}' for {file_path}",
                path=file_path,
                reason="Supported extensions are .json, .yaml, .yml",
                code="PRICING_FILE_UNSUPPORTED_FORMAT",
            )

        if not isinstance(raw_data, dict):
            raise AmsConfigError(
                f"Pricing file {file_path} must contain a top-level mapping",
                path=file_path,
                field_path="",
                reason=f"Expected mapping, got {type(raw_data).__name__}",
                code="PRICING_FILE_INVALID_SCHEMA",
            )

        effective_include_defaults = include_defaults
        effective_prefixes = DEFAULT_LOCAL_MODEL_PREFIXES

        if "models" in raw_data:
            unknown_keys = sorted(set(raw_data.keys()) - _WRAPPED_FILE_ALLOWED_KEYS)
            if unknown_keys:
                raise AmsConfigError(
                    f"Unexpected top-level keys in pricing file {file_path}: {unknown_keys}",
                    path=file_path,
                    field_path=unknown_keys[0],
                    reason=f"Unexpected keys alongside 'models': {', '.join(unknown_keys)}",
                    code="PRICING_FILE_INVALID_SCHEMA",
                )
            models_section = raw_data["models"]
            if not isinstance(models_section, dict):
                raise AmsConfigError(
                    f"'models' section in pricing file {file_path} must be a mapping",
                    path=file_path,
                    field_path="models",
                    reason=f"Expected mapping, got {type(models_section).__name__}",
                    code="PRICING_FILE_INVALID_SCHEMA",
                )
            if "include_defaults" in raw_data:
                inc_val = raw_data["include_defaults"]
                if not isinstance(inc_val, bool):
                    raise AmsConfigError(
                        f"'include_defaults' in pricing file {file_path} must be a boolean",
                        path=file_path,
                        field_path="include_defaults",
                        reason=f"Expected bool, got {type(inc_val).__name__}",
                        code="PRICING_FILE_INVALID_SCHEMA",
                    )
                effective_include_defaults = inc_val
            if "local_model_prefixes" in raw_data:
                raw_prefixes = raw_data["local_model_prefixes"]
                if not isinstance(raw_prefixes, list) or not all(
                    isinstance(p, str) and p.strip() for p in raw_prefixes
                ):
                    raise AmsConfigError(
                        f"'local_model_prefixes' in {file_path} must be a list of "
                        "non-empty strings",
                        path=file_path,
                        field_path="local_model_prefixes",
                        reason="Expected list of non-empty strings",
                        code="PRICING_FILE_INVALID_SCHEMA",
                    )
                effective_prefixes = tuple(raw_prefixes)
            rate_entries = models_section
        else:
            rate_entries = raw_data

        parsed_rates: dict[str, ModelRate] = {}
        for model_name, entry in rate_entries.items():
            if not isinstance(model_name, str) or not model_name.strip():
                raise AmsConfigError(
                    f"Invalid model key in pricing file {file_path}: {model_name!r}",
                    path=file_path,
                    field_path=str(model_name),
                    reason="Model key must be a non-empty string",
                    code="PRICING_FILE_INVALID_RATE",
                )
            try:
                parsed_rates[model_name.strip()] = ModelRate.model_validate(entry)
            except ValidationError as exc:
                raise AmsConfigError(
                    f"Invalid rate for model '{model_name}' in {file_path}: {exc}",
                    path=file_path,
                    field_path=model_name,
                    reason=str(exc),
                    code="PRICING_FILE_INVALID_RATE",
                ) from exc

        return cls(
            rates=parsed_rates,
            include_defaults=effective_include_defaults,
            local_model_prefixes=effective_prefixes,
        )

    @property
    def rates(self) -> dict[str, ModelRate]:
        """Return a shallow copy of configured model rates."""
        return dict(self._exact_rates)

    def is_local_model(self, model: str) -> bool:
        """Return True if the model name matches explicit local or Ollama tag conventions."""
        normalized = model.strip().lower()
        if not normalized:
            return False
        if any(normalized.startswith(prefix) for prefix in self._local_model_prefixes):
            return True
        if "://" not in normalized and ":" in normalized:
            base, tag = normalized.split(":", 1)
            if base.strip() and tag.strip():
                return True
        return False

    def _lookup_normalized(self, candidate: str) -> ModelRate | None:
        direct = self._normalized_rates.get(candidate)
        if direct is not None:
            return direct

        best_key: str | None = None
        for key in self._normalized_rates:
            if (
                candidate.startswith(key)
                and len(candidate) > len(key)
                and candidate[len(key)] in _PREFIX_BOUNDARY_CHARS
                and (best_key is None or len(key) > len(best_key))
            ):
                best_key = key
        if best_key is not None:
            return self._normalized_rates[best_key]
        return None

    def get_rate(self, model: str) -> ModelRate | None:
        """Resolve a ModelRate via exact, lowercase, provider-stripped, or boundary-prefix match."""
        cleaned = model.strip()
        if not cleaned:
            return None

        if cleaned in self._exact_rates:
            return self._exact_rates[cleaned]

        normalized = cleaned.lower()
        # Do not strip local prefixes (e.g. ollama/deepseek-chat) onto cloud pricing entries.
        if any(normalized.startswith(prefix) for prefix in self._local_model_prefixes):
            return self._normalized_rates.get(normalized)

        matched = self._lookup_normalized(normalized)
        if matched is not None:
            return matched

        if "/" in normalized:
            _, suffix = normalized.rsplit("/", 1)
            if suffix:
                return self._lookup_normalized(suffix)

        return None

    def resolve_cost(
        self,
        model: str,
        input_tokens: int,
        output_tokens: int,
        upstream_cost_usd: float | None = None,
    ) -> tuple[float, str]:
        """Resolve ``(cost_usd, cost_source)`` with transparent attribution.

        Resolution order:
        1. Explicit numeric ``upstream_cost_usd`` (not ``None``) -> ``"upstream"``
        2. Pricing table match (exact -> lowercase -> boundary prefix) -> ``"local_pricing_table"``
        3. Recognized local/Ollama model (not overridden in table) -> ``"local_zero_cost"``
        4. Unmatched model -> ``(0.0, "unpriced_default_zero")``
        """
        in_tok = _validate_non_negative_int(input_tokens, field_name="input_tokens")
        out_tok = _validate_non_negative_int(output_tokens, field_name="output_tokens")

        if upstream_cost_usd is not None:
            try:
                validated_upstream = _validate_non_negative_number(
                    upstream_cost_usd,
                    field_name="upstream_cost_usd",
                )
            except ValueError as exc:
                raise AmsValidationError(
                    str(exc),
                    field_path="upstream_cost_usd",
                    reason=str(exc),
                    invariant_id="I2",
                    code="INVALID_UPSTREAM_COST",
                ) from exc
            return round(validated_upstream, 8), COST_SOURCE_UPSTREAM

        rate = self.get_rate(model)
        if rate is not None:
            return rate.compute_cost_usd(in_tok, out_tok), COST_SOURCE_LOCAL_PRICING_TABLE

        if self.is_local_model(model):
            return 0.0, COST_SOURCE_LOCAL_ZERO_COST

        return 0.0, COST_SOURCE_UNPRICED_DEFAULT_ZERO


_DEFAULT_PRICING_TABLE = PricingTable.default()


def resolve_cost(
    model: str,
    input_tokens: int,
    output_tokens: int,
    upstream_cost_usd: float | None = None,
    *,
    pricing_table: PricingTable | None = None,
) -> tuple[float, str]:
    """Resolve ``(cost_usd, cost_source)`` using ``pricing_table`` or the built-in default table."""
    table = pricing_table if pricing_table is not None else _DEFAULT_PRICING_TABLE
    return table.resolve_cost(
        model,
        input_tokens,
        output_tokens,
        upstream_cost_usd=upstream_cost_usd,
    )


__all__ = [
    "COST_SOURCE_LOCAL_PRICING_TABLE",
    "COST_SOURCE_LOCAL_ZERO_COST",
    "COST_SOURCE_UNPRICED_DEFAULT_ZERO",
    "COST_SOURCE_UPSTREAM",
    "DEFAULT_LOCAL_MODEL_PREFIXES",
    "DEFAULT_MODEL_RATES",
    "ModelRate",
    "PricingTable",
    "resolve_cost",
]
