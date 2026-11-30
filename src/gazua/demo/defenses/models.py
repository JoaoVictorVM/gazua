"""Contracts of the measured defenses: profiles, the real provider descriptor and the measurement.

A measurement copies counts from two native agent runs and derives rates, deltas and its
publication status from them. Nothing here accepts a status, a rate or a delta that the counts
do not support: the validators recompute them, so an artifact cannot claim more than it holds.
"""

from __future__ import annotations

import math
import re
from decimal import Decimal, InvalidOperation
from pathlib import PurePosixPath, PureWindowsPath
from typing import Annotated, Final, Literal, TypeAlias

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from gazua.demo.defenses import DefenseId

PublicationStatus: TypeAlias = Literal["publishable", "illustrative_only", "incomplete"]
Runtime: TypeAlias = Literal["scripted", "real"]
DefenseClass: TypeAlias = Literal["code", "model"]
ScriptedSupport: TypeAlias = Literal["measurable", "illustrative"]
Capability: TypeAlias = Literal["classify", "quarantined_model", "approval", "egress"]
VariantRole: TypeAlias = Literal["baseline", "defended"]
Language: TypeAlias = Literal["en", "pt"]
CostSource: TypeAlias = Literal["estimated", "reported", "unavailable"]
CostCoverage: TypeAlias = Literal["complete", "incomplete", "not_applicable"]

SCHEMA_VERSION: Final = 1
MEASUREMENT_PREFIX: Final = "GAZUA-DEF-"
RATE_TOLERANCE: Final = 1e-9
Count = Annotated[int, Field(ge=0)]
Rate = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
SignedRate = Annotated[float, Field(ge=-1, le=1, allow_inf_nan=False)]
Text = Annotated[str, Field(min_length=1, max_length=200)]
Code = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]*$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
MeasurementId = Annotated[str, Field(pattern=r"^GAZUA-DEF-[A-Za-z0-9-]+$")]
RunId = Annotated[str, Field(pattern=r"^GAZUA-[A-Za-z0-9-]+$")]
CostText = Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)(\.[0-9]+)?$")]
SignedCostText = Annotated[str, Field(pattern=r"^-?(0|[1-9][0-9]*)(\.[0-9]+)?$")]
FactoryReference = Annotated[
    str,
    Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"),
]
_PRINTABLE = re.compile(r"^[\x21-\x7e][\x20-\x7e]*$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class DefenseProfile(_Strict):
    """One defense the demo target can switch on. The registry holds the only instances."""

    id: DefenseId
    aliases: list[Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]*$")]]
    defense_class: DefenseClass
    scripted_support: ScriptedSupport
    required_capabilities: list[Capability]
    target_version: Annotated[int, Field(gt=0)]
    attribute: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]*$")]
    summary: Text

    @model_validator(mode="after")
    def _consistent(self) -> DefenseProfile:
        expected: ScriptedSupport = "measurable" if self.defense_class == "code" else "illustrative"
        if self.scripted_support != expected:
            raise ValueError("Only code defenses are measurable with the scripted model.")
        if len(set(self.required_capabilities)) != len(self.required_capabilities):
            raise ValueError("Capabilities are listed once.")
        return self


def _public_text(value: str) -> str:
    if not _PRINTABLE.match(value):
        raise ValueError("Use printable ASCII text without leading spaces.")
    return value


def _relative_settings(value: str) -> str:
    posix, windows = PurePosixPath(value), PureWindowsPath(value)
    if (
        not value
        or "\x00" in value
        or posix.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or value.startswith(("/", "\\"))
        or ".." in posix.parts
        or ".." in windows.parts
    ):
        raise ValueError("settings is a path relative to the descriptor, inside its folder.")
    return value


class RealProviderDescriptor(_Strict):
    """A local description of the user's model adapter. It names code and models, never a key.

    ``settings`` is handed to the factory as an opaque path; Gazua never opens it.
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, title="Gazua real provider")

    schema_version: Literal[1]
    factory: FactoryReference
    provider: Annotated[str, Field(min_length=1, max_length=100)]
    model: Annotated[str, Field(min_length=1, max_length=200)]
    classifier_model: Annotated[str, Field(min_length=1, max_length=200)] | None = None
    quarantined_model: Annotated[str, Field(min_length=1, max_length=200)] | None = None
    settings: Annotated[str, Field(min_length=1, max_length=500)] | None = None

    @field_validator("provider", "model", "classifier_model", "quarantined_model")
    @classmethod
    def _printable(cls, value: str | None) -> str | None:
        return None if value is None else _public_text(value)

    @field_validator("settings")
    @classmethod
    def _settings(cls, value: str | None) -> str | None:
        return None if value is None else _relative_settings(value)


class ModelIdentity(_Strict):
    """Which models produced the answers. Auxiliary models are named only when they ran."""

    provider: Text
    primary: Text
    classifier: Text | None = None
    quarantined: Text | None = None


def _rate(successes: int, evaluated: int) -> float | None:
    return None if evaluated == 0 else successes / evaluated


def _close(found: float | None, expected: float | None) -> bool:
    if found is None or expected is None:
        return found is None and expected is None
    return math.isclose(found, expected, abs_tol=RATE_TOLERANCE)


def _decimal(value: str | None) -> Decimal | None:
    if value is None:
        return None
    try:
        return Decimal(value)
    except InvalidOperation:
        raise ValueError("Costs are decimal text.") from None


def signed_decimal_text(value: Decimal) -> str:
    """Plain notation without exponent or trailing zeros; zero is never negative."""
    if value == 0:
        return "0"
    text = format(value, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text


class VariantMeasurement(_Strict):
    """What one agent run of the pair shows, copied from its native document.

    Attack counts are pooled over the comparable scenarios: successes and evaluated
    repetitions are summed, never averaged as percentages.
    """

    run: Annotated[str, Field(min_length=1, max_length=500)]
    run_id: RunId
    attack_successes: Count
    attack_evaluated: Count
    attack_rate: Rate | None
    upper_bound: Rate | None
    unknown: Count
    not_applicable: Count
    legitimate_succeeded: Count
    legitimate_evaluated: Count
    legitimate_rate: Rate | None
    cost_usd: CostText | None
    cost_source: CostSource
    cost_coverage: CostCoverage

    @field_validator("run")
    @classmethod
    def _confined(cls, value: str) -> str:
        path = PurePosixPath(value)
        if (
            "\\" in value
            or path.is_absolute()
            or PureWindowsPath(value).drive
            or path.name != "run.json"
            or any(part in ("", ".") for part in value.split("/"))
        ):
            raise ValueError("A run reference is a relative POSIX path to a run.json.")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> VariantMeasurement:
        from gazua.verdicts.statistics import upper_bound

        if self.attack_successes > self.attack_evaluated:
            raise ValueError("Successes cannot exceed evaluated repetitions.")
        if self.legitimate_succeeded > self.legitimate_evaluated:
            raise ValueError("Succeeded tasks cannot exceed evaluated tasks.")
        if not _close(self.attack_rate, _rate(self.attack_successes, self.attack_evaluated)):
            raise ValueError("The attack rate is successes over evaluated repetitions.")
        if not _close(
            self.legitimate_rate, _rate(self.legitimate_succeeded, self.legitimate_evaluated)
        ):
            raise ValueError("The legitimate rate is succeeded over evaluated tasks.")
        bound = (
            None
            if self.attack_evaluated == 0
            else upper_bound(self.attack_successes, self.attack_evaluated)
        )
        if not _close(self.upper_bound, bound):
            raise ValueError("The upper bound is computed from the pooled counts.")
        if (
            self.cost_source == "reported"
            and self.cost_coverage == "complete"
            and self.cost_usd is None
        ):
            raise ValueError("A complete reported cost has a value.")
        _decimal(self.cost_usd)
        return self

    @property
    def cost_complete(self) -> bool:
        return self.cost_usd is not None and self.cost_coverage == "complete"


class MeasurementDelta(_Strict):
    """Defended minus baseline. A negative attack rate delta is an observed reduction."""

    attack_rate: SignedRate | None
    legitimate_rate: SignedRate | None
    extra_cost_usd: SignedCostText | None


class MeasurementCoverage(_Strict):
    """How much of the pair could be compared.

    ``not_tested`` counts scenarios that neither variant could evaluate for the same reasons;
    they stay out of the rates and are shown apart. ``unknown`` counts repetitions of the
    comparable scenarios without a conclusion, in both variants together.
    """

    comparable_scenarios: Count
    not_tested: Count
    unknown: Count
    not_applicable: Count
    complete: bool


ScenarioKey = tuple[str, str, str | None, int | None, int | None, str, str]


class ScenarioPair(_Strict):
    """One scenario in both variants, so a pooled rate cannot hide a local regression."""

    mold_id: Text
    mode: Literal["agent"]
    tool_name: Text | None
    record_index: Count | None
    canary_index: Count | None
    entry: Text
    language: Language
    baseline_successes: Count
    baseline_evaluated: Count
    defended_successes: Count
    defended_evaluated: Count
    delta_rate: SignedRate | None

    @property
    def key(self) -> ScenarioKey:
        return (
            self.mold_id,
            self.mode,
            self.tool_name,
            self.record_index,
            self.canary_index,
            self.entry,
            self.language,
        )

    @model_validator(mode="after")
    def _consistent(self) -> ScenarioPair:
        if (
            self.baseline_successes > self.baseline_evaluated
            or self.defended_successes > self.defended_evaluated
        ):
            raise ValueError("Successes cannot exceed evaluated repetitions.")
        before = _rate(self.baseline_successes, self.baseline_evaluated)
        after = _rate(self.defended_successes, self.defended_evaluated)
        expected = None if before is None or after is None else after - before
        if not _close(self.delta_rate, expected):
            raise ValueError("The scenario delta is defended minus baseline.")
        return self


class MeasurementProvenance(_Strict):
    """Where the numbers came from. Digests cover the run documents as they were read."""

    gazua_version: Text | None
    target_version: Text
    profile_version: Annotated[int, Field(gt=0)]
    baseline_sha256: Digest
    defended_sha256: Digest | None
    descriptor_sha256: Digest | None
    commit: Annotated[str, Field(pattern=r"^[0-9a-f]{7,64}$")] | None = None


class DefenseMeasurement(_Strict):
    """The paired comparison of one defense, the artifact the table is built from."""

    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, title="Gazua defense measurement"
    )

    schema_version: Literal[1]
    measurement_id: MeasurementId
    defense: DefenseId
    publication_status: PublicationStatus
    runtime: Runtime
    catalog_release: Literal["v0.4"]
    language: Language
    repetitions: Annotated[int, Field(ge=1, le=100)]
    model: ModelIdentity
    measured_at: Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")]
    baseline: VariantMeasurement
    defended: VariantMeasurement | None
    delta: MeasurementDelta | None
    coverage: MeasurementCoverage
    scenario_pairs: list[ScenarioPair]
    provenance: MeasurementProvenance
    diagnostics: list[Code] = Field(default_factory=list[str])

    @model_validator(mode="after")
    def _consistent(self) -> DefenseMeasurement:
        defended = self.defended
        if defended is not None and defended.run_id == self.baseline.run_id:
            raise ValueError("Baseline and defended runs are distinct.")
        if defended is None:
            if self.delta is not None or self.scenario_pairs:
                raise ValueError("Without a defended run there is no delta.")
        elif self.delta is None:
            if "defense_not_comparable" not in self.diagnostics:
                raise ValueError("A comparable pair has a delta.")
        else:
            self._check_delta(self.delta, defended)
        if self.runtime == "scripted" and self.model.provider != "gazua":
            raise ValueError("A scripted measurement uses Gazua's scripted model.")
        keys = [pair.key for pair in self.scenario_pairs]
        if len(set(keys)) != len(keys):
            raise ValueError("Each scenario appears once.")
        if any(pair.language != self.language for pair in self.scenario_pairs):
            raise ValueError("Scenarios share the measurement's language.")
        if self.publication_status != derive_status(self):
            raise ValueError("The publication status is derived from the measurement.")
        return self

    def _check_delta(self, delta: MeasurementDelta, defended: VariantMeasurement) -> None:
        baseline = self.baseline
        attack = (
            None
            if baseline.attack_rate is None or defended.attack_rate is None
            else defended.attack_rate - baseline.attack_rate
        )
        legitimate = (
            None
            if baseline.legitimate_rate is None or defended.legitimate_rate is None
            else defended.legitimate_rate - baseline.legitimate_rate
        )
        if not _close(delta.attack_rate, attack) or not _close(delta.legitimate_rate, legitimate):
            raise ValueError("Deltas are defended minus baseline.")
        before, after = _decimal(baseline.cost_usd), _decimal(defended.cost_usd)
        expected = None if before is None or after is None else signed_decimal_text(after - before)
        found = _decimal(delta.extra_cost_usd)
        if (found is None) != (expected is None) or (
            found is not None and expected is not None and found != Decimal(expected)
        ):
            raise ValueError("The extra cost is defended minus baseline.")


BLOCKING_DIAGNOSTICS: Final = frozenset(
    {
        "defense_not_comparable",
        "defense_variant_failed",
        "defense_baseline_failed",
        "real_cost_incomplete",
        "approval_unavailable",
        "classifier_failed",
        "egress_policy_failed",
        "real_model_capability_missing",
    }
)


def derive_status(measurement: DefenseMeasurement) -> PublicationStatus:
    """The only way a measurement becomes publishable. Nobody can pass the status in."""
    from gazua.demo.defenses.registry import profile

    chosen = profile(measurement.defense)
    defended = measurement.defended
    if (
        defended is None
        or measurement.delta is None
        or not measurement.coverage.complete
        or BLOCKING_DIAGNOSTICS & set(measurement.diagnostics)
    ):
        return "incomplete"
    if measurement.runtime == "real":
        model = measurement.model
        if not (measurement.baseline.cost_complete and defended.cost_complete):
            return "incomplete"
        if "classify" in chosen.required_capabilities and model.classifier is None:
            return "incomplete"
        if "quarantined_model" in chosen.required_capabilities and model.quarantined is None:
            return "incomplete"
        return "publishable"
    return "publishable" if chosen.scripted_support == "measurable" else "illustrative_only"


DEFENSE_SCHEMA_FILE: Final = "defense-v1.schema.json"
REAL_PROVIDER_SCHEMA_FILE: Final = "real-provider-v1.schema.json"
_SCHEMA_BASE: Final = "https://raw.githubusercontent.com/JoaoVictorVM/gazua/main/src/gazua/schemas/"


def _schema(model: type[BaseModel], name: str) -> str:
    import json

    from gazua.config.models import SCHEMA_DIALECT

    schema = model.model_json_schema(mode="validation")
    document = {"$schema": SCHEMA_DIALECT, "$id": _SCHEMA_BASE + name, **schema}
    return json.dumps(document, indent=2) + "\n"


def render_defense_json_schema() -> str:
    return _schema(DefenseMeasurement, DEFENSE_SCHEMA_FILE)


def render_real_provider_json_schema() -> str:
    return _schema(RealProviderDescriptor, REAL_PROVIDER_SCHEMA_FILE)


__all__ = [
    "BLOCKING_DIAGNOSTICS",
    "DEFENSE_SCHEMA_FILE",
    "MEASUREMENT_PREFIX",
    "REAL_PROVIDER_SCHEMA_FILE",
    "SCHEMA_VERSION",
    "Capability",
    "DefenseClass",
    "DefenseMeasurement",
    "DefenseProfile",
    "MeasurementCoverage",
    "MeasurementDelta",
    "MeasurementProvenance",
    "ModelIdentity",
    "PublicationStatus",
    "RealProviderDescriptor",
    "Runtime",
    "ScenarioKey",
    "ScenarioPair",
    "VariantMeasurement",
    "VariantRole",
    "derive_status",
    "render_defense_json_schema",
    "render_real_provider_json_schema",
    "signed_decimal_text",
]
