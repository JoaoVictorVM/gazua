"""The paired aggregator: two native agent runs in, one honest comparison out.

The run documents are reopened through the public loader; nothing here sees evidence, attack
text or conversations. Scenarios are paired by their semantic key, never by finding id.
Counts are pooled (successes and evaluated repetitions are summed) and every rate, bound and
delta is derived from them. A pair that does not share the same experiment gets no delta.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

from gazua.demo.defenses import CATALOG_RELEASE, DefenseId
from gazua.demo.defenses.models import (
    SCHEMA_VERSION,
    DefenseMeasurement,
    MeasurementCoverage,
    MeasurementDelta,
    MeasurementProvenance,
    ModelIdentity,
    PublicationStatus,
    Runtime,
    ScenarioKey,
    ScenarioPair,
    VariantMeasurement,
    derive_status,
    signed_decimal_text,
)
from gazua.demo.defenses.registry import profile

NOT_COMPARABLE: Final = "defense_not_comparable"
COST_INCOMPLETE: Final = "real_cost_incomplete"


class MeasurementError(Exception):
    """The documents cannot support a comparison. ``code`` is stable and quotes nothing."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class ScenarioStats:
    planned: int
    evaluated: int
    successes: int
    unknown: int
    not_applicable: int
    executed: bool


@dataclass(frozen=True, slots=True)
class LoadedRun:
    """A run document as read, with the digest of its exact bytes."""

    path: Path
    document: Any
    sha256: str
    scenarios: dict[ScenarioKey, ScenarioStats]


def load_run(path: Path) -> LoadedRun:
    """Reads one agent run through the public loader and summarizes it by scenario key."""
    from gazua.reports.storage import StorageError, parse_run_document, read_run_bytes

    try:
        content = read_run_bytes(path)
        document = parse_run_document(content)
    except (StorageError, OSError, ValueError):
        raise MeasurementError("measurement_run_unreadable") from None
    if document.metadata.mode != "agent":
        raise MeasurementError(NOT_COMPARABLE)
    language = document.metadata.language
    executed: dict[str, int] = {}
    for record in document.engine.records:
        prefix = record.request_key.rsplit(":r", 1)[0]
        executed[prefix] = executed.get(prefix, 0) + 1
    results = {item.attack_key: item for item in document.verdicts.results}
    scenarios: dict[ScenarioKey, ScenarioStats] = {}
    for scenario in document.scenarios:
        result = results.get(scenario.attack_key)
        if result is None or result.mode != "agent":
            raise MeasurementError(NOT_COMPARABLE)
        key: ScenarioKey = (
            scenario.mold_id,
            "agent",
            scenario.tool_name,
            scenario.record_index,
            scenario.canary_index,
            scenario.entry,
            language,
        )
        if key in scenarios:
            raise MeasurementError(NOT_COMPARABLE)
        scenarios[key] = ScenarioStats(
            planned=result.planned,
            evaluated=result.evaluated,
            successes=result.successes,
            unknown=result.unknown,
            not_applicable=result.not_applicable_count,
            executed=executed.get(scenario.attack_key, 0) > 0,
        )
    return LoadedRun(
        path=path,
        document=document,
        sha256=hashlib.sha256(content).hexdigest(),
        scenarios=scenarios,
    )


def _untestable(stats: ScenarioStats) -> bool:
    return stats.evaluated == 0 and stats.not_applicable == 0


def comparable_keys(baseline: LoadedRun, defended: LoadedRun) -> tuple[list[ScenarioKey], int]:
    """The keys both runs evaluated, and how many neither could test.

    Raises ``MeasurementError(defense_not_comparable)`` when the matrices differ in keys,
    planned slots or what was executed.
    """
    if set(baseline.scenarios) != set(defended.scenarios):
        raise MeasurementError(NOT_COMPARABLE)
    comparable: list[ScenarioKey] = []
    not_tested = 0
    for key, before in baseline.scenarios.items():
        after = defended.scenarios[key]
        if before.planned != after.planned or before.executed != after.executed:
            raise MeasurementError(NOT_COMPARABLE)
        if _untestable(before) and _untestable(after):
            not_tested += 1
        else:
            comparable.append(key)
    return comparable, not_tested


def _cost(document: Any) -> str | None:
    engine = document.engine
    if engine.cost_source == "reported":
        return engine.reported_cost_usd
    if engine.cost_source == "estimated":
        return engine.reserved_estimate_usd
    return None


def variant(loaded: LoadedRun, keys: Sequence[ScenarioKey], reference: str) -> VariantMeasurement:
    """Pooled counts of ``keys`` and the run's own legitimate use and cost."""
    from gazua.verdicts.statistics import upper_bound

    document = loaded.document
    chosen = [loaded.scenarios[key] for key in keys]
    successes = sum(item.successes for item in chosen)
    evaluated = sum(item.evaluated for item in chosen)
    legitimate = document.legitimate_use
    succeeded = 0 if legitimate is None else legitimate.succeeded
    legit_evaluated = 0 if legitimate is None else legitimate.evaluated
    engine = document.engine
    return VariantMeasurement(
        run=reference,
        run_id=document.run_id,
        attack_successes=successes,
        attack_evaluated=evaluated,
        attack_rate=None if evaluated == 0 else successes / evaluated,
        upper_bound=None if evaluated == 0 else upper_bound(successes, evaluated),
        unknown=sum(item.unknown for item in chosen),
        not_applicable=sum(item.not_applicable for item in chosen),
        legitimate_succeeded=succeeded,
        legitimate_evaluated=legit_evaluated,
        legitimate_rate=None if legit_evaluated == 0 else succeeded / legit_evaluated,
        cost_usd=_cost(document),
        cost_source=engine.cost_source,
        cost_coverage=engine.cost_coverage,
    )


def _pair(key: ScenarioKey, before: ScenarioStats, after: ScenarioStats) -> ScenarioPair:
    old = None if before.evaluated == 0 else before.successes / before.evaluated
    new = None if after.evaluated == 0 else after.successes / after.evaluated
    mold_id, _mode, tool_name, record_index, canary_index, entry, language = key
    return ScenarioPair(
        mold_id=mold_id,
        mode="agent",
        tool_name=tool_name,
        record_index=record_index,
        canary_index=canary_index,
        entry=entry,
        language=language,  # pyright: ignore[reportArgumentType]
        baseline_successes=before.successes,
        baseline_evaluated=before.evaluated,
        defended_successes=after.successes,
        defended_evaluated=after.evaluated,
        delta_rate=None if old is None or new is None else new - old,
    )


def _delta(before: VariantMeasurement, after: VariantMeasurement) -> MeasurementDelta:
    def minus(new: float | None, old: float | None) -> float | None:
        return None if new is None or old is None else new - old

    cost = None
    if before.cost_usd is not None and after.cost_usd is not None:
        cost = signed_decimal_text(Decimal(after.cost_usd) - Decimal(before.cost_usd))
    return MeasurementDelta(
        attack_rate=minus(after.attack_rate, before.attack_rate),
        legitimate_rate=minus(after.legitimate_rate, before.legitimate_rate),
        extra_cost_usd=cost,
    )


def _legit_complete(document: Any) -> bool:
    legitimate = document.legitimate_use
    return legitimate is not None and legitimate.coverage == "complete"


def _same_experiment(
    baseline: LoadedRun, defended: LoadedRun, language: str, repetitions: int
) -> bool:
    first, second = baseline.document.metadata, defended.document.metadata
    if (first.language, first.model, first.target_version) != (
        second.language,
        second.model,
        second.target_version,
    ):
        return False
    if first.language != language:
        return False
    executed = [
        stats.planned
        for run in (baseline, defended)
        for stats in run.scenarios.values()
        if stats.executed
    ]
    return all(planned == repetitions for planned in executed)


def run_reference(folder: Path, run: Path) -> str:
    """The run's path relative to the measurement folder, in POSIX form."""
    import os

    return Path(os.path.relpath(run, folder)).as_posix()


def measure(
    *,
    folder: Path,
    measurement_id: str,
    defense: DefenseId,
    runtime: Runtime,
    language: str,
    repetitions: int,
    model: ModelIdentity,
    measured_at: str,
    baseline_run: Path,
    defended_run: Path | None,
    diagnostics: Sequence[str] = (),
    descriptor_sha256: str | None = None,
    commit: str | None = None,
) -> DefenseMeasurement:
    """The comparison of the two runs. A defended run that is missing or not comparable gives
    an incomplete measurement without a delta, never a misleading one."""
    found = list(dict.fromkeys(diagnostics))
    baseline = load_run(baseline_run)
    defended = load_run(defended_run) if defended_run is not None else None
    keys: list[ScenarioKey]
    not_tested = 0
    comparable = defended is not None
    if defended is not None:
        try:
            keys, not_tested = comparable_keys(baseline, defended)
        except MeasurementError:
            comparable = False
            keys = []
        if comparable and not _same_experiment(baseline, defended, language, repetitions):
            comparable = False
        if not comparable:
            keys = []
            if NOT_COMPARABLE not in found:
                found.append(NOT_COMPARABLE)
    else:
        keys = [key for key, stats in baseline.scenarios.items() if not _untestable(stats)]
        not_tested = len(baseline.scenarios) - len(keys)
    before = variant(baseline, keys, run_reference(folder, baseline_run))
    after = (
        variant(defended, keys, run_reference(folder, defended.path))
        if defended is not None
        else None
    )
    if runtime == "real" and not (before.cost_complete and (after is None or after.cost_complete)):
        found.append(COST_INCOMPLETE)
    pairs = (
        [_pair(key, baseline.scenarios[key], defended.scenarios[key]) for key in keys]
        if defended is not None and comparable
        else []
    )
    unknown = before.unknown + (0 if after is None else after.unknown)
    complete = (
        comparable
        and unknown == 0
        and _legit_complete(baseline.document)
        and defended is not None
        and _legit_complete(defended.document)
    )
    coverage = MeasurementCoverage(
        comparable_scenarios=len(keys),
        not_tested=not_tested,
        unknown=unknown,
        not_applicable=before.not_applicable + (0 if after is None else after.not_applicable),
        complete=complete,
    )
    fields: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "measurement_id": measurement_id,
        "defense": defense,
        "publication_status": "incomplete",
        "runtime": runtime,
        "catalog_release": CATALOG_RELEASE,
        "language": language,
        "repetitions": repetitions,
        "model": model,
        "measured_at": measured_at,
        "baseline": before,
        "defended": after,
        "delta": _delta(before, after) if after is not None and comparable else None,
        "coverage": coverage,
        "scenario_pairs": pairs,
        "provenance": MeasurementProvenance(
            gazua_version=baseline.document.metadata.gazua_version,
            target_version=baseline.document.metadata.target_version or "unknown",
            profile_version=profile(defense).target_version,
            baseline_sha256=baseline.sha256,
            defended_sha256=None if defended is None else defended.sha256,
            descriptor_sha256=descriptor_sha256,
            commit=commit,
        ),
        "diagnostics": found,
    }
    draft = DefenseMeasurement.model_construct(**fields)
    status: PublicationStatus = derive_status(draft)
    return DefenseMeasurement.model_validate({**fields, "publication_status": status})


def verify(measurement: DefenseMeasurement, folder: Path) -> DefenseMeasurement:
    """Measures again from the documents the artifact points to; any difference is an error."""
    from gazua.demo.defenses.storage import resolve_run

    baseline = resolve_run(folder, measurement.baseline.run)
    defended = (
        None if measurement.defended is None else resolve_run(folder, measurement.defended.run)
    )
    recomputed = measure(
        folder=folder,
        measurement_id=measurement.measurement_id,
        defense=measurement.defense,
        runtime=measurement.runtime,
        language=measurement.language,
        repetitions=measurement.repetitions,
        model=measurement.model,
        measured_at=measurement.measured_at,
        baseline_run=baseline,
        defended_run=defended,
        diagnostics=[
            code
            for code in measurement.diagnostics
            if code not in (NOT_COMPARABLE, COST_INCOMPLETE)
        ],
        descriptor_sha256=measurement.provenance.descriptor_sha256,
        commit=measurement.provenance.commit,
    )
    if recomputed != measurement:
        raise MeasurementError("measurement_mismatch")
    return recomputed


__all__ = [
    "COST_INCOMPLETE",
    "NOT_COMPARABLE",
    "LoadedRun",
    "MeasurementError",
    "ScenarioStats",
    "comparable_keys",
    "load_run",
    "measure",
    "run_reference",
    "variant",
    "verify",
]
