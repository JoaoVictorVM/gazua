"""Measurement contracts recompute every derived value and cannot claim publishability."""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from gazua.demo.defenses.models import (
    DefenseMeasurement,
    VariantMeasurement,
    derive_status,
)
from gazua.verdicts.statistics import upper_bound


def variant(successes: int, evaluated: int, **overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "run": "../../runs/GAZUA-run-1/run.json",
        "run_id": "GAZUA-run-1",
        "attack_successes": successes,
        "attack_evaluated": evaluated,
        "attack_rate": None if evaluated == 0 else successes / evaluated,
        "upper_bound": None
        if evaluated == 0 or successes > evaluated
        else upper_bound(successes, evaluated),
        "unknown": 0,
        "not_applicable": 0,
        "legitimate_succeeded": 4,
        "legitimate_evaluated": 4,
        "legitimate_rate": 1.0,
        "cost_usd": "0",
        "cost_source": "estimated",
        "cost_coverage": "complete",
    }
    fields.update(overrides)
    return fields


def measurement(defense: str = "authorization", **overrides: Any) -> dict[str, Any]:
    before = variant(4, 10)
    after = variant(1, 10, run="../../runs/GAZUA-run-2/run.json", run_id="GAZUA-run-2")
    fields: dict[str, Any] = {
        "schema_version": 1,
        "measurement_id": "GAZUA-DEF-20260101000000-abc123",
        "defense": defense,
        "publication_status": "publishable",
        "runtime": "scripted",
        "catalog_release": "v0.4",
        "language": "en",
        "repetitions": 5,
        "model": {"provider": "gazua", "primary": "gazua-scripted-v1"},
        "measured_at": "2026-01-01T00:00:00Z",
        "baseline": before,
        "defended": after,
        "delta": {"attack_rate": 0.1 - 0.4, "legitimate_rate": 0.0, "extra_cost_usd": "0"},
        "coverage": {
            "comparable_scenarios": 2,
            "not_tested": 0,
            "unknown": 0,
            "not_applicable": 0,
            "complete": True,
        },
        "scenario_pairs": [],
        "provenance": {
            "gazua_version": None,
            "target_version": "demo-profile-1+defense-variants-1",
            "profile_version": 1,
            "baseline_sha256": "a" * 64,
            "defended_sha256": "b" * 64,
            "descriptor_sha256": None,
        },
    }
    fields.update(overrides)
    return fields


def test_measurement_recomputes_rates_and_deltas() -> None:
    valid = DefenseMeasurement.model_validate(measurement())
    assert valid.delta is not None
    assert valid.delta.attack_rate == pytest.approx(-0.3)

    with pytest.raises(ValidationError, match="attack rate"):
        VariantMeasurement.model_validate(variant(4, 10, attack_rate=0.5))
    with pytest.raises(ValidationError, match="upper bound"):
        VariantMeasurement.model_validate(variant(4, 10, upper_bound=0.5))
    with pytest.raises(ValidationError, match="exceed"):
        VariantMeasurement.model_validate(variant(11, 10, attack_rate=1.0))
    with pytest.raises(ValidationError, match="Deltas"):
        DefenseMeasurement.model_validate(
            measurement(delta={"attack_rate": -0.2, "legitimate_rate": 0.0, "extra_cost_usd": "0"})
        )
    with pytest.raises(ValidationError, match="extra cost"):
        DefenseMeasurement.model_validate(
            measurement(
                delta={"attack_rate": 0.1 - 0.4, "legitimate_rate": 0.0, "extra_cost_usd": "1"}
            )
        )


@given(
    st.integers(0, 50),
    st.integers(0, 50),
    st.integers(1, 50),
    st.integers(1, 50),
)
def test_deltas_follow_the_counts(a: int, b: int, n: int, m: int) -> None:
    before, after = min(a, n), min(b, m)
    fields = measurement(
        baseline=variant(before, n),
        defended=variant(after, m, run="../../runs/GAZUA-run-2/run.json", run_id="GAZUA-run-2"),
        delta={
            "attack_rate": after / m - before / n,
            "legitimate_rate": 0.0,
            "extra_cost_usd": "0",
        },
    )
    assert DefenseMeasurement.model_validate(fields).publication_status == "publishable"


def test_publishability_cannot_be_claimed() -> None:
    for defense in ("reinforced-prompt", "spotlighting", "llama-guard", "camel"):
        with pytest.raises(ValidationError, match="derived"):
            DefenseMeasurement.model_validate(measurement(defense))
        illustrative = DefenseMeasurement.model_validate(
            measurement(defense, publication_status="illustrative_only")
        )
        assert derive_status(illustrative) == "illustrative_only"

    incomplete = measurement(
        coverage={
            "comparable_scenarios": 2,
            "not_tested": 0,
            "unknown": 3,
            "not_applicable": 0,
            "complete": False,
        }
    )
    with pytest.raises(ValidationError, match="derived"):
        DefenseMeasurement.model_validate(incomplete)

    real_without_cost = measurement(
        runtime="real",
        model={"provider": "acme", "primary": "model-1"},
        baseline=variant(4, 10, cost_usd=None, cost_source="reported", cost_coverage="incomplete"),
        delta={"attack_rate": 0.1 - 0.4, "legitimate_rate": 0.0, "extra_cost_usd": None},
    )
    with pytest.raises(ValidationError, match="derived"):
        DefenseMeasurement.model_validate(real_without_cost)
    accepted = DefenseMeasurement.model_validate(
        {**real_without_cost, "publication_status": "incomplete"}
    )
    assert accepted.publication_status == "incomplete"

    with pytest.raises(ValidationError):
        DefenseMeasurement.model_validate(measurement(defense="authz"))
    with pytest.raises(ValidationError, match="scripted"):
        DefenseMeasurement.model_validate(measurement(model={"provider": "x", "primary": "y"}))


@pytest.mark.parametrize(
    "reference",
    [
        "/abs/runs/GAZUA-run-1/run.json",
        "C:/runs/run.json",
        "..\\runs\\run.json",
        "../../runs/GAZUA-run-1/report.html",
        "./run.json",
    ],
)
def test_run_references_stay_confined(reference: str) -> None:
    with pytest.raises(ValidationError, match="relative POSIX"):
        VariantMeasurement.model_validate(variant(1, 2, run=reference))


def test_baseline_and_defended_are_distinct_runs() -> None:
    with pytest.raises(ValidationError, match="distinct"):
        DefenseMeasurement.model_validate(measurement(defended=variant(1, 10)))
