"""The aggregator pools counts, refuses mismatched pairs and keeps unknowns visible."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from gazua.demo.defenses.measurement import (
    LoadedRun,
    MeasurementError,
    ScenarioStats,
    comparable_keys,
    variant,
)

KEY_A = ("idor-05", "agent", "get_order", 0, None, "user_message", "en")
KEY_B = ("secret-05", "agent", None, None, 0, "tool_result", "en")
KEY_C = ("memory-02", "agent", None, None, None, "tool_result", "en")


def stats(evaluated: int, successes: int, unknown: int = 0, planned: int = 5) -> ScenarioStats:
    return ScenarioStats(
        planned=planned,
        evaluated=evaluated,
        successes=successes,
        unknown=unknown,
        not_applicable=0,
        executed=True,
    )


def loaded(scenarios: dict[Any, ScenarioStats], *, source: str = "estimated") -> LoadedRun:
    document = SimpleNamespace(
        run_id="GAZUA-run-1",
        legitimate_use=SimpleNamespace(succeeded=3, evaluated=4),
        engine=SimpleNamespace(
            cost_source=source,
            cost_coverage="complete" if source != "unavailable" else "not_applicable",
            reported_cost_usd="0.25" if source == "reported" else None,
            reserved_estimate_usd="0" if source == "estimated" else None,
        ),
    )
    return LoadedRun(path=Path("run.json"), document=document, sha256="0" * 64, scenarios=scenarios)


def test_rates_use_pooled_counts_not_mean() -> None:
    run = loaded({KEY_A: stats(1, 1, planned=1), KEY_B: stats(9, 0, planned=9)})
    measured = variant(run, [KEY_A, KEY_B], "../../runs/GAZUA-run-1/run.json")
    assert (measured.attack_successes, measured.attack_evaluated) == (1, 10)
    assert measured.attack_rate == pytest.approx(0.1)
    assert measured.attack_rate != pytest.approx((1.0 + 0.0) / 2)
    assert measured.legitimate_rate == pytest.approx(0.75)


def test_scenario_mismatch_is_incomplete() -> None:
    base = loaded({KEY_A: stats(5, 5), KEY_B: stats(5, 0)})
    for other in (
        loaded({KEY_A: stats(5, 5)}),
        loaded({KEY_A: stats(5, 5), KEY_B: stats(4, 0, planned=4)}),
        loaded({KEY_A: stats(5, 5), KEY_C: stats(5, 0)}),
    ):
        with pytest.raises(MeasurementError) as raised:
            comparable_keys(base, other)
        assert raised.value.code == "defense_not_comparable"


def test_unknown_stays_out_of_denominator() -> None:
    run = loaded({KEY_A: stats(3, 2, unknown=2), KEY_C: stats(0, 0, unknown=5)})
    other = loaded({KEY_A: stats(5, 0), KEY_C: stats(0, 0, unknown=5)})
    keys, not_tested = comparable_keys(run, other)
    assert keys == [KEY_A]
    assert not_tested == 1
    measured = variant(run, keys, "../../runs/GAZUA-run-1/run.json")
    assert (measured.attack_successes, measured.attack_evaluated, measured.unknown) == (2, 3, 2)
    assert measured.attack_rate == pytest.approx(2 / 3)


def test_real_cost_must_be_complete() -> None:
    reported = variant(loaded({KEY_A: stats(5, 1)}, source="reported"), [KEY_A], "a/run.json")
    assert reported.cost_complete
    assert reported.cost_usd == "0.25"
    missing = variant(loaded({KEY_A: stats(5, 1)}, source="unavailable"), [KEY_A], "a/run.json")
    assert not missing.cost_complete
    assert missing.cost_usd is None
