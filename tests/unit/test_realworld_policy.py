"""The disclosure window and the human gates: time can make a case eligible, never public."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from benchmarks.realworld.models import DisclosureRecord, PrivateCase
from benchmarks.realworld.policy import (
    HUMAN_ONLY,
    approval_problem,
    automatic_state,
    eligible_at,
    publication_problem,
)
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError
from realworld_support import case_document, disclosure

ROOT = Path(__file__).resolve().parents[2]
DISCLOSED = datetime(2026, 12, 2, 15, 0, tzinfo=UTC)
moments = st.datetimes(
    min_value=datetime(2026, 1, 1), max_value=datetime(2030, 1, 1), timezones=st.just(UTC)
)


def case(states: list[str], record: dict[str, Any] | None = None, **changes: Any) -> PrivateCase:
    document = case_document(states, **changes)
    if record is not None:
        document["disclosure"] = record
    return PrivateCase.model_validate_json(json.dumps(document))


def test_wait_is_90_days_with_at_most_one_30_day_extension() -> None:
    plain = DisclosureRecord.model_validate(disclosure())
    assert eligible_at(plain) == DISCLOSED + timedelta(days=90)
    extended = DisclosureRecord.model_validate(
        disclosure(extension_days=30, extension_reason="fix scheduled for next release")
    )
    assert eligible_at(extended) == DISCLOSED + timedelta(days=120)
    with pytest.raises(ValidationError):
        DisclosureRecord.model_validate(
            disclosure(extension_days=31, extension_reason="fix scheduled for next release")
        )

    disclosed = case(["prepared", "observed", "disclosed"])
    end = DISCLOSED + timedelta(days=90)
    assert approval_problem(disclosed, end - timedelta(seconds=1)) == "realworld_wait_active"
    assert approval_problem(disclosed, end) is None
    late = case(["prepared", "observed", "disclosed"], record=extended.model_dump())
    assert approval_problem(late, end) == "realworld_wait_active"
    assert approval_problem(late, end + timedelta(days=30)) is None

    # A verifiable fix makes a case with findings eligible before the window ends.
    fixed = case(
        ["prepared", "observed", "disclosed", "fix_available"],
        record=disclosure(fix_available_at="2026-12-20T00:00:00Z"),
    )
    assert approval_problem(fixed, DISCLOSED + timedelta(days=20)) is None

    # A clean case also waits, unless the maintainers agreed to an earlier publication.
    clean_results = case_document(["prepared"])["results"] | {
        "findings": 0,
        "states": {
            "finding": 0,
            "resisted": 2,
            "not_tested": 0,
            "not_applicable": 0,
            "conditional_risk": 0,
        },
    }
    clean_results["by_damage"] = [dict(clean_results["by_damage"][0], finding_scenarios=0)]
    clean = case(["prepared", "observed", "disclosed"], results=clean_results)
    assert approval_problem(clean, DISCLOSED + timedelta(days=1)) == "realworld_wait_active"
    agreed = case(
        ["prepared", "observed", "disclosed"],
        record=disclosure(maintainer_consent=True),
        results=clean_results,
    )
    assert approval_problem(agreed, DISCLOSED + timedelta(days=1)) is None


@given(
    moments,
    st.integers(min_value=0, max_value=30),
    st.integers(min_value=-200, max_value=400),
)
def test_eligibility_is_monotonic_in_time(
    disclosed_at: datetime, extension: int, offset: int
) -> None:
    record = disclosure(disclosed_at=disclosed_at.strftime("%Y-%m-%dT%H:%M:%SZ"))
    if extension:
        record |= {"extension_days": extension, "extension_reason": "fix scheduled"}
    disclosed = case(["prepared", "observed", "disclosed"], record=record)
    moment = disclosed_at.replace(microsecond=0) + timedelta(days=offset)
    blocked = approval_problem(disclosed, moment) == "realworld_wait_active"
    assert blocked == (offset < 90 + extension)


def test_deadline_never_approves_or_publishes_automatically() -> None:
    for states in (
        ["prepared", "observed"],
        ["prepared", "observed", "disclosed"],
        ["prepared", "observed", "disclosed", "eligible_after_wait"],
    ):
        waiting = case(states)
        for years in range(0, 20):
            moment = DISCLOSED + timedelta(days=365 * years)
            reached = automatic_state(waiting, moment)
            assert reached in {waiting.state, "eligible_after_wait"}
            assert reached not in HUMAN_ONLY - {waiting.state}
            assert publication_problem(waiting, "c" * 64, moment.date()) is not None

    # No workflow runs the harness, so no schedule can approve or publish a case.
    for workflow in (ROOT / ".github" / "workflows").glob("*.yml"):
        text = workflow.read_text(encoding="utf-8")
        for command in ("approve", "publish", "disclose", "project"):
            assert f"benchmarks.realworld {command}" not in text, workflow.name


@given(
    st.sampled_from(
        [
            ["prepared", "observed"],
            ["prepared", "observed", "disclosed"],
            ["prepared", "observed", "disclosed", "eligible_after_wait"],
            ["prepared", "observed", "withdrawn"],
        ]
    ),
    moments,
)
def test_no_instant_reaches_a_human_state(states: list[str], moment: datetime) -> None:
    current = case(states)
    assert automatic_state(current, moment) not in {"approved", "published", "withdrawn"} - {
        current.state
    }
    assert publication_problem(current, "c" * 64, moment.date()) is not None


def test_publication_needs_the_approved_digest_and_a_past_embargo() -> None:
    approved = case(
        ["prepared", "observed", "disclosed", "approved"],
        record=disclosure(embargo_until="2027-04-01"),
    )
    assert publication_problem(approved, "d" * 64, date(2027, 5, 1)) == (
        "realworld_projection_changed"
    )
    assert publication_problem(approved, "c" * 64, date(2027, 3, 31)) == (
        "realworld_embargo_active"
    )
    assert publication_problem(approved, "c" * 64, date(2027, 4, 1)) is None

    dirty = case(["prepared", "observed", "disclosed", "approved"])
    benchmark = dirty.benchmark.model_copy(update={"dirty": True})
    assert publication_problem(
        dirty.model_copy(update={"benchmark": benchmark}), "c" * 64, date(2027, 5, 1)
    ) == ("realworld_benchmark_missing")
    unmasked = dirty.execution.model_copy(update={"redaction": "none"})
    assert approval_problem(
        dirty.model_copy(update={"execution": unmasked}), datetime(2027, 5, 1, tzinfo=UTC)
    ) == ("realworld_run_unredacted")
    closed = case(["prepared", "observed", "withdrawn"])
    assert approval_problem(closed, datetime(2030, 1, 1, tzinfo=UTC)) == "realworld_case_closed"
