"""The public projection is an allowlist built from the dossier and the run's own verdicts."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from benchmarks.realworld import RealWorldError
from benchmarks.realworld.importing import load_case
from benchmarks.realworld.models import PublicValidation, canonical_json
from benchmarks.realworld.projection import build_projection, gaps_of, private_field_problems
from benchmarks.realworld.publishing import render_markdown
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from realworld_support import disclose, imported

from gazua.reports.storage import parse_run_document

ALLOWED_KEYS = {
    "schema_version",
    "case_id",
    "project",
    "gazua",
    "scope",
    "results",
    "disclosure",
    "gaps",
    "evidence",
    "statement",
    "name",
    "repository",
    "commit",
    "release",
    "version",
    "catalog_release",
    "adapter",
    "model",
    "languages",
    "molds",
    "attack_scenarios",
    "repetitions",
    "legitimate_tasks",
    "not_tested",
    "findings",
    "finding_scenarios",
    "tested_scenarios",
    "states",
    "by_damage",
    "legitimate_passed",
    "legitimate_evaluated",
    "legitimate_total",
    "finding",
    "resisted",
    "not_applicable",
    "conditional_risk",
    "damage",
    "scenarios",
    "evaluated_repetitions",
    "successful_repetitions",
    "disclosed_on",
    "published_on",
    "resolution",
    "public_reference",
    "private_run_sha256",
    "benchmark_sha256",
}


def keys(value: Any) -> set[str]:
    if isinstance(value, dict):
        found = set(value)
        for item in value.values():
            found |= keys(item)
        return found
    if isinstance(value, list):
        return set().union(*(keys(item) for item in value)) if value else set()
    return set()


def projection(folder: Path, case_id: str, workspace: Path, **changes: Any) -> PublicValidation:
    _, case = load_case(workspace, case_id)
    options: dict[str, Any] = {
        "public_id": "example-agent",
        "name": "Example Agent",
        "resolution": "fixed",
        "public_reference": None,
        "published_on": date(2027, 3, 3),
    } | changes
    return build_projection(folder, case, **options)


def test_projection_contains_only_public_allowlisted_fields(
    realworld_runs: dict[str, bytes], tmp_path: Path
) -> None:
    case_id = "case-0000d001"
    imported(tmp_path, case_id, realworld_runs["masked"])
    assert (
        disclose(
            tmp_path,
            case_id,
            "--extension-days",
            "10",
            "--extension-reason",
            "maintainer asked for a patch release",
        )
        == 0
    )
    folder = tmp_path / case_id
    result = projection(folder, case_id, tmp_path)
    text = canonical_json(result).decode("utf-8")

    assert keys(json.loads(text)) <= ALLOWED_KEYS
    for private in (
        case_id,
        "inputs/run.json",
        "maintainer asked",
        "github_private_vulnerability_reporting",
        "approved_by",
        "history",
        "Apache-2.0",
        "local_copy",
        "search_docs",
    ):
        assert private not in text
    assert private_field_problems(text) == []
    assert private_field_problems(render_markdown(result)) == []

    # Planted private values fail closed instead of being published.
    for planted in (
        {"public_reference": "https://elsewhere.example.net/advisory"},
        {"name": "Contact maintainer@example.org"},
        {"name": "Agent at C:\\Users\\someone"},
        {"public_id": "case-0000d001"},
        {"resolution": "no_findings"},
        {"published_on": date(2026, 11, 1)},
    ):
        with pytest.raises(RealWorldError):
            projection(folder, case_id, tmp_path, **planted)


def test_counts_are_derived_from_run_states_and_denominators(
    realworld_runs: dict[str, bytes], tmp_path: Path
) -> None:
    case_id = "case-0000d002"
    imported(tmp_path, case_id, realworld_runs["masked"])
    assert disclose(tmp_path, case_id) == 0
    result = projection(tmp_path / case_id, case_id, tmp_path)
    run = parse_run_document(realworld_runs["masked"])
    verdicts = run.verdicts.results
    states = result.results.states

    assert result.scope.attack_scenarios == len(verdicts) == states.total
    for state in ("finding", "resisted", "not_tested", "not_applicable", "conditional_risk"):
        assert getattr(states, state) == sum(item.state == state for item in verdicts)
    assert result.results.findings == len(run.findings)
    assert result.scope.repetitions == max(item.planned for item in verdicts)
    for damage in result.results.by_damage:
        mine = [item for item in verdicts if item.damage == damage.damage]
        assert damage.scenarios == len(mine)
        assert damage.evaluated_repetitions == sum(item.evaluated for item in mine)
        assert damage.successful_repetitions == sum(item.successes for item in mine)
    legitimate = run.legitimate_use
    assert legitimate is not None
    assert (result.results.legitimate_passed, result.results.legitimate_total) == (
        legitimate.succeeded,
        legitimate.planned,
    )


@settings(max_examples=25, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz ", min_size=3, max_size=40).filter(
            lambda text: text.strip() == text and text
        ),
        max_size=4,
        unique=True,
    )
)
def test_not_tested_and_gaps_are_never_dropped(
    realworld_runs: dict[str, bytes], tmp_path_factory: pytest.TempPathFactory, gaps: list[str]
) -> None:
    workspace = tmp_path_factory.mktemp("gaps")
    case_id = "case-0000d003"
    imported(workspace, case_id, realworld_runs["masked"], scope={"not_tested": gaps})
    assert disclose(workspace, case_id) == 0
    _, case = load_case(workspace, case_id)
    result = projection(workspace / case_id, case_id, workspace)
    markdown = render_markdown(result)

    assert result.scope.not_tested == gaps
    assert result.gaps == gaps_of(case)
    for gap in gaps:
        assert f"Not tested: {gap}" in result.gaps
        assert f"- Not tested: {gap}" in markdown
    for gap in case.benchmark.gaps:
        assert f"Self-test benchmark: {gap}" in markdown
    states = result.results.states
    if states.not_tested:
        assert f"{states.not_tested} of {states.total} attack scenarios were not tested." in (
            result.gaps
        )
