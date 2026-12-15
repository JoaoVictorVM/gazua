"""Publication is a human act on exact bytes, and private cases never surface laterally."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from benchmarks.realworld.importing import load_case
from benchmarks.realworld.models import PublicIndex, PublicValidation
from benchmarks.realworld.publishing import check, render_markdown
from realworld_support import (
    AFTER_WINDOW,
    README_TEXT,
    approve,
    cli,
    disclose,
    imported,
    project,
    publish,
    published_case,
)

from gazua.reports.storage import parse_run_document


@pytest.fixture
def public(tmp_path: Path) -> tuple[Path, Path, Path]:
    workspace = tmp_path / "private"
    workspace.mkdir()
    output = tmp_path / "validation"
    readme = tmp_path / "README.md"
    readme.write_text(README_TEXT, encoding="utf-8")
    return workspace, output, readme


def public_text(output: Path, readme: Path) -> str:
    files = sorted(path for path in output.rglob("*") if path.is_file())
    return readme.read_text(encoding="utf-8") + "".join(
        path.read_text(encoding="utf-8") for path in files
    )


def test_projection_change_invalidates_human_approval(
    realworld_runs: dict[str, bytes], public: tuple[Path, Path, Path]
) -> None:
    workspace, output, readme = public
    case_id = "case-0000a001"
    imported(workspace, case_id, realworld_runs["masked"])
    assert disclose(workspace, case_id) == 0
    assert project(workspace, case_id, "example-agent", "Example Agent", now=AFTER_WINDOW) == 0

    # A wrong phrase or a missing terminal never approves.
    with pytest.raises(AssertionError, match="realworld_approval_refused"):
        approve(workspace, case_id, AFTER_WINDOW, phrase="yes")
    assert cli(workspace, AFTER_WINDOW, "approve", "--case", case_id, "--approver", "x") == 1
    assert load_case(workspace, case_id)[1].approval is None

    approve(workspace, case_id, AFTER_WINDOW)
    folder, approved = load_case(workspace, case_id)
    assert approved.state == "approved"

    # A new projection with other text needs its own approval.
    assert project(workspace, case_id, "example-agent", "Renamed Agent", now=AFTER_WINDOW) == 0
    assert publish(workspace, case_id, output, readme, AFTER_WINDOW) == 1
    assert not output.exists()

    # So does one changed byte, even by hand.
    assert project(workspace, case_id, "example-agent", "Example Agent", now=AFTER_WINDOW) == 0
    candidate = folder / "projection.json"
    original = candidate.read_bytes()
    candidate.write_bytes(original.replace(b'"findings": 1', b'"findings": 0', 1))
    assert publish(workspace, case_id, output, readme, AFTER_WINDOW) == 1
    candidate.write_bytes(original)

    # And evidence changed after the approval.
    run = folder / "inputs" / "run.json"
    evidence = run.read_bytes()
    run.write_bytes(evidence + b"\n")
    assert publish(workspace, case_id, output, readme, AFTER_WINDOW) == 1
    run.write_bytes(evidence)

    assert publish(workspace, case_id, output, readme, AFTER_WINDOW) == 0
    assert load_case(workspace, case_id)[1].state == "published"
    assert "Example Agent" in readme.read_text(encoding="utf-8")


def test_private_cases_never_appear_in_public_index_or_readme(
    realworld_runs: dict[str, bytes], public: tuple[Path, Path, Path]
) -> None:
    workspace, output, readme = public
    run = realworld_runs["masked"]
    published_case(workspace, output, readme, "case-0000b001", "open-agent", "Open Agent", run)

    # Observed only, disclosed and waiting, embargoed after approval, and withdrawn.
    imported(workspace, "case-0000b002", run)
    imported(workspace, "case-0000b003", run)
    assert disclose(workspace, "case-0000b003") == 0
    assert (
        project(workspace, "case-0000b003", "waiting-agent", "Waiting Agent", now=AFTER_WINDOW) == 0
    )
    imported(workspace, "case-0000b004", run)
    assert disclose(workspace, "case-0000b004", "--embargo-until", "2027-06-01") == 0
    assert (
        project(workspace, "case-0000b004", "embargo-agent", "Embargo Agent", now=AFTER_WINDOW) == 0
    )
    approve(workspace, "case-0000b004", AFTER_WINDOW)
    assert publish(workspace, "case-0000b004", output, readme, AFTER_WINDOW) == 1
    imported(workspace, "case-0000b005", run)
    assert cli(workspace, AFTER_WINDOW, "withdraw", "--case", "case-0000b005") == 0
    assert disclose(workspace, "case-0000b005") == 1

    # Before the window, a disclosed case with findings cannot even be approved.
    imported(workspace, "case-0000b006", run)
    assert disclose(workspace, "case-0000b006") == 0
    assert project(workspace, "case-0000b006", "early-agent", "Early Agent", now=AFTER_WINDOW) == 0
    early = AFTER_WINDOW.replace(year=2027, month=1, day=15)
    with pytest.raises(AssertionError, match="realworld_wait_active"):
        approve(workspace, "case-0000b006", early)

    index = PublicIndex.model_validate_json((output / "results" / "index.json").read_bytes())
    assert [entry.case_id for entry in index.cases] == ["open-agent"]
    text = public_text(output, readme)
    hidden = ["Waiting Agent", "Embargo Agent", "Early Agent", "waiting-agent", "embargo-agent"]
    hidden += [f"agent-0000b00{index}" for index in range(2, 7)]
    for value in hidden:
        assert value not in text
    assert "case-0000" not in text
    assert sorted(path.name for path in (output / "results").iterdir()) == [
        "index.json",
        "open-agent.json",
        "open-agent.md",
    ]
    assert check(output, readme) == []


def test_public_report_lists_findings_and_not_tested_with_denominators(
    realworld_runs: dict[str, bytes], public: tuple[Path, Path, Path]
) -> None:
    workspace, output, readme = public
    run = realworld_runs["masked"]
    published_case(workspace, output, readme, "case-0000c001", "listed-agent", "Listed Agent", run)

    document = parse_run_document(run)
    results = document.verdicts.results
    result = PublicValidation.model_validate_json(
        (output / "results" / "listed-agent.json").read_bytes()
    )
    assert result.results.findings == len(document.findings)
    assert result.scope.attack_scenarios == len(results)
    assert result.results.states.finding == sum(item.state == "finding" for item in results)
    assert result.statement.endswith("Gazua does not certify or rank agents.")

    markdown = (output / "results" / "listed-agent.md").read_text(encoding="utf-8")
    assert markdown == render_markdown(result)
    total = len(results)
    assert f"over {result.results.finding_scenarios} of {total} attack scenarios" in markdown
    assert "Not tested: attachment entry is not supported by this target" in markdown
    assert "Self-test benchmark: anthropic adapter pending its dependency" in markdown
    for damage in result.results.by_damage:
        assert (
            f"| {damage.damage} | {damage.finding_scenarios} of {damage.scenarios} | "
            f"{damage.successful_repetitions} of {damage.evaluated_repetitions} |"
        ) in markdown
    row = next(line for line in readme.read_text(encoding="utf-8").splitlines() if "Listed" in line)
    assert f"of {total} scenarios" in row
    assert "(validation/results/listed-agent.md)" in row
    assert readme.read_text(encoding="utf-8").endswith("\n\nEnd.\n")

    # Publishing again is idempotent; tampering or stray files are caught by the check.
    assert publish(workspace, "case-0000c001", output, readme, AFTER_WINDOW) == 0
    assert check(output, readme) == []
    summary = output / "results" / "listed-agent.md"
    summary.write_bytes(markdown.replace("Findings", "Issues").encode("utf-8"))
    assert check(output, readme) == ["realworld_public_conflict: listed-agent"]
    summary.write_bytes(markdown.encode("utf-8"))
    (output / "results" / "draft.json").write_text(json.dumps({}), encoding="utf-8")
    assert check(output, readme) == ["realworld_public_conflict: results/draft.json"]
    (output / "results" / "draft.json").unlink()
    readme.write_text(README_TEXT, encoding="utf-8")
    assert check(output, readme) == ["realworld_readme_drift"]


def test_publishing_updates_each_readme_in_its_language(
    realworld_runs: dict[str, bytes], public: tuple[Path, Path, Path]
) -> None:
    workspace, output, readme = public
    run = realworld_runs["masked"]
    published_case(workspace, output, readme, "case-0000d001", "both-agent", "Both Agent", run)
    portuguese = readme.with_name("README.pt-BR.md")
    portuguese.write_text(README_TEXT, encoding="utf-8")
    assert check(output, [readme, portuguese]) == ["realworld_readme_drift"]

    arguments = ["--output", str(output), "--readme", str(readme), "--readme", str(portuguese)]
    assert cli(workspace, AFTER_WINDOW, "publish", "--case", "case-0000d001", *arguments) == 0
    assert check(output, [readme, portuguese]) == []
    lines = portuguese.read_text(encoding="utf-8").splitlines()
    row = next(line for line in lines if "Both" in line)
    assert "cenários" in row
    assert "[relatório](validation/results/both-agent.md)" in row
    assert "| Agente | Revisão |" in portuguese.read_text(encoding="utf-8")
