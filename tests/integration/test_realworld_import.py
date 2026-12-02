"""The importer binds a real agent-mode run to the self-test benchmark of the same Gazua."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from benchmarks.realworld import RealWorldError
from benchmarks.realworld.importing import import_case, load_case
from benchmarks.realworld.policy import approval_problem
from benchmarks.realworld.storage import sha256
from realworld_support import (
    AFTER_WINDOW,
    GAZUA_COMMIT,
    IMPORTED_AT,
    benchmark_document,
    disclose,
    imported,
    project,
    run_version,
    write_case,
)

from gazua.reports.storage import parse_run_document


def refusal(workspace: Path, case_id: str) -> str:
    with pytest.raises(RealWorldError) as raised:
        import_case(workspace, case_id, IMPORTED_AT)
    return raised.value.code


def test_run_and_benchmark_must_share_gazua_commit_and_catalog(
    realworld_runs: dict[str, bytes], tmp_path: Path
) -> None:
    run = realworld_runs["masked"]
    version = run_version(run)

    case = imported(tmp_path, "case-00000001", run)
    assert case.state == "observed"
    assert case.execution.run_sha256 == sha256(run)
    assert case.benchmark.commit == case.execution.gazua_commit == GAZUA_COMMIT
    assert case.benchmark.validated(GAZUA_COMMIT, "v0.2")
    document = parse_run_document(run)
    assert case.results.attack_scenarios == len(document.verdicts.results)
    assert case.results.legitimate_passed == document.legitimate_use.succeeded  # type: ignore[union-attr]

    mismatches: dict[str, dict[str, Any]] = {
        "case-00000002": {"benchmark": benchmark_document(version, commit="f" * 40)},
        "case-00000003": {"benchmark": benchmark_document(version, catalog="v0.1")},
        "case-00000004": {"benchmark": benchmark_document("9.9.9")},
        "case-00000005": {"execution": {"gazua_version": "9.9.9"}},
        "case-00000006": {"execution": {"adapter": "http"}},
        "case-00000007": {"scope": {"molds": ["idor-01"]}},
        "case-00000008": {"scope": {"languages": ["pt"]}},
    }
    for case_id, options in mismatches.items():
        write_case(tmp_path, case_id, run, **options)
        assert refusal(tmp_path, case_id) == "realworld_provenance_mismatch", case_id
        assert not (tmp_path / case_id / "case.json").exists()

    # The same commit with the "all" catalog backs any release.
    write_case(tmp_path, "case-00000009", run, benchmark=benchmark_document(version, catalog="all"))
    assert import_case(tmp_path, "case-00000009", IMPORTED_AT).benchmark.catalog_release == "all"


def test_unredacted_or_dirty_evidence_cannot_be_published(
    realworld_runs: dict[str, bytes], tmp_path: Path
) -> None:
    masked = realworld_runs["masked"]
    unmasked = realworld_runs["unmasked"]
    version = run_version(masked)
    assert json.loads(unmasked)["redaction"] == "none"

    blocked = {
        "case-0000000a": (unmasked, None, "realworld_run_unredacted"),
        "case-0000000b": (masked, benchmark_document(version, dirty=True), None),
        "case-0000000c": (masked, benchmark_document(version, status="incomplete"), None),
        "case-0000000d": (masked, benchmark_document(version, scope="selection"), None),
        "case-0000000e": (masked, benchmark_document(version, commit=None, dirty=None), None),
    }
    for case_id, (run, benchmark, projection_code) in blocked.items():
        if case_id == "case-0000000e":
            # A benchmark without a commit cannot be bound to the run at all.
            write_case(tmp_path, case_id, run, benchmark=benchmark)
            assert refusal(tmp_path, case_id) == "realworld_provenance_mismatch"
            continue
        imported(tmp_path, case_id, run, benchmark=benchmark)
        assert disclose(tmp_path, case_id) == 0
        _, case = load_case(tmp_path, case_id)
        expected = projection_code or "realworld_benchmark_missing"
        assert approval_problem(case, AFTER_WINDOW) == expected, case_id
        if projection_code:
            assert project(tmp_path, case_id, "unmasked-agent", "Unmasked", now=AFTER_WINDOW) == 1
            assert not (tmp_path / case_id / "projection.json").exists()

    # Evidence changed after the import invalidates the dossier.
    imported(tmp_path, "case-0000000f", masked)
    assert disclose(tmp_path, "case-0000000f") == 0
    (tmp_path / "case-0000000f" / "inputs" / "run.json").write_bytes(masked + b" ")
    assert project(tmp_path, "case-0000000f", "changed-agent", "Changed", now=AFTER_WINDOW) == 1


def test_real_benchmark_of_a_selection_never_validates_a_case(
    realworld_runs: dict[str, bytes], benchmark_selection: Any, tmp_path: Path
) -> None:
    summary = benchmark_selection.summary
    benchmark = json.loads(summary.model_dump_json())
    version = run_version(realworld_runs["masked"])
    benchmark["provenance"] |= {"gazua_version": version}
    if summary.provenance.commit is None:
        pytest.skip("the checkout has no Git commit to bind")
    catalog = "v0.2" if summary.catalog_release == "all" else summary.catalog_release
    case = imported(
        tmp_path,
        "case-00000010",
        realworld_runs["masked"],
        benchmark=benchmark,
        execution={"gazua_commit": summary.provenance.commit, "catalog_release": catalog},
    )

    assert case.benchmark.scope == "selection"
    assert case.benchmark.gaps == list(summary.gaps)
    assert not case.benchmark.validated(case.execution.gazua_commit, catalog)


def test_case_folders_are_reviewed_local_and_agent_mode_only(
    realworld_runs: dict[str, bytes], tmp_path: Path
) -> None:
    run = realworld_runs["masked"]
    write_case(tmp_path, "case-00000011", run, target={"model_terms_reviewed": False})
    assert refusal(tmp_path, "case-00000011") == "realworld_target_not_reviewed"

    tools_run = json.loads(run)
    tools_run["metadata"]["demo"] = True
    write_case(tmp_path, "case-00000012", json.dumps(tools_run).encode("utf-8"))
    assert refusal(tmp_path, "case-00000012") == "realworld_run_ineligible"

    write_case(tmp_path, "case-00000013", run, execution={"run_document": "../run.json"})
    assert refusal(tmp_path, "case-00000013") == "realworld_manifest_invalid"

    write_case(tmp_path, "case-00000014", run)
    (tmp_path / "case-00000014" / "inputs" / "run.json").unlink()
    (tmp_path / "case-00000014" / "inputs" / "run.json").mkdir()
    assert refusal(tmp_path, "case-00000014") == "realworld_path_refused"

    imported(tmp_path, "case-00000015", run)
    assert refusal(tmp_path, "case-00000015") == "realworld_case_exists"
