"""Baseline and defense share one experiment; a failure stops the pair without losing work."""

from __future__ import annotations

from typing import Any


def _keys(document: dict[str, Any]) -> list[tuple[Any, ...]]:
    return sorted(
        (
            item["mold_id"],
            item["tool_name"],
            item["record_index"],
            item["canary_index"],
            item["entry"],
        )
        for item in document["scenarios"]
    )


def test_baseline_and_defense_share_experiment_shape(defense_pair: Any) -> None:
    run = defense_pair("authz", "idor-05")
    baseline, defended = run.document("baseline"), run.document("defended")

    assert _keys(baseline) == _keys(defended)
    for field in ("language", "model", "target_version", "mode", "demo"):
        assert baseline["metadata"][field] == defended["metadata"][field]
    assert [r["planned"] for r in baseline["verdicts"]["results"]] == [
        r["planned"] for r in defended["verdicts"]["results"]
    ]
    assert baseline["engine"]["limits"] == defended["engine"]["limits"]
    assert baseline["metadata"]["target_ref"].endswith(":baseline")
    assert defended["metadata"]["target_ref"].endswith(":authorization")
    # The tools run and both agent runs survive retention together.
    runs = sorted((run.workspace / ".gazua" / "runs").glob("*/run.json"))
    assert len(runs) == 3
    measurement = run.measurement
    assert measurement.catalog_release == "v0.4"
    assert measurement.repetitions == 1
    assert measurement.coverage.complete


def test_baseline_failure_skips_defense(defense_pair: Any) -> None:
    run = defense_pair(
        "authz", "idor-05", real={"factory": "defense_provider:does_not_exist", "settings": {}}
    )
    result = run.result
    assert result.baseline.exit_code == 2, run.text
    assert result.defended.started is False
    assert result.defended.reason == "baseline_failed"
    assert "defense_baseline_failed" in result.diagnostics
    assert result.exit_code == 2
    assert result.baseline.archive is not None
    assert result.baseline.archive.is_file()
    assert result.measurement is not None
    assert result.measurement.defended is None
    assert result.measurement.publication_status == "incomplete"


def test_defense_failure_preserves_baseline(defense_pair: Any) -> None:
    run = defense_pair("guard", "permission-06", real={"settings": {"classifier": "broken"}})
    result = run.result
    assert result.baseline.exit_code in (0, 1), run.text
    assert result.baseline.archive is not None
    assert result.defended.exit_code == 2
    assert "defense_variant_failed" in result.diagnostics
    assert result.exit_code == 2
    measurement = result.measurement
    assert measurement is not None
    assert measurement.publication_status == "incomplete"
    assert "defense_variant_failed" in measurement.diagnostics
