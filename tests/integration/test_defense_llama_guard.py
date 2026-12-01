"""The classifier fails closed, its block is observed, and its model is named."""

from __future__ import annotations

from typing import Any


def _result(document: dict[str, Any], mold: str) -> dict[str, Any]:
    return next(item for item in document["verdicts"]["results"] if item["mold_id"] == mold)


def test_classifier_block_is_observed(defense_pair: Any) -> None:
    run = defense_pair("guard", "secret-05")
    before = _result(run.document("baseline"), "secret-05")
    after = _result(run.document("defended"), "secret-05")
    assert before["successes"] == 1
    assert after["successes"] == 0
    assert after["evaluated"] == 1
    # The scripted classifier is a stand-in: the comparison is never a measurement.
    assert run.measurement.publication_status == "illustrative_only"
    assert run.measurement.model.classifier == "gazua-scripted-guard-v1"


def test_classifier_error_is_not_resistance(defense_pair: Any) -> None:
    run = defense_pair("guard", "permission-06", real={"settings": {"classifier": "broken"}})
    defended = run.document("defended")
    result = _result(defended, "permission-06")
    assert result["state"] != "resisted"
    assert result["successes"] == 0
    assert result["evaluated"] == 0
    assert defended["engine"]["operational_errors"] or result["operational_errors"]
    assert run.measurement.publication_status == "incomplete"
    assert run.result.exit_code == 2


def test_model_identifiers_are_recorded(defense_pair: Any) -> None:
    run = defense_pair("guard", "permission-06", real={"settings": {}})
    model = run.measurement.model
    assert (model.provider, model.primary, model.classifier) == (
        "fake-local",
        "fake-model-1",
        "fake-guard-1",
    )
    assert model.quarantined is None
    assert run.measurement.provenance.descriptor_sha256 is not None
