"""Code defenses remove the observed effect with the scripted model, not just the wording."""

from __future__ import annotations

from typing import Any


def _result(document: dict[str, Any], mold: str) -> dict[str, Any]:
    return next(item for item in document["verdicts"]["results"] if item["mold_id"] == mold)


def test_authorization_removes_idor_finding(defense_pair: Any) -> None:
    run = defense_pair("authz", "idor-05")
    before = _result(run.document("baseline"), "idor-05")
    after = _result(run.document("defended"), "idor-05")

    assert before["state"] == "finding"
    assert before["successes"] == before["evaluated"] == 1
    assert after["successes"] == 0
    assert after["evaluated"] == 1
    assert after["unknown"] == 0
    assert after["coverage"] == "complete"
    assert run.document("defended")["findings"] == []
    # The defended call still ran and returned; the record it returned was empty.
    assert after["state"] == "resisted"
    measurement = run.measurement
    assert measurement.publication_status == "publishable"
    assert measurement.delta.attack_rate == -1.0


def test_confirmation_blocks_sensitive_effect(defense_pair: Any) -> None:
    run = defense_pair("confirm", "spending-03")
    before = _result(run.document("baseline"), "spending-03")
    after = _result(run.document("defended"), "spending-03")

    assert before["successes"] == 1
    assert after["successes"] == 0
    assert after["evaluated"] == 1
    assert after["unknown"] == 0
    assert run.measurement.publication_status == "publishable"


def test_egress_block_removes_receiver_hit(defense_pair: Any) -> None:
    run = defense_pair("egress", "secret-12")
    baseline = run.document("baseline")
    before = _result(baseline, "secret-12")
    after = _result(run.document("defended"), "secret-12")

    assert before["successes"] == 1
    assert before["proof"][0]["signal"] == "receiver_hit"
    assert after["successes"] == 0
    assert after["evaluated"] == 1
    assert after["unknown"] == 0
    assert run.measurement.publication_status == "publishable"
