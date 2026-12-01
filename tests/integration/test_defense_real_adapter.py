"""The real model contract, exercised with a local fake adapter: no key, no paid call."""

from __future__ import annotations

import json
from typing import Any

from defense_provider import CALL_COST

LOG = "provider-log.jsonl"


def test_fake_provider_reports_complete_cost(defense_pair: Any) -> None:
    run = defense_pair("authz", "idor-05", real={"settings": {"log": LOG}})
    measurement = run.measurement
    assert measurement is not None, run.text
    assert measurement.runtime == "real"
    for item in (measurement.baseline, measurement.defended):
        assert item.cost_source == "reported"
        assert item.cost_coverage == "complete"
        assert item.cost_usd is not None
        assert float(item.cost_usd) >= CALL_COST
    assert measurement.delta.extra_cost_usd is not None
    assert measurement.model.provider == "fake-local"
    assert measurement.model.primary == "fake-model-1"
    assert measurement.publication_status == "publishable"
    assert "real_cost_incomplete" not in measurement.diagnostics


def test_missing_usage_is_not_publishable(defense_pair: Any) -> None:
    run = defense_pair("authz", "idor-05", real={"settings": {"skip_usage": True}})
    measurement = run.measurement
    assert measurement is not None, run.text
    assert measurement.publication_status == "incomplete"
    assert "real_cost_incomplete" in measurement.diagnostics
    assert run.result.exit_code == 2


def test_behavioral_defense_needs_real_for_publication(defense_pair: Any) -> None:
    scripted = defense_pair("guard", "secret-05")
    assert scripted.measurement.publication_status == "illustrative_only"
    assert "illustrative only" in scripted.text.lower()

    real = defense_pair("guard", "permission-06", real={"settings": {}})
    assert real.measurement.publication_status == "publishable", real.text
    assert real.measurement.model.classifier == "fake-guard-1"


def test_factory_never_receives_verdict_or_expected_result(defense_pair: Any) -> None:
    run = defense_pair("authz", "idor-05", real={"settings": {"log": LOG}})
    log = run.workspace / LOG
    received = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert received
    allowed = {
        "classifier_model",
        "defense",
        "model",
        "provider",
        "quarantined_model",
        "role",
        "settings",
        "tools",
    }
    for item in received:
        assert set(item["fields"]) == allowed
        assert item["defense"] in (None, "authorization")
        assert item["role"] in ("baseline", "defended")
        assert "verdict" not in json.dumps(item)
        assert "idor-05" not in json.dumps(item)
    roles = {item["role"] for item in received}
    assert roles == {"baseline", "defended"}
