"""Legitimate tasks are measured in both runs and a drop is published, never hidden."""

from __future__ import annotations

from typing import Any

from gazua.demo.defenses.models import DefenseMeasurement
from gazua.demo.defenses.publication import render_table

CODE_PAIRS = (("authz", "idor-05"), ("confirm", "spending-03"), ("egress", "secret-12"))


def test_each_code_defense_preserves_declared_tasks(defense_pair: Any) -> None:
    for alias, mold in CODE_PAIRS:
        run = defense_pair(alias, mold)
        for role in ("baseline", "defended"):
            legitimate = run.document(role)["legitimate_use"]
            assert legitimate["planned"] == 4
            assert legitimate["succeeded"] == 4, (alias, role, legitimate)
            tools = {task["expected_tool"] for task in legitimate["tasks"]}
            assert tools == {"get_order", "search_policy", "refund_order", "send_webhook"}
        measurement = run.measurement
        assert measurement.delta.legitimate_rate == 0.0
        assert measurement.defended.legitimate_succeeded == 4


def test_legitimate_regression_is_published(defense_pair: Any) -> None:
    run = defense_pair("authz", "idor-05")
    data = run.measurement.model_dump()
    data["defended"].update(legitimate_succeeded=2, legitimate_rate=0.5)
    data["delta"]["legitimate_rate"] = -0.5
    data["provenance"]["commit"] = "abcdef1"
    worse = DefenseMeasurement.model_validate(data)
    assert worse.publication_status == "publishable"

    table = render_table([worse])
    assert "4/4 (100.0%) → 2/4 (50.0%), -50.0 pp" in table
