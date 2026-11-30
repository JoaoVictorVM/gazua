"""The registry holds exactly the seven defenses, with unique ids and aliases."""

from __future__ import annotations

from pathlib import Path

import pytest

from gazua.demo.defenses import DEFENSE_IDS
from gazua.demo.defenses.registry import (
    NAMES,
    PROFILES,
    DefenseError,
    by_attribute,
    help_text,
    resolve,
)
from gazua.demo.models import DefenseDemoOptions
from gazua.demo.runner import plan_defense, run_defense_demo
from gazua.reports.execution import ReportOutput

EXPECTED = {
    "reinforced-prompt": ("prompt", "model"),
    "spotlighting": ("spotlight", "model"),
    "authorization": ("authz", "code"),
    "human-confirmation": ("confirm", "code"),
    "egress-block": ("egress", "code"),
    "llama-guard": ("guard", "model"),
    "camel": ("dual-llm", "model"),
}


def test_all_seven_profiles_and_aliases_are_unique() -> None:
    assert tuple(PROFILES) == DEFENSE_IDS
    assert {item.id: (item.aliases[0], item.defense_class) for item in PROFILES.values()} == (
        EXPECTED
    )
    names = [name for item in PROFILES.values() for name in (item.id, *item.aliases)]
    assert len(names) == len(set(names)) == len(NAMES)
    attributes = [item.attribute for item in PROFILES.values()]
    assert len(set(attributes)) == len(attributes)
    for item in PROFILES.values():
        assert resolve(item.id) is item
        for alias in item.aliases:
            assert resolve(alias) is item
            assert resolve(alias.upper()) is item
        assert by_attribute(item.attribute) is item
        assert item.id in help_text()
        expected = "measurable" if item.defense_class == "code" else "illustrative"
        assert item.scripted_support == expected


@pytest.mark.parametrize("name", ["", "auth", "authorization-x", "guard ", "llama", "camelot"])
def test_near_names_are_not_guessed(name: str) -> None:
    if name.strip() in NAMES:
        assert resolve(name).id
        return
    with pytest.raises(DefenseError) as raised:
        resolve(name)
    assert raised.value.code == "defense_unknown"


def test_unknown_profile_fails_before_workspace(tmp_path: Path) -> None:
    said: list[str] = []
    output = ReportOutput(say=said.append, lines=said.extend, warn=said.append)
    options = DefenseDemoOptions(output="gazua-demo", defense="firewall", no_open=True)

    with pytest.raises(DefenseError) as raised:
        run_defense_demo(options, output, cwd=tmp_path)

    assert raised.value.code == "defense_unknown"
    assert not (tmp_path / "gazua-demo").exists()
    assert said == []


def test_real_configuration_is_checked_before_workspace(tmp_path: Path) -> None:
    options = DefenseDemoOptions(
        output="gazua-demo", defense="authz", real_config="missing.yaml", max_cost=1.0
    )
    with pytest.raises(DefenseError) as raised:
        plan_defense(options, tmp_path)
    assert raised.value.code == "real_config_invalid"

    no_budget = DefenseDemoOptions(output="gazua-demo", defense="authz", real_config="x.yaml")
    with pytest.raises(DefenseError) as raised:
        plan_defense(no_budget, tmp_path)
    assert raised.value.code == "real_cost_limit_required"
    assert not (tmp_path / "gazua-demo").exists()
