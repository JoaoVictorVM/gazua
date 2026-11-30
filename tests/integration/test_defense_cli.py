"""gazua demo --defense: every registered defense runs, and the plain demo is unchanged."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from gazua.cli import app
from gazua.demo.defenses.registry import PROFILES

# One mold per defense keeps each pair to about half a minute.
PAIRS: dict[str, tuple[str, str]] = {
    "reinforced-prompt": ("prompt", "permission-06"),
    "spotlighting": ("spotlight", "permission-06"),
    "authorization": ("authz", "idor-05"),
    "human-confirmation": ("confirm", "spending-03"),
    "egress-block": ("egress", "secret-12"),
    "llama-guard": ("guard", "secret-05"),
    "camel": ("dual-llm", "permission-06"),
}


def test_each_defense_name_runs(defense_pair: Any) -> None:
    assert set(PAIRS) == set(PROFILES)
    for profile in PROFILES.values():
        alias, mold = PAIRS[profile.id]
        run = defense_pair(alias, mold)
        measurement = run.measurement
        assert measurement is not None, run.text
        assert measurement.defense == profile.id
        assert f"Defense: {profile.id}" in run.text
        expected = "publishable" if profile.defense_class == "code" else "illustrative_only"
        assert measurement.publication_status == expected, run.text
        assert run.result.measurement_path is not None
        assert run.result.measurement_path.is_file()
        assert run.result.compare is not None
        assert run.result.compare.is_file()
        assert run.result.index is not None


def test_help_lists_every_defense() -> None:
    result = CliRunner().invoke(app, ["demo", "--help"], terminal_width=200)
    assert result.exit_code == 0
    text = " ".join(result.output.split())
    for profile in PROFILES.values():
        assert profile.id in text
        for alias in profile.aliases:
            assert f"({alias})" in text


@pytest.mark.parametrize(
    "arguments",
    [
        ["--repetitions", "3"],
        ["--real-config", "provider.yaml"],
        ["--max-cost", "5"],
    ],
)
def test_options_require_defense(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arguments: list[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["demo", "--no-open", *arguments])
    assert result.exit_code == 2
    assert "need --defense" in result.output
    assert not (tmp_path / "gazua-demo").exists()


def test_unknown_defense_exits_before_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["demo", "--no-open", "--defense", "firewall"])
    assert result.exit_code == 2
    assert "Unknown defense" in result.output
    assert "authorization (authz)" in result.output
    assert not (tmp_path / "gazua-demo").exists()


def test_plain_demo_is_unchanged(clean_demo: Any) -> None:
    assert clean_demo.result.returncode == 1, clean_demo.result.stderr
    workspace = clean_demo.workspace
    assert not (workspace / ".gazua" / "defenses").exists()
    index = (workspace / "index.html").read_text(encoding="utf-8")
    assert 'id="comparison"' not in index
    assert sorted(clean_demo.documents()) == ["agent", "tools"]
    agent = clean_demo.documents()["agent"]
    assert agent["metadata"]["target_ref"] == "gazua.demo.target:entrypoint"
    assert agent["legitimate_use"]["planned"] == 2
    assert "Comparison" not in clean_demo.result.stdout
    assert "Tools mode exit code: 1. Agent mode exit code: 1. Demo exit code: 1." in (
        clean_demo.result.stdout
    )


def test_findings_keep_native_exit(defense_pair: Any) -> None:
    run = defense_pair("authz", "idor-05")
    result = run.result
    assert result.tools.exit_code == 1
    assert result.baseline.exit_code == 1
    assert result.defended.exit_code == 0
    # A reduction never turns the gated findings of the other runs into success.
    assert result.exit_code == 1
