"""The README defense table derives from the reviewed corpus, results good or bad."""

from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from conftest import ROOT
from gazua.demo.defenses.models import DefenseMeasurement
from gazua.demo.defenses.publication import (
    TABLE_END,
    TABLE_START,
    PublicationError,
    load_corpus,
    render_table,
)
from gazua.verdicts.statistics import upper_bound


def load_script() -> ModuleType:
    path = ROOT / ".github" / "scripts" / "render_defense_table.py"
    spec = importlib.util.spec_from_file_location("render_defense_table", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def variant(successes: int, evaluated: int, run_id: str, legit: int = 4) -> dict[str, Any]:
    return {
        "run": f"runs/{run_id}/run.json",
        "run_id": run_id,
        "attack_successes": successes,
        "attack_evaluated": evaluated,
        "attack_rate": successes / evaluated,
        "upper_bound": upper_bound(successes, evaluated),
        "unknown": 0,
        "not_applicable": 0,
        "legitimate_succeeded": legit,
        "legitimate_evaluated": 4,
        "legitimate_rate": legit / 4,
        "cost_usd": "0",
        "cost_source": "estimated",
        "cost_coverage": "complete",
    }


def measurement(
    defense: str, before: int, after: int, *, stamp: str = "20260101000000", **extra: Any
) -> dict[str, Any]:
    legit_after = extra.pop("legit_after", 4)
    data: dict[str, Any] = {
        "schema_version": 1,
        "measurement_id": f"GAZUA-DEF-{stamp}-{defense[:6]}",
        "defense": defense,
        "publication_status": "publishable",
        "runtime": "scripted",
        "catalog_release": "v0.4",
        "language": "en",
        "repetitions": 5,
        "model": {"provider": "gazua", "primary": "gazua-scripted-v1"},
        "measured_at": "2026-01-01T00:00:00Z",
        "baseline": variant(before, 10, "GAZUA-run-a"),
        "defended": variant(after, 10, "GAZUA-run-b", legit_after),
        "delta": {
            "attack_rate": after / 10 - before / 10,
            "legitimate_rate": legit_after / 4 - 1.0,
            "extra_cost_usd": "0",
        },
        "coverage": {
            "comparable_scenarios": 2,
            "not_tested": 0,
            "unknown": 0,
            "not_applicable": 0,
            "complete": True,
        },
        "scenario_pairs": [],
        "provenance": {
            "gazua_version": None,
            "target_version": "demo-profile-1+defense-variants-1",
            "profile_version": 1,
            "baseline_sha256": "a" * 64,
            "defended_sha256": "b" * 64,
            "descriptor_sha256": None,
            "commit": "abcdef1",
        },
    }
    data.update(extra)
    return data


def corpus(folder: Path, *items: dict[str, Any]) -> Path:
    import hashlib

    (folder / "results").mkdir(parents=True)
    entries = []
    for item in items:
        content = (json.dumps(item, indent=2) + "\n").encode("utf-8")
        name = f"results/{item['measurement_id']}.json"
        (folder / name).write_bytes(content)
        entries.append(
            {
                "measurement_id": item["measurement_id"],
                "file": name,
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        )
    (folder / "manifest.json").write_text(
        json.dumps({"schema_version": 1, "published": entries}), encoding="utf-8"
    )
    return folder


def test_readme_table_matches_manifest(tmp_path: Path) -> None:
    script = load_script()
    readme = tmp_path / "README.md"
    shutil.copyfile(ROOT / "README.md", readme)
    folder = tmp_path / "corpus"
    shutil.copytree(ROOT / "benchmarks" / "defenses", folder)

    assert script.main(["--check"], corpus=folder, readme=readme) == 0
    original = readme.read_bytes()
    assert script.main([], corpus=folder, readme=readme) == 0
    assert readme.read_bytes() == original

    text = readme.read_text(encoding="utf-8")
    edited = text.replace(TABLE_END, "| hand | edited | row | | | |\n" + TABLE_END)
    readme.write_text(edited, encoding="utf-8")
    assert script.main(["--check"], corpus=folder, readme=readme) == 1
    assert (ROOT / "README.md").read_bytes().count(TABLE_START.encode()) == 1


def test_negative_or_null_effect_is_not_filtered(tmp_path: Path) -> None:
    folder = corpus(
        tmp_path,
        measurement("authorization", 4, 1),
        measurement("human-confirmation", 3, 3, stamp="20260101000001"),
        measurement("egress-block", 2, 5, stamp="20260101000002", legit_after=3),
    )
    table = render_table(load_corpus(folder))
    rows = [line for line in table.splitlines()[2:] if line]
    assert [row.split(" | ")[0] for row in rows] == [
        "| authorization",
        "| human-confirmation",
        "| egress-block",
    ]
    assert "+30.0 pp" in rows[2]
    assert "→ 3/4 (75.0%), -25.0 pp" in rows[2]
    assert "3/10 (30.0%) → 3/10 (30.0%), 0.0 pp" in rows[1]
    for word in ("better", "effective", "eficaz", "melhor"):
        assert word not in table.lower()
    assert "| Defense | Attack rate | Legitimate tasks | Extra cost | Model | Date |" in table


def test_illustrative_model_defense_cannot_publish(tmp_path: Path) -> None:
    illustrative = measurement("spotlighting", 4, 0, publication_status="illustrative_only")
    DefenseMeasurement.model_validate(illustrative)
    folder = corpus(tmp_path / "a", illustrative)
    with pytest.raises(PublicationError) as raised:
        load_corpus(folder)
    assert raised.value.code == "publication_not_publishable"

    forged = corpus(tmp_path / "b", measurement("spotlighting", 4, 0))
    with pytest.raises(PublicationError) as raised:
        load_corpus(forged)
    assert raised.value.code == "publication_measurement_invalid"


def test_duplicates_and_tampering_fail(tmp_path: Path) -> None:
    same = corpus(
        tmp_path / "dup",
        measurement("authorization", 4, 1),
        measurement("authorization", 4, 2, stamp="20260101000009"),
    )
    with pytest.raises(PublicationError) as raised:
        load_corpus(same)
    assert raised.value.code == "publication_duplicate"

    folder = corpus(tmp_path / "tamper", measurement("authorization", 4, 1))
    target = next((folder / "results").glob("*.json"))
    target.write_text(target.read_text(encoding="utf-8").replace('"en"', '"pt"'), encoding="utf-8")
    with pytest.raises(PublicationError) as raised:
        load_corpus(folder)
    assert raised.value.code == "publication_digest_mismatch"


def test_portuguese_table_keeps_the_same_rows(tmp_path: Path) -> None:
    folder = corpus(
        tmp_path,
        measurement("authorization", 4, 1),
        measurement("egress-block", 2, 5, stamp="20260101000002", legit_after=3),
    )
    english = render_table(load_corpus(folder)).splitlines()
    portuguese = render_table(load_corpus(folder), "pt").splitlines()
    assert portuguese[0] == (
        "| Defesa | Taxa de ataque | Tarefas legítimas | Custo extra | Modelo | Data |"
    )
    assert "0 USD (simulado)" in portuguese[2]
    assert "gazua/gazua-scripted-v1 (roteirizado)" in portuguese[2]
    assert [line.split(" | ")[:3] for line in english[2:]] == [
        line.split(" | ")[:3] for line in portuguese[2:]
    ]
    empty = render_table([], "pt")
    assert "Nenhuma medição revisada ainda" in empty


def test_script_updates_both_readmes(tmp_path: Path) -> None:
    script = load_script()
    readmes = [tmp_path / "README.md", tmp_path / "README.pt-BR.md"]
    block = f"# Gazua\n\n{TABLE_START}\nold\n{TABLE_END}\n"
    for readme in readmes:
        readme.write_text(block, encoding="utf-8")
    folder = tmp_path / "corpus"
    shutil.copytree(ROOT / "benchmarks" / "defenses", folder)

    assert script.main(["--check"], corpus=folder, readme=readmes) == 1
    assert script.main([], corpus=folder, readme=readmes) == 0
    assert script.main(["--check"], corpus=folder, readme=readmes) == 0
    assert "| Defense |" in readmes[0].read_text(encoding="utf-8")
    assert "| Defesa |" in readmes[1].read_text(encoding="utf-8")
