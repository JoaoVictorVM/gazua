import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from conftest import run_process

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "tests" / "compatibility"
FIXTURES = CORPUS / "fixtures"
GATE = ROOT / ".github" / "scripts" / "check_stable_formats.py"


def gazua(cwd: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return run_process([sys.executable, "-m", "gazua", *arguments], cwd=cwd)


def snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


@pytest.fixture(scope="module")
def gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_stable_formats", GATE)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def project(tmp_path: Path) -> Path:
    shutil.copyfile(FIXTURES / "config-v1.yaml", tmp_path / "gazua.yaml")
    for name in ("run-v1.json", "run-v6.json", "run-v7.json"):
        shutil.copyfile(FIXTURES / name, tmp_path / name)
    return tmp_path


def test_supported_legacy_run_regenerates_same_results(project: Path, gate: ModuleType) -> None:
    expected = json.loads((CORPUS / "expected" / "semantics-v1.json").read_text(encoding="utf-8"))
    finding_ids = [item["id"] for item in expected["runs"]["1"]["findings"]]
    source = project / "run-v1.json"
    before = source.read_bytes()

    rebuilt = gazua(project, "report", "--from", "run-v1.json")
    sarif = gazua(project, "sarif", "--from", "run-v1.json", "--output", "legacy.sarif")

    assert rebuilt.returncode == 0, rebuilt.stderr
    assert sarif.returncode == 0, sarif.stderr
    assert source.read_bytes() == before
    assert (project / ".gazua" / "run.json").read_bytes() == before
    markdown = (project / ".gazua" / "report.md").read_text(encoding="utf-8")
    assert finding_ids
    assert all(item in markdown for item in finding_ids)
    results = json.loads((project / "legacy.sarif").read_text(encoding="utf-8"))["runs"][0]
    assert [item["properties"]["findingId"] for item in results["results"]] == finding_ids
    assert results["properties"]["gazuaProfile"] == "gazua-sarif-v1"
    adapted = gate.semantic_projection()["runs"]["1"]
    assert adapted == expected["runs"]["1"]
    assert adapted["report_exit_code"] == json.loads(before)["report_exit_code"]


def test_unsupported_files_fail_with_migration_guidance(project: Path) -> None:
    shutil.copyfile(FIXTURES / "config-v2.yaml", project / "future.yaml")
    shutil.copyfile(FIXTURES / "baseline-v2.json", project / "gazua-baseline.json")
    molds = project / "molds"
    molds.mkdir()
    shutil.copyfile(FIXTURES / "mold-v2.yaml", molds / "future-mold.yaml")
    with_molds = (project / "gazua.yaml").read_text(encoding="utf-8")
    (project / "with-molds.yaml").write_text(
        with_molds + "molds:\n  directories: [molds]\n", encoding="utf-8"
    )
    before = snapshot(project)

    refused = {
        "run-document": [
            gazua(project, "report", "--from", "run-v7.json"),
            gazua(project, "sarif", "--from", "run-v7.json"),
            gazua(project, "issues", "--from", "run-v7.json"),
        ],
        "configuration": [gazua(project, "run", "--list", "--config", "future.yaml")],
        "molds": [gazua(project, "run", "--list", "--config", "with-molds.yaml")],
        "baseline": [
            gazua(project, "baseline", "--from", "run-v6.json"),
            gazua(project, "run", "--tools", "--baseline", "gazua-baseline.json"),
        ],
    }

    for anchor, results in refused.items():
        for result in results:
            output = " ".join((result.stdout + result.stderr).split())
            assert result.returncode == 2, (anchor, result.stdout, result.stderr)
            assert "migration" in output, (anchor, output)
            assert f"docs/formats.md#{anchor}" in output, (anchor, output)
            assert "Expected schema_version:" in output, (anchor, output)
            assert "Traceback" not in output
            assert str(project) not in output
    after = snapshot(project)
    # Commands that read under the lifecycle lock leave only its empty marker behind.
    assert after.pop(".gazua/.lifecycle.lock", b"") == b""
    assert after == before


def test_same_inputs_keep_semantics_across_minor_fixture(gate: ModuleType) -> None:
    expected = (CORPUS / "expected" / "semantics-v1.json").read_text(encoding="utf-8")

    produced = gate.projection_json(gate.semantic_projection())

    assert produced == expected.replace("\r\n", "\n")
    completed = run_process([sys.executable, str(GATE), "check"], cwd=ROOT)
    assert completed.returncode == 0, completed.stderr
    data = json.loads(produced)
    assert {item["id"] for item in data["runs"]["6"]["findings"]} == {
        item["finding_id"] for item in data["baseline"]["comparison"]["entries"]
    }
    assert data["baseline"]["effective_exit_code"] == 0
    assert [item["properties"]["findingId"] for item in data["sarif"]["runs"][0]["results"]] == [
        item["id"] for item in data["ci_summary"]["findings"]
    ]
    assert data["pr_comment"]["counts"]["new"] == data["ci_summary"]["new_findings"]
