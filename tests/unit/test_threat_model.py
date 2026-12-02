"""Every threat of the threat model links to a test pytest can collect, in both directions."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def checker() -> ModuleType:
    name = "check_threat_coverage"
    spec = importlib.util.spec_from_file_location(name, ROOT / ".github" / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, module)
    spec.loader.exec_module(module)
    return module


def manifest() -> dict[str, Any]:
    return json.loads((ROOT / "security" / "threat-tests.json").read_text(encoding="utf-8"))


def test_every_documented_threat_has_collectable_tests(checker: ModuleType) -> None:
    assert checker.check(ROOT) == []
    threats = manifest()["threats"]
    assert len(threats) >= 20
    text, declared = checker.documented(ROOT)
    assert declared == {(item["id"], item["anchor"]) for item in threats}
    # The three actors of the README are threats of their own.
    for actor in ("TM-AGENT-001", "TM-AGENT-002", "TM-AGENT-003"):
        assert actor in text
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "(docs/threat-model.md)" in readme


def test_cross_process_threats_have_integration_or_workflow_test() -> None:
    crossing = ("tests/integration/", "tests/workflows/", "tests/packaging/")
    for threat in manifest()["threats"]:
        assert threat["scope"] in ("component", "process", "release")
        if threat["scope"] != "component":
            assert any(node.startswith(crossing) for node in threat["tests"]), threat["id"]
        for node in threat["tests"]:
            assert "::" in node
            assert not any(character in node for character in "*?[]{} $"), node


def write_project(root: Path, threats: list[dict[str, Any]], *, test_body: str) -> None:
    (root / "security").mkdir(parents=True)
    (root / "docs").mkdir()
    (root / "tests").mkdir()
    (root / "tests" / "test_sample.py").write_text(test_body, encoding="utf-8")
    (root / "security" / "threat-tests.json").write_text(
        json.dumps({"schema_version": 1, "threats": threats}), encoding="utf-8"
    )
    sections = "".join(
        f'<a id="{item["anchor"]}"></a>\n### {item["id"]}: Sample\n\nText.\n\n' for item in threats
    )
    (root / "docs" / "threat-model.md").write_text(
        f"# Threat model\n\n{sections}<!-- threat-coverage:start -->\n"
        "<!-- threat-coverage:end -->\n",
        encoding="utf-8",
    )


def threat(**changes: Any) -> dict[str, Any]:
    return {
        "id": "TM-TEST-001",
        "anchor": "tm-test-001-sample",
        "category": "sample",
        "scope": "component",
        "control": "a sample control",
        "tests": ["tests/test_sample.py::test_kept"],
        **changes,
    }


SAMPLE_TESTS = (
    "import pytest\n\n\ndef test_kept():\n    pass\n\n\n"
    "@pytest.mark.skip(reason='never runs')\ndef test_skipped():\n    pass\n\n\n"
    "@pytest.mark.parametrize('value', [1, 2])\ndef test_many(value):\n    pass\n"
)


def test_checker_fails_for_missing_skipped_or_drifting_threats(
    checker: ModuleType, tmp_path: Path
) -> None:
    def problems(threats: list[dict[str, Any]], *, write: bool = True) -> list[str]:
        root = tmp_path / str(len(list(tmp_path.iterdir())))
        write_project(root, threats, test_body=SAMPLE_TESTS)
        if write:
            checker.check(root, write=True)
        return checker.check(root)

    many = threat(tests=["tests/test_sample.py::test_many"])
    assert problems([threat()]) == []
    assert problems([many]) == []
    assert problems([threat()], write=False) == [
        "threat_document_drift: the coverage table is out of date"
    ]
    assert problems([threat(tests=[])]) == ["threat_without_test: TM-TEST-001"]
    assert problems([threat(tests=["tests/test_sample.py::test_gone"])]) == [
        "threat_without_test: TM-TEST-001 -> tests/test_sample.py::test_gone not collected"
    ]
    assert problems([threat(tests=["tests/test_sample.py::test_skipped"])]) == [
        "threat_without_test: TM-TEST-001 -> tests/test_sample.py::test_skipped always skips"
    ]
    assert problems([threat(tests=["tests/missing.py::test_kept"])]) == [
        "threat_without_test: tests/missing.py does not exist"
    ]
    assert problems([threat(tests=["tests/test_sample.py::test_*"])]) == [
        "threat_without_test: TM-TEST-001 names an invalid node 'tests/test_sample.py::test_*'"
    ]
    assert problems([threat(scope="process")]) == [
        "threat_without_test: TM-TEST-001 needs an integration or workflow test"
    ]
    assert "threat_document_drift: TM-TEST-001 is duplicated" in problems([threat(), threat()])

    # A threat only in the manifest, or only in the document, is drift.
    root = tmp_path / "drift"
    write_project(root, [threat()], test_body=SAMPLE_TESTS)
    document = root / "docs" / "threat-model.md"
    text = document.read_text(encoding="utf-8")
    document.write_text(
        text.replace("### TM-TEST-001", "### TM-TEST-002").replace(
            "tm-test-001-sample", "tm-test-002-sample"
        ),
        encoding="utf-8",
    )
    found = checker.check(root, write=True)
    assert "threat_document_drift: TM-TEST-001 (tm-test-001-sample) is not in the document" in found
    assert "threat_document_drift: TM-TEST-002 (tm-test-002-sample) is not in the manifest" in found
