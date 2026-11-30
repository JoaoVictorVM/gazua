"""The wheel carries the defenses, their schemas and templates, and no provider SDK."""

from __future__ import annotations

import os
import tomllib
import zipfile
from pathlib import Path
from typing import Any

import pytest

DEFENSE_FILES = (
    "gazua/demo/defenses/__init__.py",
    "gazua/demo/defenses/code_controls.py",
    "gazua/demo/defenses/measurement.py",
    "gazua/demo/defenses/model_controls.py",
    "gazua/demo/defenses/models.py",
    "gazua/demo/defenses/pipeline.py",
    "gazua/demo/defenses/provider.py",
    "gazua/demo/defenses/publication.py",
    "gazua/demo/defenses/registry.py",
    "gazua/demo/defenses/storage.py",
    "gazua/demo/resources/compare.html.j2",
    "gazua/schemas/defense-v1.schema.json",
    "gazua/schemas/real-provider-v1.schema.json",
)
PROVIDER_SDKS = ("openai", "anthropic", "google-genai", "mistralai", "cohere", "langchain")


@pytest.fixture(scope="module")
def wheel(project_root: Path, tmp_path_factory: pytest.TempPathFactory, run_isolated: Any) -> Path:
    supplied = os.environ.get("GAZUA_DIST_DIR")
    if supplied:
        return next((project_root / supplied).resolve().glob("*.whl"))
    output = tmp_path_factory.mktemp("defense-dist")
    result = run_isolated(["uv", "build", "--wheel", "--out-dir", output], cwd=project_root)
    assert result.returncode == 0, result.stderr
    return next(output.glob("*.whl"))


def test_wheel_contains_profiles_schemas_and_templates(wheel: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
    missing = [name for name in DEFENSE_FILES if name not in names]
    assert missing == []
    assert not any(name.startswith("benchmarks/") for name in names)
    assert not any("defense_provider" in name for name in names)


def test_base_install_has_no_provider_sdk(project_root: Path, wheel: Path) -> None:
    project = tomllib.loads((project_root / "pyproject.toml").read_text(encoding="utf-8"))
    declared = [item.lower() for item in project["project"]["dependencies"]]
    for extra in project["project"].get("optional-dependencies", {}).values():
        declared.extend(item.lower() for item in extra)
    assert not [item for item in declared if item.startswith(PROVIDER_SDKS)]
    with zipfile.ZipFile(wheel) as archive:
        metadata = next(name for name in archive.namelist() if name.endswith("METADATA"))
        requires = [
            line
            for line in archive.read(metadata).decode("utf-8").splitlines()
            if line.startswith("Requires-Dist:")
        ]
    assert not [line for line in requires if any(sdk in line.lower() for sdk in PROVIDER_SDKS)]
