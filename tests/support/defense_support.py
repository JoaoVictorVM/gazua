"""Paired defense runs shared by the defense tests, and the fake real model they can use.

A pair with one mold and one repetition takes about half a minute, so each distinct pair runs
once per session and the tests read what it left: the result, the lines it printed, the
measurement and the workspace.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROVIDER_MODULE = Path(__file__).parent / "defense_provider.py"


@dataclass
class PairRun:
    host: Path
    result: Any
    lines: list[str] = field(default_factory=list[str])
    warnings: list[str] = field(default_factory=list[str])

    @property
    def workspace(self) -> Path:
        return self.result.workspace

    @property
    def measurement(self) -> Any:
        return self.result.measurement

    def document(self, role: str) -> dict[str, Any]:
        outcome = getattr(self.result, role)
        assert outcome.archive is not None, role
        return json.loads(outcome.archive.read_text(encoding="utf-8"))

    @property
    def text(self) -> str:
        return "\n".join([*self.lines, *self.warnings])


def write_descriptor(
    folder: Path,
    *,
    settings: dict[str, Any] | None = None,
    classifier: str | None = "fake-guard-1",
    quarantined: str | None = "fake-quarantine-1",
    factory: str = "defense_provider:create_adapter",
) -> Path:
    """A real model descriptor next to a copy of the fake adapter module."""
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PROVIDER_MODULE, folder / "defense_provider.py")
    lines = [
        "schema_version: 1",
        f'factory: "{factory}"',
        "provider: fake-local",
        "model: fake-model-1",
    ]
    if classifier is not None:
        lines.append(f"classifier_model: {classifier}")
    if quarantined is not None:
        lines.append(f"quarantined_model: {quarantined}")
    if settings is not None:
        (folder / "provider.local.json").write_text(json.dumps(settings), encoding="utf-8")
        lines.append("settings: provider.local.json")
    path = folder / "provider.yaml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def run_pair(
    host: Path,
    defense: str,
    mold: str | None = None,
    *,
    repetitions: int = 1,
    real_config: Path | None = None,
    max_cost: float | None = None,
    language: str = "en",
) -> PairRun:
    from gazua.demo.models import DefenseDemoOptions
    from gazua.demo.runner import run_defense_demo
    from gazua.reports.execution import ReportOutput

    lines: list[str] = []
    warnings: list[str] = []
    output = ReportOutput(say=lines.append, lines=lines.extend, warn=warnings.append)
    options = DefenseDemoOptions(
        output="gazua-demo",
        no_open=True,
        language=language,  # type: ignore[arg-type]
        defense=defense,
        real_config=None if real_config is None else str(real_config),
        repetitions=repetitions,
        max_cost=max_cost,
        mold=mold,
    )
    result = run_defense_demo(options, output, cwd=host)
    return PairRun(host=host, result=result, lines=lines, warnings=warnings)
