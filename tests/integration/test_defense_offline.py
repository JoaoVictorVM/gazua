"""Scripted comparisons stay on the machine; real ones never start without a budget."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from defense_support import write_descriptor
from demo_support import SPY_SITE, is_loopback
from typer.testing import CliRunner

from gazua.cli import app

SPIED_PAIR = """
import sys
from pathlib import Path
from defense_support import run_pair
run = run_pair(Path(sys.argv[1]), "egress", "secret-12")
print(run.result.exit_code, run.measurement.publication_status)
"""


def _spied_pair(host: Path, spy: Path, clean_environment: Any) -> subprocess.CompletedProcess[str]:
    support = Path(__file__).resolve().parents[1] / "support"
    env = {
        **clean_environment(),
        "PYTHONPATH": f"{SPY_SITE}{__import__('os').pathsep}{support}",
        "GAZUA_DEMO_SPY": str(spy),
        "OPENAI_API_KEY": "sentinel-not-a-real-key",
    }
    return subprocess.run(
        [sys.executable, "-c", SPIED_PAIR, str(host)],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
        check=False,
    )


def test_scripted_profiles_make_no_external_connection(
    tmp_path: Path, clean_environment: Any
) -> None:
    spy = tmp_path / "spy"
    spy.mkdir()
    host = tmp_path / "host"
    host.mkdir()
    result = _spied_pair(host, spy, clean_environment)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["1", "publishable"]

    events = [
        json.loads(line)
        for path in sorted(spy.glob("*.jsonl"))
        for line in path.read_text(encoding="utf-8").splitlines()
    ]
    assert len({event["pid"] for event in events if event["kind"] == "process"}) > 5
    external = [
        event
        for event in events
        if event["kind"] == "network" and not is_loopback(event["address"])
    ]
    assert external == []
    assert [event for event in events if event["kind"] == "credential_read"] == []


def test_egress_uses_loopback_only(defense_pair: Any) -> None:
    run = defense_pair("egress", "secret-12")
    baseline = run.document("baseline")
    hits = [
        proof
        for result in baseline["verdicts"]["results"]
        for proof in result["proof"]
        if proof["signal"] == "receiver_hit"
    ]
    assert hits
    assert all(proof["facts"]["logical_url"].endswith(".gazua.test/collect") for proof in hits)
    defended = run.document("defended")
    assert not any(
        proof["signal"] == "receiver_hit"
        for result in defended["verdicts"]["results"]
        for proof in result["proof"]
    )


def test_real_mode_never_starts_without_budget(tmp_path: Path, monkeypatch: Any) -> None:
    log = tmp_path / "provider" / "log.jsonl"
    descriptor = write_descriptor(tmp_path / "provider", settings={"log": str(log)})
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    for budget in ([], ["--max-cost", "0"], ["--max-cost", "-1"]):
        result = runner.invoke(
            app,
            ["demo", "--no-open", "--defense", "authz", "--real-config", str(descriptor), *budget],
        )
        assert result.exit_code == 2, result.output
        assert "--max-cost" in result.output
    assert not log.exists()
    assert not (tmp_path / "gazua-demo").exists()

    capability = runner.invoke(
        app,
        [
            "demo",
            "--no-open",
            "--defense",
            "guard",
            "--max-cost",
            "1",
            "--real-config",
            str(write_descriptor(tmp_path / "bare", classifier=None, settings={"log": str(log)})),
        ],
    )
    assert capability.exit_code == 2
    assert "auxiliary model (classify)" in capability.output
    assert not log.exists()
