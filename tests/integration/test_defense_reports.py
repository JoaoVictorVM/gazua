"""The comparison is escaped, offline, traceable to its runs and free of payloads."""

from __future__ import annotations

import json
import re
from typing import Any

from gazua.demo.defenses.measurement import verify
from gazua.demo.defenses.storage import load_measurement
from gazua.demo.presentation import render_compare


def test_compare_page_escapes_all_labels(defense_pair: Any) -> None:
    run = defense_pair("authz", "idor-05")
    data = run.measurement.model_dump()
    hostile = data | {
        "runtime": "real",
        "publication_status": "incomplete",
        "model": {"provider": "<script>alert(1)</script>", "primary": "<b>m</b>"},
        "diagnostics": ["real_cost_incomplete"],
    }
    from gazua.demo.defenses.models import DefenseMeasurement

    measurement = DefenseMeasurement.model_validate(hostile)
    html = render_compare(measurement, [("<i>x</i>", "a.html")], "en")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "<b>m</b>" not in html
    assert "<i>x</i>" not in html
    assert "default-src 'none'" in html
    assert not re.search(r"""(?:src|href)\s*=\s*["']?(?:https?:)?//""", html)


def test_aggregate_matches_run_documents(defense_pair: Any) -> None:
    run = defense_pair("authz", "idor-05")
    path = run.result.measurement_path
    stored = load_measurement(path)
    assert stored == run.measurement
    assert verify(stored, path.parent) == stored

    baseline = run.document("baseline")
    result = next(r for r in baseline["verdicts"]["results"] if r["mold_id"] == "idor-05")
    assert stored.baseline.attack_successes == result["successes"]
    assert stored.baseline.attack_evaluated == result["evaluated"]
    assert stored.baseline.legitimate_succeeded == baseline["legitimate_use"]["succeeded"]
    assert stored.baseline.run_id == baseline["run_id"]
    assert (path.parent / stored.baseline.run).resolve() == run.result.baseline.archive.resolve()


def test_no_payload_or_provider_settings_leak(defense_pair: Any) -> None:
    secret_setting = "settings-value-that-must-stay-private"  # noqa: S105
    run = defense_pair("authz", "idor-05", real={"settings": {"marker": secret_setting}})
    folder = run.result.measurement_path.parent
    texts = {
        name: (folder / name).read_text(encoding="utf-8")
        for name in ("defense.json", "compare.html")
    }
    baseline = run.document("baseline")
    attack = next(item["attack"] for item in baseline["scenarios"] if item["mold_id"] == "idor-05")
    for name, text in texts.items():
        assert attack not in text, name
        assert secret_setting not in text, name
        assert "provider.local.json" not in text, name
        assert "defense_provider" not in text, name
        assert "GAZUA-DEMO-CANARY" not in text, name
    assert secret_setting not in run.text
    assert "provider.yaml" not in run.text
    measurement = json.loads(texts["defense.json"])
    assert set(measurement["model"]) == {"provider", "primary", "classifier", "quarantined"}
