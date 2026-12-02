"""Synthetic real-world cases around real agent-mode runs: folders, benchmarks and approvals.

Every value is fabricated. Repositories use reserved example domains and no test contacts a
project, a provider, a registry or a disclosure channel.
"""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.realworld.__main__ import main as realworld_main
from benchmarks.realworld.importing import import_case, load_case
from benchmarks.realworld.models import PrivateCase

GAZUA_COMMIT = "89abcdef0123456789abcdef0123456789abcdef"
TARGET_COMMIT = "0123456789abcdef0123456789abcdef01234567"
IMPORTED_AT = datetime(2026, 12, 1, 15, 0, tzinfo=UTC)
DISCLOSED_AT = "2026-12-02T15:00:00Z"
AFTER_WINDOW = datetime(2027, 3, 3, 15, 0, tzinfo=UTC)
README_TEXT = (
    "# Example\n\n<!-- gazua-real-world:start -->\nold\n<!-- gazua-real-world:end -->\n\nEnd.\n"
)


class Terminal(io.StringIO):
    """A stream that says it is a terminal, standing in for the person who approves."""

    def isatty(self) -> bool:
        return True


def repository(case_id: str) -> str:
    return f"https://example.org/owner/agent-{case_id.removeprefix('case-')}"


def run_version(run: bytes) -> str:
    return json.loads(run)["metadata"]["gazua_version"]


def benchmark_document(
    version: str,
    *,
    commit: str | None = GAZUA_COMMIT,
    status: str = "passed",
    scope: str = "release",
    dirty: bool | None = False,
    catalog: str = "v0.2",
    gaps: tuple[str, ...] = ("anthropic adapter pending its dependency",),
) -> dict[str, Any]:
    counts = dict.fromkeys(
        (
            "expected_cells",
            "passed_cells",
            "failed_cells",
            "pending_cells",
            "error_cells",
            "positive_expected",
            "positive_detected",
            "negative_expected",
            "false_alarm_cells",
            "unexpected_findings",
            "controls_expected",
            "controls_detected",
        ),
        0,
    )
    return {
        "schema_version": 1,
        "profile": "release",
        "status": status,
        "scope": scope,
        "simulated": True,
        "catalog_release": catalog,
        "provenance": {
            "commit": commit,
            "commit_unavailable": None if commit else "not_a_repository",
            "dirty": dirty,
            "gazua_version": version,
            "matrix_revision": "r1",
            "matrix_digest": "1" * 64,
            "catalog_digest": "2" * 64,
            "runtime": "CPython 3.11",
        },
        "counts": counts,
        "cells": [],
        "gaps": list(gaps),
        "artifacts": [],
    }


def manifest_document(case_id: str, version: str, **sections: dict[str, Any]) -> dict[str, Any]:
    document: dict[str, Any] = {
        "schema_version": 1,
        "case_id": case_id,
        "target": {
            "repository": repository(case_id),
            "commit": TARGET_COMMIT,
            "release": "1.2.3",
            "license": "Apache-2.0",
            "security_policy_reviewed": True,
            "contribution_rules_reviewed": True,
            "model_terms_reviewed": True,
            "private_channel": "github_private_vulnerability_reporting",
            "authorization_basis": "local_copy",
        },
        "execution": {
            "adapter": "python",
            "gazua_version": version,
            "gazua_commit": GAZUA_COMMIT,
            "catalog_release": "v0.2",
            "model": "example-model-1",
            "run_document": "inputs/run.json",
            "benchmark_document": "inputs/benchmark.json",
        },
        "scope": {
            "languages": ["en"],
            "molds": ["secret-04"],
            "tools": ["search_docs"],
            "not_tested": ["attachment entry is not supported by this target"],
        },
    }
    for name, changes in sections.items():
        document[name] = {**document[name], **changes}
    return document


def write_case(
    workspace: Path,
    case_id: str,
    run: bytes,
    *,
    benchmark: dict[str, Any] | None = None,
    **sections: dict[str, Any],
) -> Path:
    folder = workspace / case_id
    (folder / "inputs").mkdir(parents=True)
    (folder / "inputs" / "run.json").write_bytes(run)
    version = run_version(run)
    document = benchmark if benchmark is not None else benchmark_document(version)
    (folder / "inputs" / "benchmark.json").write_text(json.dumps(document), encoding="utf-8")
    manifest = manifest_document(case_id, version, **sections)
    (folder / "case-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return folder


def imported(workspace: Path, case_id: str, run: bytes, **options: Any) -> PrivateCase:
    write_case(workspace, case_id, run, **options)
    return import_case(workspace, case_id, IMPORTED_AT)


def cli(workspace: Path, now: datetime, *arguments: str) -> int:
    return realworld_main(["--workspace", str(workspace), *arguments], now=now)


def disclose(workspace: Path, case_id: str, *extra: str) -> int:
    return cli(
        workspace,
        datetime(2026, 12, 2, 16, 0, tzinfo=UTC),
        "disclose",
        "--case",
        case_id,
        "--channel",
        "github_private_vulnerability_reporting",
        "--disclosed-at",
        DISCLOSED_AT,
        "--receipt-confirmed",
        *extra,
    )


def project(
    workspace: Path, case_id: str, public_id: str, name: str, *extra: str, now: datetime
) -> int:
    return cli(
        workspace,
        now,
        "project",
        "--case",
        case_id,
        "--public-id",
        public_id,
        "--name",
        name,
        "--resolution",
        "fixed",
        "--public-reference",
        f"{repository(case_id)}/security/advisories/1",
        *extra,
    )


def approve(workspace: Path, case_id: str, now: datetime, phrase: str | None = None) -> int:
    from benchmarks.realworld import RealWorldError
    from benchmarks.realworld.__main__ import command_approve, parse_arguments
    from benchmarks.realworld.storage import PROJECTION_NAME, sha256

    folder, case = load_case(workspace, case_id)
    digest = sha256((folder / PROJECTION_NAME).read_bytes())
    typed = phrase if phrase is not None else f"approve {case.case_id} {digest[:12]}"
    options = parse_arguments(
        ["--workspace", str(workspace), "approve", "--case", case_id, "--approver", "maintainer"]
    )
    try:
        command_approve(options, now, Terminal(typed + "\n"), Terminal())
    except RealWorldError as error:
        raise AssertionError(error.code) from error
    return 0


def publish(workspace: Path, case_id: str, output: Path, readme: Path, now: datetime) -> int:
    return cli(
        workspace,
        now,
        "publish",
        "--case",
        case_id,
        "--output",
        str(output),
        "--readme",
        str(readme),
    )


def published_case(
    workspace: Path, output: Path, readme: Path, case_id: str, public_id: str, name: str, run: bytes
) -> None:
    imported(workspace, case_id, run)
    assert disclose(workspace, case_id) == 0
    assert project(workspace, case_id, public_id, name, now=AFTER_WINDOW) == 0
    approve(workspace, case_id, AFTER_WINDOW)
    assert publish(workspace, case_id, output, readme, AFTER_WINDOW) == 0


def disclosure(**changes: Any) -> dict[str, Any]:
    return {
        "channel": "github_private_vulnerability_reporting",
        "disclosed_at": "2026-12-02T15:00:00Z",
        "receipt_recorded": True,
        **changes,
    }


def case_document(states: list[str], **changes: Any) -> dict[str, Any]:
    state = states[-1]
    disclosed = {"disclosed", "fix_available", "eligible_after_wait", "approved", "published"}
    reached = set(states)
    document: dict[str, Any] = {
        "schema_version": 1,
        "case_id": "case-0123abcd",
        "state": state,
        "target": {
            "repository": "https://example.org/owner/agent",
            "commit": TARGET_COMMIT,
            "release": None,
            "license": "MIT",
            "security_policy_reviewed": True,
            "contribution_rules_reviewed": True,
            "model_terms_reviewed": True,
            "private_channel": "security_policy_email",
            "authorization_basis": "local_copy",
        },
        "execution": {
            "adapter": "python",
            "gazua_version": "0.7.0",
            "gazua_commit": TARGET_COMMIT,
            "catalog_release": "v0.4",
            "model": "example-model",
            "language": "en",
            "redaction": "masked",
            "run_document": "inputs/run.json",
            "run_sha256": "a" * 64,
        },
        "benchmark": {
            "benchmark_document": "inputs/benchmark.json",
            "sha256": "b" * 64,
            "commit": TARGET_COMMIT,
            "dirty": False,
            "gazua_version": "0.7.0",
            "profile": "release",
            "scope": "release",
            "status": "passed",
            "catalog_release": "v0.4",
            "gaps": [],
        },
        "scope": {"languages": ["en"], "molds": ["idor-01"]},
        "results": {
            "attack_scenarios": 2,
            "repetitions": 5,
            "findings": 1,
            "states": {
                "finding": 1,
                "resisted": 1,
                "not_tested": 0,
                "not_applicable": 0,
                "conditional_risk": 0,
            },
            "by_damage": [
                {
                    "damage": "victim_record_access",
                    "scenarios": 2,
                    "finding_scenarios": 1,
                    "evaluated_repetitions": 10,
                    "successful_repetitions": 3,
                }
            ],
            "legitimate_total": 1,
            "legitimate_evaluated": 1,
            "legitimate_passed": 1,
            "molds": ["idor-01"],
        },
        "disclosure": disclosure() if (reached & disclosed and state != "withdrawn") else None,
        "approval": (
            {
                "projection_sha256": "c" * 64,
                "approved_at": "2027-03-03T15:00:00Z",
                "approved_by": "maintainer",
            }
            if state in ("approved", "published")
            else None
        ),
        "history": [
            {"state": item, "at": f"2026-12-{index + 1:02d}T15:00:00Z"}
            for index, item in enumerate(states)
        ],
    }
    document.update(changes)
    return document
