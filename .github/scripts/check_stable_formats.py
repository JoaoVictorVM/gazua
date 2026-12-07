"""Checks that the stable formats did not drift.

``check`` verifies the format registry, the SHA-256 of every frozen schema and fixture listed in
``tests/compatibility/manifest-v1.json``, that the generators still render the published
schemas byte for byte, that every fixture is read or refused as the manifest expects, and that
the fixed corpus still produces the frozen semantic snapshot. ``check-dist`` verifies that a
wheel and an sdist carry every frozen schema with the same bytes. ``record`` adds manifest
entries for new files only and ``write-snapshot`` writes a new snapshot file only; neither
ever rewrites what is frozen.

Exit status: 0 when everything holds, 1 on drift, 2 on a usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tarfile
import zipfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "src" / "gazua" / "schemas"
COMPATIBILITY = ROOT / "tests" / "compatibility"
MANIFEST = COMPATIBILITY / "manifest-v1.json"
KINDS = ("schema", "valid_fixture", "invalid_fixture", "semantic_snapshot")
EXPECTATIONS = ("current", "adapted", "rejected_invalid", "rejected_unsupported")


class DriftError(Exception):
    """One or more frozen contracts changed. Each problem is a printable line."""

    def __init__(self, problems: Iterable[str]) -> None:
        self.problems = sorted(problems)
        super().__init__("\n".join(self.problems))


def digest(path: Path) -> str:
    """SHA-256 of the bytes with LF line endings, so any checkout gives the same value."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def read_manifest(path: Path = MANIFEST) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_manifest(manifest: dict[str, Any], path: Path = MANIFEST) -> None:
    manifest["entries"].sort(key=lambda item: item["path"])
    text = json.dumps(manifest, indent=2, ensure_ascii=True) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def schema_renderers() -> dict[str, Callable[[], str]]:
    """The generator of every frozen schema, by published file name."""
    from gazua.baseline.models import render_baseline_json_schema
    from gazua.catalog.models import render_mold_json_schema
    from gazua.ci.models import build_ci_summary_schema, build_pr_comment_schema, render_schema
    from gazua.ci.sarif import build_sarif_profile_schema
    from gazua.config.models import render_json_schema
    from gazua.reports.legacy import render_run_v1_json_schema
    from gazua.reports.legacy_v2 import render_run_v2_json_schema
    from gazua.reports.legacy_v3 import render_run_v3_json_schema
    from gazua.reports.legacy_v4 import render_run_v4_json_schema
    from gazua.reports.legacy_v5 import render_run_v5_json_schema
    from gazua.reports.models import render_run_json_schema

    return {
        "config-v1.schema.json": render_json_schema,
        "mold-v1.schema.json": render_mold_json_schema,
        "run-v1.schema.json": render_run_v1_json_schema,
        "run-v2.schema.json": render_run_v2_json_schema,
        "run-v3.schema.json": render_run_v3_json_schema,
        "run-v4.schema.json": render_run_v4_json_schema,
        "run-v5.schema.json": render_run_v5_json_schema,
        "run-v6.schema.json": render_run_json_schema,
        "baseline-v1.schema.json": render_baseline_json_schema,
        "gazua-sarif-v1.schema.json": lambda: render_schema(build_sarif_profile_schema()),
        "ci-summary-v1.schema.json": lambda: render_schema(build_ci_summary_schema()),
        "pr-comment-v1.schema.json": lambda: render_schema(build_pr_comment_schema()),
    }


def registry_problems() -> list[str]:
    from gazua.formats import FORMATS, PRIMARY_FORMATS, classify_version

    problems: list[str] = []
    if len(PRIMARY_FORMATS) != 5:
        problems.append("registry: there must be exactly five primary formats")
    for descriptor in FORMATS.values():
        name = descriptor.name
        if descriptor.current not in descriptor.supported:
            problems.append(f"registry: {name} does not read the version it writes")
        if set(descriptor.schema_files) != set(descriptor.supported):
            problems.append(f"registry: {name} needs one schema per supported version")
        for version, file in descriptor.schema_files.items():
            if not (SCHEMAS / file).is_file():
                problems.append(f"registry: {name} {version} has no schema {file}")
            if classify_version(name, version) not in ("current", "adapted"):
                problems.append(f"registry: {name} {version} is not classified as readable")
    return problems


def manifest_problems(manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    from gazua.formats import FORMATS, frozen_schema_files

    problems: list[str] = []
    if manifest.get("manifest_version") != 1:
        problems.append("manifest: manifest_version must be 1")
    entries: list[dict[str, Any]] = manifest.get("entries", [])
    paths = [item["path"] for item in entries]
    if len(set(paths)) != len(paths):
        problems.append("manifest: a path is listed twice")
    listed = {Path(item).name for item in paths if item.startswith("src/gazua/schemas/")}
    for missing in sorted(frozen_schema_files() - listed):
        problems.append(f"manifest: frozen schema {missing} is not listed")
    for item in entries:
        where = item["path"]
        if item.get("format") not in FORMATS:
            problems.append(f"manifest: {where} names an unknown format")
        if item.get("kind") not in KINDS:
            problems.append(f"manifest: {where} has an unknown kind")
        expectation = item.get("reader_expectation")
        if expectation is not None and expectation not in EXPECTATIONS:
            problems.append(f"manifest: {where} has an unknown reader expectation")
        path = root / where
        if not path.is_file():
            problems.append(f"format_contract_drift: {where} is missing")
        elif digest(path) != item["sha256"]:
            problems.append(f"format_contract_drift: {where} changed")
    return problems


def generator_problems() -> list[str]:
    problems: list[str] = []
    for name, render in schema_renderers().items():
        path = SCHEMAS / name
        published = path.read_text(encoding="utf-8").replace("\r\n", "\n")
        if published != render():
            problems.append(f"format_contract_drift: the models no longer render {name}")
    return problems


def read_fixture(fmt: str, path: Path) -> tuple[str, Any]:
    """Reads a fixture with the product's own reader: (expectation met, what was read)."""
    from gazua.baseline.storage import BaselineError, parse_baseline
    from gazua.catalog.loader import MoldError, load_mold_text
    from gazua.ci.models import CiSummary, CommentDocument
    from gazua.ci.sarif import SarifProfileError, validate_sarif
    from gazua.config.loader import load_config_text
    from gazua.diagnostics import ConfigError
    from gazua.formats import FORMAT_VERSION_UNSUPPORTED
    from gazua.reports.storage import RunLoadError, parse_run_document

    content = path.read_bytes().replace(b"\r\n", b"\n")
    text = content.decode("utf-8")
    label = path.name
    try:
        if fmt == "config":
            return "current", load_config_text(text, label).config
        if fmt == "mold":
            return "current", load_mold_text(text, label).mold
        if fmt == "run":
            document = parse_run_document(content)
            original = json.loads(text)["schema_version"]
            return ("current" if original == document.schema_version else "adapted"), document
        if fmt == "baseline":
            return "current", parse_baseline(content)
        if fmt == "sarif":
            return "current", validate_sarif(text)
        if fmt == "ci_summary":
            return "current", CiSummary.model_validate(json.loads(text), strict=False)
        if fmt == "pr_comment":
            return "current", CommentDocument.model_validate(json.loads(text), strict=False)
    except (ConfigError, MoldError) as error:
        codes = {item.code for item in error.diagnostics}
        unsupported = FORMAT_VERSION_UNSUPPORTED in codes
        return ("rejected_unsupported" if unsupported else "rejected_invalid"), None
    except RunLoadError as error:
        unsupported = error.status == "unsupported"
        return ("rejected_unsupported" if unsupported else "rejected_invalid"), None
    except BaselineError as error:
        unsupported = error.code == "baseline_version_unsupported"
        return ("rejected_unsupported" if unsupported else "rejected_invalid"), None
    except SarifProfileError as error:
        unsupported = error.code == "sarif_profile_unsupported"
        return ("rejected_unsupported" if unsupported else "rejected_invalid"), None
    except ValueError:
        return "rejected_invalid", None
    raise DriftError([f"manifest: no reader for format {fmt}"])


def reader_problems(manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    problems: list[str] = []
    for item in manifest["entries"]:
        if item["kind"] not in ("valid_fixture", "invalid_fixture"):
            continue
        path = root / item["path"]
        if not path.is_file():
            continue
        outcome, _ = read_fixture(item["format"], path)
        if outcome != item["reader_expectation"]:
            problems.append(
                f"format_contract_drift: {item['path']} was {outcome}, "
                f"expected {item['reader_expectation']}"
            )
    return problems


def _fixture(name: str, root: Path) -> Path:
    return root / "tests" / "compatibility" / "fixtures" / name


def _run_semantics(document: Any) -> dict[str, Any]:
    """What a run decided. Presentation text such as the guide or fixes is left out."""
    return {
        "schema_version": document.schema_version,
        "run_id": document.run_id,
        "target_adapter": document.target_adapter,
        "scenarios": [
            {"attack_key": item.attack_key, "mold_id": item.mold_id, "tool": item.tool_name}
            for item in document.scenarios
        ],
        "verdicts": document.verdicts.model_dump(mode="json"),
        "findings": [
            {
                "id": item.id,
                "mode": item.mode,
                "damage": item.damage,
                "severity": item.severity,
                "gated": item.gated,
                "scenarios": item.scenarios,
                "proof_ids": item.proof_ids,
                "conditions": item.conditions,
                "reproduction": item.reproduction.model_dump(mode="json"),
            }
            for item in document.findings
        ],
        "proofs": [item.id for item in document.proofs],
        "baseline": None
        if document.baseline is None
        else document.baseline.model_dump(mode="json"),
        "verification": None
        if document.verification is None
        else document.verification.model_dump(mode="json"),
        "report_exit_code": document.report_exit_code,
    }


def semantic_projection(root: Path = ROOT) -> dict[str, Any]:
    """The decisions the fixed corpus produces: one flow from configuration to SARIF."""
    from gazua.baseline.comparison import compare, effective_exit
    from gazua.ci.projection import comment_document, project
    from gazua.ci.sarif import build_sarif, sarif_json

    _, config = read_fixture("config", _fixture("config-v1.yaml", root))
    _, mold = read_fixture("mold", _fixture("mold-v1.yaml", root))
    runs = {
        str(version): _run_semantics(read_fixture("run", _fixture(f"run-v{version}.json", root))[1])
        for version in (1, 2, 3, 4, 5, 6)
    }
    _, current = read_fixture("run", _fixture("run-v6.json", root))
    baseline_path = _fixture("baseline-v1.json", root)
    _, baseline = read_fixture("baseline", baseline_path)
    comparison = compare(current.findings, baseline, digest(baseline_path))
    summary = project(current)
    return {
        "config": config.model_dump(mode="json"),
        "mold": mold.model_dump(mode="json"),
        "runs": runs,
        "baseline": {
            "entries": [item.model_dump(mode="json") for item in baseline.entries],
            "comparison": comparison.model_dump(mode="json"),
            "effective_exit_code": effective_exit(current.report_exit_code, comparison),
        },
        "ci_summary": summary.model_dump(mode="json"),
        "pr_comment": comment_document(summary).model_dump(mode="json"),
        "sarif": json.loads(sarif_json(build_sarif(summary))),
    }


def projection_json(projection: dict[str, Any]) -> str:
    return json.dumps(projection, indent=2, ensure_ascii=True, sort_keys=True) + "\n"


def semantic_problems(manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    snapshots = [item for item in manifest["entries"] if item["kind"] == "semantic_snapshot"]
    if not snapshots:
        return ["manifest: no semantic snapshot is listed"]
    produced = projection_json(semantic_projection(root))
    problems: list[str] = []
    for item in snapshots:
        path = root / item["path"]
        if path.is_file() and path.read_text(encoding="utf-8").replace("\r\n", "\n") != produced:
            problems.append(
                f"format_contract_drift: the corpus no longer produces {item['path']}; "
                "the same inputs changed result"
            )
    return problems


def coverage_problems(manifest: dict[str, Any]) -> list[str]:
    """Every readable version has a fixture read as such; every primary format has a refusal."""
    from gazua.formats import FORMATS

    problems: list[str] = []
    for descriptor in FORMATS.values():
        mine = [item for item in manifest["entries"] if item["format"] == descriptor.name]
        for version in descriptor.supported:
            expected = "current" if version == descriptor.current else "adapted"
            if not any(
                item["kind"] == "valid_fixture"
                and item["version"] == version
                and item["reader_expectation"] == expected
                for item in mine
            ):
                problems.append(f"manifest: {descriptor.name} {version} has no {expected} fixture")
        if descriptor.primary and not any(
            item["reader_expectation"] == "rejected_unsupported" for item in mine
        ):
            problems.append(f"manifest: {descriptor.name} has no unsupported version fixture")
    return problems


def check(root: Path = ROOT) -> None:
    manifest = read_manifest(root / MANIFEST.relative_to(ROOT))
    problems = registry_problems()
    problems += manifest_problems(manifest, root)
    problems += generator_problems()
    problems += coverage_problems(manifest)
    problems += reader_problems(manifest, root)
    problems += semantic_problems(manifest, root)
    if problems:
        raise DriftError(problems)


def _archive_schemas(directory: Path) -> dict[str, dict[str, bytes]]:
    found: dict[str, dict[str, bytes]] = {}
    for wheel in sorted(directory.glob("*.whl")):
        with zipfile.ZipFile(wheel) as archive:
            found[wheel.name] = {
                Path(name).name: archive.read(name)
                for name in archive.namelist()
                if name.startswith("gazua/schemas/")
            }
    for sdist in sorted(directory.glob("*.tar.gz")):
        with tarfile.open(sdist) as archive:
            files: dict[str, bytes] = {}
            for member in archive.getmembers():
                parts = Path(member.name).parts
                if member.isfile() and parts[1:4] == ("src", "gazua", "schemas"):
                    extracted = archive.extractfile(member)
                    if extracted is not None:
                        files[parts[-1]] = extracted.read()
            found[sdist.name] = files
    return found


def check_dist(directory: Path, manifest: dict[str, Any]) -> None:
    """Every frozen schema in each wheel and sdist, with the manifest's digest."""
    expected = {
        Path(item["path"]).name: item["sha256"]
        for item in manifest["entries"]
        if item["kind"] == "schema"
    }
    archives = _archive_schemas(directory)
    problems: list[str] = []
    if not any(name.endswith(".whl") for name in archives):
        problems.append("dist: no wheel found")
    if not any(name.endswith(".tar.gz") for name in archives):
        problems.append("dist: no sdist found")
    for archive, files in archives.items():
        for name, value in expected.items():
            content = files.get(name)
            if content is None:
                problems.append(f"format_contract_drift: {archive} lacks {name}")
            elif hashlib.sha256(content.replace(b"\r\n", b"\n")).hexdigest() != value:
                problems.append(f"format_contract_drift: {archive} has another {name}")
    if problems:
        raise DriftError(problems)


def record(
    paths: Iterable[Path], fmt: str, version: str, kind: str, expectation: str | None
) -> int:
    """Adds new files to the manifest; returns how many were added. Existing entries stay."""
    manifest = read_manifest()
    listed = {item["path"] for item in manifest["entries"]}
    added = 0
    for path in paths:
        relative = path.resolve().relative_to(ROOT).as_posix()
        if relative in listed:
            raise DriftError([f"manifest: {relative} is already frozen and was not rewritten"])
        manifest["entries"].append(
            {
                "format": fmt,
                "version": int(version) if version.isdigit() else version,
                "path": relative,
                "sha256": digest(path),
                "kind": kind,
                "reader_expectation": expectation,
            }
        )
        added += 1
    write_manifest(manifest)
    return added


def parse_arguments(arguments: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("check")
    dist = commands.add_parser("check-dist")
    dist.add_argument("--directory", type=Path, required=True)
    add = commands.add_parser("record")
    add.add_argument("--format", required=True)
    add.add_argument("--version", required=True)
    add.add_argument("--kind", choices=KINDS, required=True)
    add.add_argument("--expectation", choices=EXPECTATIONS)
    add.add_argument("paths", type=Path, nargs="+")
    snapshot = commands.add_parser("write-snapshot")
    snapshot.add_argument("--output", type=Path, required=True)
    return parser.parse_args(arguments)


def main(arguments: list[str] | None = None) -> int:
    options = parse_arguments(arguments)
    try:
        if options.command == "check-dist":
            check_dist(options.directory, read_manifest())
        elif options.command == "write-snapshot":
            if options.output.exists():
                raise DriftError([f"{options.output} exists; a snapshot is never rewritten"])
            options.output.parent.mkdir(parents=True, exist_ok=True)
            text = projection_json(semantic_projection())
            options.output.write_text(text, encoding="utf-8", newline="\n")
            print(f"Wrote {options.output}.")
            return 0
        elif options.command == "record":
            added = record(
                options.paths, options.format, options.version, options.kind, options.expectation
            )
            print(f"Recorded {added} new manifest entries.")
            return 0
        else:
            check()
    except DriftError as error:
        for problem in error.problems:
            print(problem, file=sys.stderr)
        print("Stable formats check failed; see docs/formats.md.", file=sys.stderr)
        return 1
    print("Stable formats hold.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
