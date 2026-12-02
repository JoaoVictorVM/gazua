"""Proves that every threat of the threat model links to at least one collectable test.

    python .github/scripts/check_threat_coverage.py           # fail on any gap or drift
    python .github/scripts/check_threat_coverage.py --write   # rewrite the generated table

The manifest ``security/threat-tests.json`` is the machine-readable map; ``docs/threat-model.md``
holds the prose. Both must list the same threats, every node ID must be collected by pytest
without running it, and the table between the markers is derived from the manifest alone. The
number of links is not a security score.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = Path("security") / "threat-tests.json"
DOCUMENT = Path("docs") / "threat-model.md"
TABLE_START = "<!-- threat-coverage:start -->"
TABLE_END = "<!-- threat-coverage:end -->"
COLLECTION_FILE = "GAZUA_THREAT_COLLECTION"
SCOPES = ("component", "process", "release")
CROSSING_FOLDERS = ("tests/integration/", "tests/workflows/", "tests/packaging/")
_ID = re.compile(r"^TM-[A-Z]+-\d{3}$")
_ANCHOR = re.compile(r"^tm-[a-z]+-\d{3}(-[a-z0-9]+)*$")
_CATEGORY = re.compile(r"^[a-z][a-z-]{1,39}$")
_NODE = re.compile(r"^tests/[a-z0-9_/]+\.py::[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)?$")
_DECLARED = re.compile(r'<a id="(?P<anchor>[^"]+)"></a>\n#{3,4} (?P<id>TM-[A-Z]+-\d{3}):')
_FIELDS = {"id", "anchor", "category", "scope", "control", "tests"}


def load_manifest(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    problems: list[str] = []
    try:
        document = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], ["threat_document_drift: the manifest is missing or not JSON"]
    if not isinstance(document, dict) or set(document) != {"schema_version", "threats"}:
        return [], ["threat_document_drift: the manifest has unknown or missing fields"]
    if document["schema_version"] != 1 or not isinstance(document["threats"], list):
        return [], ["threat_document_drift: unsupported manifest version"]
    threats: list[dict[str, Any]] = document["threats"]
    seen_ids: set[str] = set()
    seen_anchors: set[str] = set()
    for threat in threats:
        if not isinstance(threat, dict) or set(threat) != _FIELDS:
            problems.append("threat_document_drift: a threat has unknown or missing fields")
            continue
        name = str(threat["id"])
        if not _ID.match(name) or not _ANCHOR.match(str(threat["anchor"])):
            problems.append(f"threat_document_drift: {name} has an invalid id or anchor")
        elif not str(threat["anchor"]).startswith(name.lower()):
            problems.append(f"threat_document_drift: {name} anchor does not start with its id")
        if name in seen_ids or threat["anchor"] in seen_anchors:
            problems.append(f"threat_document_drift: {name} is duplicated")
        seen_ids.add(name)
        seen_anchors.add(str(threat["anchor"]))
        if not _CATEGORY.match(str(threat["category"])) or threat["scope"] not in SCOPES:
            problems.append(f"threat_document_drift: {name} has an invalid category or scope")
        tests = threat["tests"]
        if not isinstance(tests, list) or not tests:
            problems.append(f"threat_without_test: {name}")
            continue
        for node in tests:
            if not isinstance(node, str) or not _NODE.match(node):
                problems.append(f"threat_without_test: {name} names an invalid node {node!r}")
        if threat["scope"] != "component" and not any(
            str(node).startswith(CROSSING_FOLDERS) for node in tests
        ):
            problems.append(f"threat_without_test: {name} needs an integration or workflow test")
    ids = [str(threat.get("id")) for threat in threats if isinstance(threat, dict)]
    if ids != sorted(ids):
        problems.append("threat_document_drift: threats are not sorted by id")
    return threats, problems


def documented(root: Path) -> tuple[str, set[tuple[str, str]]]:
    text = (root / DOCUMENT).read_text(encoding="utf-8").replace("\r\n", "\n")
    declared = {(found["id"], found["anchor"]) for found in _DECLARED.finditer(text)}
    return text, declared


def render_table(threats: list[dict[str, Any]]) -> str:
    rows = ["| Threat | Category | Crosses | Control | Tests |", "|---|---|---|---|---|"]
    for threat in sorted(threats, key=lambda item: str(item["id"])):
        tests = "<br>".join(f"`{node}`" for node in threat["tests"])
        rows.append(
            f"| [{threat['id']}](#{threat['anchor']}) | {threat['category']} "
            f"| {threat['scope']} | {threat['control']} | {tests} |"
        )
    return "\n".join(rows)


def replace_table(text: str, table: str) -> str:
    start = text.find(TABLE_START)
    end = text.find(TABLE_END)
    if start < 0 or end < start:
        raise ValueError("table markers are missing")
    return text[: start + len(TABLE_START)] + "\n" + table + "\n" + text[end:]


def collect(root: Path, files: list[str]) -> tuple[set[str], set[str]] | None:
    """Node IDs pytest collects from ``files`` and those with an unconditional skip marker."""
    with tempfile.TemporaryDirectory() as folder:
        output = Path(folder) / "collected.json"
        environment = dict(os.environ)
        scripts = str(Path(__file__).resolve().parent)
        environment["PYTHONPATH"] = os.pathsep.join(
            item for item in (scripts, environment.get("PYTHONPATH", "")) if item
        )
        environment[COLLECTION_FILE] = str(output)
        command = [sys.executable, "-m", "pytest", "--collect-only", "-q"]
        command += ["-p", "check_threat_coverage", "-p", "no:cacheprovider", *files]
        result = subprocess.run(
            command, cwd=root, env=environment, capture_output=True, text=True, check=False
        )
        if result.returncode != 0 or not output.is_file():
            return None
        data = json.loads(output.read_text(encoding="utf-8"))
    return set(data["collected"]), set(data["skipped"])


def _matches(node: str, collected: set[str]) -> set[str]:
    return {item for item in collected if item == node or item.startswith(f"{node}[")}


def check(root: Path, *, write: bool = False) -> list[str]:
    threats, problems = load_manifest(root)
    try:
        text, declared = documented(root)
    except OSError:
        return [*problems, "threat_document_drift: the threat model document is missing"]
    expected = {(str(threat["id"]), str(threat["anchor"])) for threat in threats}
    for name, anchor in sorted(expected - declared):
        problems.append(f"threat_document_drift: {name} ({anchor}) is not in the document")
    for name, anchor in sorted(declared - expected):
        problems.append(f"threat_document_drift: {name} ({anchor}) is not in the manifest")

    nodes = sorted({str(node) for threat in threats for node in threat.get("tests", [])})
    files = sorted({node.split("::", 1)[0] for node in nodes if _NODE.match(node)})
    missing_files = [name for name in files if not (root / name).is_file()]
    for name in missing_files:
        problems.append(f"threat_without_test: {name} does not exist")
    present = [name for name in files if name not in missing_files]
    found = collect(root, present) if present else (set[str](), set[str]())
    if found is None:
        problems.append("threat_without_test: pytest could not collect the linked tests")
    else:
        collected, skipped = found
        for threat in threats:
            for node in threat.get("tests", []):
                matched = _matches(str(node), collected)
                if not matched and str(node).split("::", 1)[0] in present:
                    problems.append(f"threat_without_test: {threat['id']} -> {node} not collected")
                elif matched and matched <= skipped:
                    problems.append(f"threat_without_test: {threat['id']} -> {node} always skips")

    table = render_table(threats)
    try:
        updated = replace_table(text, table)
    except ValueError:
        return [*problems, "threat_document_drift: the coverage table markers are missing"]
    if updated != text:
        if write:
            path = root / DOCUMENT
            newline = "\r\n" if b"\r\n" in path.read_bytes() else "\n"
            path.write_text(updated, encoding="utf-8", newline=newline)
        else:
            problems.append("threat_document_drift: the coverage table is out of date")
    return problems


def pytest_collection_finish(session: Any) -> None:
    """Plugin hook: records collected node IDs and unconditional skips, without running them."""
    target = os.environ.get(COLLECTION_FILE)
    if not target:
        return
    collected = [item.nodeid for item in session.items]
    skipped = [
        item.nodeid for item in session.items if any(True for _ in item.iter_markers("skip"))
    ]
    Path(target).write_text(
        json.dumps({"collected": collected, "skipped": skipped}), encoding="utf-8"
    )


def main(arguments: list[str] | None = None, root: Path = ROOT) -> int:
    options = sys.argv[1:] if arguments is None else arguments
    problems = check(root, write="--write" in options)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print("Every threat links to at least one collectable test.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
