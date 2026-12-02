"""Normalizes and validates the SPDX 2.3 inventory of one release subject. Standard library only.

    validate_sbom.py normalize --subject dist/gazua-1.2.3-py3-none-any.whl --sbom raw.json \
        --output gazua-1.2.3-py3-none-any.whl.spdx.json
    validate_sbom.py normalize --image ghcr.io/joaovictorvm/gazua --version 1.2.3 \
        --digest sha256:<hex> --sbom raw.json --output gazua-image-1.2.3.spdx.json
    validate_sbom.py validate --subject PATH --sbom FILE [--schema spdx-schema.json]

Syft scans the built file or the tested image. Normalization only names the document after its
subject, derives the namespace from the subject digest, adds the subject as the described root
package and orders the lists, so the same bytes always give the same inventory. It never adds a
package Syft did not observe.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

NAMESPACE_BASE = "https://github.com/JoaoVictorVM/gazua/sbom"
ROOT_ID = "SPDXRef-Package-gazua-subject"
NORMALIZER = "Tool: gazua-validate-sbom-1"
SPDX_PREDICATE = "https://spdx.dev/Document/v2.3"
_ID = re.compile(r"^SPDXRef-[A-Za-z0-9.-]+$")
_CREATED = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_SYFT = re.compile(r"^Tool: syft-v?\d+\.\d+\.\d+$")
_WHEEL = re.compile(r"^(?P<name>[A-Za-z0-9_.]+)-(?P<version>[^-]+)-[^-]+-[^-]+-[^-]+\.whl$")
_SDIST = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+?)-(?P<version>\d[^-]*)\.tar\.gz$")
_NPM = re.compile(r"^(?P<name>[a-z0-9_.-]+?)-(?P<version>\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\.tgz$")
# Anything that names the runner, its workspace, a user folder or the environment.
_RUNNER = re.compile(
    r"/home/runner|/Users/runner|/runner/work|/github/workspace|/opt/hostedtoolcache|"
    r"[A-Za-z]:\\\\(a|Users|actions-runner|hostedtoolcache)\\\\|"
    r"\b(GITHUB|RUNNER|ACTIONS)_[A-Z_]+\b|\$\{\{|ghs_|ghp_"
)
_SPECIAL_IDS = {"SPDXRef-DOCUMENT", "NOASSERTION", "NONE"}


class SbomError(Exception):
    """A closed code with a short safe detail: sbom_missing, sbom_invalid, sbom_subject_mismatch."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


@dataclass(frozen=True)
class Subject:
    kind: str
    artifact: str
    name: str
    version: str
    sha256: str

    @property
    def document_name(self) -> str:
        return f"{self.artifact}.spdx"

    @property
    def sbom_file(self) -> str:
        return f"{self.artifact}.spdx.json"

    @property
    def namespace(self) -> str:
        return f"{NAMESPACE_BASE}/{self.kind}/{self.sha256}"


def file_subject(path: Path) -> Subject:
    name = path.name
    for kind, pattern in (("wheel", _WHEEL), ("sdist", _SDIST), ("npm", _NPM)):
        found = pattern.match(name)
        if found:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            return Subject(kind, name, found["name"], found["version"], digest)
    raise SbomError("sbom_subject_mismatch", f"not a distributed artifact: {name}")


def image_subject(image: str, version: str, digest: str) -> Subject:
    hexdigest = digest.removeprefix("sha256:")
    if not _DIGEST.match(hexdigest) or not re.match(r"^[a-z0-9./-]+$", image):
        raise SbomError("sbom_subject_mismatch", "the image needs its name and sha256 digest")
    return Subject("image", f"gazua-image-{version}", image, version, hexdigest)


def _relationship_key(item: dict[str, Any]) -> tuple[str, str, str]:
    return (item["spdxElementId"], item["relationshipType"], item["relatedSpdxElement"])


def normalize(raw: dict[str, Any], subject: Subject) -> dict[str, Any]:
    document = copy.deepcopy(raw)
    if document.get("spdxVersion") != "SPDX-2.3":
        raise SbomError("sbom_invalid", "the generator did not write SPDX 2.3")
    packages = [item for item in document.get("packages", []) if item.get("SPDXID") != ROOT_ID]
    relationships = document.get("relationships", [])
    described = {
        item["relatedSpdxElement"]
        for item in relationships
        if item.get("spdxElementId") == "SPDXRef-DOCUMENT"
        and item.get("relationshipType") == "DESCRIBES"
    } | set(document.pop("documentDescribes", []))
    kept = [
        item
        for item in relationships
        if not (
            item.get("spdxElementId") == "SPDXRef-DOCUMENT"
            and item.get("relationshipType") == "DESCRIBES"
        )
    ]
    kept += [
        {"spdxElementId": ROOT_ID, "relationshipType": "CONTAINS", "relatedSpdxElement": element}
        for element in sorted(described - {ROOT_ID})
    ]
    kept.append(
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": ROOT_ID,
        }
    )
    root: dict[str, Any] = {
        "SPDXID": ROOT_ID,
        "name": subject.name,
        "versionInfo": subject.version,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "checksums": [{"algorithm": "SHA256", "checksumValue": subject.sha256}],
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": "CONTAINER" if subject.kind == "image" else "ARCHIVE",
    }
    if subject.kind != "image":
        root["packageFileName"] = subject.artifact
    creators = [
        item for item in document.get("creationInfo", {}).get("creators", []) if _SYFT.match(item)
    ]
    document["name"] = subject.document_name
    document["documentNamespace"] = subject.namespace
    document["creationInfo"] = {
        "created": document.get("creationInfo", {}).get("created", ""),
        "creators": sorted({*creators, NORMALIZER}),
    }
    document["packages"] = sorted([root, *packages], key=lambda item: str(item.get("SPDXID")))
    document["relationships"] = sorted(
        {_relationship_key(item): item for item in kept}.values(), key=_relationship_key
    )
    if "files" in document:
        document["files"] = sorted(document["files"], key=lambda item: str(item.get("SPDXID")))
    return document


def normalized_inventory(document: dict[str, Any]) -> dict[str, Any]:
    """The document without its creation time: equal for the same subject bytes."""
    stable = copy.deepcopy(document)
    stable.get("creationInfo", {}).pop("created", None)
    return stable


def problems(document: dict[str, Any], subject: Subject) -> list[str]:
    found: list[str] = []

    def require(condition: bool, code: str, detail: str) -> None:
        if not condition:
            found.append(f"{code}: {detail}")

    require(document.get("spdxVersion") == "SPDX-2.3", "sbom_invalid", "spdxVersion")
    require(document.get("dataLicense") == "CC0-1.0", "sbom_invalid", "dataLicense")
    require(document.get("SPDXID") == "SPDXRef-DOCUMENT", "sbom_invalid", "SPDXID")
    require(document.get("name") == subject.document_name, "sbom_subject_mismatch", "name")
    require(
        document.get("documentNamespace") == subject.namespace,
        "sbom_subject_mismatch",
        "documentNamespace",
    )
    creation = document.get("creationInfo") or {}
    require(bool(_CREATED.match(str(creation.get("created", "")))), "sbom_invalid", "created")
    creators = creation.get("creators") or []
    require(any(_SYFT.match(str(item)) for item in creators), "sbom_invalid", "creators")
    require(
        all(str(item).startswith("Tool: ") for item in creators), "sbom_invalid", "creator kind"
    )
    packages = document.get("packages")
    relationships = document.get("relationships")
    if not isinstance(packages, list) or not isinstance(relationships, list):
        return [*found, "sbom_invalid: packages and relationships"]
    ids = [str(item.get("SPDXID")) for item in packages]
    require(len(ids) == len(set(ids)), "sbom_invalid", "duplicate SPDXID")
    for item in packages:
        require(bool(_ID.match(str(item.get("SPDXID")))), "sbom_invalid", "package SPDXID")
        require(bool(item.get("name")), "sbom_invalid", "package name")
        require("downloadLocation" in item, "sbom_invalid", "package downloadLocation")
    known = (
        set(ids) | _SPECIAL_IDS | {str(item.get("SPDXID")) for item in document.get("files", [])}
    )
    for item in relationships:
        for field in ("spdxElementId", "relatedSpdxElement"):
            value = str(item.get(field))
            require(
                value in known or value.startswith("DocumentRef-"),
                "sbom_invalid",
                "dangling relationship",
            )
    describes = [
        item["relatedSpdxElement"]
        for item in relationships
        if item.get("spdxElementId") == "SPDXRef-DOCUMENT"
        and item.get("relationshipType") == "DESCRIBES"
    ]
    require(describes == [ROOT_ID], "sbom_invalid", "the document describes the subject only")
    root = next((item for item in packages if item.get("SPDXID") == ROOT_ID), None)
    if root is None:
        return [*found, "sbom_invalid: root package"]
    require(root.get("name") == subject.name, "sbom_subject_mismatch", "root name")
    require(root.get("versionInfo") == subject.version, "sbom_subject_mismatch", "root version")
    checksums = {
        item.get("algorithm"): item.get("checksumValue") for item in root.get("checksums", [])
    }
    require(checksums.get("SHA256") == subject.sha256, "sbom_subject_mismatch", "root checksum")
    if _RUNNER.search(json.dumps(document)):
        found.append("sbom_invalid: runner path or identity")
    return found


def schema_problems(document: dict[str, Any], schema_path: Path) -> list[str]:
    """Problems against the official SPDX 2.3 JSON schema, when ``jsonschema`` is installed."""
    import jsonschema  # type: ignore[import-untyped]

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft7Validator(schema)
    return [
        f"sbom_invalid: schema at {list(error.path)}" for error in validator.iter_errors(document)
    ]


def write_document(document: dict[str, Any], output: Path) -> None:
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    output.write_text(text, encoding="utf-8", newline="\n")


def load(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise SbomError("sbom_missing", path.name)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        raise SbomError("sbom_invalid", f"not JSON: {path.name}") from None
    if not isinstance(document, dict):
        raise SbomError("sbom_invalid", f"not an object: {path.name}")
    return document


def _subject(options: argparse.Namespace) -> Subject:
    if options.subject is not None:
        return file_subject(options.subject)
    if not (options.image and options.version and options.digest):
        raise SbomError("sbom_subject_mismatch", "a file subject or an image with its digest")
    return image_subject(options.image, options.version, options.digest)


def parse_arguments(arguments: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("normalize", "validate"):
        command = commands.add_parser(name)
        command.add_argument("--subject", type=Path)
        command.add_argument("--image")
        command.add_argument("--version")
        command.add_argument("--digest")
        command.add_argument("--sbom", type=Path, required=True)
        if name == "normalize":
            command.add_argument("--output", type=Path, required=True)
        else:
            command.add_argument("--schema", type=Path)
    return parser.parse_args(arguments)


def main(arguments: list[str] | None = None) -> int:
    options = parse_arguments(arguments)
    try:
        subject = _subject(options)
        document = load(options.sbom)
        if options.command == "normalize":
            document = normalize(document, subject)
            output: Path = options.output
        found = problems(document, subject)
        if options.command == "validate" and options.schema is not None:
            found += schema_problems(document, options.schema)
        if found:
            raise SbomError(found[0].split(":", 1)[0], "; ".join(found))
        if options.command == "normalize":
            write_document(document, output)
    except SbomError as error:
        print(f"SBOM check failed: {error}", file=sys.stderr)
        return 1
    print(f"{subject.sbom_file} describes {subject.kind} sha256:{subject.sha256}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
