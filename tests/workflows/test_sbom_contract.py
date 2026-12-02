"""SPDX documents describe exact subject bytes, leak nothing about the runner and stay stable."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import random
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / ".github" / "scripts"
IMAGE = "ghcr.io/joaovictorvm/gazua"
IMAGE_DIGEST = "sha256:" + "e" * 64


def load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Dataclasses look their module up while the file runs.
    sys.modules.setdefault(name, module)
    spec.loader.exec_module(module)
    return sys.modules[name]


@pytest.fixture(scope="module")
def sbom() -> ModuleType:
    return load_script("validate_sbom")


@pytest.fixture(scope="module")
def checks() -> ModuleType:
    return load_script("release_checks")


def syft_document(
    name: str, *, created: str = "2026-12-01T12:00:00Z", seed: int = 0
) -> dict[str, Any]:
    """The shape Syft writes for a file: a random namespace and the file as the described root."""
    packages: list[dict[str, Any]] = [
        {
            "SPDXID": "SPDXRef-DocumentRoot-File-release-artifacts-dist",
            "name": f"release-artifacts/dist/{name}",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "primaryPackagePurpose": "FILE",
        },
        {
            "SPDXID": "SPDXRef-Package-python-gazua-1",
            "name": "gazua",
            "versionInfo": "1.2.3",
            "downloadLocation": "NOASSERTION",
            "sourceInfo": "acquired package info from installed python package manifest file: "
            "/gazua-1.2.3.dist-info/METADATA",
        },
        {
            "SPDXID": "SPDXRef-Package-python-pydantic-2",
            "name": "pydantic",
            "versionInfo": ">=2.10",
            "downloadLocation": "NOASSERTION",
        },
    ]
    relationships = [
        {
            "spdxElementId": "SPDXRef-DocumentRoot-File-release-artifacts-dist",
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": "SPDXRef-Package-python-gazua-1",
        },
        {
            "spdxElementId": "SPDXRef-Package-python-gazua-1",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": "SPDXRef-Package-python-pydantic-2",
        },
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-DocumentRoot-File-release-artifacts-dist",
        },
    ]
    shuffle = random.Random(seed)  # noqa: S311 - only reorders lists
    shuffle.shuffle(packages)
    shuffle.shuffle(relationships)
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"release-artifacts/dist/{name}",
        "documentNamespace": f"https://anchore.com/syft/file/{name}-{seed:08x}",
        "creationInfo": {
            "licenseListVersion": "3.27",
            "creators": ["Organization: Anchore, Inc", "Tool: syft-1.57.1"],
            "created": created,
        },
        "packages": packages,
        "relationships": relationships,
    }


def subject_file(folder: Path, name: str, content: bytes) -> Path:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def test_spdx_describes_exact_subject_digest(sbom: ModuleType, tmp_path: Path) -> None:
    wheel = subject_file(tmp_path, "gazua-1.2.3-py3-none-any.whl", b"wheel bytes")
    subject = sbom.file_subject(wheel)
    document = sbom.normalize(syft_document(wheel.name), subject)

    assert sbom.problems(document, subject) == []
    assert document["name"] == "gazua-1.2.3-py3-none-any.whl.spdx"
    digest = hashlib.sha256(b"wheel bytes").hexdigest()
    assert document["documentNamespace"].endswith(f"/wheel/{digest}")
    [root] = [item for item in document["packages"] if item["SPDXID"] == sbom.ROOT_ID]
    assert (root["name"], root["versionInfo"]) == ("gazua", "1.2.3")
    assert root["checksums"] == [{"algorithm": "SHA256", "checksumValue": digest}]
    describes = [
        item for item in document["relationships"] if item["relationshipType"] == "DESCRIBES"
    ]
    assert describes == [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": sbom.ROOT_ID,
        }
    ]
    # The packages Syft observed are kept, never invented or dropped.
    observed = {item["SPDXID"] for item in syft_document(wheel.name)["packages"]}
    assert {item["SPDXID"] for item in document["packages"]} == observed | {sbom.ROOT_ID}

    # Other bytes, another version or a missing root no longer match.
    wheel.write_bytes(b"replaced")
    assert any(
        "root checksum" in item for item in sbom.problems(document, sbom.file_subject(wheel))
    )
    other = sbom.Subject("wheel", wheel.name, "gazua", "9.9.9", subject.sha256)
    assert any("root version" in item for item in sbom.problems(document, other))
    rootless = copy.deepcopy(document)
    rootless["packages"] = [item for item in rootless["packages"] if item["SPDXID"] != sbom.ROOT_ID]
    assert sbom.problems(rootless, subject)

    output = tmp_path / "out.spdx.json"
    raw = tmp_path / "raw.spdx.json"
    raw.write_text(json.dumps(syft_document(wheel.name)), encoding="utf-8")
    assert (
        sbom.main(["normalize", f"--subject={wheel}", f"--sbom={raw}", f"--output={output}"]) == 0
    )
    assert sbom.main(["validate", f"--subject={wheel}", f"--sbom={output}"]) == 0
    assert sbom.main(["validate", f"--subject={wheel}", f"--sbom={tmp_path / 'none.json'}"]) == 1
    raw.write_text(json.dumps({"spdxVersion": "SPDX-2.2"}), encoding="utf-8")
    assert (
        sbom.main(["normalize", f"--subject={wheel}", f"--sbom={raw}", f"--output={output}"]) == 1
    )

    image = sbom.image_subject(IMAGE, "1.2.3", IMAGE_DIGEST)
    image_document = sbom.normalize(syft_document("image"), image)
    assert sbom.problems(image_document, image) == []
    assert image_document["name"] == "gazua-image-1.2.3.spdx"
    with pytest.raises(sbom.SbomError):
        sbom.image_subject(IMAGE, "1.2.3", "sha256:short")


def test_spdx_contains_no_runner_paths_or_identity(sbom: ModuleType, tmp_path: Path) -> None:
    sdist = subject_file(tmp_path, "gazua-1.2.3.tar.gz", b"sdist bytes")
    subject = sbom.file_subject(sdist)
    raw = syft_document(sdist.name)
    raw["creationInfo"]["creators"].append("Person: runner (runner@example.invalid)")
    document = sbom.normalize(raw, subject)
    assert sbom.problems(document, subject) == []
    assert document["creationInfo"]["creators"] == [sbom.NORMALIZER, "Tool: syft-1.57.1"]

    for leak in (
        "/home/runner/work/gazua/gazua/release-artifacts/dist",
        "D:\\a\\gazua\\gazua\\dist",
        "/github/workspace/dist",
        "GITHUB_WORKSPACE",
        "RUNNER_TEMP",
        "ghs_0123456789abcdef",
    ):
        leaked = copy.deepcopy(document)
        leaked["packages"][0]["sourceInfo"] = f"acquired from {leak}"
        assert "sbom_invalid: runner path or identity" in sbom.problems(leaked, subject), leak
    leaked = copy.deepcopy(document)
    leaked["creationInfo"]["creators"].append("Person: someone")
    assert sbom.problems(leaked, subject) == ["sbom_invalid: creator kind"]


@given(st.integers(min_value=0, max_value=10_000), st.integers(min_value=0, max_value=59))
def test_same_subject_has_stable_normalized_inventory(seed: int, minute: int) -> None:
    sbom = load_script("validate_sbom")
    subject = sbom.Subject("npm", "gazua-1.2.3.tgz", "gazua", "1.2.3", "f" * 64)
    first = sbom.normalize(syft_document(subject.artifact), subject)
    created = f"2026-12-02T10:{minute:02d}:00Z"
    second = sbom.normalize(syft_document(subject.artifact, created=created, seed=seed), subject)

    assert sbom.normalized_inventory(first) == sbom.normalized_inventory(second)
    assert sbom.normalize(first, subject) == first


def release_folder(sbom: ModuleType, tmp_path: Path) -> tuple[Path, Path]:
    artifacts = tmp_path / "release-artifacts"
    sboms = tmp_path / "release-sboms"
    sboms.mkdir()
    files = [
        subject_file(artifacts / "dist", "gazua-1.2.3-py3-none-any.whl", b"wheel"),
        subject_file(artifacts / "dist", "gazua-1.2.3.tar.gz", b"sdist"),
        subject_file(artifacts / "npm", "gazua-1.2.3.tgz", b"npm"),
    ]
    subjects = [sbom.file_subject(path) for path in files]
    subjects.append(sbom.image_subject(IMAGE, "1.2.3", IMAGE_DIGEST))
    for subject in subjects:
        document = sbom.normalize(syft_document(subject.artifact), subject)
        sbom.write_document(document, sboms / subject.sbom_file)
    return artifacts, sboms


def test_release_assets_match_inventory_and_predicates(
    sbom: ModuleType, checks: ModuleType, tmp_path: Path
) -> None:
    artifacts, sboms = release_folder(sbom, tmp_path)
    assets = tmp_path / "release-assets"
    arguments = [
        "write-release-metadata",
        f"--directory={artifacts}",
        f"--sboms={sboms}",
        f"--output={assets}",
        f"--image={IMAGE}",
        "--image-version=1.2.3",
        f"--image-digest={IMAGE_DIGEST}",
    ]
    assert checks.main(arguments) == 0

    manifest = json.loads((assets / checks.SUBJECTS_NAME).read_text(encoding="utf-8"))
    kinds = sorted(entry["kind"] for entry in manifest["subjects"])
    assert kinds == ["image", "npm", "sdist", "wheel"]
    for entry in manifest["subjects"]:
        assert entry["predicates"] == [checks.PROVENANCE_PREDICATE, checks.SPDX_PREDICATE]
        assert entry["sbom"] == f"{entry['name']}.spdx.json"
    sums = (assets / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    names = sorted(line.split("  ", 1)[1] for line in sums)
    assert "SHA256SUMS" not in names
    assert "gazua-1.2.3.tgz" in names
    assert "gazua-image-1.2.3.spdx.json" in names
    assert len(names) == 7
    verify = ["verify-release-assets", f"--assets={assets}", f"--directory={artifacts}"]
    assert checks.main(verify) == 0

    # A changed SBOM, an extra asset or a changed package is a mismatch.
    target = assets / "gazua-1.2.3.tar.gz.spdx.json"
    original = target.read_bytes()
    target.write_bytes(original.replace(b"SPDX-2.3", b"SPDX-2.2"))
    assert checks.main(verify) == 1
    target.write_bytes(original)
    (assets / "notes.txt").write_text("extra", encoding="utf-8")
    assert checks.main(verify) == 1
    (assets / "notes.txt").unlink()
    (artifacts / "npm" / "gazua-1.2.3.tgz").write_bytes(b"replaced")
    assert checks.main(verify) == 1
    (artifacts / "npm" / "gazua-1.2.3.tgz").write_bytes(b"npm")
    assert checks.main(verify) == 0

    # A subject without its SBOM stops the release before any metadata is written.
    (sboms / "gazua-image-1.2.3.spdx.json").unlink()
    assert checks.main([*arguments[:3], f"--output={tmp_path / 'other'}", *arguments[4:]]) == 1
    assert not (tmp_path / "other").exists()
