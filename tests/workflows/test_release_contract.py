import importlib.util
import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = {path.name: path for path in (ROOT / ".github" / "workflows").glob("*.yml")}
FULL_SHA_REFERENCE = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
JOBS_ALLOWED_OIDC = {"attest", "attest-image", "publish", "publish-npm"}
SBOM_ACTION = "anchore/sbom-action@"
ATTEST_ACTION = "actions/attest@"
PROVENANCE_ACTION = "actions/attest-build-provenance@"
ARTIFACT_OUTPUTS = {
    "${{ needs.build.outputs.artifact-id }}",
    "${{ needs.image.outputs.artifact-id }}",
    "${{ needs.sbom.outputs.artifact-id }}",
    "${{ needs.sbom-image.outputs.artifact-id }}",
}
UNCONDITIONAL_RUN = re.compile(r"\b(always|failure|cancelled)\(\)")


def load(name: str) -> dict[Any, Any]:
    return yaml.safe_load(WORKFLOWS[name].read_text(encoding="utf-8"))


def triggers(workflow: dict[Any, Any]) -> dict[str, Any]:
    # YAML 1.1 reads the bare key "on" as the boolean true.
    return workflow[True]


def steps_of(job: dict[str, Any]) -> list[dict[str, Any]]:
    return job.get("steps", [])


def all_jobs() -> Iterator[tuple[str, str, dict[str, Any]]]:
    for name in WORKFLOWS:
        for job_name, job in load(name)["jobs"].items():
            yield name, job_name, job


def required_jobs(jobs: dict[str, Any], job_name: str) -> set[str]:
    direct = jobs[job_name].get("needs", [])
    direct = [direct] if isinstance(direct, str) else direct
    required = set(direct)
    for dependency in direct:
        required |= required_jobs(jobs, dependency)
    return required


@pytest.fixture(scope="module")
def checks() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "release_checks", ROOT / ".github" / "scripts" / "release_checks.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def repository(tmp_path: Path) -> dict[str, Any]:
    """A real Git history with a commit on the default branch and another one outside it."""

    def git(*arguments: str) -> str:
        return subprocess.run(
            ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", *arguments],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "gazua"\nversion = "1.2.3.dev0"\n', encoding="utf-8"
    )
    git("init", "--initial-branch=main")
    git("add", "pyproject.toml")
    git("commit", "-m", "base")
    released = git("rev-parse", "HEAD")
    git("switch", "-c", "elsewhere")
    git("commit", "--allow-empty", "-m", "outside the default branch")
    outside = git("rev-parse", "HEAD")
    return {"manifest": tmp_path / "pyproject.toml", "released": released, "outside": outside}


@pytest.fixture
def inventory_folder(tmp_path: Path, checks: ModuleType) -> Path:
    folder = tmp_path / "release-artifacts"
    (folder / "dist").mkdir(parents=True)
    (folder / "dist" / "gazua-1.2.3-py3-none-any.whl").write_bytes(b"wheel")
    (folder / "dist" / "gazua-1.2.3.tar.gz").write_bytes(b"sdist")
    checks.write_inventory(folder)
    return folder


def test_actions_use_full_commit_sha() -> None:
    references = [
        reference
        for _, _, job in all_jobs()
        for reference in [job.get("uses"), *(step.get("uses") for step in steps_of(job))]
        if reference and not reference.startswith("./")
    ]

    assert references
    for reference in references:
        assert FULL_SHA_REFERENCE.match(reference), reference
    for path in WORKFLOWS.values():
        text = path.read_text(encoding="utf-8")
        for line in text.splitlines():
            if re.search(r"uses: \w", line):
                assert re.search(r"# v\d", line), f"missing upstream version comment: {line}"


def test_workflows_do_not_run_privileged_code_from_pull_requests() -> None:
    assert "pull_request_target" not in triggers(load("ci.yml"))
    release_triggers = triggers(load("release.yml"))
    assert set(release_triggers) == {"push"}
    assert release_triggers["push"] == {"tags": ["v*"]}


def test_checkouts_do_not_keep_credentials() -> None:
    checkouts = [
        step
        for _, _, job in all_jobs()
        for step in steps_of(job)
        if step.get("uses", "").startswith("actions/checkout@")
    ]

    assert checkouts
    for checkout in checkouts:
        assert checkout["with"]["persist-credentials"] is False


def test_release_requires_tag_version_and_gates(
    checks: ModuleType, repository: dict[str, Any]
) -> None:
    jobs = load("release.yml")["jobs"]

    assert jobs["gates"]["uses"] == "./.github/workflows/ci.yml"
    assert "workflow_call" in triggers(load("ci.yml"))
    assert required_jobs(jobs, "publish") == {
        "validate-source",
        "gates",
        "build",
        "verify",
        "sbom",
        "attest",
    }
    for job_name in required_jobs(jobs, "publish") | {"publish"}:
        assert not UNCONDITIONAL_RUN.search(str(jobs[job_name].get("if", ""))), job_name

    check_step = next(
        step for step in steps_of(jobs["validate-source"]) if "check-tag" in step.get("run", "")
    )
    assert '--tag "$GITHUB_REF_NAME"' in check_step["run"]
    assert '--commit "$GITHUB_SHA"' in check_step["run"]

    def outcome(tag: str, commit: str) -> int:
        return checks.main(
            [
                "check-tag",
                f"--tag={tag}",
                f"--commit={commit}",
                "--default-branch-ref=main",
                f"--manifest={repository['manifest']}",
            ]
        )

    assert outcome("v1.2.3.dev0", repository["released"]) == 0
    assert outcome("v1.2.3", repository["released"]) == 1
    assert outcome("1.2.3.dev0", repository["released"]) == 1
    assert outcome("v1.2.3.dev0", repository["outside"]) == 1


def test_publish_permissions_are_job_scoped() -> None:
    for name in WORKFLOWS:
        assert load(name)["permissions"] == {"contents": "read"}, name

    with_oidc = {
        job_name
        for _, job_name, job in all_jobs()
        if job.get("permissions", {}).get("id-token") == "write"
    }
    assert with_oidc == JOBS_ALLOWED_OIDC

    for path in WORKFLOWS.values():
        text = path.read_text(encoding="utf-8")
        assert "secrets." not in text
        assert not re.search(r"\b(password|api-token|PYPI_TOKEN|TWINE_)\b", text)


def test_jobs_with_identity_do_not_run_repository_code() -> None:
    jobs = load("release.yml")["jobs"]

    for job_name in JOBS_ALLOWED_OIDC:
        used = [step.get("uses", "") for step in steps_of(jobs[job_name])]
        assert not any(action.startswith("actions/checkout@") for action in used), job_name


def test_release_reuses_validated_artifact_digests(
    checks: ModuleType, inventory_folder: Path
) -> None:
    jobs = load("release.yml")["jobs"]
    build = jobs["build"]

    assert build["outputs"]["artifact-id"] == "${{ steps.upload.outputs.artifact-id }}"
    for job_name, job in jobs.items():
        commands = " ".join(step.get("run", "") for step in steps_of(job))
        assert ("uv build" in commands) == (job_name == "build"), job_name

    consumers = [
        job for job in jobs.values() if "build" in required_jobs(jobs, _name_of(jobs, job))
    ]
    assert consumers
    for job in consumers:
        downloads = [
            step
            for step in steps_of(job)
            if step.get("uses", "").startswith("actions/download-artifact@")
        ]
        assert downloads
        # Each artifact was built and checked earlier in this run: packages, SBOMs or image.
        for download in downloads:
            assert download["with"]["artifact-ids"] in ARTIFACT_OUTPUTS
        commands = " ".join(step.get("run", "") for step in steps_of(job))
        assert re.search(r"verify-inventory|verify-published|sha256sum --check --strict", commands)

    assert checks.main(["verify-inventory", f"--directory={inventory_folder}"]) == 0


def test_publish_waits_for_approval_and_uploads_validated_files() -> None:
    jobs = load("release.yml")["jobs"]
    publish = jobs["publish"]
    steps = steps_of(publish)
    names = [step.get("uses", step.get("name", "")) for step in steps]
    publisher = next(
        step for step in steps if step.get("uses", "").startswith("pypa/gh-action-pypi-publish@")
    )

    assert publish["environment"]["name"] == "pypi"
    assert publisher["with"] == {"packages-dir": "release-artifacts/dist"}
    assert names.index("Check the digests") < names.index(publisher["uses"])
    assert jobs["verify-publication"]["needs"] == ["build", "publish"]


@pytest.mark.parametrize(
    ("published", "expected"),
    [
        ({"a.whl": "1", "a.tar.gz": "2"}, []),
        ({"a.whl": "1"}, ["missing on PyPI: a.tar.gz"]),
        ({"a.whl": "1", "a.tar.gz": "2", "b.whl": "3"}, ["unexpected on PyPI: b.whl"]),
        ({"a.whl": "9", "a.tar.gz": "2"}, ["digest differs: a.whl"]),
    ],
    ids=["identical", "partial", "unexpected", "different"],
)
def test_published_files_must_match_the_inventory(
    checks: ModuleType, published: dict[str, str], expected: list[str]
) -> None:
    release = {
        "urls": [
            {"filename": name, "digests": {"sha256": digest}} for name, digest in published.items()
        ]
    }

    assert checks.published_differences({"a.whl": "1", "a.tar.gz": "2"}, release) == expected


def test_digest_mismatch_on_pypi_stops_immediately(
    checks: ModuleType, inventory_folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def release_with_wrong_digests(version: str) -> dict[str, Any]:
        calls.append(version)
        return {
            "urls": [
                {"filename": name, "digests": {"sha256": "0" * 64}}
                for name in checks.read_inventory(inventory_folder)
            ]
        }

    monkeypatch.setattr(checks, "fetch_release", release_with_wrong_digests)

    outcome = checks.main(
        ["verify-published", f"--directory={inventory_folder}", "--version=1.2.3"]
    )

    assert outcome == 1
    assert calls == ["1.2.3"]


@pytest.mark.parametrize("change", ["tampered", "extra", "missing"])
def test_inventory_rejects_changed_artifacts(
    checks: ModuleType, inventory_folder: Path, change: str
) -> None:
    wheel = inventory_folder / "dist" / "gazua-1.2.3-py3-none-any.whl"
    if change == "tampered":
        wheel.write_bytes(b"replaced")
    elif change == "extra":
        (inventory_folder / "dist" / "other.whl").write_bytes(b"other")
    else:
        wheel.unlink()

    assert checks.main(["verify-inventory", f"--directory={inventory_folder}"]) == 1


@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="sha256sum is not available")
@pytest.mark.parametrize(("change", "accepted"), [(None, True), ("tampered", False)])
def test_shell_digest_check_blocks_changed_artifacts(
    inventory_folder: Path, change: str | None, accepted: bool
) -> None:
    jobs = load("release.yml")["jobs"]
    for job_name in ("attest", "publish"):
        step = next(step for step in steps_of(jobs[job_name]) if "sha256sum" in step.get("run", ""))
        assert "sha256sum --check --strict SHA256SUMS" in step["run"]
    if change:
        (inventory_folder / "dist" / "gazua-1.2.3.tar.gz").write_bytes(b"replaced")

    result = subprocess.run(
        ["sha256sum", "--check", "--strict", "SHA256SUMS"],
        cwd=inventory_folder,
        capture_output=True,
        text=True,
        check=False,
    )

    assert (result.returncode == 0) is accepted


def _name_of(jobs: dict[str, Any], job: dict[str, Any]) -> str:
    return next(name for name, candidate in jobs.items() if candidate is job)


@pytest.mark.parametrize(
    ("python_version", "npm_version"),
    [
        ("1.2.3", "1.2.3"),
        ("0.1.0.dev0", "0.1.0-dev.0"),
        ("1.2.3rc1", "1.2.3-rc.1"),
        ("2.0.0b2.dev1", "2.0.0-beta.2.dev.1"),
    ],
)
def test_npm_version_follows_the_python_version(
    checks: ModuleType, python_version: str, npm_version: str
) -> None:
    assert checks.npm_version(python_version) == npm_version


def test_release_publishes_the_tested_npm_tarball_with_provenance(
    checks: ModuleType, inventory_folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jobs = load("release.yml")["jobs"]
    build = " ".join(step.get("run", "") for step in steps_of(jobs["build"]))
    assert "npm pack --ignore-scripts --pack-destination ../../release-artifacts/npm" in build
    assert build.index("npm test") < build.index("npm pack")
    validate = " ".join(step.get("run", "") for step in steps_of(jobs["validate-source"]))
    assert "check-npm-version" in validate
    assert checks.main(["check-npm-version", f"--manifest={ROOT / 'pyproject.toml'}"]) == 0
    assert jobs["verify"]["env"]["GAZUA_NPM_DIR"] == "release-artifacts/npm"
    [provenance] = _steps_using(jobs["attest"], PROVENANCE_ACTION)
    assert "release-artifacts/npm/*" in provenance["with"]["subject-path"]

    publish = jobs["publish-npm"]
    assert required_jobs(jobs, "publish-npm") == {
        "validate-source",
        "gates",
        "build",
        "verify",
        "sbom",
        "attest",
    }
    assert publish["environment"]["name"] == "npm"
    assert publish["permissions"] == {"contents": "read", "id-token": "write"}
    steps = steps_of(publish)
    names = [step.get("name", step.get("uses", "")) for step in steps]
    command = next(step["run"] for step in steps if "npm publish" in step.get("run", ""))
    assert "--provenance --access public" in command
    assert "release-artifacts/npm" in command
    assert names.index("Check the digests") < names.index(
        "Publish exactly the validated tarball with provenance"
    )
    assert jobs["verify-npm-publication"]["needs"] == ["build", "publish-npm"]

    tarball = inventory_folder / "npm" / "gazua-1.2.3.tgz"
    tarball.parent.mkdir()
    tarball.write_bytes(b"tarball")
    checks.write_inventory(inventory_folder)
    assert checks.main(["verify-inventory", f"--directory={inventory_folder}"]) == 0
    assert set(checks.read_inventory(inventory_folder)) == {
        "gazua-1.2.3-py3-none-any.whl",
        "gazua-1.2.3.tar.gz",
    }
    integrity = checks.npm_integrity(tarball)
    answers: list[dict[str, Any]] = []
    monkeypatch.setattr(checks, "fetch_npm_release", lambda version: answers.pop(0))

    def published(dist: dict[str, Any]) -> int:
        answers.append({"dist": dist})
        return checks.main(
            ["verify-published-npm", f"--directory={inventory_folder}", "--version=1.2.3"]
        )

    assert published({"integrity": integrity, "attestations": {"url": "x"}}) == 0
    assert published({"integrity": "sha512-other", "attestations": {"url": "x"}}) == 1
    assert published({"integrity": integrity}) == 1
    tarball.write_bytes(b"replaced")
    assert checks.main(["verify-inventory", f"--directory={inventory_folder}"]) == 1


def _steps_using(job: dict[str, Any], prefix: str) -> list[dict[str, Any]]:
    return [step for step in steps_of(job) if step.get("uses", "").startswith(prefix)]


def test_every_distributed_subject_has_build_and_sbom_attestations() -> None:
    workflow = load("release.yml")
    jobs = workflow["jobs"]

    scans = _steps_using(jobs["sbom"], SBOM_ACTION)
    assert sorted(step["with"]["file"].rsplit("/", 1)[0] for step in scans) == [
        "release-artifacts/dist",
        "release-artifacts/dist",
        "release-artifacts/npm",
    ]
    [image_scan] = _steps_using(jobs["image"], SBOM_ACTION)
    assert image_scan["with"]["image"] == "${{ env.GAZUA_IMAGE }}"
    for step in [*scans, image_scan]:
        assert step["with"]["format"] == "spdx-json"
        assert re.match(r"^v\d+\.\d+\.\d+$", step["with"]["syft-version"])
        assert step["with"]["upload-artifact"] is False
        assert step["with"]["upload-release-assets"] is False

    [provenance] = _steps_using(jobs["attest"], PROVENANCE_ACTION)
    assert provenance["with"]["subject-path"].split() == [
        "release-artifacts/dist/*",
        "release-artifacts/npm/*",
    ]
    attested = _steps_using(jobs["attest"], ATTEST_ACTION)
    assert len(attested) == 3
    for step in attested:
        subject, sbom = step["with"]["subject-path"], step["with"]["sbom-path"]
        # One subject per predicate, and the SBOM named after exactly that subject.
        assert "*" not in subject
        assert sbom == "release-sboms/" + subject.rsplit("/", 1)[1] + ".spdx.json"
    folders = sorted(step["with"]["subject-path"].split("/")[1] for step in attested)
    assert folders == ["dist", "dist", "npm"]

    image = jobs["attest-image"]
    [image_provenance] = _steps_using(image, PROVENANCE_ACTION)
    [image_sbom] = _steps_using(image, ATTEST_ACTION)
    for step in (image_provenance, image_sbom):
        assert step["with"]["subject-name"] == "ghcr.io/joaovictorvm/gazua"
        assert step["with"]["subject-digest"] == "${{ needs.publish-image.outputs.digest }}"
        assert step["with"]["push-to-registry"] is True
    assert image_sbom["with"]["sbom-path"].startswith("release-assets/")

    normalize = " ".join(step.get("run", "") for step in steps_of(jobs["sbom"]))
    assert "validate_sbom.py normalize" in normalize
    assert "validate_sbom.py validate" in normalize
    assert "--schema" in normalize
    assert re.match(r"^[0-9a-f]{40}$", workflow["env"]["SPDX_SPEC_COMMIT"])
    assert re.match(r"^[0-9a-f]{64}$", workflow["env"]["SPDX_SCHEMA_SHA256"])
    verify = " ".join(step.get("run", "") for step in steps_of(jobs["verify-release"]))
    for predicate in ("https://slsa.dev/provenance/v1", "https://spdx.dev/Document/v2.3"):
        assert predicate in verify
    assert "gh attestation verify" in verify
    assert "oci://ghcr.io/joaovictorvm/gazua@$IMAGE_DIGEST" in verify
    assert "verify-release-assets" in verify


def test_sbom_generation_has_no_oidc_and_attestation_runs_no_repo_code() -> None:
    jobs = load("release.yml")["jobs"]

    for job_name in ("sbom", "image", "sbom-image"):
        assert jobs[job_name].get("permissions", {}).get("id-token") is None, job_name
    assert jobs["attest"]["permissions"] == {
        "contents": "read",
        "id-token": "write",
        "attestations": "write",
    }
    # Attesting the image stores its attestation beside it in the registry.
    assert jobs["attest-image"]["permissions"] == {
        "contents": "read",
        "id-token": "write",
        "attestations": "write",
        "packages": "write",
    }
    allowed = ("actions/download-artifact@", PROVENANCE_ACTION, ATTEST_ACTION)
    for job_name in ("attest", "attest-image"):
        steps = steps_of(jobs[job_name])
        commands = " ".join(step.get("run", "") for step in steps)
        assert ".github/scripts" not in commands, job_name
        assert "uv " not in commands, job_name
        for step in steps:
            if "uses" in step:
                assert step["uses"].startswith(allowed), (job_name, step["uses"])


def test_publish_depends_on_validated_sboms_and_attestations() -> None:
    jobs = load("release.yml")["jobs"]

    for job_name in ("publish", "publish-npm", "image"):
        assert {"sbom", "attest"} <= required_jobs(jobs, job_name), job_name
    assert required_jobs(jobs, "attest-image") >= {"publish-image", "sbom-image"}
    assert required_jobs(jobs, "release-assets") >= {
        "attest",
        "attest-image",
        "sbom-image",
        "verify-publication",
        "verify-npm-publication",
    }
    assert "release-assets" in required_jobs(jobs, "verify-release")
    for job_name, job in jobs.items():
        assert not UNCONDITIONAL_RUN.search(str(job.get("if", ""))), job_name
        if job.get("permissions", {}).get("contents") == "write":
            assert job_name == "release-assets"
        assert "continue-on-error" not in job, job_name
        for step in steps_of(job):
            assert "continue-on-error" not in step, (job_name, step.get("name"))

    commands = " ".join(step.get("run", "") for step in steps_of(jobs["release-assets"]))
    assert "sha256sum --check --strict" in commands
    assert "gh release create" in commands
    assert "--verify-tag" in commands
    metadata = " ".join(step.get("run", "") for step in steps_of(jobs["sbom-image"]))
    assert "write-release-metadata" in metadata


def test_release_requires_stable_format_gate() -> None:
    ci_jobs = load("ci.yml")["jobs"]
    gate = ci_jobs["stable-formats"]
    commands = [step.get("run", "") for step in steps_of(gate)]
    assert any("check_stable_formats.py check" in item for item in commands)
    generators = next(item for item in commands if "--check" in item)
    for script in (
        "generate_config_schema",
        "generate_mold_schema",
        "generate_report_schema",
        "generate_baseline_schema",
        "generate_ci_schemas",
    ):
        assert script in generators
    assert not UNCONDITIONAL_RUN.search(str(gate.get("if", "")))
    assert "continue-on-error" not in gate

    jobs = load("release.yml")["jobs"]
    assert jobs["gates"]["uses"] == "./.github/workflows/ci.yml"
    assert {"gates", "build"} <= required_jobs(jobs, "publish")
    build = [step.get("run", "") for step in steps_of(jobs["build"])]
    built = next(index for index, item in enumerate(build) if "uv build" in item)
    checked = next(index for index, item in enumerate(build) if "check-dist" in item)
    inventory = next(index for index, item in enumerate(build) if "write-inventory" in item)
    assert built < checked < inventory
    assert "--directory release-artifacts/dist" in build[checked]
