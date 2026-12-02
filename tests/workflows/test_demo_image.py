"""The demo image runs offline as a non-root user; it is published only by a release."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from gazua.demo import SIMULATION_NOTICE

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
IMAGE = os.environ.get("GAZUA_IMAGE")
SHA_PIN = re.compile(r"@[0-9a-f]{40}$")
READ_MODES = (
    "import glob, json; print(json.dumps(sorted(json.load(open(path))['metadata']['mode'] "
    "for path in glob.glob('/work/gazua-demo/.gazua/runs/*/run.json'))))"
)


def _load(name: str) -> dict[Any, Any]:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


@pytest.mark.skipif(not IMAGE, reason="GAZUA_IMAGE names an image built from this checkout")
def test_image_runs_offline_non_root(tmp_path: Path) -> None:
    assert IMAGE is not None
    docker = shutil.which("docker")
    assert docker, "docker is required when GAZUA_IMAGE is set"
    work = tmp_path / "work"
    work.mkdir()
    work.chmod(0o777)

    user = subprocess.run(
        [docker, "run", "--rm", "--network", "none", "--entrypoint", "id", IMAGE, "-u"],
        capture_output=True,
        text=True,
        check=True,
    )
    result = subprocess.run(
        [docker, "run", "--rm", "--network", "none", "--volume", f"{work}:/work", IMAGE],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
        check=False,
    )

    assert user.stdout.strip() != "0"
    assert result.returncode == 1, result.stderr
    assert SIMULATION_NOTICE["en"] in result.stdout
    assert (work / "gazua-demo" / "index.html").is_file()
    # Evidence is private to the image's user, so it is read inside the image as that user.
    listed = subprocess.run(
        [
            *(docker, "run", "--rm", "--network", "none", "--volume", f"{work}:/work"),
            *("--entrypoint", "python", IMAGE, "-c", READ_MODES),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(listed.stdout) == ["agent", "tools"]
    inspected = subprocess.run(
        [docker, "image", "inspect", IMAGE, "--format", "{{json .Config.ExposedPorts}}"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert inspected.stdout.strip() in ("null", "{}")


def test_dockerfile_is_pinned_minimal_and_non_root() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    ignored = [
        line
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]

    [base] = re.findall(r"^FROM (\S+)", dockerfile, re.MULTILINE)
    assert re.search(r"@sha256:[0-9a-f]{64}$", base)
    assert "--require-hashes" in dockerfile
    assert re.search(r"^USER 10001:10001$", dockerfile, re.MULTILINE)
    assert "EXPOSE" not in dockerfile
    assert '"--no-open"' in dockerfile
    assert ignored == ["*", "!dist/gazua-*.whl", "!dist/requirements.txt"]


def test_image_publication_is_release_only() -> None:
    ci = _load("ci.yml")
    release = _load("release.yml")

    for workflow in (ci, release):
        assert workflow["permissions"] == {"contents": "read"}
        for job in workflow["jobs"].values():
            for step in job.get("steps", []):
                if "uses" in step:
                    assert SHA_PIN.search(step["uses"]), step["uses"]
    assert "packages" not in (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    assert "docker push" not in (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    writers = {
        name
        for name, job in release["jobs"].items()
        if job.get("permissions", {}).get("packages") == "write"
    }
    # Only the push and the attestation stored beside the image write to the registry.
    assert writers == {"publish-image", "attest-image"}
    publish = release["jobs"]["publish-image"]
    assert publish["needs"] == ["image"]
    assert not any("actions/checkout@" in step.get("uses", "") for step in publish["steps"])
    image = release["jobs"]["image"]
    assert "publish" in image["needs"]
    assert image["if"] == "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
    assert "demo-image" in ci["jobs"]


def test_demo_gif_and_documented_commands_exist() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    guide = (ROOT / "docs" / "demo.md").read_text(encoding="utf-8")

    assert "uv tool install gazua" in readme
    assert "gazua demo" in readme
    for text in (readme, guide):
        assert "does not measure how a real model resists" in text
    assert "docker run" in guide
    assert "--network none" in guide
    gif = ROOT / "docs" / "assets" / "demo.gif"
    if "docs/assets/demo.gif" in readme:
        assert gif.read_bytes()[:6] in (b"GIF87a", b"GIF89a")
        assert re.search(r"!\[[^\]]{20,}\]\(docs/assets/demo\.gif\)", readme)


def test_published_digest_is_the_tested_image_subject() -> None:
    jobs = _load("release.yml")["jobs"]

    image = " ".join(step.get("run", "") for step in jobs["image"]["steps"])
    assert "docker image inspect --format '{{.Id}}' \"$GAZUA_IMAGE\" > image/IMAGE_ID" in image
    assert "sha256sum gazua-image.tar raw-image.spdx.json IMAGE_ID > SHA256SUMS" in image
    names = [step.get("name", "") for step in jobs["image"]["steps"]]
    assert names.index("Inventory the tested image") > names.index(
        "Build the image and run the demo in it with networking disabled"
    )

    publish = jobs["publish-image"]
    assert publish["outputs"]["digest"] == "${{ steps.push.outputs.digest }}"
    push = next(step["run"] for step in publish["steps"] if step.get("id") == "push")
    # The loaded image and the one the registry serves by digest are both the tested image.
    assert push.count('= "$tested"') == 2
    assert 'docker pull "ghcr.io/joaovictorvm/gazua@$digest"' in push
    assert push.index("docker push") < push.index("docker pull")
    assert 'echo "digest=$digest" >> "$GITHUB_OUTPUT"' in push
    for job_name, job in jobs.items():
        commands = " ".join(step.get("run", "") for step in job.get("steps", []))
        assert ("docker build" in commands) == (job_name == "image"), job_name

    digest = "${{ needs.publish-image.outputs.digest }}"
    bind = next(
        step for step in jobs["sbom-image"]["steps"] if "--image-digest" in step.get("run", "")
    )
    assert bind["env"]["IMAGE_DIGEST"] == digest
    assert '--digest "$IMAGE_DIGEST"' in bind["run"]
    for step in jobs["attest-image"]["steps"]:
        if "subject-digest" in step.get("with", {}):
            assert step["with"]["subject-digest"] == digest
    assert jobs["verify-release"]["steps"][-1]["env"]["IMAGE_DIGEST"] == digest
