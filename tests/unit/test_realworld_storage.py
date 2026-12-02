"""Case references stay inside their folder on Windows and POSIX; writes are atomic."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from benchmarks.realworld import RealWorldError
from benchmarks.realworld.models import relative_problem
from benchmarks.realworld.storage import case_folder, contained, read_file, write_atomic
from hypothesis import given
from hypothesis import strategies as st


def refused(root: Path, relative: str) -> bool:
    try:
        read_file(root, relative)
    except RealWorldError as error:
        return error.code == "realworld_path_refused"
    return False


def link(target: Path, path: Path) -> bool:
    """A symlink or, on Windows without the privilege, a junction. False when neither works."""
    try:
        path.symlink_to(target, target_is_directory=target.is_dir())
        return True
    except OSError:
        if sys.platform != "win32" or not target.is_dir():
            return False
    import _winapi  # type: ignore[import-not-found]

    _winapi.CreateJunction(str(target), str(path))  # type: ignore[attr-defined]
    return True


def test_paths_stay_in_case_and_refuse_links(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    folder = workspace / "case-0123abcd"
    (folder / "inputs").mkdir(parents=True)
    (folder / "inputs" / "run.json").write_text("{}", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "run.json").write_text("{}", encoding="utf-8")

    assert case_folder(workspace, "case-0123abcd") == folder
    assert read_file(folder, "inputs/run.json") == b"{}"
    for relative in (
        "../outside/run.json",
        "inputs/../../outside/run.json",
        str(outside / "run.json"),
        "/etc/passwd",
        "C:/Windows/win.ini",
        "inputs\\run.json",
        "./inputs/run.json",
        "inputs//run.json",
        "inputs",
        "inputs/missing.json",
    ):
        assert refused(folder, relative), relative
    for name in ("..", "../case-0123abcd", "a/b", ""):
        with pytest.raises(RealWorldError):
            case_folder(workspace, name)

    # A directory link inside the case is refused before it is followed. Junctions cover
    # Windows accounts that cannot create symlinks.
    assert link(outside, folder / "linked")
    assert refused(folder, "linked/run.json")
    with pytest.raises(RealWorldError):
        write_atomic(folder, "linked/new.json", b"{}")
    assert not (outside / "new.json").exists()
    assert link(outside, workspace / "case-0000ffff")
    with pytest.raises(RealWorldError):
        case_folder(workspace, "case-0000ffff")

    # A file link is refused too, where the system lets the test create one.
    try:
        (folder / "inputs" / "alias.json").symlink_to(outside / "run.json")
    except OSError:
        pass
    else:
        assert refused(folder, "inputs/alias.json")


def test_atomic_write_replaces_whole_files_and_leaves_no_temporary(tmp_path: Path) -> None:
    write_atomic(tmp_path, "results/index.json", b"first")
    write_atomic(tmp_path, "results/index.json", b"second")
    assert (tmp_path / "results" / "index.json").read_bytes() == b"second"
    assert sorted(os.listdir(tmp_path / "results")) == ["index.json"]
    assert contained(tmp_path, "results/index.json") == tmp_path / "results" / "index.json"


@given(st.lists(st.sampled_from(["a", "b.json", "..", ".", "", "c:", "d\\e"]), min_size=1))
def test_any_traversal_or_foreign_separator_is_refused(parts: list[str]) -> None:
    relative = "/".join(parts)
    unsafe = any(part in ("..", ".", "") or ":" in part or "\\" in part for part in parts)
    assert (relative_problem(relative) is not None) == unsafe
