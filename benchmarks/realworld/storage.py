"""Confined reading and atomic writing for the private workspace and the public folder.

Every stored reference is relative to a folder a person named. Links, junctions, reparse
points, traversal and irregular files are refused before anything is opened, on Windows and
on POSIX alike.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import tempfile
from pathlib import Path, PurePosixPath
from typing import Final

from . import RealWorldError
from .models import relative_problem

DEFAULT_WORKSPACE: Final = Path(".gazua") / "real-world-private"
MANIFEST_NAME: Final = "case-manifest.json"
CASE_NAME: Final = "case.json"
PROJECTION_NAME: Final = "projection.json"
MAX_DOCUMENT_BYTES: Final = 32 * 1024 * 1024


def is_link(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    return path.is_symlink() or bool(getattr(info, "st_reparse_tag", 0))


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def folder(root: Path) -> Path:
    """An existing directory that is not itself a link."""
    if is_link(root) or not root.is_dir():
        raise RealWorldError("realworld_path_refused")
    return root


def case_folder(workspace: Path, case_id: str) -> Path:
    if relative_problem(case_id) or "/" in case_id:
        raise RealWorldError("realworld_path_refused")
    return folder(folder(workspace) / case_id)


def contained(root: Path, relative: str) -> Path:
    """The path ``relative`` names inside ``root``; nothing on the way may be a link."""
    if relative_problem(relative):
        raise RealWorldError("realworld_path_refused")
    current = root
    for part in PurePosixPath(relative).parts:
        current = current / part
        if is_link(current):
            raise RealWorldError("realworld_path_refused")
    return current


def read_file(root: Path, relative: str) -> bytes:
    """A regular file inside ``root``, read with a size limit."""
    path = contained(root, relative)
    try:
        if not path.is_file() or path.stat().st_size > MAX_DOCUMENT_BYTES:
            raise RealWorldError("realworld_path_refused")
        with path.open("rb") as handle:
            content = handle.read(MAX_DOCUMENT_BYTES + 1)
    except OSError:
        raise RealWorldError("realworld_path_refused") from None
    if len(content) > MAX_DOCUMENT_BYTES:
        raise RealWorldError("realworld_path_refused")
    return content


def write_atomic(root: Path, relative: str, content: bytes) -> Path:
    """Writes through a temporary sibling and a rename, so readers never see half a file."""
    target = contained(root, relative)
    target.parent.mkdir(parents=True, exist_ok=True)
    if is_link(target.parent):
        raise RealWorldError("realworld_path_refused")
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    return target
