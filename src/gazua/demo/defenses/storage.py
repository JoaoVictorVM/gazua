"""Where measurements live: a new folder each, written atomically and never overwritten.

``<workspace>/.gazua/defenses/<measurement-id>/`` holds the two variant configurations, the
aggregate ``defense.json`` and the derived ``compare.html``. Run references stay inside the
workspace and are never followed through links. ``gazua clean`` removes these folders together
with the runs they point to.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Final

from pydantic import ValidationError

from gazua.demo.defenses.models import MEASUREMENT_PREFIX, DefenseMeasurement, VariantRole

DEFENSES_FOLDER: Final = "defenses"
MEASUREMENT_FILE: Final = "defense.json"
COMPARE_FILE: Final = "compare.html"
ACTIVE_FILE: Final = "active.json"
WRITE_FAILED: Final = "measurement_write_failed"
_REPARSE_POINT: Final = 0x400


class StorageError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def is_link(path: Path) -> bool:
    try:
        status = path.lstat()
    except FileNotFoundError:
        return False
    return path.is_symlink() or bool(getattr(status, "st_file_attributes", 0) & _REPARSE_POINT)


def defenses_root(root: Path) -> Path:
    return root / ".gazua" / DEFENSES_FOLDER


def new_measurement_id(now: datetime | None = None) -> str:
    moment = now if now is not None else datetime.now(UTC)
    return f"{MEASUREMENT_PREFIX}{moment.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3)}"


def _safe_dir(path: Path) -> None:
    for item in (path.parent.parent, path.parent, path):
        if is_link(item):
            raise StorageError(WRITE_FAILED)


def create_measurement_dir(root: Path, measurement_id: str) -> Path:
    """A new, empty folder for one measurement. An existing one is never reused."""
    base = defenses_root(root)
    _safe_dir(base)
    try:
        base.mkdir(parents=True, exist_ok=True)
        folder = base / measurement_id
        folder.mkdir()
    except OSError:
        raise StorageError(WRITE_FAILED) from None
    if is_link(folder):
        raise StorageError(WRITE_FAILED)
    return folder


def create_file(path: Path, content: bytes) -> None:
    """Writes a new file through a temporary one; an existing file is never replaced."""
    if is_link(path.parent):
        raise StorageError(WRITE_FAILED)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".gazua-def-", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(content)
        try:
            os.link(temporary, path)
        except FileExistsError:
            raise StorageError(WRITE_FAILED) from None
        except OSError:
            try:
                with path.open("xb") as stream:
                    stream.write(content)
            except OSError:
                raise StorageError(WRITE_FAILED) from None
    finally:
        with contextlib.suppress(OSError):
            Path(temporary).unlink()


def variant_config_name(role: VariantRole) -> str:
    return f"{role}.gazua.yaml"


def write_measurement(folder: Path, measurement: DefenseMeasurement, page: str) -> Path:
    """Saves ``defense.json`` and then ``compare.html``. Raises ``StorageError`` on failure."""
    path = folder / MEASUREMENT_FILE
    content = measurement.model_dump_json(indent=2) + "\n"
    create_file(path, content.encode("utf-8"))
    create_file(folder / COMPARE_FILE, page.encode("utf-8"))
    return path


def load_measurement(path: Path) -> DefenseMeasurement:
    if is_link(path):
        raise StorageError("measurement_unreadable")
    try:
        return DefenseMeasurement.model_validate_json(path.read_bytes())
    except (OSError, ValidationError, ValueError):
        raise StorageError("measurement_unreadable") from None


def resolve_run(folder: Path, reference: str) -> Path:
    """The run a measurement points to, confined to its workspace and free of links."""
    workspace = Path(os.path.abspath(folder.parent.parent.parent))
    relative = PurePosixPath(reference)
    candidate = Path(os.path.abspath(folder.joinpath(*relative.parts)))
    if os.path.commonpath([workspace, candidate]) != str(workspace):
        raise StorageError("measurement_reference_outside")
    current = workspace
    for part in candidate.relative_to(workspace).parts:
        current = current / part
        if is_link(current):
            raise StorageError("measurement_reference_outside")
    if not candidate.is_file():
        raise StorageError("measurement_reference_missing")
    return candidate


def write_active(
    root: Path,
    *,
    measurement_id: str,
    role: VariantRole,
    defense: str | None,
    descriptor: Path,
) -> Path:
    """The private variant file a real worker reads: ids and the descriptor path, nothing else."""
    from gazua.runtime.evidence import write_atomic

    base = defenses_root(root)
    _safe_dir(base)
    base.mkdir(parents=True, exist_ok=True)
    document = {
        "schema_version": 1,
        "measurement_id": measurement_id,
        "role": role,
        "defense": defense,
        "descriptor": str(Path(os.path.abspath(descriptor))),
    }
    path = base / ACTIVE_FILE
    write_atomic(path, json.dumps(document, indent=2) + "\n")
    return path


def clear_active(root: Path) -> None:
    with contextlib.suppress(OSError):
        (defenses_root(root) / ACTIVE_FILE).unlink()


def remove_measurements(root: Path) -> int:
    """Removes every measurement folder Gazua created. Unknown entries stay untouched."""
    base = defenses_root(root)
    if is_link(base) or not base.is_dir():
        return 0
    removed = 0
    for item in base.iterdir():
        if is_link(item):
            continue
        if item.is_dir() and item.name.startswith(MEASUREMENT_PREFIX):
            shutil.rmtree(item)
            removed += 1
        elif item.name == ACTIVE_FILE:
            item.unlink()
    with contextlib.suppress(OSError):
        base.rmdir()
    return removed


__all__ = [
    "COMPARE_FILE",
    "MEASUREMENT_FILE",
    "WRITE_FAILED",
    "StorageError",
    "clear_active",
    "create_file",
    "create_measurement_dir",
    "defenses_root",
    "load_measurement",
    "new_measurement_id",
    "remove_measurements",
    "resolve_run",
    "variant_config_name",
    "write_active",
    "write_measurement",
]
