"""Publishes generated schema files without ever replacing a frozen one.

A file named by the format registry is a published contract: when it already exists with other
bytes, the generator refuses and asks for a new version instead. A file that does not exist yet
is written, which is how a deliberate new version is created. With ``--check`` nothing is
written and any difference fails.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from gazua.formats import FORMAT_CONTRACT_DRIFT, frozen_schema_files


def _published(path: Path) -> str | None:
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def publish(folder: Path, rendered: Mapping[str, str], arguments: Sequence[str]) -> int:
    check = "--check" in arguments
    frozen = frozen_schema_files()
    problems: list[str] = []
    for name, content in rendered.items():
        path = folder / name
        current = _published(path)
        if current == content:
            continue
        if check:
            problems.append(f"{name} is out of date; run this script without --check.")
        elif current is not None and name in frozen:
            problems.append(
                f"{FORMAT_CONTRACT_DRIFT}: {name} is frozen and was not replaced. Publish the "
                "change as a new schema version; see docs/formats.md."
            )
        else:
            folder.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="\n")
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0
