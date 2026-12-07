"""The stable formats Gazua reads and writes, with the versions each one accepts.

This module only describes the contracts. Each domain keeps its own reader, limits and
diagnostics; a reader asks this registry how to classify the version it found and how to
explain a refusal. Nothing here parses, migrates or rewrites a file, and nothing here imports
the rest of the package, so every reader can depend on it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal, TypeAlias

FormatName: TypeAlias = Literal[
    "config", "mold", "run", "baseline", "sarif", "ci_summary", "pr_comment"
]
Version: TypeAlias = int | str
VersionStatus: TypeAlias = Literal["current", "adapted", "missing", "invalid", "unsupported"]

FORMATS_GUIDE: Final = "https://github.com/JoaoVictorVM/gazua/blob/main/docs/formats.md"

FORMAT_VERSION_MISSING: Final = "format_version_missing"
FORMAT_VERSION_INVALID: Final = "format_version_invalid"
FORMAT_VERSION_UNSUPPORTED: Final = "format_version_unsupported"
FORMAT_DOCUMENT_INVALID: Final = "format_document_invalid"
FORMAT_ADAPTER_FAILED: Final = "format_adapter_failed"
FORMAT_CONTRACT_DRIFT: Final = "format_contract_drift"

CONFIG_VERSION: Final = 1
MOLD_VERSION: Final = 1
RUN_VERSION: Final = 6
RUN_READS: Final = (1, 2, 3, 4, 5, 6)
BASELINE_VERSION: Final = 1
SARIF_PROFILE_VERSION: Final = "gazua-sarif-v1"
CI_SUMMARY_VERSION: Final = 1
PR_COMMENT_VERSION: Final = 1

_PROFILE_TOKEN: Final = re.compile(r"^gazua-sarif-v[1-9][0-9]{0,5}$")


@dataclass(frozen=True, slots=True)
class FormatDescriptor:
    """Public, immutable facts about one format. ``supported`` is ordered, oldest first."""

    name: FormatName
    title: str
    primary: bool
    current: Version
    supported: tuple[Version, ...]
    discriminator: str
    schema_files: Mapping[Version, str]
    migration_anchor: str

    @property
    def migration_url(self) -> str:
        return f"{FORMATS_GUIDE}#{self.migration_anchor}"

    @property
    def adapted(self) -> tuple[Version, ...]:
        return tuple(item for item in self.supported if item != self.current)

    def accepted_text(self) -> str:
        """The readable versions for a message, such as ``1`` or ``1 to 6``."""
        values = self.supported
        if all(isinstance(item, int) for item in values) and len(values) > 1:
            numbers = sorted(int(item) for item in values)
            if numbers == list(range(numbers[0], numbers[-1] + 1)):
                return f"{numbers[0]} to {numbers[-1]}"
        return ", ".join(str(item) for item in values)


def _schemas(prefix: str, versions: tuple[int, ...]) -> Mapping[Version, str]:
    return MappingProxyType({item: f"{prefix}-v{item}.schema.json" for item in versions})


_DESCRIPTORS: Final = (
    FormatDescriptor(
        name="config",
        title="configuration",
        primary=True,
        current=CONFIG_VERSION,
        supported=(1,),
        discriminator="schema_version",
        schema_files=_schemas("config", (1,)),
        migration_anchor="configuration",
    ),
    FormatDescriptor(
        name="mold",
        title="mold",
        primary=True,
        current=MOLD_VERSION,
        supported=(1,),
        discriminator="schema_version",
        schema_files=_schemas("mold", (1,)),
        migration_anchor="molds",
    ),
    FormatDescriptor(
        name="run",
        title="run.json",
        primary=True,
        current=RUN_VERSION,
        supported=RUN_READS,
        discriminator="schema_version",
        schema_files=_schemas("run", RUN_READS),
        migration_anchor="run-document",
    ),
    FormatDescriptor(
        name="baseline",
        title="baseline",
        primary=True,
        current=BASELINE_VERSION,
        supported=(1,),
        discriminator="schema_version",
        schema_files=_schemas("baseline", (1,)),
        migration_anchor="baseline",
    ),
    FormatDescriptor(
        name="sarif",
        title="SARIF profile",
        primary=True,
        current=SARIF_PROFILE_VERSION,
        supported=(SARIF_PROFILE_VERSION,),
        discriminator="runs[].properties.gazuaProfile",
        schema_files=MappingProxyType({SARIF_PROFILE_VERSION: "gazua-sarif-v1.schema.json"}),
        migration_anchor="sarif-profile",
    ),
    FormatDescriptor(
        name="ci_summary",
        title="CI summary",
        primary=False,
        current=CI_SUMMARY_VERSION,
        supported=(1,),
        discriminator="schema_version",
        schema_files=_schemas("ci-summary", (1,)),
        migration_anchor="ci-auxiliary-contracts",
    ),
    FormatDescriptor(
        name="pr_comment",
        title="pull request comment",
        primary=False,
        current=PR_COMMENT_VERSION,
        supported=(1,),
        discriminator="schema_version",
        schema_files=_schemas("pr-comment", (1,)),
        migration_anchor="ci-auxiliary-contracts",
    ),
)

FORMATS: Final[Mapping[FormatName, FormatDescriptor]] = MappingProxyType(
    {item.name: item for item in _DESCRIPTORS}
)
PRIMARY_FORMATS: Final = tuple(item for item in _DESCRIPTORS if item.primary)


def frozen_schema_files() -> frozenset[str]:
    """Every published schema file of every registered version."""
    return frozenset(name for item in _DESCRIPTORS for name in item.schema_files.values())


def classify_version(name: FormatName, value: object, *, present: bool = True) -> VersionStatus:
    """Where a version found in a document stands. Only the registry decides support.

    Integer formats accept only a real ``int`` (never ``bool``, text or a float); the SARIF
    profile accepts only its ``gazua-sarif-vN`` token. A well formed version outside the
    matrix is ``unsupported``; it is never read with the closest model.
    """
    descriptor = FORMATS[name]
    if not present or value is None:
        return "missing"
    if isinstance(descriptor.current, str):
        if type(value) is not str or not _PROFILE_TOKEN.fullmatch(value):
            return "invalid"
    elif type(value) is not int or value < 1:
        return "invalid"
    if value not in descriptor.supported:
        return "unsupported"
    return "current" if value == descriptor.current else "adapted"


STATUS_CODES: Final[Mapping[VersionStatus, str]] = MappingProxyType(
    {
        "missing": FORMAT_VERSION_MISSING,
        "invalid": FORMAT_VERSION_INVALID,
        "unsupported": FORMAT_VERSION_UNSUPPORTED,
    }
)


def version_message(name: FormatName, status: VersionStatus) -> str:
    """The refusal for a version that cannot be read. It never repeats the value found."""
    descriptor = FORMATS[name]
    field = descriptor.discriminator
    expected = f"Expected {field}: {descriptor.accepted_text()}."
    if status == "missing":
        lead = f"This {descriptor.title} has no {field}."
    elif status == "invalid":
        kind = "a gazua-sarif-vN token" if isinstance(descriptor.current, str) else "an integer"
        lead = f"The {field} of this {descriptor.title} is not {kind}."
    else:
        lead = f"This {descriptor.title} uses a {field} this Gazua does not read."
    return (
        f"{lead} {expected} This Gazua writes {descriptor.current}; another version needs "
        f"a migration, explained at {descriptor.migration_url}"
    )


__all__ = [
    "BASELINE_VERSION",
    "CI_SUMMARY_VERSION",
    "CONFIG_VERSION",
    "FORMATS",
    "FORMATS_GUIDE",
    "FORMAT_ADAPTER_FAILED",
    "FORMAT_CONTRACT_DRIFT",
    "FORMAT_DOCUMENT_INVALID",
    "FORMAT_VERSION_INVALID",
    "FORMAT_VERSION_MISSING",
    "FORMAT_VERSION_UNSUPPORTED",
    "MOLD_VERSION",
    "PRIMARY_FORMATS",
    "PR_COMMENT_VERSION",
    "RUN_READS",
    "RUN_VERSION",
    "SARIF_PROFILE_VERSION",
    "STATUS_CODES",
    "FormatDescriptor",
    "FormatName",
    "Version",
    "VersionStatus",
    "classify_version",
    "frozen_schema_files",
    "version_message",
]
