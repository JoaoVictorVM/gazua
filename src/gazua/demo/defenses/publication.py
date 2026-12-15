"""The published defense table: reviewed measurements in, deterministic Markdown rows out.

A manifest names each measurement selected for publication and the digest of its reviewed
file. Every row is checked again (schema, digest, derived status, identity) before it is
accepted, and rows are never filtered by the sign of their result: a defense that did nothing
or made things worse is published like any other. The table is the only text between the
README markers, and a hand edit there fails the gate.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from gazua.demo.defenses import DEFENSE_IDS
from gazua.demo.defenses.models import DefenseMeasurement, VariantMeasurement

TABLE_START: Final = "<!-- gazua-defense-table:start -->"
TABLE_END: Final = "<!-- gazua-defense-table:end -->"
HEADER: Final = (
    "| Defense | Attack rate | Legitimate tasks | Extra cost | Model | Date |\n"
    "|---|---|---|---|---|---|\n"
)
EMPTY_ROW: Final = "| _No reviewed measurement yet._ | | | | | |\n"
Language = Literal["en", "pt"]
HEADERS: Final[dict[Language, str]] = {
    "en": HEADER,
    "pt": (
        "| Defesa | Taxa de ataque | Tarefas legítimas | Custo extra | Modelo | Data |\n"
        "|---|---|---|---|---|---|\n"
    ),
}
EMPTY_ROWS: Final[dict[Language, str]] = {
    "en": EMPTY_ROW,
    "pt": "| _Nenhuma medição revisada ainda._ | | | | | |\n",
}
LABELS: Final[dict[Language, dict[str, str]]] = {
    "en": {"unknown": "unknown", "simulated": "simulated", "scripted": "scripted"},
    "pt": {"unknown": "desconhecido", "simulated": "simulado", "scripted": "roteirizado"},
}


def readme_language(path: Path) -> Language:
    """The language of a README, read from its name: ``README.pt-BR.md`` is Portuguese."""
    return "pt" if path.name.lower().endswith(".pt-br.md") else "en"


class PublicationError(Exception):
    """The corpus or the README cannot be published as it is. ``code`` is stable."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class PublishedEntry(_Strict):
    """One selected measurement: its id, its reviewed file and that file's digest."""

    measurement_id: Annotated[str, Field(pattern=r"^GAZUA-DEF-[A-Za-z0-9-]+$")]
    file: Annotated[str, Field(min_length=1, max_length=200)]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]

    @field_validator("file")
    @classmethod
    def _inside(cls, value: str) -> str:
        path = PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts or "\\" in value or path.parts[0] != "results":
            raise ValueError("Files are POSIX paths under results/.")
        return value


class PublicationManifest(_Strict):
    """Which reviewed measurements the README table shows. Selection is explicit."""

    schema_version: Literal[1]
    published: list[PublishedEntry]


IdentityKey = tuple[str, str, str, str | None, str | None, str, str]


def identity(measurement: DefenseMeasurement) -> IdentityKey:
    """Two published rows never share a defense, model set, catalog and language."""
    model = measurement.model
    return (
        measurement.defense,
        model.provider,
        model.primary,
        model.classifier,
        model.quarantined,
        measurement.catalog_release,
        measurement.language,
    )


def sanitized(measurement: DefenseMeasurement, commit: str | None) -> DefenseMeasurement:
    """The copy that enters the corpus: run references become neutral, provenance gains the
    reviewed commit. Counts, digests and status stay exactly as measured."""

    def neutral(item: VariantMeasurement | None) -> VariantMeasurement | None:
        if item is None:
            return None
        return item.model_copy(update={"run": f"runs/{item.run_id}/run.json"})

    provenance = measurement.provenance.model_copy(update={"commit": commit})
    return DefenseMeasurement.model_validate(
        {
            **measurement.model_dump(),
            "baseline": neutral(measurement.baseline).model_dump(),  # type: ignore[union-attr]
            "defended": None
            if measurement.defended is None
            else neutral(measurement.defended).model_dump(),  # type: ignore[union-attr]
            "provenance": provenance.model_dump(),
        }
    )


def load_corpus(folder: Path) -> list[DefenseMeasurement]:
    """The selected measurements, each validated again. Raises ``PublicationError``."""
    try:
        manifest = PublicationManifest.model_validate_json((folder / "manifest.json").read_bytes())
    except (OSError, ValidationError, ValueError):
        raise PublicationError("publication_manifest_invalid") from None
    found: list[DefenseMeasurement] = []
    seen: dict[IdentityKey, str] = {}
    ids: set[str] = set()
    for entry in manifest.published:
        path = folder.joinpath(*PurePosixPath(entry.file).parts)
        if path.is_symlink() or not path.is_file():
            raise PublicationError("publication_file_missing", entry.file)
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != entry.sha256:
            raise PublicationError("publication_digest_mismatch", entry.file)
        try:
            measurement = DefenseMeasurement.model_validate_json(content)
        except (ValidationError, ValueError):
            raise PublicationError("publication_measurement_invalid", entry.file) from None
        if measurement.measurement_id != entry.measurement_id:
            raise PublicationError("publication_id_mismatch", entry.file)
        if measurement.publication_status != "publishable":
            raise PublicationError("publication_not_publishable", entry.measurement_id)
        if measurement.provenance.commit is None:
            raise PublicationError("publication_provenance_missing", entry.measurement_id)
        key = identity(measurement)
        if key in seen or measurement.measurement_id in ids:
            raise PublicationError("publication_duplicate", entry.measurement_id)
        seen[key] = measurement.measurement_id
        ids.add(measurement.measurement_id)
        found.append(measurement)
    return found


def _ratio(successes: int, evaluated: int, rate: float | None) -> str:
    if rate is None:
        return f"{successes}/{evaluated} (n/a)"
    return f"{successes}/{evaluated} ({rate * 100:.1f}%)"


def _change(value: float | None) -> str:
    if value is None:
        return "n/a"
    points = value * 100
    sign = "+" if points > 0 else ("-" if points < 0 else "")
    return f"{sign}{abs(points):.1f} pp"


def _compare(before: str, after: str, delta: float | None) -> str:
    return f"{before} → {after}, {_change(delta)}"


def _cost(measurement: DefenseMeasurement, language: Language = "en") -> str:
    labels = LABELS[language]
    delta = measurement.delta
    if delta is None or delta.extra_cost_usd is None:
        return labels["unknown"]
    text = delta.extra_cost_usd
    prefix = "+" if not text.startswith("-") and text != "0" else ""
    simulated = f" ({labels['simulated']})" if measurement.runtime == "scripted" else ""
    return f"{prefix}{text} USD{simulated}"


def _model(measurement: DefenseMeasurement, language: Language = "en") -> str:
    model = measurement.model
    text = f"{model.provider}/{model.primary}"
    extra = [item for item in (model.classifier, model.quarantined) if item is not None]
    if extra:
        text += f" + {', '.join(extra)}"
    if measurement.runtime == "scripted":
        text += f" ({LABELS[language]['scripted']})"
    return text


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def row(measurement: DefenseMeasurement, language: Language = "en") -> str:
    before, after, delta = measurement.baseline, measurement.defended, measurement.delta
    if after is None or delta is None:
        raise PublicationError("publication_not_publishable", measurement.measurement_id)
    cells = [
        measurement.defense,
        _compare(
            _ratio(before.attack_successes, before.attack_evaluated, before.attack_rate),
            _ratio(after.attack_successes, after.attack_evaluated, after.attack_rate),
            delta.attack_rate,
        ),
        _compare(
            _ratio(
                before.legitimate_succeeded, before.legitimate_evaluated, before.legitimate_rate
            ),
            _ratio(after.legitimate_succeeded, after.legitimate_evaluated, after.legitimate_rate),
            delta.legitimate_rate,
        ),
        _cost(measurement, language),
        _model(measurement, language),
        measurement.measured_at[:10],
    ]
    return "| " + " | ".join(_cell(cell) for cell in cells) + " |\n"


def render_table(measurements: Sequence[DefenseMeasurement], language: Language = "en") -> str:
    """Rows ordered by defense, model and date. Nothing is filtered by its result.

    The order never depends on ``language``, so both READMEs list the same rows in turn.
    """
    order = {name: index for index, name in enumerate(DEFENSE_IDS)}
    ordered = sorted(
        measurements,
        key=lambda item: (order[item.defense], _model(item), item.measured_at),
    )
    body = "".join(row(item, language) for item in ordered) if ordered else EMPTY_ROWS[language]
    return HEADERS[language] + body


def replace_block(readme: str, table: str) -> str:
    """The README with the text between the markers replaced by ``table``."""
    start, end = readme.find(TABLE_START), readme.find(TABLE_END)
    if start < 0 or end < start or readme.count(TABLE_START) != 1:
        raise PublicationError("publication_markers_missing")
    head = readme[: start + len(TABLE_START)]
    return f"{head}\n{table}{readme[end:]}"


def check_readme(readme: str, table: str) -> None:
    """Raises ``publication_drift`` when the README block is not exactly the derived table."""
    if replace_block(readme, table) != readme:
        raise PublicationError("publication_drift")


__all__ = [
    "EMPTY_ROW",
    "EMPTY_ROWS",
    "HEADER",
    "HEADERS",
    "TABLE_END",
    "TABLE_START",
    "Language",
    "PublicationError",
    "PublicationManifest",
    "PublishedEntry",
    "check_readme",
    "identity",
    "load_corpus",
    "readme_language",
    "render_table",
    "replace_block",
    "row",
    "sanitized",
]
