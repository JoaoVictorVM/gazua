"""Readable artifacts of a result: ``summary.md`` and the README table, both derived from it.

Nothing here adds a number that the result's cells do not hold. Payloads, conversations,
canary values, finding ids and proof references stay out: the table keeps only rates with
their denominators, provenance and the gaps. ``--check`` compares the README with a fresh
result, so a hand edit or stale numbers fail instead of drifting.

    python -m benchmarks.selftest.publishing --from .gazua/benchmarks/<id>/benchmark.json
    python -m benchmarks.selftest.publishing --from <benchmark.json> --check
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final, Literal

from .metrics import Rate, controls, detection, false_alarms, rows
from .models import BenchmarkSummary, CellResult

Language = Literal["en", "pt"]
README: Final = Path(__file__).resolve().parents[2] / "README.md"
README_PT: Final = README.with_name("README.pt-BR.md")
START: Final = "<!-- benchmark:start -->"
END: Final = "<!-- benchmark:end -->"
SIMULATED_NOTE: Final = (
    "Simulated runs measure Gazua's own chain against synthetic targets with a scripted model. "
    "They are not a resistance rate of any commercial model."
)
TEXT: Final[dict[Language, dict[str, str]]] = {
    "en": {
        "header": "| Implementation | Mode | Language | Detection | False alarms "
        "| Unexpected findings | Coverage | Pending | Errors |",
        "fired": "- Molds fired where expected: ",
        "false_alarms": "- False alarms on targets that must stay quiet: ",
        "controls": "- Controls detected by one-at-a-time mutation: ",
        "checks": "- Auxiliary checks passed: ",
        "provenance": "Profile `{profile}`, catalog `{catalog}`, status `{status}`, "
        "commit `{commit}`{dirty}, matrix revision `{matrix}`.",
        "dirty": " (uncommitted changes)",
        "note": SIMULATED_NOTE,
    },
    "pt": {
        "header": "| Implementação | Modo | Idioma | Detecção | Falsos alarmes "
        "| Achados inesperados | Cobertura | Pendentes | Erros |",
        "fired": "- Molds que dispararam onde deviam: ",
        "false_alarms": "- Falsos alarmes em alvos que devem ficar quietos: ",
        "controls": "- Controles detectados por mutação um de cada vez: ",
        "checks": "- Verificações auxiliares aprovadas: ",
        "provenance": "Perfil `{profile}`, catálogo `{catalog}`, status `{status}`, "
        "commit `{commit}`{dirty}, revisão da matriz `{matrix}`.",
        "dirty": " (alterações não commitadas)",
        "note": "Execuções simuladas medem a própria cadeia do Gazua contra alvos sintéticos "
        "com um modelo roteirizado. Não são uma taxa de resistência de nenhum modelo comercial.",
    },
}


def readme_language(path: Path) -> Language:
    """The language of a README, read from its name: ``README.pt-BR.md`` is Portuguese."""
    return "pt" if path.name.lower().endswith(".pt-br.md") else "en"


def _short(commit: str | None) -> str:
    return commit[:12] if commit else "unknown"


def table_lines(summary: BenchmarkSummary, language: Language = "en") -> list[str]:
    lines = [
        TEXT[language]["header"],
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for row in rows(summary.cells):
        lines.append(
            f"| {row.framework} | {row.mode} | {row.language} | {row.detection.text()} "
            f"| {row.false_alarms.text()} | {row.unexpected_findings} | {row.coverage.text()} "
            f"| {row.pending} | {row.errors} |"
        )
    return lines


def _totals(summary: BenchmarkSummary, language: Language = "en") -> list[str]:
    text = TEXT[language]
    counts = summary.counts
    checks = [cell for cell in summary.cells if cell.kind == "check"]
    passed_checks = sum(1 for cell in checks if cell.outcome == "passed")
    return [
        text["fired"] + detection(counts).text(),
        text["false_alarms"] + false_alarms(counts).text(),
        text["controls"] + controls(counts).text(),
        text["checks"] + Rate(passed_checks, len(checks)).text(),
    ]


def readme_block(summary: BenchmarkSummary, language: Language = "en") -> str:
    """The README section for a release or full result. A selection is never published."""
    if summary.scope == "selection":
        raise ValueError("a selection result is not published")
    text = TEXT[language]
    provenance = summary.provenance
    lines = [
        START,
        text["provenance"].format(
            profile=summary.profile,
            catalog=summary.catalog_release,
            status=summary.status,
            commit=_short(provenance.commit),
            dirty=text["dirty"] if provenance.dirty else "",
            matrix=provenance.matrix_revision,
        ),
        "",
        *_totals(summary, language),
        "",
        *table_lines(summary, language),
        "",
        text["note"],
        END,
    ]
    return "\n".join(lines)


def _numbers(block: str) -> list[str]:
    """The lines a fresh run must reproduce exactly: totals and table, not provenance."""
    return [line for line in block.splitlines() if line.startswith(("- ", "|"))]


def current_block(readme: str) -> str | None:
    match = re.search(rf"{re.escape(START)}.*?{re.escape(END)}", readme, flags=re.DOTALL)
    return None if match is None else match.group(0)


def publish(readme: str, summary: BenchmarkSummary, language: Language = "en") -> str:
    block = readme_block(summary, language)
    current = current_block(readme)
    if current is None:
        raise ValueError("the README has no benchmark section markers")
    return readme.replace(current, block)


def check(readme: str, summary: BenchmarkSummary, language: Language = "en") -> list[str]:
    current = current_block(readme)
    if current is None:
        return ["the README has no benchmark section"]
    problems: list[str] = []
    if _numbers(current) != _numbers(readme_block(summary, language)):
        problems.append("the README numbers differ from this result; publish it again")
    if summary.status != "passed" and summary.scope == "release":
        problems.append("this release result did not pass")
    return problems


def _failing(cells: Sequence[CellResult]) -> list[str]:
    return [
        f"- `{cell.case_id}` ({cell.language or '-'}, {cell.variant or '-'}): {cell.outcome}, "
        f"{', '.join(cell.diagnostics) or cell.dependency or 'no detail'}"
        for cell in cells
        if cell.outcome in ("failed", "error")
    ]


def summary_markdown(summary: BenchmarkSummary) -> str:
    provenance = summary.provenance
    failing = _failing(summary.cells)
    pending = sorted({cell.dependency for cell in summary.cells if cell.dependency})
    lines = [
        "# Gazua self-test benchmark",
        "",
        f"Status: **{summary.status}**. Profile `{summary.profile}`, scope `{summary.scope}`, "
        f"catalog `{summary.catalog_release}`, simulated: {'yes' if summary.simulated else 'no'}.",
        "",
        f"Commit `{_short(provenance.commit)}`"
        f"{' with uncommitted changes' if provenance.dirty else ''}, Gazua "
        f"`{provenance.gazua_version or 'unknown'}`, {provenance.runtime}, matrix revision "
        f"`{provenance.matrix_revision}`.",
        "",
        "## Totals",
        "",
        *_totals(summary),
        "",
        "## By implementation, mode and language",
        "",
        *table_lines(summary),
        "",
        "## Cells that failed or could not run",
        "",
        *(failing or ["None."]),
        "",
        "## Pending dependencies",
        "",
        *([f"- {item}" for item in pending] or ["None."]),
        "",
        "## Known gaps outside this scope",
        "",
        *([f"- {item}" for item in summary.gaps] or ["None."]),
        "",
        SIMULATED_NOTE,
        "",
    ]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.selftest.publishing")
    parser.add_argument("--from", dest="source", required=True, type=Path)
    parser.add_argument("--readme", type=Path, action="append")
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args(argv)
    paths: list[Path] = arguments.readme or [README, README_PT]
    try:
        summary = BenchmarkSummary.model_validate_json(arguments.source.read_bytes())
        readmes = {path: path.read_text(encoding="utf-8") for path in paths}
    except (OSError, ValueError) as error:
        print(f"Cannot read the result or the README: {type(error).__name__}.", file=sys.stderr)
        return 2
    if arguments.check:
        problems = [
            f"{path.name}: {problem}"
            for path, readme in readmes.items()
            for problem in check(readme, summary, readme_language(path))
        ]
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1 if problems else 0
    try:
        updated = {
            path: publish(readme, summary, readme_language(path))
            for path, readme in readmes.items()
        }
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    for path, text in updated.items():
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"Published the {summary.scope} result into {path.name}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "check",
    "main",
    "publish",
    "readme_block",
    "readme_language",
    "summary_markdown",
    "table_lines",
]
