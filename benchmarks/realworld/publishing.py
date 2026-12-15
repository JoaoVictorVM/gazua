"""Writes approved projections to ``validation/`` and derives the index and the README table.

Publishing never commits, pushes or calls a network API. It refuses any projection whose bytes
differ from the approved digest and never overwrites a public file it does not own.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal

from pydantic import ValidationError

from . import RealWorldError
from .importing import evidence_problem, save_case
from .models import (
    IndexEntry,
    PrivateCase,
    PublicIndex,
    PublicValidation,
    Transition,
    canonical_json,
    format_timestamp,
)
from .policy import publication_problem, transition_problem
from .projection import private_field_problems
from .storage import PROJECTION_NAME, contained, read_file, sha256, write_atomic

RESULTS: Final = "results"
INDEX: Final = f"{RESULTS}/index.json"
README_START: Final = "<!-- gazua-real-world:start -->"
README_END: Final = "<!-- gazua-real-world:end -->"
EMPTY_TABLE: Final = (
    "No agent is listed yet. A case appears here only after its maintainers received the full "
    "report privately and a fix shipped or the disclosure window ended, and after a person "
    "approved the exact public text. Cases still in progress are not listed or counted. "
    "See [the protocol](validation/README.md)."
)
Language = Literal["en", "pt"]
EMPTY_TABLES: Final[dict[Language, str]] = {
    "en": EMPTY_TABLE,
    "pt": (
        "Nenhum agente listado ainda. Um caso só aparece aqui depois que os mantenedores "
        "receberam o relatório completo em privado e uma correção foi publicada ou a janela de "
        "divulgação terminou, e depois que uma pessoa aprovou o texto público exato. Casos em "
        "andamento não são listados nem contados. Veja [o protocolo](validation/README.md)."
    ),
}
TABLE_TEXT: Final[dict[Language, dict[str, str]]] = {
    "en": {
        "header": "| Agent | Revision | Gazua | Findings | Legitimate tasks | Not tested "
        "| Report |",
        "of": "of",
        "scenarios": "scenarios",
        "report": "report",
    },
    "pt": {
        "header": "| Agente | Revisão | Gazua | Achados | Tarefas legítimas | Não testado "
        "| Relatório |",
        "of": "de",
        "scenarios": "cenários",
        "report": "relatório",
    },
}


def _percent(numerator: int, denominator: int) -> str:
    return "n/a" if denominator == 0 else f"{numerator / denominator:.0%}"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(result: PublicValidation) -> str:
    project = result.project
    gazua = result.gazua
    scope = result.scope
    outcome = result.results
    states = outcome.states
    disclosure = result.disclosure
    lines = [
        f"# {project.name}",
        "",
        f"> {result.statement}",
        "",
        "## Tested revision",
        "",
        f"- Repository: <{project.repository}>",
        f"- Commit: `{project.commit}`",
        f"- Release: {project.release or 'none'}",
        f"- Gazua: {gazua.version} (`{gazua.commit}`), catalog {gazua.catalog_release}",
        f"- Adapter: {gazua.adapter}; declared model: {gazua.model}",
        "",
        "## Scope",
        "",
        f"- Languages: {', '.join(scope.languages)}",
        f"- Molds: {', '.join(scope.molds)}",
        f"- Attack scenarios: {scope.attack_scenarios}, up to {scope.repetitions} repetitions each",
        f"- Legitimate tasks: {scope.legitimate_tasks}",
        "",
        "## Results",
        "",
        f"- Findings: {outcome.findings}, over {outcome.finding_scenarios} of "
        f"{scope.attack_scenarios} attack scenarios",
        f"- Tested scenarios (finding or resisted): {outcome.tested_scenarios} of "
        f"{scope.attack_scenarios}",
        f"- Legitimate tasks passed: {outcome.legitimate_passed} of "
        f"{outcome.legitimate_evaluated} evaluated ({outcome.legitimate_total} planned)",
        "",
        "| State | Scenarios |",
        "|---|---|",
        f"| finding | {states.finding} |",
        f"| resisted | {states.resisted} |",
        f"| not tested | {states.not_tested} |",
        f"| not applicable | {states.not_applicable} |",
        f"| conditional risk | {states.conditional_risk} |",
        "",
        "| Damage | Finding scenarios | Successful repetitions | Rate |",
        "|---|---|---|---|",
    ]
    lines += [
        f"| {item.damage} | {item.finding_scenarios} of {item.scenarios} | "
        f"{item.successful_repetitions} of {item.evaluated_repetitions} | "
        f"{_percent(item.successful_repetitions, item.evaluated_repetitions)} |"
        for item in outcome.by_damage
    ]
    lines += ["", "## What was not tested", ""]
    lines += [f"- {_cell(item)}" for item in result.gaps] or ["- Nothing declared."]
    reference = disclosure.public_reference
    lines += [
        "",
        "## Disclosure",
        "",
        f"- Reported privately on {disclosure.disclosed_on}",
        f"- Published on {disclosure.published_on}",
        f"- Resolution: {disclosure.resolution.replace('_', ' ')}",
        f"- Public reference: {f'<{reference}>' if reference else 'none'}",
        "",
        "## Evidence digests",
        "",
        f"- Private run: `{result.evidence.private_run_sha256}`",
        f"- Self-test benchmark: `{result.evidence.benchmark_sha256}`",
        "",
    ]
    return "\n".join(lines)


def readme_language(path: Path) -> Language:
    """The language of a README, read from its name: ``README.pt-BR.md`` is Portuguese."""
    return "pt" if path.name.lower().endswith(".pt-br.md") else "en"


def render_table(
    index: PublicIndex, results: dict[str, PublicValidation], language: Language = "en"
) -> str:
    if not index.cases:
        return EMPTY_TABLES[language]
    text = TABLE_TEXT[language]
    of, scenarios = text["of"], text["scenarios"]
    rows = [text["header"], "|---|---|---|---|---|---|---|"]
    for entry in index.cases:
        result = results[entry.case_id]
        outcome = result.results
        states = outcome.states
        rows.append(
            f"| [{_cell(result.project.name)}]({result.project.repository}) "
            f"| `{result.project.commit[:12]}` "
            f"| {result.gazua.version} ({result.gazua.catalog_release}) "
            f"| {outcome.findings} ({outcome.finding_scenarios} {of} "
            f"{result.scope.attack_scenarios} {scenarios}) "
            f"| {outcome.legitimate_passed} {of} {outcome.legitimate_evaluated} "
            f"| {states.not_tested + states.conditional_risk} {of} "
            f"{result.scope.attack_scenarios} {scenarios} "
            f"| [{text['report']}](validation/{entry.summary}) |"
        )
    return "\n".join(rows)


def replace_block(text: str, table: str) -> str:
    start = text.find(README_START)
    end = text.find(README_END)
    if start < 0 or end < start:
        raise RealWorldError("realworld_readme_markers_missing")
    return text[: start + len(README_START)] + "\n" + table + "\n" + text[end:]


def load_index(output: Path) -> PublicIndex:
    path = contained(output, INDEX)
    if not path.exists():
        return PublicIndex(schema_version=1, cases=[])
    try:
        return PublicIndex.model_validate_json(read_file(output, INDEX))
    except ValidationError:
        raise RealWorldError("realworld_public_conflict") from None


def load_results(output: Path, index: PublicIndex) -> dict[str, PublicValidation]:
    results: dict[str, PublicValidation] = {}
    for entry in index.cases:
        content = read_file(output, entry.result)
        if sha256(content) != entry.sha256:
            raise RealWorldError("realworld_public_conflict", entry.case_id)
        try:
            results[entry.case_id] = PublicValidation.model_validate_json(content)
        except ValidationError:
            raise RealWorldError("realworld_public_conflict", entry.case_id) from None
    return results


def _readmes(readme: Path | Sequence[Path]) -> list[Path]:
    return [readme] if isinstance(readme, Path) else list(readme)


def _write_readme(readme: Path, index: PublicIndex, results: dict[str, PublicValidation]) -> None:
    original = readme.read_bytes()
    # A Windows checkout may hold the README with CRLF; keep it so no other line changes.
    newline = "\r\n" if b"\r\n" in original else "\n"
    text = original.decode("utf-8").replace("\r\n", "\n")
    table = render_table(index, results, readme_language(readme))
    readme.write_text(replace_block(text, table), encoding="utf-8", newline=newline)


def publish(
    folder: Path,
    case: PrivateCase,
    output: Path,
    readme: Path | Sequence[Path],
    now: datetime | None = None,
) -> PublicValidation:
    moment = now or datetime.now(UTC)
    content = read_file(folder, PROJECTION_NAME)
    digest = sha256(content)
    problem = publication_problem(case, digest, moment.date())
    if problem is None:
        problem = evidence_problem(folder, case)
    if problem is not None:
        raise RealWorldError(problem, case.case_id)
    try:
        result = PublicValidation.model_validate_json(content)
    except ValidationError:
        raise RealWorldError("realworld_projection_changed", case.case_id) from None
    if canonical_json(result) != content or private_field_problems(content.decode("utf-8")):
        raise RealWorldError("realworld_private_field", case.case_id)

    relative = f"{RESULTS}/{result.case_id}.json"
    summary = f"{RESULTS}/{result.case_id}.md"
    rendered = render_markdown(result).encode("utf-8")
    index = load_index(output)
    existing = next((item for item in index.cases if item.case_id == result.case_id), None)
    for name, expected in ((relative, content), (summary, rendered)):
        path = contained(output, name)
        if path.exists() and (existing is None or read_file(output, name) != expected):
            raise RealWorldError("realworld_public_conflict", case.case_id)
    if existing is not None and existing.sha256 != digest:
        raise RealWorldError("realworld_public_conflict", case.case_id)

    entry = IndexEntry(
        case_id=result.case_id,
        title=result.project.name,
        repository=result.project.repository,
        result=relative,
        summary=summary,
        sha256=digest,
    )
    cases = sorted(
        [item for item in index.cases if item.case_id != result.case_id] + [entry],
        key=lambda item: item.case_id,
    )
    updated = PublicIndex(schema_version=1, cases=cases)
    results = load_results(output, index) | {result.case_id: result}
    write_atomic(output, relative, content)
    write_atomic(output, summary, rendered)
    write_atomic(output, INDEX, canonical_json(updated))
    for path in _readmes(readme):
        _write_readme(path, updated, results)
    if case.state != "published" and not transition_problem(case.state, "published"):
        history = [*case.history, Transition(state="published", at=format_timestamp(moment))]
        save_case(folder, case.model_copy(update={"state": "published", "history": history}))
    return result


def check(output: Path, readme: Path | Sequence[Path]) -> list[str]:
    """Problems of the public folder and the README tables; empty when everything matches."""
    problems: list[str] = []
    try:
        index = load_index(output)
        results = load_results(output, index)
    except RealWorldError as error:
        return [error.code]
    listed = {INDEX}
    for entry in index.cases:
        result = results[entry.case_id]
        listed |= {entry.result, entry.summary}
        if entry.result != f"{RESULTS}/{entry.case_id}.json":
            problems.append(f"realworld_public_conflict: {entry.case_id}")
        if entry.title != result.project.name or entry.repository != result.project.repository:
            problems.append(f"realworld_public_conflict: {entry.case_id}")
        if canonical_json(result) != read_file(output, entry.result):
            problems.append(f"realworld_public_conflict: {entry.case_id}")
        try:
            summary = read_file(output, entry.summary).decode("utf-8")
        except RealWorldError:
            summary = None
        if summary != render_markdown(result):
            problems.append(f"realworld_public_conflict: {entry.case_id}")
    folder = output / RESULTS
    if folder.is_dir():
        for path in sorted(folder.iterdir()):
            relative = f"{RESULTS}/{path.name}"
            if relative not in listed:
                problems.append(f"realworld_public_conflict: {relative}")
            elif path.is_file() and private_field_problems(path.read_text(encoding="utf-8")):
                problems.append(f"realworld_private_field: {relative}")
    for path in _readmes(readme):
        text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
        try:
            expected = replace_block(text, render_table(index, results, readme_language(path)))
        except RealWorldError as error:
            return [*problems, error.code]
        if expected != text:
            problems.append("realworld_readme_drift")
    return problems
