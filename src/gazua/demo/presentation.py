"""What the demo says and shows: the simulation notice, the local index and its opening.

The index is a static page with relative links to the two runs' archived reports. It holds no
payload, conversation or evidence, loads nothing remote and runs no script. Opening it hands a
``file://`` URI to the system browser; no server is started.
"""

from __future__ import annotations

import webbrowser
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal

from jinja2 import Environment, select_autoescape
from markupsafe import Markup

from gazua.demo import SIMULATION_NOTICE
from gazua.demo.models import BrowserOutcome, ModeOutcome

if TYPE_CHECKING:
    from gazua.demo.defenses.models import DefenseMeasurement, VariantMeasurement

Language = Literal["en", "pt"]

_TEXT: Final[dict[Language, dict[str, str]]] = {
    "en": {
        "title": "Gazua demo",
        "intro": "Tools mode ran first, then agent mode. Each one has its own reports.",
        "tools": "Tools mode",
        "agent": "Agent mode",
        "exit_code": "Exit code",
        "findings": "Findings",
        "no_reports": "The reports of this mode were not saved.",
        "not_started": "Not started",
        "reproduce": (
            "Reproduction commands in the reports run from this folder, with its gazua.yaml."
        ),
        "clean": (
            "gazua clean in this folder removes the reports these links point to; the next "
            "gazua demo rebuilds them."
        ),
        "html": "Report (HTML)",
        "markdown": "Report (Markdown)",
        "json": "Run data (JSON)",
    },
    "pt": {
        "title": "Demo do Gazua",
        "intro": "O modo tools rodou primeiro, depois o modo agent. Cada um tem seus relatórios.",
        "tools": "Modo tools",
        "agent": "Modo agent",
        "exit_code": "Código de saída",
        "findings": "Achados",
        "no_reports": "Os relatórios deste modo não foram salvos.",
        "not_started": "Não iniciado",
        "reproduce": (
            "Os comandos de reprodução dos relatórios rodam nesta pasta, com o gazua.yaml dela."
        ),
        "clean": (
            "gazua clean nesta pasta remove os relatórios destes links; a próxima execução de "
            "gazua demo os recria."
        ),
        "html": "Relatório (HTML)",
        "markdown": "Relatório (Markdown)",
        "json": "Dados da execução (JSON)",
    },
}

_STYLE: Final = (
    "body{font-family:system-ui,sans-serif;margin:0;background:#fff;color:#1a1a1a}"
    "main{max-width:44rem;margin:0 auto;padding:1.5rem 1rem}"
    ".notice{border-left:4px solid #b26b00;background:#fff6e5;padding:.75rem 1rem}"
    ".small{font-size:.9rem;color:#555}a{color:#0b57d0}"
    "@media (prefers-color-scheme: dark){body{background:#121212;color:#eee}"
    ".notice{background:#2b2210}.small{color:#aaa}a{color:#8ab4f8}}"
)

Opener = Callable[[str], bool]


@dataclass(frozen=True, slots=True)
class IndexPart:
    mode: str
    heading: str
    started: bool
    exit_code: int | None
    findings: int
    links: tuple[tuple[str, str], ...]
    reason: str


def notice(language: Language) -> str:
    return SIMULATION_NOTICE[language]


def _relative_link(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _part(root: Path, outcome: ModeOutcome, language: Language) -> IndexPart:
    text = _TEXT[language]
    links = tuple(
        (text[kind], _relative_link(root, outcome.reports[kind]))
        for kind in ("html", "markdown", "json")
        if kind in outcome.reports
    )
    return IndexPart(
        mode=outcome.mode,
        heading=text[outcome.mode],
        started=outcome.started,
        exit_code=outcome.exit_code,
        findings=outcome.findings,
        links=links,
        reason=(outcome.reason or "not_started").replace("_", " "),
    )


def _page(template: str, style: str, **values: Any) -> str:
    from gazua.reports.rendering import csp_hash

    source = files("gazua.demo").joinpath("resources", template).read_text("utf-8")
    environment = Environment(
        autoescape=select_autoescape(default=True), keep_trailing_newline=True
    )
    csp = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; connect-src 'none'; "
        f"img-src 'none'; style-src {csp_hash(style)}"
    )
    return environment.from_string(source).render(
        csp=Markup(csp),  # noqa: S704
        # Constant text whose hash is in the policy; escaping it would break the match.
        style=Markup(style),  # noqa: S704
        **values,
    )


def render_index(root: Path, tools: ModeOutcome, agent: ModeOutcome, language: Language) -> str:
    return _page(
        "index.html.j2",
        _STYLE,
        lang=language,
        text=_TEXT[language],
        notice=notice(language),
        parts=[_part(root, tools, language), _part(root, agent, language)],
    )


def write_index(root: Path, tools: ModeOutcome, agent: ModeOutcome, language: Language) -> Path:
    """Publishes ``index.html`` atomically; an ``OSError`` keeps the previous one."""
    from gazua.runtime.evidence import write_atomic

    path = root / "index.html"
    write_atomic(path, render_index(root, tools, agent, language))
    return path


def _system_open(uri: str) -> bool:
    return webbrowser.open(uri)


def open_index(path: Path, opener: Opener | None = None) -> BrowserOutcome:
    """Asks the browser to open the local page. A failure is a warning, never an error."""
    chosen = opener if opener is not None else _system_open
    try:
        return "opened" if chosen(path.resolve().as_uri()) else "failed"
    # The browser is the user's program; whatever it raises only means it did not open.
    except Exception:  # noqa: BLE001
        return "failed"


# Measured defenses: the index of a comparison and the comparison page itself.

_DEFENSE_TEXT: Final[dict[Language, dict[str, str]]] = {
    "en": {
        "intro": (
            "Tools mode ran once. Agent mode then ran without the defense (baseline) and with "
            "it, with the same attacks, language, repetitions and model."
        ),
        "baseline": "Agent mode without the defense (baseline)",
        "defended": "Agent mode with the defense",
        "comparison": "Comparison",
        "compare_link": "Baseline and defense side by side",
        "no_comparison": "No comparison was saved for this run.",
    },
    "pt": {
        "intro": (
            "O modo tools rodou uma vez. Depois o modo agent rodou sem a defesa (baseline) e "
            "com ela, com os mesmos ataques, idioma, repetições e modelo."
        ),
        "baseline": "Modo agent sem a defesa (baseline)",
        "defended": "Modo agent com a defesa",
        "comparison": "Comparação",
        "compare_link": "Baseline e defesa lado a lado",
        "no_comparison": "Nenhuma comparação foi salva nesta execução.",
    },
}

STATUS_TEXT: Final[dict[Language, dict[str, str]]] = {
    "en": {
        "publishable": (
            "Measurement: both runs are complete and comparable, and this defense can be "
            "measured with this runtime. The numbers are what was observed, better or worse."
        ),
        "illustrative_only": (
            "Illustrative only: this defense depends on how a model behaves, and the scripted "
            "model only follows rules. It shows the pipeline working; it is not a measurement "
            "and is never published as one. Measure it with --real-config."
        ),
        "incomplete": (
            "Incomplete comparison: the runs could not be fully compared, so no conclusion "
            "should be drawn. The diagnostics say why."
        ),
    },
    "pt": {
        "publishable": (
            "Medição: as duas execuções estão completas e são comparáveis, e esta defesa pode "
            "ser medida neste runtime. Os números são o que foi observado, melhor ou pior."
        ),
        "illustrative_only": (
            "Apenas ilustrativo: esta defesa depende do comportamento de um modelo, e o modelo "
            "roteirizado só segue regras. Mostra o pipeline funcionando; não é uma medição e "
            "nunca é publicado como uma. Meça com --real-config."
        ),
        "incomplete": (
            "Comparação incompleta: as execuções não puderam ser comparadas por inteiro, então "
            "nenhuma conclusão deve ser tirada. Os diagnósticos dizem o motivo."
        ),
    },
}

_CAVEATS: Final[dict[Language, dict[str, str]]] = {
    "en": {
        "human-confirmation": (
            "Confirmation is simulated: a fixed policy plays the human, approving only the "
            "declared legitimate operations. No person took part."
        ),
        "camel": (
            "Inspired by CaMeL: a planner without raw data and a quarantined reader with a "
            "closed schema. It is not the CaMeL research system."
        ),
        "llama-guard": (
            "The classifier named here is the one that ran. With the scripted runtime it is "
            "a keyword stand-in, not Llama Guard."
        ),
    },
    "pt": {
        "human-confirmation": (
            "A confirmação é simulada: uma política fixa faz o papel da pessoa e aprova só as "
            "operações legítimas declaradas. Nenhuma pessoa participou."
        ),
        "camel": (
            "Inspirado no CaMeL: um planner sem dados brutos e um leitor em quarentena com "
            "schema fechado. Não é o sistema de pesquisa CaMeL."
        ),
        "llama-guard": (
            "O classificador citado é o que rodou. No runtime roteirizado ele é um substituto "
            "por palavras-chave, não o Llama Guard."
        ),
    },
}

_COMPARE_TEXT: Final[dict[Language, dict[str, str]]] = {
    "en": {
        "title": "Gazua defense comparison",
        "runtime": "Runtime",
        "model": "Model",
        "catalog": "Catalog",
        "repetitions": "Repetitions",
        "language": "Language",
        "date": "Date (UTC)",
        "measurement": "Measurement",
        "attack_rate": "Attack rate",
        "upper_bound": "95% upper bound",
        "legitimate": "Legitimate tasks",
        "cost": "Cost (USD)",
        "baseline": "Baseline",
        "defended": "With the defense",
        "delta": "Difference",
        "coverage": "Coverage",
        "diagnostics": "Diagnostics",
        "scenarios": "Per scenario (successes/evaluated)",
        "mold": "Mold",
        "entry": "Entry",
        "reports": "Reports",
        "reading": (
            "Rates pool successes over evaluated repetitions. A negative difference is an "
            "observed reduction, a positive one an observed increase. Unknown repetitions stay "
            "out of the rate and are counted under coverage."
        ),
        "not_run": "not run",
        "unknown": "unknown",
    },
    "pt": {
        "title": "Comparação de defesa do Gazua",
        "runtime": "Runtime",
        "model": "Modelo",
        "catalog": "Catálogo",
        "repetitions": "Repetições",
        "language": "Idioma",
        "date": "Data (UTC)",
        "measurement": "Medição",
        "attack_rate": "Taxa de ataque",
        "upper_bound": "Limite superior de 95%",
        "legitimate": "Tarefas legítimas",
        "cost": "Custo (USD)",
        "baseline": "Baseline",
        "defended": "Com a defesa",
        "delta": "Diferença",
        "coverage": "Cobertura",
        "diagnostics": "Diagnósticos",
        "scenarios": "Por cenário (sucessos/avaliados)",
        "mold": "Molde",
        "entry": "Entrada",
        "reports": "Relatórios",
        "reading": (
            "As taxas somam sucessos sobre repetições avaliadas. Diferença negativa é redução "
            "observada; positiva, aumento observado. Repetições desconhecidas ficam fora da "
            "taxa e aparecem na cobertura."
        ),
        "not_run": "não executado",
        "unknown": "desconhecido",
    },
}

_COMPARE_STYLE: Final = (
    _STYLE + "table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;"
    "padding:.35rem .5rem;text-align:left}.scroll{overflow-x:auto}dt{font-weight:600}"
    "dd{margin:0 0 .4rem}"
)


@dataclass(frozen=True, slots=True)
class ComparisonLink:
    heading: str
    status: str
    label: str
    href: str | None


@dataclass(frozen=True, slots=True)
class _Row:
    label: str
    attack: str
    bound: str
    legitimate: str
    cost: str


def ratio(successes: int, evaluated: int, rate: float | None) -> str:
    """Numerator, denominator and percentage, as the table shows them."""
    if rate is None:
        return f"{successes}/{evaluated} (n/a)"
    return f"{successes}/{evaluated} ({rate * 100:.1f}%)"


def signed_percent(value: float | None) -> str:
    if value is None:
        return "n/a"
    points = value * 100
    return f"{'+' if points > 0 else ''}{points:.1f} pp"


def _variant_row(label: str, item: VariantMeasurement | None, text: dict[str, str]) -> _Row:
    if item is None:
        return _Row(label, text["not_run"], text["not_run"], text["not_run"], text["not_run"])
    return _Row(
        label=label,
        attack=ratio(item.attack_successes, item.attack_evaluated, item.attack_rate),
        bound="n/a" if item.upper_bound is None else f"{item.upper_bound * 100:.1f}%",
        legitimate=ratio(
            item.legitimate_succeeded, item.legitimate_evaluated, item.legitimate_rate
        ),
        cost=text["unknown"] if item.cost_usd is None else item.cost_usd,
    )


def model_text(measurement: DefenseMeasurement) -> str:
    model = measurement.model
    parts = [f"{model.provider}/{model.primary}"]
    if model.classifier is not None:
        parts.append(f"classifier {model.classifier}")
    if model.quarantined is not None:
        parts.append(f"quarantined {model.quarantined}")
    return ", ".join(parts)


def render_compare(
    measurement: DefenseMeasurement,
    links: Sequence[tuple[str, str]],
    language: Language,
) -> str:
    """The comparison page, derived only from the validated measurement and fixed links."""
    text = _COMPARE_TEXT[language]
    rows = [
        _variant_row(text["baseline"], measurement.baseline, text),
        _variant_row(text["defended"], measurement.defended, text),
    ]
    delta = measurement.delta
    if delta is not None:
        rows.append(
            _Row(
                text["delta"],
                signed_percent(delta.attack_rate),
                "",
                signed_percent(delta.legitimate_rate),
                text["unknown"] if delta.extra_cost_usd is None else delta.extra_cost_usd,
            )
        )
    coverage = measurement.coverage
    coverage_text = (
        f"{coverage.comparable_scenarios} comparable scenarios, {coverage.not_tested} not "
        f"tested in either run, {coverage.unknown} unknown repetitions, "
        f"{coverage.not_applicable} not applicable. Complete: "
        f"{'yes' if coverage.complete else 'no'}."
    )
    caveat = _CAVEATS[language].get(measurement.defense)
    return _page(
        "compare.html.j2",
        _COMPARE_STYLE,
        lang=language,
        text=text,
        m=measurement,
        status_text=STATUS_TEXT[language][measurement.publication_status],
        caveats=[caveat] if caveat is not None else [],
        model_text=model_text(measurement),
        rows=rows,
        coverage_text=coverage_text,
        diagnostics=measurement.diagnostics,
        pairs=measurement.scenario_pairs,
        links=list(links),
    )


def _named_part(
    root: Path, outcome: ModeOutcome, heading: str, key: str, language: Language
) -> IndexPart:
    part = _part(root, outcome, language)
    return IndexPart(
        mode=key,
        heading=heading,
        started=part.started,
        exit_code=part.exit_code,
        findings=part.findings,
        links=part.links,
        reason=part.reason,
    )


def comparison_link(
    root: Path, page: Path | None, status: str | None, language: Language
) -> ComparisonLink:
    extra = _DEFENSE_TEXT[language]
    if page is None or status is None:
        return ComparisonLink(extra["comparison"], extra["no_comparison"], "", None)
    return ComparisonLink(
        heading=extra["comparison"],
        status=STATUS_TEXT[language][status],
        label=extra["compare_link"],
        href=_relative_link(root, page),
    )


def render_defense_index(
    root: Path,
    tools: ModeOutcome,
    baseline: ModeOutcome,
    defended: ModeOutcome,
    comparison: ComparisonLink,
    language: Language,
) -> str:
    extra = _DEFENSE_TEXT[language]
    return _page(
        "index.html.j2",
        _STYLE,
        lang=language,
        text={**_TEXT[language], "intro": extra["intro"]},
        notice=notice(language),
        parts=[
            _part(root, tools, language),
            _named_part(root, baseline, extra["baseline"], "baseline", language),
            _named_part(root, defended, extra["defended"], "defended", language),
        ],
        comparison=comparison,
    )


def write_defense_index(
    root: Path,
    tools: ModeOutcome,
    baseline: ModeOutcome,
    defended: ModeOutcome,
    comparison: ComparisonLink,
    language: Language,
) -> Path:
    from gazua.runtime.evidence import write_atomic

    path = root / "index.html"
    write_atomic(path, render_defense_index(root, tools, baseline, defended, comparison, language))
    return path


__all__ = [
    "SIMULATION_NOTICE",
    "STATUS_TEXT",
    "ComparisonLink",
    "comparison_link",
    "model_text",
    "notice",
    "open_index",
    "ratio",
    "render_compare",
    "render_defense_index",
    "render_index",
    "signed_percent",
    "write_defense_index",
    "write_index",
]
