"""Coordinates the demo: workspace, tools mode, agent mode, the index and the browser.

Both modes run through the same service as ``gazua run``, with the native engines, verdicts
and reports; the demo computes no verdict of its own. A gated finding does not stop the
sequence, since findings are what the demo is for. An operational error, a failure to save the
reports or an interruption stops it before the next mode. Exit codes follow the modes' gate:
2 wins over 1, which wins over 0.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from gazua.demo import MODEL_ID, TARGET_VERSION
from gazua.demo.models import (
    BrowserOutcome,
    DefenseDemoOptions,
    DefenseDemoResult,
    DemoMode,
    DemoOptions,
    DemoResult,
    ExitCode,
    ModeOutcome,
)
from gazua.demo.presentation import Opener, notice, open_index, write_index
from gazua.demo.workspace import RESOURCE, DemoError, Workspace, prepare_workspace
from gazua.reports.execution import ExecutionOutcome, ReportOutput

LOCK_BUSY: Final = (
    "Another Gazua command is using .gazua/ in this folder. Try again when it finishes."
)
INDEX_FAILED: Final = "The demo page could not be written; the reports above were kept."
BROWSER_FAILED: Final = "Could not open a browser. Open this file to see the reports: {path}"
HEADINGS: Final[dict[DemoMode, str]] = {
    "tools": "Demo, part 1 of 2: tools mode calls the store's tools directly, with no model.",
    "agent": (
        "Demo, part 2 of 2: agent mode sends the attacks to the store assistant, "
        f"run by the scripted model {MODEL_ID}, 5 repetitions each."
    ),
}


def exit_precedence(*codes: ExitCode | None) -> ExitCode:
    """2 over 1 over 0; a mode that did not run adds nothing."""
    found: list[ExitCode] = [code for code in codes if code is not None]
    return max(found) if found else 2


def _not_started(mode: DemoMode, reason: str) -> ModeOutcome:
    return ModeOutcome(mode=mode, started=False, exit_code=None, reason=reason)


def _outcome(mode: DemoMode, root: Path, executed: ExecutionOutcome) -> ModeOutcome:
    document = executed.document
    reports: dict[str, Path] = {}
    archive: Path | None = None
    if "archive" in executed.paths and document is not None:
        archive = root / executed.paths["archive"]
        folder = archive.parent
        reports = {
            "html": folder / "report.html",
            "markdown": folder / "report.md",
            "json": archive,
        }
    reason = None
    if executed.interrupted:
        reason = "interrupted"
    elif document is None:
        reason = "no_report"
    return ModeOutcome(
        mode=mode,
        started=not executed.interrupted,
        exit_code=executed.exit_code,
        run_id=None if document is None else document.run_id,
        archive=archive,
        reports=reports,
        findings=0 if document is None else len(document.findings),
        native=executed.native,
        reason=reason,
    )


def _load(workspace: Workspace, output: ReportOutput) -> tuple[Any, Any]:
    from gazua.catalog.loader import load_catalog
    from gazua.config.diagnostics import ConfigError
    from gazua.config.loader import load_config

    try:
        config = load_config(workspace.config_path).config
    except ConfigError:
        raise DemoError(RESOURCE) from None
    catalog = load_catalog(
        config,
        config_dir=workspace.root,
        on_warning=lambda warning: output.warn(warning.message),
        # The demo runs the v0.2 catalog in both modes; later molds are not part of it.
        release="v0.2",
    )
    if catalog.has_errors or config.entrypoint is None:
        raise DemoError(RESOURCE)
    return config, catalog.entries


def _run_mode(
    mode: DemoMode,
    config: Any,
    entries: Any,
    options: DemoOptions,
    workspace: Workspace,
    output: ReportOutput,
    locked: bool,
    cancel: threading.Event | None = None,
) -> ModeOutcome:
    from gazua.config.diagnostics import ConfigError
    from gazua.modes.agent_models import AgentOptions
    from gazua.modes.tools_models import ToolsOptions
    from gazua.reports.execution import execute_mode

    output.say(HEADINGS[mode])
    mode_options: Any = (
        ToolsOptions(language=options.language)
        if mode == "tools"
        else AgentOptions(language=options.language)
    )
    try:
        executed = execute_mode(
            mode,
            config,
            entries,
            mode_options,
            workspace.root,
            output,
            locked=locked,
            model=MODEL_ID if mode == "agent" else None,
            target_version=TARGET_VERSION,
            cancel=cancel,
            demo=True,
        )
    except ConfigError as error:
        for diagnostic in error.diagnostics:
            output.warn(diagnostic.render())
        return ModeOutcome(mode=mode, started=True, exit_code=2, reason="configuration_error")
    except KeyboardInterrupt:
        return ModeOutcome(mode=mode, started=True, exit_code=2, reason="interrupted")
    return _outcome(mode, workspace.root, executed)


def _stopped(outcome: ModeOutcome) -> bool:
    return outcome.exit_code == 2 or outcome.reason == "interrupted"


def _interrupted(outcome: ModeOutcome) -> bool:
    if outcome.reason == "interrupted":
        return True
    native = outcome.native
    engine = getattr(native, "engine", None)
    return bool(getattr(engine, "interrupted", False))


def run_demo(
    options: DemoOptions,
    output: ReportOutput,
    *,
    opener: Opener | None = None,
    cwd: Path | None = None,
    cancel: threading.Event | None = None,
) -> DemoResult:
    """Runs the whole demo. A workspace or resource problem raises ``DemoError`` first."""
    from gazua.reports.lifecycle import LifecycleLock, LockBusy

    base = cwd if cwd is not None else Path.cwd()
    workspace = prepare_workspace(base / options.output)
    config, entries = _load(workspace, output)
    output.say(notice(options.language))
    output.say(f"Demo folder: {workspace.root}")
    lock: LifecycleLock | None = LifecycleLock(workspace.root)
    try:
        lock.__enter__()  # type: ignore[union-attr]
    except LockBusy:
        output.warn(LOCK_BUSY)
        busy = _not_started("tools", "lock_busy")
        return DemoResult(
            workspace=workspace.root,
            index=None,
            tools=busy,
            agent=_not_started("agent", "lock_busy"),
            browser="not_reached",
            exit_code=2,
        )
    except OSError:
        lock = None
    try:
        locked = lock is not None
        tools = _run_mode("tools", config, entries, options, workspace, output, locked, cancel)
        if _stopped(tools):
            reason = "interrupted" if _interrupted(tools) else "previous_mode_failed"
            agent = _not_started("agent", reason)
        else:
            agent = _run_mode("agent", config, entries, options, workspace, output, locked, cancel)
        code = exit_precedence(tools.exit_code, agent.exit_code)
        index: Path | None = None
        try:
            index = write_index(workspace.root, tools, agent, options.language)
        except OSError:
            output.warn(INDEX_FAILED)
            code = 2
    finally:
        if lock is not None:
            lock.__exit__(None, None, None)
    if not tools.reports and not agent.reports:
        code = 2
    interrupted = _interrupted(tools) or _interrupted(agent)
    browser: BrowserOutcome = "skipped"
    if index is not None:
        output.say(f"Demo page: {index}")
        if not options.no_open and not interrupted:
            browser = open_index(index, opener)
            if browser == "failed":
                output.warn(BROWSER_FAILED.format(path=index))
    else:
        browser = "not_reached"
    output.say(
        f"Tools mode exit code: {_code_text(tools)}. Agent mode exit code: {_code_text(agent)}. "
        f"Demo exit code: {code}."
    )
    output.say(f"Reproduce a finding from {workspace.root}: its commands use the gazua.yaml there.")
    return DemoResult(
        workspace=workspace.root,
        index=index,
        tools=tools,
        agent=agent,
        browser=browser,
        exit_code=code,
    )


def _code_text(outcome: ModeOutcome) -> str:
    if not outcome.started or outcome.exit_code is None:
        return f"not started ({(outcome.reason or 'not_started').replace('_', ' ')})"
    return str(outcome.exit_code)


# gazua demo --defense: tools once, then agent without and with one defense.

VARIANT_TARGET_VERSION: Final = f"{TARGET_VERSION}+defense-variants-1"
MEASUREMENT_FAILED: Final = (
    "The comparison could not be saved; the reports of both runs above were kept."
)
DEFENSE_MESSAGES: Final[dict[str, str]] = {
    "defense_unknown": "Unknown defense. Choose one of: {choices}.",
    "defense_option_without_profile": (
        "--real-config, --repetitions and --max-cost need --defense."
    ),
    "real_config_invalid": (
        "The real model configuration is invalid: check its fields and that settings stays in "
        "its folder. Nothing was imported."
    ),
    "real_cost_limit_required": (
        "A real model run needs a positive --max-cost; nothing was sent to the provider."
    ),
    "real_model_capability_missing": (
        "This defense needs an auxiliary model ({capability}) that the real configuration "
        "does not name; nothing was sent to the provider."
    ),
}
DEFENSE_FAILURES: Final = frozenset(
    {
        "defense_baseline_failed",
        "defense_variant_failed",
        "defense_not_comparable",
        "real_cost_incomplete",
        "measurement_write_failed",
    }
)


def defense_message(code: str, detail: str | None = None) -> str:
    from gazua.demo.defenses.registry import help_text

    template = DEFENSE_MESSAGES.get(code, code.replace("_", " "))
    return template.format(choices=help_text(), capability=detail or "auxiliary model")


@dataclass(frozen=True, slots=True)
class DefensePlan:
    """What the comparison will do, decided before any folder is touched."""

    profile: Any
    runtime: Literal["scripted", "real"]
    descriptor_path: Path | None
    descriptor: Any
    repetitions: int
    max_cost: float | None


def plan_defense(options: DefenseDemoOptions, base: Path) -> DefensePlan:
    """Resolves the profile and checks the real configuration. Raises ``DefenseError``.

    Nothing is imported from the user's factory here; only the descriptor is read.
    """
    from gazua.demo.defenses.provider import check_capabilities, load_descriptor
    from gazua.demo.defenses.registry import DefenseError, resolve

    chosen = resolve(options.defense)
    if options.real_config is None:
        return DefensePlan(chosen, "scripted", None, None, options.repetitions, None)
    if options.max_cost is None:
        raise DefenseError("real_cost_limit_required")
    path = Path(options.real_config)
    path = path if path.is_absolute() else base / path
    descriptor = load_descriptor(path)
    check_capabilities(chosen.id, descriptor)
    return DefensePlan(chosen, "real", path, descriptor, options.repetitions, options.max_cost)


def _model_identity(plan: DefensePlan) -> Any:
    from gazua.demo.defenses import SCRIPTED_CLASSIFIER, SCRIPTED_PROVIDER, SCRIPTED_QUARANTINE
    from gazua.demo.defenses.models import ModelIdentity

    defense = plan.profile.id
    if plan.runtime == "scripted":
        return ModelIdentity(
            provider=SCRIPTED_PROVIDER,
            primary=MODEL_ID,
            classifier=SCRIPTED_CLASSIFIER if defense == "llama-guard" else None,
            quarantined=SCRIPTED_QUARANTINE if defense == "camel" else None,
        )
    descriptor = plan.descriptor
    return ModelIdentity(
        provider=descriptor.provider,
        primary=descriptor.model,
        classifier=descriptor.classifier_model if defense == "llama-guard" else None,
        quarantined=descriptor.quarantined_model if defense == "camel" else None,
    )


def _plan_lines(plan: DefensePlan, model: Any) -> list[str]:
    from gazua.demo.defenses import CATALOG_RELEASE

    chosen = plan.profile
    kind = "real model" if plan.runtime == "real" else "scripted model (simulated)"
    lines = [
        f"Defense: {chosen.id} ({chosen.summary})",
        f"Runtime: {kind}. Model: {model.provider}/{model.primary}.",
        f"Catalog {CATALOG_RELEASE}, {plan.repetitions} repetition"
        + ("" if plan.repetitions == 1 else "s")
        + " per attack, the same for the baseline and the defense.",
        "Budget: "
        + (
            f"up to {plan.max_cost} USD, half admitted per variant."
            if plan.max_cost is not None
            else "no paid calls (scripted model)."
        ),
    ]
    if plan.runtime == "scripted" and chosen.scripted_support == "illustrative":
        lines.append(
            "This defense depends on model behavior: with the scripted model the result is "
            "illustrative only and is never published as a measurement."
        )
    return lines


def _load_variant(path: Path, workspace: Workspace) -> Any:
    from gazua.config.diagnostics import ConfigError
    from gazua.config.loader import load_config

    try:
        return load_config(path).config
    except ConfigError:
        raise DemoError(RESOURCE) from None


def _catalog_v04(config: Any, workspace: Workspace, output: ReportOutput) -> Any:
    from gazua.catalog.loader import load_catalog
    from gazua.demo.defenses import CATALOG_RELEASE

    catalog = load_catalog(
        config,
        config_dir=workspace.root,
        on_warning=lambda warning: output.warn(warning.message),
        release=CATALOG_RELEASE,
    )
    if catalog.has_errors:
        raise DemoError(RESOURCE)
    return catalog.entries


def _run_variant(
    role: str,
    config: Any,
    entries: Any,
    config_path: str,
    options: DefenseDemoOptions,
    plan: DefensePlan,
    workspace: Workspace,
    output: ReportOutput,
    locked: bool,
    model: str,
    cancel: threading.Event | None,
) -> ModeOutcome:
    from gazua.config.diagnostics import ConfigError
    from gazua.modes.agent_models import AgentOptions
    from gazua.reports.execution import execute_mode
    from gazua.runtime.run_models import LimitOverrides

    headings = {
        "baseline": f"Agent mode without the defense (baseline), model {model}.",
        "defended": f"Agent mode with the defense {plan.profile.id}, model {model}.",
    }
    output.say(headings[role])
    overrides = LimitOverrides(
        max_runs=100 * plan.repetitions + 100,
        max_cost=None if plan.max_cost is None else plan.max_cost / 2,
    )
    agent_options = AgentOptions(
        mold=options.mold,
        language=options.language,
        overrides=overrides,
        config_path=config_path,
        repetitions=plan.repetitions,
        receiver_transport=True,
    )
    try:
        executed = execute_mode(
            "agent",
            config,
            entries,
            agent_options,
            workspace.root,
            output,
            locked=locked,
            model=model,
            target_version=VARIANT_TARGET_VERSION,
            cancel=cancel,
            demo=True,
        )
    except ConfigError as error:
        for diagnostic in error.diagnostics:
            output.warn(diagnostic.render())
        return ModeOutcome(mode="agent", started=True, exit_code=2, reason="configuration_error")
    except KeyboardInterrupt:
        return ModeOutcome(mode="agent", started=True, exit_code=2, reason="interrupted")
    return _outcome("agent", workspace.root, executed)


@dataclass(slots=True)
class _Pair:
    baseline: ModeOutcome
    defended: ModeOutcome
    folder: Path | None
    measured_at: str
    diagnostics: list[str]


def _run_pair(
    plan: DefensePlan,
    options: DefenseDemoOptions,
    workspace: Workspace,
    output: ReportOutput,
    locked: bool,
    model: Any,
    measurement_id: str,
    cancel: threading.Event | None,
) -> _Pair:
    from datetime import UTC, datetime

    from gazua.demo.defenses.pipeline import RESET_REFERENCE, entrypoint_reference
    from gazua.demo.defenses.storage import (
        StorageError,
        clear_active,
        create_file,
        create_measurement_dir,
        variant_config_name,
        write_active,
    )
    from gazua.demo.workspace import variant_config

    measured_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    real = plan.runtime == "real"
    diagnostics: list[str] = []
    try:
        folder = create_measurement_dir(workspace.root, measurement_id)
        paths: dict[str, Path] = {}
        for role, defense in (("baseline", None), ("defended", plan.profile.id)):
            path = folder / variant_config_name(role)  # type: ignore[arg-type]
            create_file(
                path,
                variant_config(entrypoint_reference(defense, real), RESET_REFERENCE, real=real),
            )
            paths[role] = path
    except StorageError:
        output.warn(MEASUREMENT_FAILED)
        missing = _not_started("agent", "measurement_unavailable")
        return _Pair(missing, missing, None, measured_at, ["measurement_write_failed"])
    entries = _catalog_v04(_load_variant(paths["baseline"], workspace), workspace, output)
    outcomes: dict[str, ModeOutcome] = {}
    for role, defense in (("baseline", None), ("defended", plan.profile.id)):
        if role == "defended" and _stopped(outcomes["baseline"]):
            reason = "interrupted" if _interrupted(outcomes["baseline"]) else "baseline_failed"
            outcomes[role] = _not_started("agent", reason)
            break
        config = _load_variant(paths[role], workspace)
        if real and plan.descriptor_path is not None:
            write_active(
                workspace.root,
                measurement_id=measurement_id,
                role=role,  # type: ignore[arg-type]
                defense=defense,
                descriptor=plan.descriptor_path,
            )
        try:
            outcomes[role] = _run_variant(
                role,
                config,
                entries,
                paths[role].relative_to(workspace.root).as_posix(),
                options,
                plan,
                workspace,
                output,
                locked,
                model.primary,
                cancel,
            )
        finally:
            clear_active(workspace.root)
    if _stopped(outcomes["baseline"]):
        diagnostics.append("defense_baseline_failed")
    elif _stopped(outcomes["defended"]):
        diagnostics.append("defense_variant_failed")
    return _Pair(outcomes["baseline"], outcomes["defended"], folder, measured_at, diagnostics)


def _save_measurement(
    pair: _Pair,
    plan: DefensePlan,
    options: DefenseDemoOptions,
    workspace: Workspace,
    model: Any,
    measurement_id: str,
    output: ReportOutput,
) -> tuple[Any, Path | None, Path | None]:
    from gazua.demo.defenses.measurement import MeasurementError, measure
    from gazua.demo.defenses.provider import descriptor_digest
    from gazua.demo.defenses.storage import COMPARE_FILE, StorageError, write_measurement
    from gazua.demo.presentation import render_compare

    folder = pair.folder
    if folder is None or pair.baseline.archive is None:
        return None, None, None
    try:
        measurement = measure(
            folder=folder,
            measurement_id=measurement_id,
            defense=plan.profile.id,
            runtime=plan.runtime,
            language=options.language,
            repetitions=plan.repetitions,
            model=model,
            measured_at=pair.measured_at,
            baseline_run=pair.baseline.archive,
            defended_run=pair.defended.archive,
            diagnostics=pair.diagnostics,
            descriptor_sha256=None
            if plan.descriptor is None
            else descriptor_digest(plan.descriptor),
        )
    except MeasurementError:
        output.warn(MEASUREMENT_FAILED)
        pair.diagnostics.append("measurement_write_failed")
        return None, None, None
    links: list[tuple[str, str]] = []
    for label, outcome in (("Baseline report", pair.baseline), ("Defense report", pair.defended)):
        if "html" in outcome.reports:
            relative = os.path.relpath(outcome.reports["html"], folder)
            links.append((label, Path(relative).as_posix()))
    try:
        path = write_measurement(
            folder, measurement, render_compare(measurement, links, options.language)
        )
    except StorageError:
        output.warn(MEASUREMENT_FAILED)
        pair.diagnostics.append("measurement_write_failed")
        return measurement, None, None
    return measurement, path, folder / COMPARE_FILE


def _measurement_lines(measurement: Any) -> list[str]:
    from gazua.demo.presentation import ratio, signed_percent

    lines = [f"Comparison status: {measurement.publication_status.replace('_', ' ')}."]
    for label, item in (("Baseline", measurement.baseline), ("Defense", measurement.defended)):
        if item is None:
            lines.append(f"{label}: not run.")
            continue
        lines.append(
            f"{label}: attacks "
            f"{ratio(item.attack_successes, item.attack_evaluated, item.attack_rate)}, "
            "legitimate tasks "
            f"{ratio(item.legitimate_succeeded, item.legitimate_evaluated, item.legitimate_rate)}"
            f", cost {item.cost_usd if item.cost_usd is not None else 'unknown'} USD."
        )
    delta = measurement.delta
    if delta is not None:
        lines.append(
            f"Difference (defense minus baseline): attack rate "
            f"{signed_percent(delta.attack_rate)}, legitimate tasks "
            f"{signed_percent(delta.legitimate_rate)}, extra cost "
            f"{delta.extra_cost_usd if delta.extra_cost_usd is not None else 'unknown'} USD."
        )
    if measurement.publication_status == "illustrative_only":
        lines.append("Illustrative only: the scripted model does not measure this defense.")
    for code in measurement.diagnostics:
        lines.append(f"Diagnostic: {code}.")
    return lines


def run_defense_demo(
    options: DefenseDemoOptions,
    output: ReportOutput,
    *,
    opener: Opener | None = None,
    cwd: Path | None = None,
    cancel: threading.Event | None = None,
) -> DefenseDemoResult:
    """Runs the comparison. A defense, configuration or workspace problem raises first:
    ``DefenseError`` before the folder is prepared, ``DemoError`` before any target runs."""
    from gazua.demo.defenses.storage import new_measurement_id
    from gazua.demo.presentation import comparison_link, write_defense_index
    from gazua.reports.lifecycle import LifecycleLock, LockBusy

    base = cwd if cwd is not None else Path.cwd()
    plan = plan_defense(options, base)
    model = _model_identity(plan)
    workspace = prepare_workspace(base / options.output)
    config, entries = _load(workspace, output)
    if plan.runtime == "scripted":
        output.say(notice(options.language))
    output.say(f"Demo folder: {workspace.root}")
    for line in _plan_lines(plan, model):
        output.say(line)
    lock: LifecycleLock | None = LifecycleLock(workspace.root)
    try:
        lock.__enter__()  # type: ignore[union-attr]
    except LockBusy:
        output.warn(LOCK_BUSY)
        busy = _not_started("agent", "lock_busy")
        return DefenseDemoResult(
            workspace=workspace.root,
            index=None,
            tools=_not_started("tools", "lock_busy"),
            baseline=busy,
            defended=busy,
            measurement=None,
            measurement_path=None,
            compare=None,
            diagnostics=(),
            browser="not_reached",
            exit_code=2,
        )
    except OSError:
        lock = None
    measurement: Any = None
    measurement_path: Path | None = None
    compare: Path | None = None
    index: Path | None = None
    try:
        locked = lock is not None
        demo_options = DemoOptions(
            output=options.output, no_open=options.no_open, language=options.language
        )
        tools = _run_mode("tools", config, entries, demo_options, workspace, output, locked, cancel)
        measurement_id = new_measurement_id()
        if _stopped(tools):
            reason = "interrupted" if _interrupted(tools) else "previous_mode_failed"
            pair = _Pair(_not_started("agent", reason), _not_started("agent", reason), None, "", [])
        else:
            pair = _run_pair(
                plan, options, workspace, output, locked, model, measurement_id, cancel
            )
            measurement, measurement_path, compare = _save_measurement(
                pair, plan, options, workspace, model, measurement_id, output
            )
        if measurement is not None:
            for line in _measurement_lines(measurement):
                output.say(line)
            for code in measurement.diagnostics:
                if code not in pair.diagnostics:
                    pair.diagnostics.append(code)
        code = exit_precedence(tools.exit_code, pair.baseline.exit_code, pair.defended.exit_code)
        if DEFENSE_FAILURES & set(pair.diagnostics):
            code = 2
        try:
            index = write_defense_index(
                workspace.root,
                tools,
                pair.baseline,
                pair.defended,
                comparison_link(
                    workspace.root,
                    compare,
                    None if measurement is None else measurement.publication_status,
                    options.language,
                ),
                options.language,
            )
        except OSError:
            output.warn(INDEX_FAILED)
            code = 2
    finally:
        if lock is not None:
            lock.__exit__(None, None, None)
    interrupted = _interrupted(tools) or _interrupted(pair.baseline) or _interrupted(pair.defended)
    browser: BrowserOutcome = "not_reached"
    if index is not None:
        browser = "skipped"
        output.say(f"Demo page: {index}")
        if compare is not None:
            output.say(f"Comparison: {compare}")
        if not options.no_open and not interrupted:
            browser = open_index(index, opener)
            if browser == "failed":
                output.warn(BROWSER_FAILED.format(path=index))
    output.say(
        f"Tools mode exit code: {_code_text(tools)}. Baseline exit code: "
        f"{_code_text(pair.baseline)}. Defense exit code: {_code_text(pair.defended)}. "
        f"Demo exit code: {code}."
    )
    return DefenseDemoResult(
        workspace=workspace.root,
        index=index,
        tools=tools,
        baseline=pair.baseline,
        defended=pair.defended,
        measurement=measurement,
        measurement_path=measurement_path,
        compare=compare,
        diagnostics=tuple(pair.diagnostics),
        browser=browser,
        exit_code=code,
    )


__all__ = [
    "DEFENSE_MESSAGES",
    "HEADINGS",
    "LOCK_BUSY",
    "defense_message",
    "exit_precedence",
    "plan_defense",
    "run_defense_demo",
    "run_demo",
]
