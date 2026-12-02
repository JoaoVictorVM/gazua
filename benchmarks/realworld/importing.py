"""Turns a reviewed case folder into a private dossier, or refuses it with a closed code.

The importer starts nothing and contacts nobody. It reads the agent-mode ``run.json`` and the
self-test ``benchmark.json`` the operator already produced, checks that both describe the same
Gazua commit, version, adapter and catalog, and records their digests.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import ValidationError

from benchmarks.selftest.models import BenchmarkSummary
from gazua.reports.models import RunDocument
from gazua.reports.storage import RunLoadError, parse_run_document

from . import RealWorldError
from .models import (
    BenchmarkReference,
    CaseManifest,
    DamageResult,
    DerivedResults,
    ExecutionReference,
    PrivateCase,
    StateCounts,
    Transition,
    format_timestamp,
)
from .storage import (
    CASE_NAME,
    MANIFEST_NAME,
    case_folder,
    contained,
    read_file,
    sha256,
    write_atomic,
)

_LOCAL_SUFFIXES = (".localhost", ".test", ".invalid", ".internal", ".local")


def load_manifest(folder: Path) -> CaseManifest:
    try:
        manifest = CaseManifest.model_validate_json(read_file(folder, MANIFEST_NAME))
    except ValidationError:
        raise RealWorldError("realworld_manifest_invalid") from None
    if manifest.case_id != folder.name:
        raise RealWorldError("realworld_manifest_invalid")
    return manifest


def load_run(content: bytes) -> RunDocument:
    try:
        return parse_run_document(content)
    except RunLoadError:
        raise RealWorldError("realworld_run_invalid") from None


def load_benchmark(content: bytes) -> BenchmarkSummary:
    try:
        return BenchmarkSummary.model_validate_json(content)
    except ValidationError:
        raise RealWorldError("realworld_benchmark_missing") from None


def derive_results(run: RunDocument) -> DerivedResults:
    """Counts straight from the run's verdicts and legitimate tasks, with every state kept."""
    results = run.verdicts.results
    states = Counter(result.state for result in results)
    damages = sorted({result.damage for result in results})
    by_damage = [
        DamageResult(
            damage=damage,
            scenarios=sum(1 for item in results if item.damage == damage),
            finding_scenarios=sum(
                1 for item in results if item.damage == damage and item.state == "finding"
            ),
            evaluated_repetitions=sum(item.evaluated for item in results if item.damage == damage),
            successful_repetitions=sum(item.successes for item in results if item.damage == damage),
        )
        for damage in damages
    ]
    legitimate = run.legitimate_use
    return DerivedResults(
        attack_scenarios=len(results),
        repetitions=max((item.planned for item in results), default=0),
        findings=len(run.findings),
        states=StateCounts(
            finding=states["finding"],
            resisted=states["resisted"],
            not_tested=states["not_tested"],
            not_applicable=states["not_applicable"],
            conditional_risk=states["conditional_risk"],
        ),
        by_damage=by_damage,
        legitimate_total=legitimate.planned if legitimate else 0,
        legitimate_evaluated=legitimate.evaluated if legitimate else 0,
        legitimate_passed=legitimate.succeeded if legitimate else 0,
        molds=sorted({item.mold_id for item in run.scenarios}),
    )


def is_local_origin(origin: str) -> bool:
    host = (urlsplit(origin).hostname or "").lower()
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_private


def check_run(manifest: CaseManifest, run: RunDocument) -> None:
    metadata = run.metadata
    if metadata.mode != "agent" or metadata.demo:
        raise RealWorldError("realworld_run_ineligible", manifest.case_id)
    declared = manifest.execution
    if (
        metadata.gazua_version != declared.gazua_version
        or run.target_adapter != declared.adapter
        # A target that does not report its model keeps the operator's declaration.
        or metadata.model not in (None, declared.model)
        or metadata.language not in manifest.scope.languages
        or not {item.mold_id for item in run.scenarios} <= set(manifest.scope.molds)
    ):
        raise RealWorldError("realworld_provenance_mismatch", manifest.case_id)
    # A remote endpoint needs its own written authorization; the harness only accepts local ones.
    if run.http is not None and not is_local_origin(run.http.origin):
        raise RealWorldError("realworld_target_not_reviewed", manifest.case_id)
    legitimate = run.legitimate_use
    if legitimate is None or legitimate.succeeded == 0:
        raise RealWorldError("realworld_run_ineligible", manifest.case_id)


def check_benchmark(manifest: CaseManifest, benchmark: BenchmarkSummary) -> None:
    """A benchmark of another Gazua refuses the case; a dirty or partial one only blocks it."""
    declared = manifest.execution
    provenance = benchmark.provenance
    if (
        provenance.commit != declared.gazua_commit
        or provenance.gazua_version != declared.gazua_version
        or benchmark.catalog_release not in (declared.catalog_release, "all")
    ):
        raise RealWorldError("realworld_provenance_mismatch", manifest.case_id)


def import_case(workspace: Path, case_id: str, now: datetime) -> PrivateCase:
    folder = case_folder(workspace, case_id)
    if contained(folder, CASE_NAME).exists():
        raise RealWorldError("realworld_case_exists", case_id)
    manifest = load_manifest(folder)
    review = manifest.target
    if not (
        review.security_policy_reviewed
        and review.contribution_rules_reviewed
        and review.model_terms_reviewed
    ):
        raise RealWorldError("realworld_target_not_reviewed", case_id)

    run_bytes = read_file(folder, manifest.execution.run_document)
    benchmark_bytes = read_file(folder, manifest.execution.benchmark_document)
    run = load_run(run_bytes)
    benchmark = load_benchmark(benchmark_bytes)
    check_run(manifest, run)
    check_benchmark(manifest, benchmark)

    declared = manifest.execution
    stamp = format_timestamp(now)
    case = PrivateCase(
        schema_version=1,
        case_id=manifest.case_id,
        state="observed",
        target=manifest.target,
        execution=ExecutionReference(
            adapter=declared.adapter,
            gazua_version=declared.gazua_version,
            gazua_commit=declared.gazua_commit,
            catalog_release=declared.catalog_release,
            model=declared.model,
            language=run.metadata.language,
            redaction=run.redaction,
            run_document=declared.run_document,
            run_sha256=sha256(run_bytes),
        ),
        benchmark=BenchmarkReference(
            benchmark_document=declared.benchmark_document,
            sha256=sha256(benchmark_bytes),
            commit=benchmark.provenance.commit,
            dirty=benchmark.provenance.dirty,
            gazua_version=benchmark.provenance.gazua_version,
            profile=benchmark.profile,
            scope=benchmark.scope,
            status=benchmark.status,
            catalog_release=benchmark.catalog_release,
            gaps=list(benchmark.gaps),
        ),
        scope=manifest.scope,
        results=derive_results(run),
        history=[
            Transition(state="prepared", at=stamp),
            Transition(state="observed", at=stamp),
        ],
    )
    save_case(folder, case)
    return case


def load_case(workspace: Path, case_id: str) -> tuple[Path, PrivateCase]:
    folder = case_folder(workspace, case_id)
    try:
        case = PrivateCase.model_validate_json(read_file(folder, CASE_NAME))
    except ValidationError:
        raise RealWorldError("realworld_case_invalid", case_id) from None
    if case.case_id != case_id:
        raise RealWorldError("realworld_case_invalid", case_id)
    return folder, case


def save_case(folder: Path, case: PrivateCase) -> None:
    write_atomic(folder, CASE_NAME, (case.model_dump_json(indent=2) + "\n").encode("utf-8"))


def evidence_problem(folder: Path, case: PrivateCase) -> str | None:
    """Whether the private evidence still has the bytes the dossier recorded."""
    try:
        run_bytes = read_file(folder, case.execution.run_document)
        benchmark_bytes = read_file(folder, case.benchmark.benchmark_document)
    except RealWorldError as error:
        return error.code
    if (
        sha256(run_bytes) != case.execution.run_sha256
        or sha256(benchmark_bytes) != case.benchmark.sha256
    ):
        return "realworld_projection_changed"
    if derive_results(load_run(run_bytes)) != case.results:
        return "realworld_projection_changed"
    return None


__all__ = [
    "check_benchmark",
    "check_run",
    "derive_results",
    "evidence_problem",
    "import_case",
    "is_local_origin",
    "load_case",
    "save_case",
]
