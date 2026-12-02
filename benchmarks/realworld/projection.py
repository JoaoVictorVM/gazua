"""The public projection: an allowlist of fields, built from the dossier and the run alone.

Nothing private is copied by default. Each public field is named here, counts come from the
run's verdicts and every gap stays visible. A final scan fails closed on anything that looks
like a private identifier, path or contact.
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from pydantic import ValidationError

from . import RealWorldError
from .importing import evidence_problem
from .models import (
    STATEMENT,
    PrivateCase,
    PublicDisclosure,
    PublicEvidence,
    PublicGazua,
    PublicProject,
    PublicResults,
    PublicScope,
    PublicValidation,
    Resolution,
    canonical_json,
    parse_timestamp,
)
from .storage import PROJECTION_NAME, sha256, write_atomic

_PRIVATE_PATTERNS: Final = (
    re.compile(r"case-[0-9a-f]{8,32}"),
    re.compile(r"real-world-private|\.gazua[/\\]"),
    # A drive letter or UNC path, but not the "s://" of a URL scheme.
    re.compile(
        r"(?<![A-Za-z0-9])[A-Za-z]:[\\/](?!/)|\\\\"
        r"|(^|[\s\"'(])/(home|Users|tmp|var|root|runner|private)/"
    ),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|xox[abp]-)"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}"),
)


def private_field_problems(text: str) -> list[str]:
    """Indexes of the private patterns found in a public text; empty when it is clean."""
    return [str(index) for index, pattern in enumerate(_PRIVATE_PATTERNS) if pattern.search(text)]


def gaps_of(case: PrivateCase) -> list[str]:
    """Declared gaps, the benchmark's own gaps and the states nobody could prove either way."""
    results = case.results
    total = results.attack_scenarios
    gaps = [f"Not tested: {item}" for item in case.scope.not_tested]
    gaps += [f"Self-test benchmark: {item}" for item in case.benchmark.gaps]
    states = results.states
    if states.not_tested:
        gaps.append(f"{states.not_tested} of {total} attack scenarios were not tested.")
    if states.conditional_risk:
        gaps.append(f"{states.conditional_risk} of {total} attack scenarios stay conditional risk.")
    if states.not_applicable:
        gaps.append(f"{states.not_applicable} of {total} attack scenarios were not applicable.")
    untested_tasks = results.legitimate_total - results.legitimate_evaluated
    if untested_tasks:
        gaps.append(
            f"{untested_tasks} of {results.legitimate_total} legitimate tasks were not tested."
        )
    return gaps


def build_projection(
    folder: Path,
    case: PrivateCase,
    *,
    public_id: str,
    name: str,
    resolution: Resolution,
    public_reference: str | None,
    published_on: date,
) -> PublicValidation:
    if case.execution.redaction != "masked":
        raise RealWorldError("realworld_run_unredacted", case.case_id)
    if case.disclosure is None:
        raise RealWorldError("realworld_disclosure_missing", case.case_id)
    problem = evidence_problem(folder, case)
    if problem is not None:
        raise RealWorldError(problem, case.case_id)
    if public_reference is not None and (
        urlsplit(public_reference).hostname != urlsplit(case.target.repository).hostname
    ):
        raise RealWorldError("realworld_private_field", case.case_id)

    results = case.results
    states = results.states
    try:
        projection = PublicValidation(
            schema_version=1,
            case_id=public_id,
            project=PublicProject(
                name=name,
                repository=case.target.repository,
                commit=case.target.commit,
                release=case.target.release,
            ),
            gazua=PublicGazua(
                version=case.execution.gazua_version,
                commit=case.execution.gazua_commit,
                catalog_release=case.execution.catalog_release,
                adapter=case.execution.adapter,
                model=case.execution.model,
            ),
            scope=PublicScope(
                languages=list(case.scope.languages),
                molds=list(results.molds),
                attack_scenarios=results.attack_scenarios,
                repetitions=results.repetitions,
                legitimate_tasks=results.legitimate_total,
                not_tested=list(case.scope.not_tested),
            ),
            results=PublicResults(
                findings=results.findings,
                finding_scenarios=states.finding,
                tested_scenarios=states.finding + states.resisted,
                states=states,
                by_damage=list(results.by_damage),
                legitimate_passed=results.legitimate_passed,
                legitimate_evaluated=results.legitimate_evaluated,
                legitimate_total=results.legitimate_total,
            ),
            disclosure=PublicDisclosure(
                disclosed_on=parse_timestamp(case.disclosure.disclosed_at).date().isoformat(),
                published_on=published_on.isoformat(),
                resolution=resolution,
                public_reference=public_reference,
            ),
            gaps=gaps_of(case),
            evidence=PublicEvidence(
                private_run_sha256=case.execution.run_sha256,
                benchmark_sha256=case.benchmark.sha256,
            ),
            statement=STATEMENT,
        )
    except ValidationError:
        raise RealWorldError("realworld_projection_invalid", case.case_id) from None
    if private_field_problems(canonical_json(projection).decode("utf-8")):
        raise RealWorldError("realworld_private_field", case.case_id)
    return projection


def write_candidate(folder: Path, projection: PublicValidation) -> str:
    """Saves the candidate beside the dossier and returns the digest a person approves."""
    content = canonical_json(projection)
    write_atomic(folder, PROJECTION_NAME, content)
    return sha256(content)
