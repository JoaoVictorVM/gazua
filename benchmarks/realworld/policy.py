"""Case states, the disclosure window and the gates that only a person can pass.

Time alone can make a case eligible, never approved or published. Every function here is pure:
it reads a case and an instant and answers with a closed code or nothing.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Final

from .models import (
    WAIT_DAYS,
    CaseState,
    DisclosureRecord,
    PrivateCase,
    parse_day,
    parse_timestamp,
)

ALLOWED: Final[dict[CaseState, frozenset[CaseState]]] = {
    "prepared": frozenset({"observed", "withdrawn"}),
    "observed": frozenset({"disclosed", "withdrawn"}),
    "disclosed": frozenset({"fix_available", "eligible_after_wait", "approved", "withdrawn"}),
    "fix_available": frozenset({"eligible_after_wait", "approved", "withdrawn"}),
    "eligible_after_wait": frozenset({"fix_available", "approved", "withdrawn"}),
    # A changed projection needs a new approval of its own digest.
    "approved": frozenset({"approved", "published", "withdrawn"}),
    "published": frozenset(),
    "withdrawn": frozenset(),
}
HUMAN_ONLY: Final[frozenset[CaseState]] = frozenset(
    {"disclosed", "approved", "published", "withdrawn"}
)
_DISCLOSED: Final[frozenset[CaseState]] = frozenset(
    {"disclosed", "fix_available", "eligible_after_wait"}
)


def transition_problem(before: CaseState, after: CaseState) -> str | None:
    if after not in ALLOWED[before]:
        return "realworld_transition_refused"
    return None


def eligible_at(disclosure: DisclosureRecord) -> datetime:
    """The first instant a case is eligible by waiting: 90 full days plus one short extension."""
    days = WAIT_DAYS + disclosure.extension_days
    return parse_timestamp(disclosure.disclosed_at) + timedelta(days=days)


def automatic_state(case: PrivateCase, now: datetime) -> CaseState:
    """The state the clock alone can reach. It never approves or publishes."""
    if (
        case.state in ("disclosed", "eligible_after_wait")
        and case.disclosure is not None
        and now >= eligible_at(case.disclosure)
    ):
        return "eligible_after_wait"
    return case.state


def approval_problem(case: PrivateCase, now: datetime) -> str | None:
    """Why a person may not approve a projection of this case yet, or nothing."""
    if case.state in ("published", "withdrawn"):
        return "realworld_case_closed"
    if case.disclosure is None or case.state not in (*_DISCLOSED, "approved"):
        return "realworld_disclosure_missing"
    review = case.target
    if not (
        review.security_policy_reviewed
        and review.contribution_rules_reviewed
        and review.model_terms_reviewed
    ):
        return "realworld_target_not_reviewed"
    if case.execution.redaction != "masked":
        return "realworld_run_unredacted"
    if not case.benchmark.validated(case.execution.gazua_commit, case.execution.catalog_release):
        return "realworld_benchmark_missing"
    disclosure = case.disclosure
    waited = now >= eligible_at(disclosure)
    if case.results.findings:
        if disclosure.fix_available_at is None and not waited:
            return "realworld_wait_active"
    elif not disclosure.maintainer_consent and not waited:
        # The bare name of a clean case can still reveal research in progress.
        return "realworld_wait_active"
    return None


def publication_problem(case: PrivateCase, projection_sha256: str, today: date) -> str | None:
    """Why the approved projection may not be published today, or nothing."""
    if case.state == "withdrawn":
        return "realworld_case_closed"
    if case.approval is None or case.state not in ("approved", "published"):
        return "realworld_approval_missing"
    if case.approval.projection_sha256 != projection_sha256:
        return "realworld_projection_changed"
    # The gates are checked again as they stood when the person approved.
    approved_at = parse_timestamp(case.approval.approved_at)
    problem = approval_problem(case.model_copy(update={"state": "approved"}), approved_at)
    if problem is not None:
        return problem
    disclosure = case.disclosure
    embargo = disclosure.embargo_until if disclosure is not None else None
    if embargo is not None and today < parse_day(embargo):
        return "realworld_embargo_active"
    return None
