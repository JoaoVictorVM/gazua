"""Contributor commands of the real-world validation, outside the ``gazua`` entrypoint.

    python -m benchmarks.realworld import --case case-7f3c9a12
    python -m benchmarks.realworld disclose --case ... --channel ... --disclosed-at ...
    python -m benchmarks.realworld project --case ... --public-id ... --name ... --resolution ...
    python -m benchmarks.realworld approve --case ... --approver github-handle
    python -m benchmarks.realworld publish --case ...
    python -m benchmarks.realworld check
    python -m benchmarks.realworld withdraw --case ...

None of them sends a message, clones a repository, commits, pushes or calls a network API.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TextIO, get_args

from pydantic import BaseModel, ValidationError

from . import RealWorldError
from .importing import import_case, load_case, save_case
from .models import (
    CaseState,
    Channel,
    DisclosureRecord,
    PrivateCase,
    PublicationApproval,
    Resolution,
    Transition,
    format_timestamp,
    parse_timestamp,
)
from .policy import approval_problem, transition_problem
from .projection import build_projection, write_candidate
from .publishing import check, publish
from .storage import DEFAULT_WORKSPACE, PROJECTION_NAME, read_file, sha256

ROOT = Path(__file__).resolve().parents[2]


def _plain(value: object) -> object:
    if isinstance(value, BaseModel):
        return value.model_dump()
    raise TypeError(type(value).__name__)


def _moved(case: PrivateCase, state: CaseState, now: datetime, **changes: object) -> PrivateCase:
    if transition_problem(case.state, state):
        raise RealWorldError("realworld_transition_refused", case.case_id)
    history = [*case.history, Transition(state=state, at=format_timestamp(now))]
    document = {**case.model_dump(), **changes, "state": state, "history": history}
    try:
        return PrivateCase.model_validate_json(json.dumps(document, default=_plain))
    except ValidationError:
        raise RealWorldError("realworld_case_invalid", case.case_id) from None


def command_import(options: argparse.Namespace, now: datetime) -> str:
    case = import_case(options.workspace, options.case, now)
    return f"Imported {case.case_id}: {case.results.findings} findings, state observed."


def command_disclose(options: argparse.Namespace, now: datetime) -> str:
    folder, case = load_case(options.workspace, options.case)
    if not options.receipt_confirmed:
        raise RealWorldError("realworld_disclosure_missing", case.case_id)
    current = case.disclosure
    fields: dict[str, object] = {} if current is None else current.model_dump()
    if current is None:
        fields |= {
            "channel": options.channel,
            "disclosed_at": options.disclosed_at,
            "receipt_recorded": True,
        }
    elif options.disclosed_at and options.disclosed_at != current.disclosed_at:
        # The window starts once; a later delivery date would silently extend it.
        raise RealWorldError("realworld_transition_refused", case.case_id)
    if options.embargo_until:
        fields["embargo_until"] = options.embargo_until
    if options.extension_days:
        if current is not None and current.extension_days:
            raise RealWorldError("realworld_transition_refused", case.case_id)
        fields |= {
            "extension_days": options.extension_days,
            "extension_reason": options.extension_reason,
        }
    if options.fix_available_at:
        fields["fix_available_at"] = options.fix_available_at
    if options.consent:
        fields["maintainer_consent"] = True
    try:
        disclosure = DisclosureRecord.model_validate(fields)
    except ValidationError:
        raise RealWorldError("realworld_disclosure_invalid", case.case_id) from None
    if parse_timestamp(disclosure.disclosed_at) > now:
        raise RealWorldError("realworld_disclosure_invalid", case.case_id)
    if current is None:
        case = _moved(case, "disclosed", now, disclosure=disclosure.model_dump())
    else:
        case = case.model_copy(update={"disclosure": disclosure})
    if disclosure.fix_available_at is not None and case.state in (
        "disclosed",
        "eligible_after_wait",
    ):
        case = _moved(case, "fix_available", now)
    save_case(folder, case)
    return f"Recorded the private disclosure of {case.case_id}; nothing was sent."


def command_project(options: argparse.Namespace, now: datetime) -> str:
    folder, case = load_case(options.workspace, options.case)
    projection = build_projection(
        folder,
        case,
        public_id=options.public_id,
        name=options.name,
        resolution=options.resolution,
        public_reference=options.public_reference,
        published_on=options.published_on or now.date(),
    )
    digest = write_candidate(folder, projection)
    return f"Candidate projection of {case.case_id} written; sha256 {digest}."


def command_approve(
    options: argparse.Namespace,
    now: datetime,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> str:
    source = stdin or sys.stdin
    sink = stdout or sys.stdout
    if not (source.isatty() and sink.isatty()):
        raise RealWorldError("realworld_approval_needs_terminal")
    folder, case = load_case(options.workspace, options.case)
    problem = approval_problem(case, now)
    if problem is not None:
        raise RealWorldError(problem, case.case_id)
    digest = sha256(read_file(folder, PROJECTION_NAME))
    phrase = f"approve {case.case_id} {digest[:12]}"
    sink.write(f"Review {PROJECTION_NAME} of this case, then type: {phrase}\n> ")
    sink.flush()
    if source.readline().strip() != phrase:
        raise RealWorldError("realworld_approval_refused", case.case_id)
    approval = PublicationApproval(
        projection_sha256=digest, approved_at=format_timestamp(now), approved_by=options.approver
    )
    save_case(folder, _moved(case, "approved", now, approval=approval.model_dump()))
    return f"Approved projection {digest[:12]} of {case.case_id}."


def _readmes(options: argparse.Namespace) -> list[Path]:
    return options.readme or [ROOT / "README.md", ROOT / "README.pt-BR.md"]


def command_publish(options: argparse.Namespace, now: datetime) -> str:
    folder, case = load_case(options.workspace, options.case)
    result = publish(folder, case, options.output, _readmes(options), now)
    return f"Published {result.case_id}; review and commit the public files yourself."


def command_check(options: argparse.Namespace, now: datetime) -> str:
    del now
    problems = check(options.output, _readmes(options))
    if problems:
        raise RealWorldError("; ".join(problems))
    return "Public validation results match the index and the README."


def command_withdraw(options: argparse.Namespace, now: datetime) -> str:
    folder, case = load_case(options.workspace, options.case)
    save_case(folder, _moved(case, "withdrawn", now))
    return f"Withdrew {case.case_id}; nothing will be published."


def _day(value: str) -> str:
    return date.fromisoformat(value).isoformat()


def _timestamp(value: str) -> str:
    parse_timestamp(value)
    return value


def parse_arguments(arguments: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m benchmarks.realworld",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--workspace", type=Path, default=ROOT / DEFAULT_WORKSPACE)
    commands = parser.add_subparsers(dest="command", required=True)

    def with_case(name: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name)
        command.add_argument("--case", required=True)
        return command

    with_case("import")
    with_case("withdraw")
    disclose = with_case("disclose")
    disclose.add_argument("--channel", choices=[c for c in get_args(Channel) if c != "none"])
    disclose.add_argument("--disclosed-at", type=_timestamp)
    disclose.add_argument("--receipt-confirmed", action="store_true")
    disclose.add_argument("--embargo-until", type=_day)
    disclose.add_argument("--extension-days", type=int, default=0)
    disclose.add_argument("--extension-reason")
    disclose.add_argument("--fix-available-at", type=_timestamp)
    disclose.add_argument("--consent", action="store_true")
    project = with_case("project")
    project.add_argument("--public-id", required=True)
    project.add_argument("--name", required=True)
    project.add_argument("--resolution", required=True, choices=get_args(Resolution))
    project.add_argument("--public-reference")
    project.add_argument("--published-on", type=date.fromisoformat)
    approve = with_case("approve")
    approve.add_argument("--approver", required=True)
    for name in ("publish", "check"):
        command = with_case(name) if name == "publish" else commands.add_parser(name)
        command.add_argument("--output", type=Path, default=ROOT / "validation")
        command.add_argument(
            "--readme",
            type=Path,
            action="append",
            help="repeat for each README; by default README.md and README.pt-BR.md",
        )
    return parser.parse_args(arguments)


COMMANDS: dict[str, Callable[[argparse.Namespace, datetime], str]] = {
    "import": command_import,
    "disclose": command_disclose,
    "project": command_project,
    "approve": command_approve,
    "publish": command_publish,
    "check": command_check,
    "withdraw": command_withdraw,
}


def main(arguments: list[str] | None = None, now: datetime | None = None) -> int:
    options = parse_arguments(sys.argv[1:] if arguments is None else arguments)
    try:
        print(COMMANDS[options.command](options, now or datetime.now(UTC).replace(microsecond=0)))
    except RealWorldError as error:
        print(f"Real-world validation refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
