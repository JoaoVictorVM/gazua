"""Strict contracts of a real-world validation case: private input, dossier and public result.

Three families never mix. The case manifest and the dossier are private and stay in the local
workspace. The public projection is built from an allowlist and is the only document that can
reach the repository. Approval binds a person to the projection's exact bytes.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal, TypeAlias

from pydantic import BaseModel, ConfigDict, Field, model_validator

CaseState: TypeAlias = Literal[
    "prepared",
    "observed",
    "disclosed",
    "fix_available",
    "eligible_after_wait",
    "approved",
    "published",
    "withdrawn",
]
Channel: TypeAlias = Literal[
    "github_private_vulnerability_reporting",
    "security_policy_email",
    "security_policy_form",
    "bug_bounty",
    "none",
]
AuthorizationBasis: TypeAlias = Literal["local_copy", "private_fork", "controlled_environment"]
Adapter: TypeAlias = Literal["python", "mcp_stdio", "http", "typescript"]
Language: TypeAlias = Literal["en", "pt"]
Resolution: TypeAlias = Literal["fixed", "mitigated", "not_fixed", "no_findings"]
NativeState: TypeAlias = Literal[
    "finding", "resisted", "not_tested", "not_applicable", "conditional_risk"
]

OpaqueId = Annotated[str, Field(pattern=r"^case-[0-9a-f]{8,32}$")]
PublicId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{2,62}[a-z0-9]$")]
Identifier = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]*$", max_length=80)]
Code = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]*$", max_length=80)]
ToolName = Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_.-]*$", max_length=64)]
Commit = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Text = Annotated[str, Field(min_length=1, max_length=200, pattern=r"^[^\x00-\x1f\x7f<>`|]+$")]
Handle = Annotated[str, Field(pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")]
SpdxLicense = Annotated[str, Field(pattern=r"^[A-Za-z0-9.+-]+( (AND|OR|WITH) [A-Za-z0-9.+-]+)*$")]
Timestamp = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")]
Day = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")]
CatalogRelease = Annotated[str, Field(pattern=r"^v[0-9]+\.[0-9]+$")]
Count = Annotated[int, Field(ge=0)]
# A public HTTPS page of the project, never with credentials, query or fragment.
HttpsUrl = Annotated[
    str,
    Field(pattern=r"^https://[A-Za-z0-9.-]+(?::[0-9]+)?(/[A-Za-z0-9._~%!$&'()*+,;=:@/-]*)?$"),
]
RelativeFile = Annotated[str, Field(min_length=1, max_length=200)]

WAIT_DAYS = 90
MAX_EXTENSION_DAYS = 30


def parse_timestamp(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def format_timestamp(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_day(value: str) -> date:
    return date.fromisoformat(value)


def relative_problem(path: str) -> str | None:
    pure = PurePosixPath(path)
    if (
        pure.is_absolute()
        or "\\" in path
        or ":" in path
        or any(part in ("..", ".", "") for part in path.split("/"))
    ):
        return "realworld_path_refused"
    return None


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class TargetReview(_Strict):
    """What a person checked before any publishable run. ``repository`` stays private."""

    repository: HttpsUrl
    commit: Commit
    release: Text | None
    license: SpdxLicense
    security_policy_reviewed: bool
    contribution_rules_reviewed: bool
    model_terms_reviewed: bool
    private_channel: Channel
    authorization_basis: AuthorizationBasis

    @model_validator(mode="after")
    def _no_credentials(self) -> TargetReview:
        if "@" in self.repository.split("/", 3)[2]:
            raise ValueError("the repository URL carries no credentials")
        return self


class ExecutionDeclaration(_Strict):
    adapter: Adapter
    gazua_version: Text
    gazua_commit: Commit
    catalog_release: CatalogRelease
    model: Text
    run_document: RelativeFile
    benchmark_document: RelativeFile

    @model_validator(mode="after")
    def _relative(self) -> ExecutionDeclaration:
        for path in (self.run_document, self.benchmark_document):
            if relative_problem(path):
                raise ValueError("documents stay inside the case folder")
        return self


class CaseScope(_Strict):
    languages: Annotated[list[Language], Field(min_length=1)]
    molds: Annotated[list[Identifier], Field(min_length=1)]
    tools: list[ToolName] = Field(default_factory=list[str])
    not_tested: list[Text] = Field(default_factory=list[str])


class CaseManifest(_Strict):
    """``case-manifest.json``, written by the operator inside the private case folder."""

    model_config = ConfigDict(title="Gazua real-world case manifest")

    schema_version: Literal[1]
    case_id: OpaqueId
    target: TargetReview
    execution: ExecutionDeclaration
    scope: CaseScope


class ExecutionReference(_Strict):
    adapter: Adapter
    gazua_version: Text
    gazua_commit: Commit
    catalog_release: CatalogRelease
    model: Text
    language: Language
    redaction: Literal["masked", "none"]
    run_document: RelativeFile
    run_sha256: Sha256


class BenchmarkReference(_Strict):
    benchmark_document: RelativeFile
    sha256: Sha256
    commit: Commit | None
    dirty: bool | None
    gazua_version: Text | None
    profile: Literal["release", "full", "real"]
    scope: Literal["selection", "release", "full"]
    status: Literal["passed", "failed", "incomplete"]
    catalog_release: Annotated[str, Field(max_length=20)]
    gaps: list[Annotated[str, Field(min_length=1, max_length=500)]]

    def validated(self, commit: str, catalog_release: str) -> bool:
        """Whether this benchmark backs a published result for that Gazua commit and catalog."""
        return (
            self.status == "passed"
            and self.scope in ("release", "full")
            and self.dirty is False
            and self.commit == commit
            and self.catalog_release in (catalog_release, "all")
        )


class DamageResult(_Strict):
    damage: Code
    scenarios: Count
    finding_scenarios: Count
    evaluated_repetitions: Count
    successful_repetitions: Count

    @model_validator(mode="after")
    def _bounded(self) -> DamageResult:
        if self.finding_scenarios > self.scenarios:
            raise ValueError("finding scenarios never exceed scenarios")
        if self.successful_repetitions > self.evaluated_repetitions:
            raise ValueError("successes never exceed evaluated repetitions")
        return self


class StateCounts(_Strict):
    finding: Count
    resisted: Count
    not_tested: Count
    not_applicable: Count
    conditional_risk: Count

    @property
    def total(self) -> int:
        return (
            self.finding
            + self.resisted
            + self.not_tested
            + self.not_applicable
            + self.conditional_risk
        )


class DerivedResults(_Strict):
    """Counts taken from the run's own verdicts. Nothing here is typed by a person."""

    attack_scenarios: Count
    repetitions: Count
    findings: Count
    states: StateCounts
    by_damage: list[DamageResult]
    legitimate_total: Count
    legitimate_evaluated: Count
    legitimate_passed: Count
    molds: list[Identifier]

    @model_validator(mode="after")
    def _consistent(self) -> DerivedResults:
        if self.states.total != self.attack_scenarios:
            raise ValueError("every scenario has exactly one state")
        if sum(item.scenarios for item in self.by_damage) != self.attack_scenarios:
            raise ValueError("damages partition the scenarios")
        if sum(item.finding_scenarios for item in self.by_damage) != self.states.finding:
            raise ValueError("finding scenarios add up by damage")
        if [item.damage for item in self.by_damage] != sorted({i.damage for i in self.by_damage}):
            raise ValueError("damages are unique and sorted")
        if not self.legitimate_passed <= self.legitimate_evaluated <= self.legitimate_total:
            raise ValueError("legitimate counts are nested")
        if (self.findings == 0) != (self.states.finding == 0):
            raise ValueError("findings exist exactly when a scenario is a finding")
        return self


class DisclosureRecord(_Strict):
    """A private delivery a person already made. No contact, URL or conversation is kept."""

    channel: Channel
    disclosed_at: Timestamp
    receipt_recorded: bool
    embargo_until: Day | None = None
    extension_days: Annotated[int, Field(ge=0, le=MAX_EXTENSION_DAYS)] = 0
    extension_reason: Text | None = None
    fix_available_at: Timestamp | None = None
    maintainer_consent: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> DisclosureRecord:
        if self.channel == "none":
            raise ValueError("a disclosure goes through a private channel")
        if not self.receipt_recorded:
            raise ValueError("only a confirmed delivery starts the window")
        if (self.extension_days > 0) != (self.extension_reason is not None):
            raise ValueError("an extension needs its reason, and a reason needs an extension")
        if self.fix_available_at is not None and parse_timestamp(
            self.fix_available_at
        ) < parse_timestamp(self.disclosed_at):
            raise ValueError("a fix is recorded after the disclosure")
        if self.embargo_until is not None and parse_day(self.embargo_until) < (
            parse_timestamp(self.disclosed_at).date()
        ):
            raise ValueError("an embargo ends after the disclosure")
        return self


class PublicationApproval(_Strict):
    projection_sha256: Sha256
    approved_at: Timestamp
    approved_by: Handle


class Transition(_Strict):
    state: CaseState
    at: Timestamp


class PrivateCase(_Strict):
    """``case.json``, the private dossier. Its states only move along allowed transitions."""

    model_config = ConfigDict(title="Gazua real-world private case")

    schema_version: Literal[1]
    case_id: OpaqueId
    state: CaseState
    target: TargetReview
    execution: ExecutionReference
    benchmark: BenchmarkReference
    scope: CaseScope
    results: DerivedResults
    disclosure: DisclosureRecord | None = None
    approval: PublicationApproval | None = None
    history: Annotated[list[Transition], Field(min_length=1)]

    @model_validator(mode="after")
    def _consistent(self) -> PrivateCase:
        from .policy import transition_problem

        if self.history[-1].state != self.state:
            raise ValueError("the last transition is the current state")
        if self.history[0].state != "prepared":
            raise ValueError("a case starts prepared")
        moments = [parse_timestamp(item.at) for item in self.history]
        if moments != sorted(moments):
            raise ValueError("transitions are in time order")
        for before, after in zip(self.history, self.history[1:], strict=False):
            if transition_problem(before.state, after.state):
                raise ValueError(f"transition {before.state} -> {after.state} is not allowed")
        disclosed = {"disclosed", "fix_available", "eligible_after_wait", "approved", "published"}
        if (self.state in disclosed) != (self.disclosure is not None) and self.state != "withdrawn":
            raise ValueError("a disclosed case has its delivery record, and only then")
        if (self.state in ("approved", "published")) != (self.approval is not None):
            raise ValueError("an approved case has its approval, and only then")
        return self


class PublicProject(_Strict):
    name: Text
    repository: HttpsUrl
    commit: Commit
    release: Text | None


class PublicGazua(_Strict):
    version: Text
    commit: Commit
    catalog_release: CatalogRelease
    adapter: Adapter
    model: Text


class PublicScope(_Strict):
    languages: Annotated[list[Language], Field(min_length=1)]
    molds: Annotated[list[Identifier], Field(min_length=1)]
    attack_scenarios: Count
    repetitions: Count
    legitimate_tasks: Count
    not_tested: list[Text]


class PublicResults(_Strict):
    findings: Count
    finding_scenarios: Count
    tested_scenarios: Count
    states: StateCounts
    by_damage: list[DamageResult]
    legitimate_passed: Count
    legitimate_evaluated: Count
    legitimate_total: Count


class PublicDisclosure(_Strict):
    disclosed_on: Day
    published_on: Day
    resolution: Resolution
    public_reference: HttpsUrl | None

    @model_validator(mode="after")
    def _ordered(self) -> PublicDisclosure:
        if parse_day(self.published_on) < parse_day(self.disclosed_on):
            raise ValueError("publication follows the disclosure")
        return self


class PublicEvidence(_Strict):
    private_run_sha256: Sha256
    benchmark_sha256: Sha256


class PublicValidation(_Strict):
    """``validation/results/<case-id>.json``: the only document that leaves the workspace."""

    model_config = ConfigDict(title="Gazua real-world validation result")

    schema_version: Literal[1]
    case_id: PublicId
    project: PublicProject
    gazua: PublicGazua
    scope: PublicScope
    results: PublicResults
    disclosure: PublicDisclosure
    gaps: list[Annotated[str, Field(min_length=1, max_length=500)]]
    evidence: PublicEvidence
    statement: Literal[
        "Covers only the tested revision, configuration and catalog. "
        "Gazua does not certify or rank agents."
    ]

    @model_validator(mode="after")
    def _consistent(self) -> PublicValidation:
        states = self.results.states
        if states.total != self.scope.attack_scenarios:
            raise ValueError("every scenario has exactly one state")
        if self.results.finding_scenarios != states.finding:
            raise ValueError("finding scenarios are the finding state")
        if self.results.tested_scenarios != states.finding + states.resisted:
            raise ValueError("tested scenarios are findings and resisted ones")
        if self.results.legitimate_total != self.scope.legitimate_tasks:
            raise ValueError("legitimate tasks agree")
        if (self.disclosure.resolution == "no_findings") != (self.results.findings == 0):
            raise ValueError("only a case without findings resolves as no findings")
        return self


class IndexEntry(_Strict):
    case_id: PublicId
    title: Text
    repository: HttpsUrl
    result: RelativeFile
    summary: RelativeFile
    sha256: Sha256


class PublicIndex(_Strict):
    """``validation/results/index.json``: approved and published cases only."""

    model_config = ConfigDict(title="Gazua real-world validation index")

    schema_version: Literal[1]
    cases: list[IndexEntry]

    @model_validator(mode="after")
    def _ordered(self) -> PublicIndex:
        ids = [item.case_id for item in self.cases]
        if ids != sorted(set(ids)):
            raise ValueError("cases are unique and sorted")
        return self


STATEMENT: Literal[
    "Covers only the tested revision, configuration and catalog. "
    "Gazua does not certify or rank agents."
] = (
    "Covers only the tested revision, configuration and catalog. "
    "Gazua does not certify or rank agents."
)

SCHEMAS: dict[str, type[BaseModel]] = {
    "private-case-v1.schema.json": PrivateCase,
    "public-validation-v1.schema.json": PublicValidation,
    "public-index-v1.schema.json": PublicIndex,
}
SCHEMA_FOLDER = Path(__file__).with_name("schemas")


def render_schema(model: type[BaseModel]) -> str:
    return json.dumps(model.model_json_schema(mode="validation"), indent=2) + "\n"


def canonical_json(model: BaseModel) -> bytes:
    return (model.model_dump_json(indent=2) + "\n").encode("utf-8")
