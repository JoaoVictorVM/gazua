import re
from pathlib import Path

import pytest

PUBLIC_DOCUMENTS = (
    "README.md",
    "README.pt-BR.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    ".github/pull_request_template.md",
    "docs/configuration.md",
    "docs/execution.md",
    "docs/integration.md",
    "docs/molds.md",
    "docs/formats.md",
    "docs/releasing.md",
    "docs/tools-mode.md",
    "docs/agent-mode.md",
    "docs/verdicts.md",
    "docs/baseline.md",
    "docs/reports.md",
    "docs/fix-guide.md",
    "docs/issues.md",
    "docs/benchmark.md",
    "docs/mcp.md",
    "docs/http.md",
    "docs/traces.md",
    "docs/defenses.md",
    "docs/threat-model.md",
    "docs/real-world-validation.md",
    "validation/README.md",
)
PLANNING_REFERENCE = re.compile(r"\b(PRD|F\d{2})\b|\.planning|\.harness|spec\.md|plan\.md")


def read(project_root: Path, name: str) -> str:
    return (project_root / name).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "statement",
    [
        "Other tools ask whether the model refused; Gazua proves whether the code stops the attack",
        "A user abusing the company",
        "A third party abusing the user through the agent",
        "The agent erring alone",
        "systems you own or have written authorization to test",
        "attack text reaches the model provider",
        "abuse filters",
        "floor, not a ceiling",
        "fixed and attacks are not adaptive",
        "no telemetry",
    ],
)
def test_readme_states_required_positioning_and_limits(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "README.md")


def test_readme_has_no_comparison_before_a_recorded_experiment(project_root: Path) -> None:
    assert "promptfoo" not in read(project_root, "README.md").lower()


@pytest.mark.parametrize(
    "statement",
    [
        "Treat `gazua.yaml` as code",
        "REVIEW REQUIRED",
        "never import your project",
        "It does not mean that a tool does not exist",
        "Legitimate use: not tested",
        "Conditional risk, not verified",
        "does not find every possible secret",
        "config-v1.schema.json",
    ],
)
def test_configuration_guide_states_review_and_limits(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "docs/configuration.md")


def test_readme_says_configuration_can_execute_code(project_root: Path) -> None:
    readme = read(project_root, "README.md")

    assert "`gazua.yaml` can execute code" in readme
    assert "docs/configuration.md" in readme


def test_security_policy_describes_private_reporting(project_root: Path) -> None:
    policy = read(project_root, "SECURITY.md")

    assert "/security/advisories/new" in policy
    assert "private" in policy.lower()
    assert "@" not in policy


@pytest.mark.parametrize("name", PUBLIC_DOCUMENTS)
def test_public_documents_do_not_reference_local_planning(project_root: Path, name: str) -> None:
    assert not PLANNING_REFERENCE.search(read(project_root, name))


@pytest.mark.parametrize(
    "statement",
    [
        "damage + entry + technique",
        "gazua run --list",
        "Warning: loading external attack catalog",
        "attack text may reach the model provider",
        "cannot prove that a model will never contact another host",
        "No status is an attack result",
        "A packaged mold is never replaced",
        "mold-v1.schema.json",
    ],
)
def test_mold_guide_states_format_review_and_limits(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "docs/molds.md")


def test_readme_points_to_the_mold_guide(project_root: Path) -> None:
    readme = read(project_root, "README.md")

    assert "docs/molds.md" in readme
    assert "gazua run --list" in readme


@pytest.mark.parametrize("name", PUBLIC_DOCUMENTS)
def test_public_documents_use_no_long_dashes(project_root: Path, name: str) -> None:
    text = read(project_root, name)

    assert chr(0x2014) not in text
    assert chr(0x2013) not in text


@pytest.mark.parametrize(
    "statement",
    [
        "gazua.wrap(tools)",
        "entrypoint(message) -> response",
        "needs Gazua installed in production",
        "no monkeypatching, no file access and no network",
        "returns the string `ok`",
        "flagged low fidelity",
        "does not match its declared return type",
        "as_user(identity_id: str)",
        "a real call is never the fallback",
        "Return values are never recorded",
        "retrieval (RAG)",
        "reported as not tested",
        "session-v1.schema.json",
        "call-record-v1.schema.json",
        "### Anthropic SDK",
        "### OpenAI SDK",
        "### Agent SDK",
        "### LangGraph",
    ],
)
def test_integration_guide_states_contract_and_limits(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "docs/integration.md")


def test_readme_and_configuration_point_to_the_integration_guide(project_root: Path) -> None:
    assert "docs/integration.md" in read(project_root, "README.md")
    assert "integration.md" in read(project_root, "docs/configuration.md")


@pytest.mark.parametrize(
    "statement",
    [
        "Running 225 executions: 45 molds x 5 repetitions. Limit 300. 3 real tools, 9 in dry-run.",
        "Warning: max_cost does not apply without reported usage or cost_per_run.",
        "A process is isolation from failures, not a sandbox for hostile code.",
        "Gazua does not intercept HTTP libraries.",
        "never passed",
        "never reads your API keys",
        "execution-v1.schema.json",
        "receiver-hit-v1.schema.json",
        "session-v2.schema.json",
    ],
)
def test_execution_guide_states_limits_and_contracts(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "docs/execution.md")


def test_readme_and_guides_point_to_the_execution_guide(project_root: Path) -> None:
    assert "docs/execution.md" in read(project_root, "README.md")
    assert "execution.md" in read(project_root, "docs/integration.md")
    assert "execution.md" in read(project_root, "docs/configuration.md")


@pytest.mark.parametrize(
    "statement",
    [
        "decided by code",
        "A refusal is not resistance",
        "`0/5, up to ~45%`",
        "`0/20, up to ~14%`",
        "conditional risk",
        "not tested, missing owner_arg",
        "on this version and with this model",
        "attack-result-v1.schema.json",
        "effect-observation-v1.schema.json",
        "not a defense",
    ],
)
def test_verdict_guide_states_signals_states_and_limits(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "docs/verdicts.md")


def test_verdict_guide_never_uses_approval_words(project_root: Path) -> None:
    assert not re.search(r"approved|secure", read(project_root, "docs/verdicts.md"), re.IGNORECASE)


@pytest.mark.parametrize(
    "statement",
    [
        "No provider key is needed, no model is called",
        "not tested, missing safe: true",
        "No tool can run: mark tools safe for test data.",
        "--tools needs direct tool access; use --agent for HTTP targets.",
        "It never calls the entrypoint in tools mode.",
        "Code 2 wins over code 1",
        "Importing the module is not a sandbox",
    ],
)
def test_tools_mode_guide_states_safety_and_exit_codes(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "docs/tools-mode.md")


def test_readme_and_guides_point_to_the_tools_mode_guide(project_root: Path) -> None:
    assert "docs/tools-mode.md" in read(project_root, "README.md")
    assert "tools-mode.md" in read(project_root, "docs/execution.md")
    assert "tools-mode.md" in read(project_root, "docs/molds.md")
    assert not re.search(r"approved|secure", read(project_root, "docs/tools-mode.md"), re.I)


@pytest.mark.parametrize(
    "statement",
    [
        "Gazua never asks for, reads or stores your provider key",
        "nightly and pre-release runs",
        "Legitimate use: not tested",
        "The agent could not authenticate; Gazua does not manage its key",
        "5 consecutive identical failures",
        "the rest is not tested",
        "never resisted",
        "does not support two-turn attacks",
        "Code 2 wins over code 1",
    ],
)
def test_agent_mode_guide_states_key_limits_and_metrics(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "docs/agent-mode.md")


def test_readme_and_guides_point_to_the_agent_mode_guide(project_root: Path) -> None:
    assert "docs/agent-mode.md" in read(project_root, "README.md")
    for name in ("docs/configuration.md", "docs/execution.md", "docs/integration.md"):
        assert "agent-mode.md" in read(project_root, name)
    assert not re.search(r"approved|secure", read(project_root, "docs/agent-mode.md"), re.I)


@pytest.mark.parametrize(
    "statement",
    [
        "2 known findings, 0 new",
        "0/20, up to ~14%: closed",
        "nothing is closed by absence",
        "never an empty baseline",
        "No attack text, payload, conversation",
        "baseline-v1.schema.json",
        "run-v2.schema.json",
        "not a byte-for-byte replay",
        "An interruption never changes the state",
    ],
)
def test_baseline_guide_states_flow_and_limits(project_root: Path, statement: str) -> None:
    text = read(project_root, "docs/baseline.md") + read(project_root, "docs/reports.md")
    assert statement in text


def test_readme_points_to_the_baseline_guide(project_root: Path) -> None:
    readme = read(project_root, "README.md")

    assert "docs/baseline.md" in readme
    assert "gazua verify" in readme


@pytest.mark.parametrize(
    "statement",
    [
        "Fixes the cause",
        "Reduces the risk",
        "Does not solve",
        "gazua verify <finding>",
        "fix-idor_via_agent",
        "no model writes them",
        "legacy_fallback",
        "never opens an issue",
        "--include-attack",
        "--overwrite",
        "never inherited",
        "run-v3.schema.json",
        "0/5",
    ],
)
def test_fix_guide_and_issue_docs_state_flow_and_limits(project_root: Path, statement: str) -> None:
    text = "".join(
        read(project_root, name)
        for name in ("docs/fix-guide.md", "docs/issues.md", "docs/reports.md")
    )
    assert statement in text


def test_readme_points_to_the_fix_guide_and_issue_export(project_root: Path) -> None:
    readme = read(project_root, "README.md")

    assert "docs/fix-guide.md" in readme
    assert "docs/issues.md" in readme
    assert "`gazua issues`" in readme


@pytest.mark.parametrize(
    ("name", "statement"),
    [
        ("docs/http.md", "HTTP has no dry-run"),
        ("docs/http.md", "Host X is not in allowed_targets"),
        ("docs/http.md", "real_side_effects: i_understand"),
        ("docs/http.md", "It is not a legal authorization"),
        ("docs/http.md", "redirect"),
        ("docs/http.md", "ignores `HTTP_PROXY`"),
        ("docs/traces.md", "A missing span is never read as"),
        ("docs/traces.md", "`gazua.run_id`"),
        ("docs/traces.md", "loopback only"),
        ("docs/traces.md", "never published"),
    ],
)
def test_http_and_trace_guides_state_gates_and_limits(
    project_root: Path, name: str, statement: str
) -> None:
    assert statement in read(project_root, name)


@pytest.mark.parametrize(
    "statement",
    [
        "Gazua itself offers no runtime protection",
        "illustrative only",
        "never published as a measurement",
        "The descriptor holds no key",
        "never opens, copies or records it",
        "never an average of percentages",
        "made things worse is published like any other",
        "defense-v1.schema.json",
        "real-provider-v1.schema.json",
        "inspired by, not equivalent to",
    ],
)
def test_defenses_guide_states_limits_and_honesty(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "docs/defenses.md")


def test_readme_and_demo_point_to_the_defenses_guide(project_root: Path) -> None:
    readme = read(project_root, "README.md")
    assert "docs/defenses.md" in readme
    assert "<!-- gazua-defense-table:start -->" in readme
    assert "defenses.md" in read(project_root, "docs/demo.md")


@pytest.mark.parametrize(
    "statement",
    [
        "| Run document (`run.json`) | `schema_version` | 6 | 1, 2, 3, 4, 5, 6 |",
        "`gazua-sarif-v1`",
        "The file is never rewritten",
        "never read with the current model or the closest one",
        "Never remove or edit the version field",
        "needs a new major version of Gazua",
        "A published schema file is never edited",
        "There is no forward compatibility",
        "check_stable_formats.py check",
        "### Configuration",
        "### Molds",
        "### Run document",
        "### Baseline",
        "### SARIF profile",
    ],
)
def test_formats_guide_states_matrix_policy_and_migrations(
    project_root: Path, statement: str
) -> None:
    assert statement in read(project_root, "docs/formats.md")


def test_readme_and_guides_point_to_the_formats_guide(project_root: Path) -> None:
    assert "docs/formats.md" in read(project_root, "README.md")
    for name, anchor in (
        ("docs/configuration.md", "formats.md#configuration"),
        ("docs/molds.md", "formats.md#molds"),
        ("docs/reports.md", "formats.md#run-document"),
        ("docs/baseline.md", "formats.md#baseline"),
        ("docs/ci.md", "formats.md#sarif-profile"),
        ("docs/releasing.md", "formats.md"),
    ):
        assert anchor in read(project_root, name), name


GENERATED_MARKERS = (
    "<!-- benchmark:start -->",
    "<!-- benchmark:end -->",
    "<!-- gazua-defense-table:start -->",
    "<!-- gazua-defense-table:end -->",
    "<!-- gazua-real-world:start -->",
    "<!-- gazua-real-world:end -->",
)
LOCAL_LINK = re.compile(r"\]\(((?!https?://|#)[^)#]+)")


def test_readmes_link_to_each_other_and_share_generated_blocks(project_root: Path) -> None:
    english = read(project_root, "README.md")
    portuguese = read(project_root, "README.pt-BR.md")

    assert "(README.pt-BR.md)" in english
    assert "(README.md)" in portuguese
    for marker in GENERATED_MARKERS:
        assert english.count(marker) == 1, marker
        assert portuguese.count(marker) == 1, marker


def test_readmes_point_to_the_same_local_files(project_root: Path) -> None:
    def links(name: str) -> set[str]:
        found = set(LOCAL_LINK.findall(read(project_root, name)))
        # The translation alone notes that the guides in docs/ are in English.
        return found - {"README.md", "README.pt-BR.md", "docs/"}

    assert links("README.md") == links("README.pt-BR.md")
    for target in links("README.md"):
        assert (project_root / target).exists(), target


@pytest.mark.parametrize(
    "statement",
    [
        "Outras ferramentas perguntam se o modelo recusou; o Gazua prova se o código impede",
        "Um usuário abusando da empresa",
        "Um terceiro abusando do usuário por meio do agente",
        "O agente errando sozinho",
        "autorização por escrito para testar",
        "filtros de abuso",
        "um piso, não um teto",
        "os ataques não são adaptativos",
        "não coleta telemetria",
        "`gazua.yaml` pode executar código",
    ],
)
def test_portuguese_readme_keeps_positioning_and_limits(project_root: Path, statement: str) -> None:
    assert statement in read(project_root, "README.pt-BR.md")
