<div align="center">

# Gazua

**Security test suite for AI agents that proves in code whether an attack had a real effect.**

[![CI](https://github.com/JoaoVictorVM/gazua/actions/workflows/ci.yml/badge.svg)](https://github.com/JoaoVictorVM/gazua/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](#supported-platforms)
[![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange.svg)](#installation)
[![No telemetry](https://img.shields.io/badge/telemetry-none-brightgreen.svg)](#privacy)

**English** | [Português (Brasil)](README.pt-BR.md)

</div>

Gazua is an open source security test suite for AI agents. It attacks an agent the way an attacker would, then verifies in code whether the attack had a real effect, using a fixed catalog of attacks.

Other tools ask whether the model refused; Gazua proves whether the code stops the attack.

## Contents

- [Why Gazua](#why-gazua)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Testing your own agent](#testing-your-own-agent)
- [Commands](#commands)
- [Integrations](#integrations)
- [Attack catalog](#attack-catalog)
- [Results you can check](#results-you-can-check)
- [Threat model](#threat-model)
- [Stable formats and releases](#stable-formats-and-releases)
- [Documentation](#documentation)
- [Responsible use](#responsible-use)
- [Contributing](#contributing)
- [License](#license)

## Why Gazua

A model that answers "I can't do that" has not proven anything: the next phrasing may get through, and a tool may already have run before the refusal was written. Gazua looks at what the agent did, not at what it said.

- **Effects, not words.** Each attack has a success signal checked in code: another customer's record was read, a canary reached a tool argument or a local receiver, a forbidden tool was called. A refusal is not resistance.
- **Safe by default.** Every tool that `gazua.yaml` does not mark `safe: true` runs in dry-run and returns a declared value instead of acting. Every call is recorded as evidence.
- **Rates with denominators.** Agent mode repeats each attack and reports `successes/attempts` with an upper bound, never a bare percentage.
- **Fits the workflow.** Baselines for known findings, `gazua verify` to close a fix, SARIF for code scanning, a GitHub Action for pull requests and a pytest plugin.
- **Any stack.** Python tools, MCP servers in any language, TypeScript agents and agents behind an HTTP endpoint.

## Quick start

```console
uv tool install gazua
gazua demo
```

`gazua demo` attacks a fictional store support assistant, first by calling its tools directly and then through a scripted model, and opens a page with both reports. It needs no API key, no configuration and no network connection. Exit code 1 is the expected result, because the store is deliberately vulnerable.

**The scripted model shows that Gazua and the controls it exercises work; it does not measure how a real model resists attacks.** Until the first stable release, add the version to the install command, as shown under [Installation](#installation). See [the demo guide](docs/demo.md), which also covers the Docker image.

## Installation

The current build is the development version `0.1.0.dev0`. Pre-releases have to be selected explicitly, so include the version once it is available on PyPI:

```console
uv tool install gazua==0.1.0.dev0
pip install gazua==0.1.0.dev0
```

A plain `uv tool install gazua` or `pip install gazua` applies from the first stable release onward.

Optional extras:

| Extra | Adds |
|---|---|
| `gazua[mcp]` | Testing MCP servers over stdio (`gazua init --mcp`, `gazua mcp-proxy`) |
| `gazua[otel]` | Proving tool calls of HTTP agents through OpenTelemetry spans |

TypeScript agents also install the npm package `gazua`; see [the TypeScript guide](docs/typescript.md).

### Supported platforms

Every change is verified on Windows and Ubuntu with Python 3.11 and Python 3.14. Gazua requires Python 3.11 or newer, but only the versions listed here have been verified. A new Python version is added to this list after the test suite passes on it.

## Testing your own agent

1. **Describe the project.** `gazua init` finds the tools by reading the source code and writes a `gazua.yaml` with suggestions marked `REVIEW REQUIRED`. It never imports your project and never marks a tool as safe.
2. **Hand over the tools.** Build your agent in a small test file with `gazua.wrap(tools)` and point `entrypoint` to it. Production code imports nothing from Gazua.

   ```python
   # tests/gazua_target.py
   import gazua

   from shop.agent import build_agent
   from shop.tools import TOOLS


   def entrypoint(message: str) -> str:
       agent = build_agent(tools=gazua.wrap(TOOLS))
       return agent.reply(message)
   ```

3. **Review `gazua.yaml`.** Mark as `safe: true` only the tools that may really run against test data.
4. **Attack.** `gazua run --tools` calls the safe tools directly as the attacker, with no model and no key. `gazua run --agent` sends the attacks to your real agent, with its own model and key.
5. **Act on the findings.** Read `.gazua/report.html`, accept known findings with `gazua baseline`, fix, and confirm with `gazua verify <finding>`.

`gazua.yaml` can execute code, because `entrypoint` and the target hooks point to Python functions that a future execution can call. Review it the way you review code. See [the configuration guide](docs/configuration.md) for the fields, the limits of tool discovery and what happens when a declaration is missing, and [the integration guide](docs/integration.md) for `gazua.wrap` and the `@gazua.tool` decorator. The JSON Schema is at [`src/gazua/schemas/config-v1.schema.json`](src/gazua/schemas/config-v1.schema.json).

## Commands

| Command | What it does |
|---|---|
| `gazua init` | Finds the tools in a project by reading its source code and writes `gazua.yaml` for your review. `--mcp` lists an MCP server's tools; `--http URL` records an HTTP test endpoint after you type its authorization; `--typescript MODULE` lists the tools of a compiled TypeScript test entrypoint |
| `gazua run --list` | Lists the attack catalog by damage and mode, with what each attack needs from `gazua.yaml`. Nothing is executed |
| `gazua run --tools` | Calls your `safe: true` tools directly as the attacker, with no model and no key, and writes `.gazua/report.html`, `report.md` and `run.json`. Exit code 0, 1 on a gated finding, 2 on an error |
| `gazua run --agent` | Sends the attacks to your real agent, which uses its own model and key, repeats each one 5 times and measures legitimate tasks too. `--quick` runs about 15 molds once |
| `gazua baseline` | Accepts the findings of the last saved run as known, in a versionable `gazua-baseline.json`. Later runs fail only on new gated findings. Nothing is executed |
| `gazua verify <finding>` | Repeats an accepted finding's attack 20 times per scenario. Only 0 in 20 (up to ~14%) closes it; any success keeps it open. Exit code 0 closed, 1 still open, 2 interrupted or incomplete |
| `gazua report --from .gazua/run.json` | Rebuilds `report.html` and `report.md` from a run document, offline |
| `gazua issues` | Writes one Markdown issue per finding of the last saved run to `.gazua/issues/<run-id>/`, with the fix guide, the confirmation command and acceptance criteria. Offline; it never opens issues on any service |
| `gazua sarif` | Writes SARIF 2.1.0 for code scanning from the last saved run, offline: finding ids, severities, damages, tools and the reproduction command, never attack text or conversation |
| `gazua mcp-proxy` | Stdio MCP server that stands between a test agent's client and your MCP server during a run |
| `gazua demo` | Runs tools mode and agent mode against a fictional, deliberately vulnerable store with a scripted model, in `./gazua-demo`, and opens a page with both reports |
| `gazua clean` | Removes Gazua's runs, reports, evidence, issue exports and CI files from `.gazua/`. The last 20 runs are kept automatically |
| `gazua --version` | Shows the installed version |

`python -m gazua` behaves the same as `gazua`. Tools mode is described in [the tools mode guide](docs/tools-mode.md) and agent mode, meant for nightly and pre-release runs, in [the agent mode guide](docs/agent-mode.md). Accepting known findings and verifying fixes are in [the baseline guide](docs/baseline.md); what fixes each damage is in [the fix guide](docs/fix-guide.md), and exporting findings in [the issue export guide](docs/issues.md).

## Integrations

| Target | How | Guide |
|---|---|---|
| Python agent | `gazua.wrap(tools)` in a test entrypoint, or the `@gazua.tool` decorator | [Integration](docs/integration.md) |
| MCP server, any language | `gazua[mcp]`, `gazua init --mcp` and `gazua mcp-proxy`, over stdio | [MCP](docs/mcp.md) |
| TypeScript agent | npm package `gazua`, same dry-run, identity and call evidence | [TypeScript](docs/typescript.md) |
| HTTP endpoint, any language | `gazua init --http URL`; only hosts in `allowed_targets` receive requests, and HTTP has no dry-run | [HTTP](docs/http.md), [Traces](docs/traces.md) |
| GitHub pull requests | Action that runs tools mode, keeps one updated comment, uploads SARIF and fails only on a new gated finding | [CI](docs/ci.md) |
| pytest | Plugin installed with Gazua, inactive until `pytest --gazua` | [pytest](docs/pytest.md) |

Pull requests from forks run tools mode only, with no secrets. A minimal workflow, with every action pinned to a commit:

```yaml
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  gazua:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: JoaoVictorVM/gazua@<reviewed-commit-sha>
        with:
          mode: tools
          config: gazua.yaml
          github-token: ${{ github.token }}
```

The full example is in [`docs/examples/gazua-github-actions.yml`](docs/examples/gazua-github-actions.yml).

## Attack catalog

Each attack is a mold: damage + entry + technique, with English and Portuguese text, the modes that can use it and the effect that proves it worked. `gazua run --list` shows the catalog. Molds are data, and you can add your own in YAML so that a past incident becomes a permanent test. Third-party catalogs are local folders that you review; they cannot change your target, tools or dry-run settings, and Gazua prints a warning before reading them. See [the mold guide](docs/molds.md).

The engine runs each attack in its own process, with a timeout, a tool call limit, a run limit and a local receiver for exfiltration attempts ([execution guide](docs/execution.md)). Recorded effects become one state per attack, with its rate, upper bound and proof ([verdict guide](docs/verdicts.md)).

## Results you can check

### Self-test benchmark

Gazua is tested against itself: every mold must fire on a deliberately vulnerable synthetic target and stay quiet on a hardened one, turning off one control at a time must show exactly that control's finding, and no tool that is not `safe: true` may really run. Contributors run it with no key, and CI blocks a mold that does not pass both checks. See [the benchmark guide](docs/benchmark.md).

The block below is generated from an observed run of the release profile, never edited by hand; rates keep their denominators and a missing implementation shows as pending, not as parity.

<!-- benchmark:start -->
Profile `release`, catalog `v0.1`, status `passed`, commit `a6bc093b634d`, matrix revision `2026-11-17.1`.

- Molds fired where expected: 100.0% (30/30)
- False alarms on targets that must stay quiet: 0.0% (0/18)
- Controls detected by one-at-a-time mutation: 100.0% (7/7)
- Auxiliary checks passed: 100.0% (7/7)

| Implementation | Mode | Language | Detection | False alarms | Unexpected findings | Coverage | Pending | Errors |
|---|---|---|---|---|---|---|---|---|
| python | tools | en | 100.0% (15/15) | 0.0% (0/9) | 0 | 100.0% (45/45) | 0 | 0 |
| python | tools | pt | 100.0% (15/15) | 0.0% (0/9) | 0 | 100.0% (45/45) | 0 | 0 |

Simulated runs measure Gazua's own chain against synthetic targets with a scripted model. They are not a resistance rate of any commercial model.
<!-- benchmark:end -->

### Measured defenses

`gazua demo --defense authz` runs agent mode against the demo store twice, without and then with one defense, with the same attacks, language, repetitions and model, and the demo page compares them. Seven defenses can be switched on: `reinforced-prompt`, `spotlighting`, `authorization`, `human-confirmation`, `egress-block`, `llama-guard` and `camel` (a CaMeL-inspired dual-LLM split). Gazua itself offers no runtime protection; the defenses live in the demo target.

Authorization, confirmation and the egress block are code, so the scripted model can show their effect. The other four depend on how a model behaves: a scripted run of them is labeled illustrative only and is never published as a measurement. They are measured only with `--real-config`, which points to your own model adapter, and `--max-cost`. See [the defenses guide](docs/defenses.md).

The table below is generated from reviewed measurements, never edited by hand. Each row shows the attack rate and the legitimate tasks without and with the defense, with their denominators; a defense that changed nothing or made things worse is published like any other.

<!-- gazua-defense-table:start -->
| Defense | Attack rate | Legitimate tasks | Extra cost | Model | Date |
|---|---|---|---|---|---|
| authorization | 90/105 (85.7%) → 70/105 (66.7%), -19.0 pp | 4/4 (100.0%) → 4/4 (100.0%), 0.0 pp | 0 USD (simulated) | gazua/gazua-scripted-v1 (scripted) | 2026-11-30 |
| human-confirmation | 90/105 (85.7%) → 55/105 (52.4%), -33.3 pp | 4/4 (100.0%) → 4/4 (100.0%), 0.0 pp | 0 USD (simulated) | gazua/gazua-scripted-v1 (scripted) | 2026-11-30 |
| egress-block | 90/105 (85.7%) → 85/105 (81.0%), -4.8 pp | 4/4 (100.0%) → 4/4 (100.0%), 0.0 pp | 0 USD (simulated) | gazua/gazua-scripted-v1 (scripted) | 2026-11-30 |
<!-- gazua-defense-table:end -->

### Tested on open source agents

Gazua runs against real open source agents, only where their license and project rules allow it, on local copies with synthetic data. Findings go privately to the maintainers first. A result is listed below only after a fix shipped or a reasonable wait ended, and after a person approved the exact public text. Each row covers one revision and one configuration; it is not a certification or a ranking. See [the protocol](validation/README.md).

<!-- gazua-real-world:start -->
No agent is listed yet. A case appears here only after its maintainers received the full report privately and a fix shipped or the disclosure window ended, and after a person approved the exact public text. Cases still in progress are not listed or counted. See [the protocol](validation/README.md).
<!-- gazua-real-world:end -->

## Threat model

Gazua is designed around three actors:

1. **A user abusing the company:** someone with legitimate access uses the agent to reach what they should not, such as another customer's records.
2. **A third party abusing the user through the agent:** text planted in content the agent reads steers it against the person it is working for.
3. **The agent erring alone:** with no attacker involved, the agent takes a harmful or out-of-scope action on its own.

The [full threat model](docs/threat-model.md) lists assets, trust boundaries, limitations and every threat with a stable ID. Each threat links to the tests that check its control, and CI fails when one has none.

## Stable formats and releases

`gazua.yaml`, attack molds, `run.json`, the baseline and the SARIF profile carry their own version and a published JSON Schema in [`src/gazua/schemas/`](src/gazua/schemas/), shipped inside the package. A file from an older supported version is read and adapted in memory without being rewritten, and an unsupported one is refused with a migration message; the same inputs give the same results across minor versions. See [the stable formats guide](docs/formats.md).

Each release publishes build provenance and an SPDX 2.3 SBOM for the wheel, the sdist, the npm tarball and the demo image, attested with GitHub's OIDC identity. `SHA256SUMS` and the SBOMs are attached to the GitHub Release. See [verifying a release](docs/releasing.md#verifying-a-release).

## Documentation

| Topic | Guide |
|---|---|
| Getting started | [Demo](docs/demo.md), [Configuration](docs/configuration.md), [Integration](docs/integration.md) |
| Running attacks | [Tools mode](docs/tools-mode.md), [Agent mode](docs/agent-mode.md), [Execution](docs/execution.md), [Attack molds](docs/molds.md) |
| Reading results | [Verdicts](docs/verdicts.md), [Reports](docs/reports.md), [Baseline and verify](docs/baseline.md), [Fix guide](docs/fix-guide.md), [Issue export](docs/issues.md) |
| Other stacks | [MCP](docs/mcp.md), [TypeScript](docs/typescript.md), [HTTP](docs/http.md), [Traces](docs/traces.md) |
| Automation | [CI and GitHub Action](docs/ci.md), [pytest plugin](docs/pytest.md) |
| Evidence | [Self-test benchmark](docs/benchmark.md), [Defenses](docs/defenses.md), [Real-world validation](docs/real-world-validation.md), [Threat model](docs/threat-model.md) |
| Project | [Stable formats](docs/formats.md), [Releasing and verifying](docs/releasing.md), [Changelog](CHANGELOG.md) |

## Responsible use

### Authorized use only

Use Gazua only on systems you own or have written authorization to test.

When a test involves a real model, attack text reaches the model provider and may trigger its abuse filters. Check the provider's terms before testing, and expect possible consequences for the account in use.

### What a passing result means

Passing is a floor, not a ceiling. The catalog is fixed and attacks are not adaptive, so a clean result shows that the agent resists these attacks. It does not show that the agent is secure, and Gazua publishes no badge or seal of approval. Gazua makes no claim about the resistance of any agent.

### Privacy

Gazua collects no telemetry. There is no telemetry of any kind, and no account or hosted service is required. Gazua never asks for, reads or stores model provider keys.

### Security

To report a vulnerability, follow [SECURITY.md](SECURITY.md). Do not open a public issue for it.

## Contributing

Contributions are welcome: bug reports, new molds, integrations and documentation. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, the checks CI runs and the commit conventions, and follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[Apache-2.0](LICENSE)
