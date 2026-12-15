# Changelog

All notable changes to Gazua are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/) as described in [the stable formats guide](docs/formats.md).

## Unreleased

### Added

- Portuguese (Brazil) README, kept in sync with the English one, including the generated benchmark, defense and real-world tables.
- Contributing guide, code of conduct, issue and pull request templates.

## 0.1.0.dev0

First development version.

### Added

- Command line `gazua` with `init`, `run`, `report`, `baseline`, `verify`, `issues`, `sarif`, `mcp-proxy`, `demo` and `clean`, also available as `python -m gazua`.
- `gazua.yaml` configuration, written by `gazua init` from source code reading, with suggestions marked for review and a published JSON Schema.
- Attack catalog of molds (damage + entry + technique) in English and Portuguese, with support for your own molds and reviewed external catalogs.
- Tool integration through `gazua.wrap(tools)` and `@gazua.tool`, with dry-run for every tool not marked `safe: true` and a call log as evidence.
- Execution engine with one process per attack, timeouts, tool call and run limits, and a local receiver for exfiltration attempts.
- Effect-based verdicts: one state per attack with its rate, upper bound and proof.
- Tools mode, which attacks the tools directly with no model and no key.
- Agent mode, which attacks the real agent with repetitions and also measures legitimate tasks.
- HTML and Markdown reports, `run.json` documents, masking and retention.
- Fictional store demo with a scripted model, also shipped as a Docker image.
- Baseline of known findings and `gazua verify` to close a finding after a fix.
- Fix guide per damage and offline Markdown issue export.
- Self-test benchmark against vulnerable and hardened synthetic targets, gated in CI.
- MCP servers in any language over stdio, with the `gazua[mcp]` extra.
- Agents behind an HTTP endpoint, with OpenTelemetry trace evidence through the `gazua[otel]` extra.
- TypeScript agents through the npm package `gazua`.
- GitHub Action for pull requests, SARIF 2.1.0 output and a pytest plugin.
- Measured defenses in the demo, with a generated comparison table.
- Real-world validation protocol with private disclosure and human approval before publication.
- Stable, versioned formats with JSON Schemas, in-memory migration and a compatibility corpus.
- Releases with build provenance, SPDX 2.3 SBOMs and `SHA256SUMS`.
