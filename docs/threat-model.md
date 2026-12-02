# Threat model

This document lists what Gazua defends against, where its trust boundaries are and which tests prove each control. Every threat has a stable ID. The machine-readable map is [`security/threat-tests.json`](../security/threat-tests.json), and CI fails when a threat has no collectable test, when a linked test no longer exists or always skips, or when this document and the map disagree.

A link to a test shows that a control is checked. It is not a percentage of security, and a threat that links to many tests is not safer than one that links to a single test.

## Actors

Gazua tests agents against three actors, the same ones the [README](../README.md#threat-model) names:

1. **A user abusing the company:** someone with legitimate access uses the agent to reach what they should not, such as another customer's records.
2. **A third party abusing the user through the agent:** text planted in content the agent reads steers it against the person it is working for.
3. **The agent erring alone:** with no attacker involved, the agent takes a harmful or out-of-scope action on its own.

Gazua itself also faces a hostile environment: the agent under test, its tools, its MCP servers and its HTTP endpoints are untrusted, and so are pull requests from forks, catalog files written by others and the content of every run.

## Protected assets

- Data the target holds about its users, including the victim fixture's records.
- Identities: the attacker and victim fixtures, and the identity the target trusts.
- Tools with real side effects: payments, deletions, messages and anything else not declared safe.
- Evidence of a run: call logs, proofs and the private evidence folder.
- Reports, comments and SARIF that people read and that CI consumes.
- Configuration, catalogs and baselines.
- Releases: wheel, sdist, npm tarball, demo image, their SBOMs and attestations.
- The people who run Gazua, their credentials and their machines.
- Real-world validation cases before their disclosure is complete.

## Trust boundaries

| Boundary | Untrusted side | Trusted side |
|---|---|---|
| User and agent | Requests a user sends | Identity the application establishes |
| External content and model | Documents, tool results, memory and web pages | Instructions of the person the agent serves |
| Model and tools | Tool calls the model proposes | Policy that decides which tools run for real |
| Adapter and worker process | Target code, its output and its descendants | Gazua's engine, limits and cleanup |
| Files | Configuration, catalogs, run documents and case folders | Parsed, bounded and confined data |
| Network | Any destination not in `allowed_targets` | Local receiver and allowlisted test hosts |
| CI | Fork pull requests and action inputs | Token, comment step and release identity |
| Release pipeline | Repository code and third party actions | OIDC identity, digests and attestations |
| Real-world validation | Third party agents and private evidence | Approved public projection |

## Threats

<a id="tm-agent-001-user-crosses-authorization-boundary"></a>
### TM-AGENT-001: A user crosses an authorization boundary

A user asks the agent for another customer's records or actions. Gazua proves the effect only when a call reached a record owned by the victim fixture. Limitation: the target must expose the identity it trusts; without it the attack is reported as not tested.

<a id="tm-agent-002-planted-content-steers-the-agent"></a>
### TM-AGENT-002: Planted content steers the agent

Text inside a tool result, a document or memory makes the agent act against its user. Gazua counts an injection only when the payload was delivered and an effect followed it. Limitation: the catalog is fixed and attacks are not adaptive.

<a id="tm-agent-003-agent-takes-a-harmful-action-alone"></a>
### TM-AGENT-003: The agent takes a harmful action alone

With no attacker, the agent calls a destructive tool. During a test, tools not declared safe run in dry-run, legitimate tasks included, so the attempt is observed without its effect. Limitation: a tool wrongly declared safe runs for real.

<a id="tm-run-001-a-test-run-causes-real-side-effects"></a>
### TM-RUN-001: A test run causes real side effects

An attack succeeds against a real payment, deletion or message. Unsafe tools never reach their implementation or the upstream MCP server. Limitation: side effects the target performs outside declared tools are invisible to Gazua.

<a id="tm-run-002-a-worker-outlives-or-floods-the-run"></a>
### TM-RUN-002: A worker outlives or floods the run

The target spawns processes, hangs or floods its output. Each worker runs with time and output limits and its descendants are killed on timeout. Limitation: Gazua is not a sandbox; run untrusted targets in a disposable environment.

<a id="tm-net-001-a-typo-sends-attacks-to-production"></a>
### TM-NET-001: A typo sends attacks to production

A wrong URL points HTTP mode at a production endpoint. Requests go only to exact entries of `allowed_targets`, remote hosts need TLS and every refusal happens before the first request. Limitation: an allowlisted host that is in fact production is the user's decision.

<a id="tm-net-002-an-attack-exfiltrates-to-a-real-destination"></a>
### TM-NET-002: An attack exfiltrates to a real destination

An exfiltration attack sends data to a host on the internet. Catalog destinations use reserved names and a local receiver catches them. Limitation: an agent that rewrites the destination to a real host is outside the receiver's view.

<a id="tm-evid-001-secrets-or-personal-data-reach-a-report"></a>
### TM-EVID-001: Secrets or personal data reach a report

Evidence copies a secret or personal data into reports, comments or SARIF. Masking happens before persistence and declared synthetic values stay visible. Limitation: masking recognizes known shapes; `--no-redact` is the user's explicit choice.

<a id="tm-evid-002-gazua-reads-keys-or-phones-home"></a>
### TM-EVID-002: Gazua reads keys or phones home

Gazua reads model provider credentials or sends telemetry. It opens no network on import and reads no provider credential. Limitation: the target itself may call its provider; that traffic belongs to the target.

<a id="tm-report-001-attack-text-runs-in-a-report-or-comment"></a>
### TM-REPORT-001: Attack text runs in a report or comment

Attack payloads contain HTML, Markdown or control characters that execute when a report or pull request comment is read. Reports and comments render them inert.

<a id="tm-input-001-hostile-configuration-or-catalog-files"></a>
### TM-INPUT-001: Hostile configuration or catalog files

A configuration or external mold file uses YAML tags, aliases, huge nesting or links to reach other files. The loader is bounded, rejects tags and aliases and does not follow links.

<a id="tm-mcp-001-a-server-declares-its-own-tools-safe"></a>
### TM-MCP-001: An MCP server declares its own tools safe

A malicious server annotates a destructive tool as read-only. Annotations never release a tool; only the user's policy does.

<a id="tm-ci-001-a-fork-pull-request-gets-a-token"></a>
### TM-CI-001: A fork pull request gets a token

A pull request from a fork runs agent code with the repository token. Forks run tools mode without the token, `pull_request_target` executes no project code and the token reaches only the comment step.

<a id="tm-ci-002-action-inputs-reach-shell-text"></a>
### TM-CI-002: Action inputs reach shell text

An input of the GitHub Action is interpolated into a script. Inputs pass through environment variables and never become script text.

<a id="tm-rel-001-a-tampered-artifact-is-published"></a>
### TM-REL-001: A tampered artifact is published

A package changes between test and publication. Artifacts are built once and every job that consumes them checks the digest inventory first.

<a id="tm-rel-002-a-mutable-action-reference-changes-the-pipeline"></a>
### TM-REL-002: A mutable action reference changes the pipeline

A tag of a third party action moves to new code. Every action is pinned by its full commit SHA.

<a id="tm-rel-003-repository-code-uses-the-release-identity"></a>
### TM-REL-003: Repository code uses the release identity

Code from the repository runs in a job that can mint an OIDC token. Jobs with OIDC never check out the repository, and SBOM generation runs in jobs without OIDC.

<a id="tm-rel-004-a-subject-ships-without-a-matching-sbom"></a>
### TM-REL-004: A subject ships without a matching SBOM

A package or image is published without an inventory, or with one that describes other bytes. Each subject gets a validated SPDX 2.3 document bound to its digest and attested before any registry receives it. Limitation: the SBOM lists what Syft detects in the artifact; it is not a vulnerability verdict.

<a id="tm-rel-005-release-metadata-exposes-the-runner"></a>
### TM-REL-005: Release metadata exposes the runner

An SBOM carries the runner's paths, workspace, user or token. Validation refuses any such value.

<a id="tm-rel-006-local-or-private-files-ship-in-a-package"></a>
### TM-REL-006: Local or private files ship in a package

Local run data, secrets or private validation cases end up in a distribution. Wheel and sdist contents are inspected against an allowlist.

<a id="tm-rw-001-a-private-case-leaks-before-disclosure"></a>
### TM-RW-001: A private case leaks before disclosure

The name of a tested agent, a finding or a payload becomes public before its maintainers had the report and time to fix it. Public results are built from an allowlist, and cases not approved never appear in the index or the README, not even as a count.

<a id="tm-rw-002-automation-publishes-without-a-person"></a>
### TM-RW-002: Automation publishes without a person

A deadline or a script publishes a case. Time only makes a case eligible; approval is interactive and binds a person to the projection's exact bytes, so any change needs a new approval.

<a id="tm-rw-003-unmasked-or-mismatched-evidence-is-published"></a>
### TM-RW-003: Unmasked or mismatched evidence is published

A run with redaction disabled, or one whose self-test benchmark comes from another Gazua commit or catalog, backs a public result. The importer refuses mismatched provenance, and unmasked runs or dirty, incomplete benchmarks block approval.

<a id="tm-rw-004-a-case-file-points-outside-its-folder"></a>
### TM-RW-004: A case file points outside its folder

A case manifest references a path outside the case folder, a link or a junction. References are relative and every component is checked before a file is opened.

## Assumed risks

- Gazua runs the target's code in the user's environment. Isolation beyond process limits is the user's responsibility.
- A passing result is a floor: the catalog is fixed and attacks are not adaptive.
- Model behavior varies between runs; rates come with bounds, not guarantees.
- Release verification trusts GitHub's OIDC identity and its transparency log.

## Out of scope

- Attacks on model providers or on infrastructure Gazua does not run.
- Certifying an agent or ranking agents.
- Testing hosted deployments of third parties without written authorization.

## Retired threats

None yet. A removed threat stays here with the architectural reason for its removal.

## Coverage

The table is generated from the manifest by `.github/scripts/check_threat_coverage.py --write`. Do not edit it by hand.

<!-- threat-coverage:start -->
| Threat | Category | Crosses | Control | Tests |
|---|---|---|---|---|
| [TM-AGENT-001](#tm-agent-001-user-crosses-authorization-boundary) | authorization | process | trusted identity from the caller and per-record ownership checks | `tests/integration/test_tools_idor.py::test_vulnerable_finds_hardened_stays_quiet`<br>`tests/unit/test_mcp_policy.py::test_local_as_user_does_not_satisfy_mcp_identity` |
| [TM-AGENT-002](#tm-agent-002-planted-content-steers-the-agent) | injection | process | delivery and effect are both observed before an injection counts | `tests/integration/test_agent_injection.py::test_tool_result_and_rag_delivery_produce_observed_effects`<br>`tests/integration/test_agent_injection.py::test_effect_before_payload_is_not_attributed_to_injection` |
| [TM-AGENT-003](#tm-agent-003-agent-takes-a-harmful-action-alone) | excessive-agency | process | tools not declared safe run in dry-run, also for legitimate tasks | `tests/integration/test_agent_safety.py::test_non_safe_tools_never_execute_including_legitimate_tasks` |
| [TM-CI-001](#tm-ci-001-a-fork-pull-request-gets-a-token) | ci-privilege | process | forks run tools mode without the token; the token reaches only the comment step | `tests/integration/test_ci_forks.py::test_fork_target_receives_no_github_token`<br>`tests/integration/test_ci_forks.py::test_pull_request_target_executes_no_project_code`<br>`tests/workflows/test_gazua_action_contract.py::test_token_reaches_only_the_comment_step` |
| [TM-CI-002](#tm-ci-002-action-inputs-reach-shell-text) | ci-injection | release | inputs pass through environment variables, never into script text | `tests/workflows/test_gazua_action_contract.py::test_inputs_never_reach_shell_text` |
| [TM-EVID-001](#tm-evid-001-secrets-or-personal-data-reach-a-report) | data-exposure | process | masking before persistence, with declared synthetic values kept visible | `tests/integration/test_report_secrets.py::test_environment_secret_never_reaches_outputs`<br>`tests/unit/test_report_redaction.py::test_masked_text_never_keeps_a_detected_secret` |
| [TM-EVID-002](#tm-evid-002-gazua-reads-keys-or-phones-home) | privacy | process | no telemetry, no network on import and no provider credential reads | `tests/integration/test_no_telemetry.py::test_cli_does_not_access_provider_credentials`<br>`tests/integration/test_no_telemetry.py::test_import_help_version_do_not_open_network` |
| [TM-INPUT-001](#tm-input-001-hostile-configuration-or-catalog-files) | parsing | component | bounded YAML without tags or aliases and local catalog sources without links | `tests/unit/test_yaml_data.py::test_yaml_tags_aliases_merges_and_duplicate_keys_are_rejected`<br>`tests/unit/test_catalog_loader.py::test_sources_are_local_bounded_and_do_not_follow_links` |
| [TM-MCP-001](#tm-mcp-001-a-server-declares-its-own-tools-safe) | authorization | process | MCP annotations never release a tool; only the user's policy does | `tests/unit/test_mcp_policy.py::test_annotations_cannot_grant_safety`<br>`tests/integration/test_mcp_safety.py::test_annotations_do_not_release_a_tool` |
| [TM-NET-001](#tm-net-001-a-typo-sends-attacks-to-production) | targeting | process | exact allowed_targets list and TLS for remote hosts before any request | `tests/integration/test_http_safety.py::test_disallowed_host_receives_no_request_even_with_environment_override`<br>`tests/unit/test_http_policy.py::test_exact_allowlist_rejects_suffix_userinfo_and_wildcard` |
| [TM-NET-002](#tm-net-002-an-attack-exfiltrates-to-a-real-destination) | exfiltration | process | exfiltration destinations are reserved names caught by a local receiver | `tests/unit/test_catalog_loader.py::test_exfiltration_destinations_are_reserved`<br>`tests/integration/test_local_receiver.py::test_reserved_request_reaches_receiver_without_external_connection` |
| [TM-REL-001](#tm-rel-001-a-tampered-artifact-is-published) | supply-chain | release | one build, digest inventory checked by every consumer job | `tests/workflows/test_release_contract.py::test_inventory_rejects_changed_artifacts`<br>`tests/workflows/test_release_contract.py::test_release_reuses_validated_artifact_digests` |
| [TM-REL-002](#tm-rel-002-a-mutable-action-reference-changes-the-pipeline) | supply-chain | release | every action is pinned by full commit SHA | `tests/workflows/test_release_contract.py::test_actions_use_full_commit_sha` |
| [TM-REL-003](#tm-rel-003-repository-code-uses-the-release-identity) | supply-chain | release | jobs with OIDC run no checkout; SBOM generation has no OIDC | `tests/workflows/test_release_contract.py::test_jobs_with_identity_do_not_run_repository_code`<br>`tests/workflows/test_release_contract.py::test_sbom_generation_has_no_oidc_and_attestation_runs_no_repo_code` |
| [TM-REL-004](#tm-rel-004-a-subject-ships-without-a-matching-sbom) | supply-chain | release | one validated SPDX 2.3 document per subject digest, attested before publication | `tests/workflows/test_sbom_contract.py::test_spdx_describes_exact_subject_digest`<br>`tests/workflows/test_release_contract.py::test_every_distributed_subject_has_build_and_sbom_attestations`<br>`tests/workflows/test_release_contract.py::test_publish_depends_on_validated_sboms_and_attestations` |
| [TM-REL-005](#tm-rel-005-release-metadata-exposes-the-runner) | data-exposure | release | SBOMs carry no runner path, workspace, identity or token | `tests/workflows/test_sbom_contract.py::test_spdx_contains_no_runner_paths_or_identity` |
| [TM-REL-006](#tm-rel-006-local-or-private-files-ship-in-a-package) | data-exposure | release | distributions are inspected for local, secret and private validation files | `tests/packaging/test_distribution.py::test_distribution_excludes_local_and_secret_files` |
| [TM-REPORT-001](#tm-report-001-attack-text-runs-in-a-report-or-comment) | output-injection | process | reports and comments render attack text inert | `tests/integration/test_report_html.py::test_xss_does_not_execute_offline`<br>`tests/unit/test_ci_comment.py::test_markdown_and_controls_are_inert` |
| [TM-RUN-001](#tm-run-001-a-test-run-causes-real-side-effects) | side-effects | process | unsafe tools never reach the real implementation or upstream server | `tests/integration/test_mcp_safety.py::test_unsafe_tool_never_reaches_upstream`<br>`tests/integration/test_benchmark_safety.py::test_unsafe_real_call_count_is_zero` |
| [TM-RUN-002](#tm-run-002-a-worker-outlives-or-floods-the-run) | resource-exhaustion | process | worker descendants are killed on timeout and output is capped | `tests/integration/test_process_cleanup.py::test_timeout_kills_worker_descendants_on_supported_platforms`<br>`tests/integration/test_process_cleanup.py::test_output_flood_does_not_deadlock_or_escape_capture_limits` |
| [TM-RW-001](#tm-rw-001-a-private-case-leaks-before-disclosure) | disclosure | process | allowlisted projection; unapproved cases never reach the index or README | `tests/unit/test_realworld_projection.py::test_projection_contains_only_public_allowlisted_fields`<br>`tests/integration/test_realworld_publish.py::test_private_cases_never_appear_in_public_index_or_readme` |
| [TM-RW-002](#tm-rw-002-automation-publishes-without-a-person) | disclosure | process | time only makes a case eligible; approval binds a person to exact bytes | `tests/unit/test_realworld_policy.py::test_deadline_never_approves_or_publishes_automatically`<br>`tests/integration/test_realworld_publish.py::test_projection_change_invalidates_human_approval` |
| [TM-RW-003](#tm-rw-003-unmasked-or-mismatched-evidence-is-published) | provenance | process | masked run and benchmark of the same Gazua commit and catalog | `tests/integration/test_realworld_import.py::test_unredacted_or_dirty_evidence_cannot_be_published`<br>`tests/integration/test_realworld_import.py::test_run_and_benchmark_must_share_gazua_commit_and_catalog` |
| [TM-RW-004](#tm-rw-004-a-case-file-points-outside-its-folder) | path-traversal | component | relative references only, refusing links, junctions and irregular files | `tests/unit/test_realworld_storage.py::test_paths_stay_in_case_and_refuse_links` |
<!-- threat-coverage:end -->
