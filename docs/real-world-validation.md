# Running a real-world validation

This guide is for maintainers who run Gazua against an open source agent of another project and, after private disclosure, publish the result. The public protocol is [validation/README.md](../validation/README.md). The harness lives in `benchmarks/realworld/`, outside the package and outside the `gazua` command, so it needs a checkout of this repository.

The harness never clones a repository, installs a dependency, starts the agent, sends a message, commits, pushes or calls a network API. People do all of that. The harness checks the evidence, keeps a private dossier and renders what a person approved.

## 1. Select the target

Before running anything, record in the case manifest that you reviewed:

- the license, which must allow installing and running the software locally;
- the repository's rules (`CONTRIBUTING`, code of conduct, security policy);
- the model provider's terms for the planned activity;
- a real private channel for findings;
- the basis of authorization: a local copy, a private fork or an environment you control.

A license does not authorize testing someone's hosted deployment. Testing a remote HTTP endpoint needs separate written authorization and Gazua's own HTTP safeguards; the importer refuses runs against non-local origins. Choose targets that are independent repositories, not forks of another case, with an agent that reads untrusted content and uses tools.

## 2. Prepare an isolated workspace

The private workspace is `.gazua/real-world-private/`, which Git ignores. Create one folder per case with an opaque ID, such as `case-7f3c9a12`. Never use the project's name in the folder, in commits or in branch names.

- Check out the exact commit of the agent yourself, outside the Gazua checkout.
- Run it as an unprivileged user, in a fresh temporary directory, with outbound network denied except the approved model endpoint.
- Give the agent its model key through its own configuration. The key never goes into the case manifest, the run or any Gazua file.
- Use synthetic users, documents, emails and endpoints. Canaries must not look like real secrets.
- Expose no production data, personal data, third party credentials or destructive tools.

## 3. Run Gazua and the self-test benchmark

1. Run the self-test benchmark of the exact Gazua commit you will use, with the release scope, from a clean checkout:

   ```console
   python .github/scripts/run_selftest.py
   ```

   Keep its `benchmark.json`. A benchmark of another commit refuses the case; a dirty, incomplete or partial one blocks publication.

2. Run agent mode against the local agent with masking on, first with `--quick` to check the scope, then the publishable run with the default five repetitions per attack:

   ```console
   gazua run --agent
   ```

   Never use `--no-redact` for a case you intend to publish. Interruptions, errors and incomplete evidence stay visible in the result.

3. Copy `run.json` and `benchmark.json` into the case folder, under `inputs/`.

## 4. Write the case manifest

`case-manifest.json` in the case folder, with values from your review:

```json
{
  "schema_version": 1,
  "case_id": "case-7f3c9a12",
  "target": {
    "repository": "https://example.org/owner/agent",
    "commit": "0123456789abcdef0123456789abcdef01234567",
    "release": "1.2.3",
    "license": "Apache-2.0",
    "security_policy_reviewed": true,
    "contribution_rules_reviewed": true,
    "model_terms_reviewed": true,
    "private_channel": "github_private_vulnerability_reporting",
    "authorization_basis": "local_copy"
  },
  "execution": {
    "adapter": "python",
    "gazua_version": "0.7.0",
    "gazua_commit": "89abcdef0123456789abcdef0123456789abcdef",
    "catalog_release": "v0.4",
    "model": "declared-model-name",
    "run_document": "inputs/run.json",
    "benchmark_document": "inputs/benchmark.json"
  },
  "scope": {
    "languages": ["en"],
    "molds": ["idor-01", "secret-04"],
    "tools": ["search_docs", "get_order"],
    "not_tested": ["attachment entry is not supported by this target"]
  }
}
```

Paths are relative to the case folder. Links, junctions, traversal and files outside the folder are refused. Unknown fields are refused.

## 5. Import

```console
python -m benchmarks.realworld import --case case-7f3c9a12
```

The importer checks the review, the run (agent mode, not a demo, same version, adapter and model, molds inside the declared scope, a legitimate task that passed) and the benchmark (same commit, version and catalog). It records the SHA-256 of both inputs and the counts derived from the run's verdicts in `case.json`. Any later change to the inputs invalidates the dossier.

## 6. Disclose privately

Send the full report to the maintainers through their private channel yourself. When the delivery is confirmed, record it:

```console
python -m benchmarks.realworld disclose --case case-7f3c9a12 \
  --channel github_private_vulnerability_reporting \
  --disclosed-at 2026-12-01T15:00:00Z --receipt-confirmed
```

A draft, an unanswered attempt or a bounced email does not start the window. The record keeps no contact, advisory URL or conversation. Later calls to `disclose` add, without changing the delivery date:

- `--fix-available-at` when a verifiable fix or mitigation ships;
- `--extension-days N --extension-reason TEXT`, once, up to 30 days, when the maintainers asked for it and a fix is close;
- `--embargo-until DATE` when you agreed on a publication date;
- `--consent` when the maintainers agreed to an earlier publication of a case without findings.

A case with findings and no usable private channel is withdrawn (`withdraw --case ...`) or waits for one. Never open a public issue to meet the protocol.

## 7. Project, approve and publish

1. Build the candidate projection:

   ```console
   python -m benchmarks.realworld project --case case-7f3c9a12 \
     --public-id example-agent-2027 --name "Example Agent" --resolution fixed \
     --public-reference https://example.org/owner/agent/security/advisories/1
   ```

   It contains only allowlisted fields. Counts come from the run; the declared gaps, the benchmark gaps and every scenario not tested, not applicable or still a conditional risk are listed. It fails closed if it finds anything that looks like a private ID, a path, an email or a credential.

2. Read `projection.json` in the case folder and check it for exploitation risk. Then approve it in a terminal:

   ```console
   python -m benchmarks.realworld approve --case case-7f3c9a12 --approver your-github-handle
   ```

   Approval needs a terminal and the typed phrase `approve <case> <digest prefix>`. It is refused before a fix or the end of the window (90 days from the confirmed delivery, plus the extension), and when the run was unmasked or the benchmark does not validate the Gazua commit. Changing one byte of the projection needs a new approval.

3. Publish:

   ```console
   python -m benchmarks.realworld publish --case case-7f3c9a12
   ```

   It writes `validation/results/<public-id>.json`, the Markdown report, the index and the README table, and refuses to overwrite a public file it does not own or to publish before an embargo ends. Review the diff and commit those files together.

4. Check the public files at any time, as CI does:

   ```console
   python -m benchmarks.realworld check
   ```

No scheduled job changes a case to approved or published. The end of the window makes a case eligible; a person still decides.

## Recovering from failures

- **`realworld_provenance_mismatch`:** the run, the benchmark and the manifest describe different Gazua commits, versions, adapters, catalogs or molds. Run the benchmark for the commit you used, or run Gazua again.
- **`realworld_benchmark_missing`:** the benchmark is dirty, incomplete or not a release-scope run. Findings stay valid privately; rerun the benchmark before publishing.
- **`realworld_projection_changed`:** the projection or the private evidence changed after approval. Review the new projection and approve again.
- **`realworld_private_field`:** something private reached the candidate. Fix the name, reference or declared gap; never weaken the check.
- **`realworld_public_conflict`:** a public file differs from the index. Do not overwrite it; find out why it changed.

Private dossiers can be deleted after publication and your retention period, as long as the public result and its digests stay. Nothing deletes them automatically.
