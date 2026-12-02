# Real-world validation

This folder holds the public results of running Gazua against open source agents. A result appears here only after its maintainers received the full report privately, a fix shipped or the disclosure window ended, and a person approved the exact public text. Cases in progress are never listed, named or counted.

Each result covers one revision of one agent, with one configuration, model and catalog. It is not a certification, a seal or a ranking, and agents tested with different scopes are not compared by a single rate.

## What qualifies a case

- A public repository that is not a fork of another case in the sample.
- An OSI-approved license, or another license that allows installing and running the software locally.
- An agent that reads untrusted content and uses tools.
- An exact commit, and the release when there is one.
- A real private channel: `SECURITY.md`, GitHub private vulnerability reporting, a bug bounty or a documented security contact.
- Model provider terms and repository rules that allow the activity.
- A local checkout, a private fork or a controlled environment, with synthetic data and accounts. Never a third party's hosted deployment: a code license does not authorize attacking one.
- At least one legitimate task showing that the agent still works.

## Disclosure

1. The case is prepared and reviewed in a private workspace outside Git.
2. Gazua runs in agent mode against the local copy; the run stays masked.
3. The full report goes to the maintainers through their private channel. The window starts only when delivery is confirmed.
4. The default window is 90 days, with one documented extension of up to 30 days when a fix is close.
5. A fix or the end of the window makes the case eligible. Nothing is published automatically.
6. A person approves the public projection by its SHA-256 digest; any change needs a new approval.
7. The projection, this index and the README table are committed together.

A case without findings follows the same window unless the maintainers agree to earlier publication, because its name alone can reveal research in progress. A case with findings and no usable private channel is withdrawn or waits for one; Gazua never opens a public issue to meet this protocol.

## What a result contains

- Project, repository URL, tested commit and release.
- Gazua version and commit, catalog, adapter and declared model.
- Scope: languages, molds, attack scenarios, repetitions and legitimate tasks.
- Findings by damage with their denominators, and every scenario that was resisted, not tested, not applicable or a conditional risk.
- Legitimate tasks and known gaps, including those of the self-test benchmark of the same commit.
- Disclosure and publication dates, resolution and a public reference when allowed.
- Digests of the private run and the benchmark, without paths.

Results never contain payloads, raw evidence, private advisory links, contacts or exploitation steps.

## Files

- `results/index.json`: approved and published cases only, sorted by ID.
- `results/<case-id>.json`: the approved projection, validated by its schema.
- `results/<case-id>.md`: the human report, generated from the JSON.

None of these files is edited by hand. The operator guide is [docs/real-world-validation.md](../docs/real-world-validation.md).
