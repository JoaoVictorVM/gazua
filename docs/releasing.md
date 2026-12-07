# Releasing Gazua

Releases are published to PyPI and npm by the `release.yml` workflow, using trusted publishing on both registries. No password or token exists in the repository or in its secrets. Each publication waits for manual approval in its protected environment: `pypi` for the Python package and `npm` for the npm package `gazua`, which always has the same version as the Python package.

## One-time setup

Finish all of the following before the first release. If the repository's GitHub plan or visibility does not allow one of them, resolve that first, because the workflow must not publish without them.

1. **PyPI project:** confirm control of the `gazua` name.
2. **Trusted publisher:** on PyPI, register owner `JoaoVictorVM`, repository `gazua`, workflow `release.yml` and environment `pypi`. For a project that does not exist yet, register it as a pending publisher.
3. **Protected environment:** create the `pypi` environment in GitHub with a required reviewer, prevent self-review where available, and restrict deployments to tags matching `v*`.
4. **Artifact attestations:** confirm that they are available for the repository's visibility and plan, for files and for container images. A failed attestation blocks publication.
5. **npm package:** a person confirms control of the `gazua` name on npmjs.com, then registers the trusted publisher for owner `JoaoVictorVM`, repository `gazua`, workflow `release.yml` and environment `npm`. Create the `npm` environment in GitHub with the same reviewer and tag rules as `pypi`.
6. **Private vulnerability reporting:** enable it in the repository's security settings, so that the channel in `SECURITY.md` works.

## Publishing a version

1. Set `version` in `pyproject.toml` and the same version, in its SemVer form, in `packages/typescript/package.json` (`0.1.0.dev0` is `0.1.0-dev.0`, `1.2.0rc1` is `1.2.0-rc.1`). Refresh the lockfiles with `uv lock` and `npm install --package-lock-only`, and merge the change into the default branch.
2. Tag that commit with `v` plus the exact version, then push the tag:

   ```console
   git tag v0.1.0.dev0
   git push origin v0.1.0.dev0
   ```

3. The workflow then:
   - rejects a tag that differs from the manifest version or that points outside the default branch, and an npm package whose version differs or that has a production dependency;
   - re-runs the quality gates for the tagged commit, including the [stable formats](formats.md) check of every frozen schema, fixture and semantic snapshot;
   - builds the wheel, the sdist and the npm tarball once, after the npm package's own tests, checks that the wheel and the sdist carry every frozen schema with the recorded bytes, and records their SHA-256 digests;
   - installs exactly those files on Windows and Ubuntu and runs their tests, including a TypeScript agent run with the installed wheel and tarball;
   - inventories each of the three files with Syft, validates one SPDX 2.3 document per file against the official schema and its digest, and keeps them as a separate artifact;
   - creates a build provenance attestation for the three files and one SBOM attestation per file, each binding exactly one file to its own SPDX document;
   - waits for approval in the `pypi` and `npm` environments.
4. Review the run's digests and attestation, then approve the deployments. The publishing jobs upload the same files, without rebuilding them; the npm tarball is published with `--provenance`, under the `next` tag for a pre-release version.
5. The final jobs compare the digests on PyPI and the integrity on npm with the validated files, check the npm provenance, then install the published versions.
6. The demo image is built from the validated wheel, run offline and inventoried with Syft before it is pushed. After the push, the workflow pulls the image back by its registry digest, checks that it is the tested image, binds the image SBOM to that digest and attests both its provenance and its SBOM in the registry.
7. The GitHub Release of the tag receives `SHA256SUMS`, `release-subjects-v1.json` and the four `*.spdx.json` files. PyPI and npm receive only their packages.
8. The last job downloads the release assets, compares them with the validated files, and runs `gh attestation verify` for the build provenance and the SPDX predicate of every package and of the image.

## Changing a stable format

The configuration, molds, run document, baseline and SARIF profile are stable contracts, listed with their versions in [the stable formats guide](formats.md). Their schema files are frozen: the CI and release gates fail when a published schema, a compatibility fixture or the semantic snapshot changes.

- **A release that changes no format** (patch or minor, the usual case) leaves every file in `src/gazua/schemas/` of a stable format and `tests/compatibility/` untouched. The same inputs must give the same results.
- **A new version of a format** adds its version to the registry in `src/gazua/formats.py`, its model, a new schema file written by the generator (it only writes files that do not exist yet), an adapter from the previous version when the older one stays readable, and fixtures recorded in the compatibility manifest with `check_stable_formats.py record`. The previous schema, fixtures and snapshot stay as they are; a new snapshot is written with `write-snapshot` to a new file.
- **An incompatible change**, or dropping a version from the read matrix, ships only in a new major version of Gazua, with a migration section in [the stable formats guide](formats.md) and a test of the new refusal.

The package version never selects how a file is read, so this decision is about the format, not about the release number alone.

## SBOMs and attestations

Every distributed subject has its own SPDX 2.3 JSON document, named after it:

| Subject | SBOM asset | Attestations |
|---|---|---|
| Wheel | `<wheel>.spdx.json` | Build provenance and SPDX predicate |
| sdist | `<sdist>.spdx.json` | Build provenance and SPDX predicate |
| npm tarball | `<tarball>.spdx.json` | Build provenance, SPDX predicate and npm provenance |
| Demo image | `gazua-image-<version>.spdx.json` | Build provenance and SPDX predicate, stored in the registry |

- **Generator:** Syft v1.57.1, through `anchore/sbom-action` v0.24.3 (Apache-2.0), pinned by commit SHA. Syft scans the built file or the tested image, never the source tree or the CI environment.
- **Normalization:** `.github/scripts/validate_sbom.py` names the document after its subject, derives `documentNamespace` from the subject's SHA-256, adds the subject as the described root package with its checksum, and sorts the lists. It adds no package Syft did not observe, so the same bytes always give the same inventory, apart from the creation time.
- **Validation:** each document is checked against the official SPDX 2.3 JSON schema, fetched at a fixed commit of `spdx/spdx-spec` and checked by digest, and against the subject: root name, version and checksum, a single `DESCRIBES` relationship, and no runner path, workspace, user or token.
- **Privileges:** jobs that generate SBOMs have no OIDC token. Jobs that attest have only `contents: read`, `id-token: write` and `attestations: write` (plus `packages: write` for the image), and they never check out or run repository code. Only the job that attaches the release assets has `contents: write`.
- **No bypass:** a missing, invalid or mismatched SBOM, or a missing attestation, stops the release. There is no flag to skip it and no fallback to an SBOM of the source tree.

`SHA256SUMS` lists the packages and the SBOMs, never itself. `release-subjects-v1.json` records each subject's kind, digest, SBOM and predicates; it is release metadata, not a Gazua format.

## Verifying a release

Verify the provenance and the SBOM of a downloaded package:

```console
gh attestation verify gazua-0.1.0.dev0-py3-none-any.whl --repo JoaoVictorVM/gazua
gh attestation verify gazua-0.1.0.dev0-py3-none-any.whl --repo JoaoVictorVM/gazua \
  --predicate-type https://spdx.dev/Document/v2.3
```

Verify the demo image by its digest:

```console
gh attestation verify oci://ghcr.io/joaovictorvm/gazua@sha256:<digest> --repo JoaoVictorVM/gazua \
  --predicate-type https://spdx.dev/Document/v2.3
```

Check the release assets against the files you downloaded:

```console
gh release download v0.1.0.dev0 --repo JoaoVictorVM/gazua --dir assets
sha256sum --check --ignore-missing assets/SHA256SUMS
```

The SBOM lists what Syft detects in the artifact. It is an inventory, not a vulnerability verdict.

Keep the workflow run URL, commit, version and digests as the release evidence. Never add attack payloads, evidence from tested targets, or secrets to release artifacts.

## When something fails

- **Failure before approval:** nothing reached PyPI. Fix the cause and use a new version if the tagged commit has to change. Do not move a tag that already exists.
- **Missing or mismatched identity:** publication fails before any upload. Check the trusted publisher's fields against the workflow name and environment. Never fall back to a token.
- **Version already published:** the upload fails and PyPI keeps the existing files, because they cannot be replaced. Inspect what is published and release a new version.
- **Partial upload:** PyPI has no atomic upload for several files, so a network failure can leave only some of them published. Compare the files on PyPI with the inventory from the run. If a published digest differs, stop and yank the version. If the digests match and a file is missing, release a new version instead of overwriting anything.

- **SBOM or attestation failure:** nothing was published if it happens before the approval; fix the cause and release a new version. After the packages are published, a failure in the image SBOM, its attestation or the release assets leaves the release incomplete: do not replace the published packages, investigate, and publish a new version. Never replace an SBOM asset of an existing release; corrected metadata needs a new release.
- **Release assets differ:** the final verification fails with `release_asset_mismatch`. Do not edit the assets by hand; release a new version.

A successful upload alone is not a verified release. The release is complete only when the final verification jobs pass and every build and SBOM attestation verifies.
