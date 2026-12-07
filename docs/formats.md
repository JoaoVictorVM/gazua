# Stable formats

Gazua reads and writes five formats that other tools and scripts depend on: the configuration, attack molds, the run document, the baseline and the SARIF profile. Each one carries its own version inside the file and has a published JSON Schema. This page lists what each version means, which versions a Gazua reads, and what to do when a file is refused.

The format versions are independent from the Gazua package version. A minor or patch release of Gazua never changes a published schema, and the same inputs give the same results. `gazua_version` inside a file only records which Gazua wrote it; it never decides how the file is read.

## Compatibility matrix

| Format | Version field | Written | Read | Schema files |
|---|---|---|---|---|
| Configuration (`gazua.yaml`) | `schema_version` | 1 | 1 | `config-v1.schema.json` |
| Mold (`*.yaml`) | `schema_version` | 1 | 1 | `mold-v1.schema.json` |
| Run document (`run.json`) | `schema_version` | 6 | 1, 2, 3, 4, 5, 6 | `run-v1.schema.json` to `run-v6.schema.json` |
| Baseline (`gazua-baseline.json`) | `schema_version` | 1 | 1 | `baseline-v1.schema.json` |
| SARIF profile (`gazua.sarif`) | `runs[].properties.gazuaProfile` and `runs[].invocations[].properties.gazuaProfile` | `gazua-sarif-v1` | `gazua-sarif-v1` | `gazua-sarif-v1.schema.json` |

The CI integration also writes two auxiliary contracts, frozen with the same rules: the CI summary (`ci-summary-v1.schema.json`) and the data of the pull request comment (`pr-comment-v1.schema.json`, with the marker `<!-- gazua-ci-comment:v1 -->`). The rendered Markdown of the comment, `report.html` and `report.md` are presentations rebuilt from `run.json`; they are not versioned exchange formats.

Every schema file listed above is in [`src/gazua/schemas/`](../src/gazua/schemas/) and ships inside the wheel and the sdist, so a schema can be validated offline from the installed package:

```python
from importlib.resources import files

schema = files("gazua").joinpath("schemas", "run-v6.schema.json").read_text(encoding="utf-8")
```

Each schema keeps its `$id` URL. No Gazua command fetches it; the copy in the package is the one that counts. The SHA-256 of every frozen schema is recorded in the repository's compatibility manifest and checked on every change and before every release, inside the built wheel and sdist too.

## How a file is read

1. The version field is read first, before any other validation.
2. A missing version, a version that is not a plain integer (`true`, `"1"` and `1.0` are refused) or, for SARIF, not a `gazua-sarif-vN` token, is refused.
3. A well formed version that this Gazua does not list is refused. It is never read with the current model or the closest one.
4. The current version is validated against its strict model. Unknown fields are refused.
5. An older version in the matrix is validated against its own model and then adapted in memory to the current one. The file is never rewritten, and adaptation never adds evidence: what an older format could not record stays absent, null or not tested.

A refusal stops the command with exit code 2. The message names the format, the versions this Gazua reads and the one it writes, and links to the section of this page for that format. It never repeats the value found, the content of the file or an absolute path.

| Situation | Category | Code shown |
|---|---|---|
| The version field is missing | `format_version_missing` | configuration and molds: `format_version_missing`; run: `run_schema_version_unsupported`; baseline: `baseline_invalid`; SARIF: `sarif_profile_invalid` |
| The version is not an integer or token | `format_version_invalid` | configuration and molds: `format_version_invalid`; run: `run_schema_version_unsupported`; baseline: `baseline_invalid`; SARIF: `sarif_profile_invalid` |
| The version is not in the matrix | `format_version_unsupported` | configuration and molds: `format_version_unsupported`; run: `run_schema_version_unsupported`; baseline: `baseline_version_unsupported`; SARIF: `sarif_profile_unsupported` |
| The version is read but the document is not valid | `format_document_invalid` | the domain's own code, such as `run_file_invalid` or `baseline_invalid` |
| An older run document cannot be adapted | `format_adapter_failed` | `run_adapter_failed`; no report is produced |

The run and baseline codes were public before this page and stay as they are. Configuration and molds keep the file, line, column and field of the diagnostic.

## Migrations

A refusal means the file was written for a Gazua that reads another version. Never remove or edit the version field to get past a refusal, and never edit results by hand: that would change what the file claims was observed.

### Configuration

`gazua.yaml` has only version 1. A file without `schema_version: 1`, or with another value, is refused with the line and column of the field. If the file came from a newer Gazua, install a Gazua that reads it. If it has no version, it was not written by Gazua: start from `gazua init` and copy the declarations over. See [the configuration guide](configuration.md).

### Molds

Molds have only version 1. A mold with another version is refused before any of its fields is checked, and the diagnostic names the mold, the file and the line. Write custom molds with `schema_version: 1`, or install the Gazua that the mold was written for. See [the mold guide](molds.md).

### Run document

Gazua writes `run.json` version 6 and reads versions 1 to 6. Versions 1 to 5 are adapted in memory: `gazua report --from`, `gazua sarif`, `gazua issues` and `gazua baseline` give the same scenarios, verdicts, findings, proofs and exit code the file recorded, and the file is left byte for byte as it was. A document with a later version was written by a newer Gazua; rebuild its reports with that Gazua or run the attacks again with this one. See [the reports guide](reports.md).

### Baseline

The baseline has only version 1. An unknown version is refused with `baseline_version_unsupported` and a missing or malformed one with `baseline_invalid`. Neither is ever read as an empty baseline, so known findings never turn into new failures, or the other way around, because of a version. Install a Gazua that reads the file, or restore it from version control. See [the baseline guide](baseline.md).

### SARIF profile

SARIF files keep `version: "2.1.0"` and stay valid against the official SARIF 2.1.0 schema. The Gazua profile is named in two places, the run and its invocation, as `gazuaProfile: "gazua-sarif-v1"`. A document with another profile is refused with `sarif_profile_unsupported`; regenerate it from `run.json` with `gazua sarif`. See [the CI guide](ci.md).

### CI auxiliary contracts

`summary.json` and `comment.json` carry `schema_version: 1` and the comment carries the `v1` marker. They are rebuilt from `run.json` on every CI run, so a refusal is fixed by running the job again with the Gazua that the workflow pins.

## Evolution policy

- A format version changes only when its contract changes; the package version moves on its own cycle.
- A published schema file is never edited, not even its descriptions. A correction, even a compatible one, is published as a new version with a new schema file.
- An additive change that a strict reader of the previous version would refuse, such as a new field, is a new version.
- An incompatible change, or removing a version from the matrix, needs a new major version of Gazua, a migration note on this page and a test of the new refusal.
- A Gazua reads an older version only when it has the model of that version, an explicit adapter to the current one and frozen fixtures that prove the adaptation keeps the results.
- Gazua writes only the current version of each format.
- There is no forward compatibility: an older Gazua refuses files written in a version it does not know.

## Checking compatibility

The repository keeps a compatibility corpus: a valid fixture for every readable version, a refused fixture for every format, and a semantic snapshot of what the same inputs decide, from the loaded configuration and molds through the adapted runs, the baseline comparison, the CI summary, the comment and the SARIF file. The stable formats check verifies, on every change and before every release:

- the registry of formats, with one schema for each readable version;
- the SHA-256 of every frozen schema and fixture;
- that the models still render each published schema byte for byte;
- that each fixture is read, adapted or refused exactly as recorded;
- that the corpus still produces the frozen snapshot;
- that the built wheel and sdist carry every frozen schema with the same bytes.

Run it locally with:

```bash
uv run python .github/scripts/check_stable_formats.py check
```

The schema generators in `.github/scripts/` compare with `--check` and, without it, only write files that do not exist yet: a frozen schema is never overwritten. See [the release guide](releasing.md) for how a new version is published.
