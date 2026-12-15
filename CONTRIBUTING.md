# Contributing to Gazua

Thank you for helping. Bug reports, new attack molds, integrations, documentation and fixes are all welcome. This guide covers the development setup, the checks a change has to pass and the conventions the project follows.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Security issues** go through [SECURITY.md](SECURITY.md), never through a public issue or pull request. This includes attack payloads that work against Gazua itself.
- **Large changes** start with an issue, so the design can be agreed before the code is written.
- **New molds** start with the *Attack mold proposal* issue template. A mold is only accepted with its vulnerable and hardened target pair in the self-test benchmark.
- **Authorization:** run Gazua only on systems you own or are allowed to test, as described in the [README](README.md#responsible-use).

## Development setup

You need [uv](https://docs.astral.sh/uv/), Git and, for the TypeScript package, Node.js 22 or newer.

```console
git clone https://github.com/JoaoVictorVM/gazua.git
cd gazua
uv sync
uv run gazua --help
```

`uv sync` installs the package in editable mode with the development tools pinned in `uv.lock`. The pinned Python version is in `.python-version`; CI also runs on Python 3.14, on Windows and on Ubuntu.

## Checks

CI runs the same commands, so run them before opening a pull request:

```console
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen pyright
uv run --frozen pytest
```

Depending on what you changed, also run:

| You changed | Run |
|---|---|
| A mold, a target or a control | `uv run --frozen python .github/scripts/run_selftest.py` |
| A model behind a published format or schema | `uv run --frozen python .github/scripts/check_stable_formats.py check` and the matching `generate_*_schema.py --check` script |
| The threat model or its tests | `uv run --frozen python .github/scripts/check_threat_coverage.py` |
| The defense corpus | `uv run --frozen python .github/scripts/render_defense_table.py --check` |
| The TypeScript package | `npm ci && npm run build && npm test` in `packages/typescript` |

## Generated content

Some files are derived from data and must never be edited by hand:

- The blocks between `<!-- ... :start -->` and `<!-- ... :end -->` markers in `README.md` and `README.pt-BR.md`. The benchmark, defense and real-world generators write both files, each in its own language, and CI fails when either one drifts.
- The JSON Schemas in `src/gazua/schemas/`. A published schema file is never edited; a change to a format needs a new version, as explained in [the stable formats guide](docs/formats.md).

## Documentation

- `README.md` is the reference. `README.pt-BR.md` is its translation: a change to one must be made to the other in the same pull request.
- The guides in `docs/` are written in English.
- Do not use the long dashes U+2014 and U+2013 in any public document; use a comma, a colon, parentheses or a period. A test checks this.
- Say what Gazua does and what it does not prove. Avoid words such as "secure" or "approved" for a result.

## Commits and pull requests

- Branch names follow `type/short-description` in kebab-case, for example `fix/report-masking`.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): description`, with types `feat`, `fix`, `refactor`, `test`, `docs`, `style`, `perf`, `build`, `ci` and `chore`. The description is in Portuguese (Brazil), lowercase, in the present tense and without a final period.
- Each commit is one logical, reviewable change. Prefer one to three commits per pull request.
- The pull request title follows Conventional Commits, and the template asks what changed and why.
- Do not skip hooks, force push or include secrets, `.env` files, keys or tokens.

## Code

- Python is typed and checked by pyright in strict mode; keep new code fully typed.
- Write comments only to explain why: a non-obvious decision, a business rule, an external limitation or a workaround.
- New dependencies need a clear reason and must follow the existing version constraints and lock files (`uv.lock`, `package-lock.json`).
- Use parameterized queries and never disable TLS verification to work around a failure.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
