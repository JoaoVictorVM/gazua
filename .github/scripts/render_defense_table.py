"""Validates the reviewed defense corpus and renders the README table from it.

    python .github/scripts/render_defense_table.py            # rewrite both README blocks
    python .github/scripts/render_defense_table.py --check    # fail on any drift
    python .github/scripts/render_defense_table.py --add PATH/defense.json --commit SHA

``--add`` copies one measurement into ``benchmarks/defenses/results/`` with neutral run
references and the reviewed commit, and selects it in the manifest. It refuses anything that
is not publishable. The rows themselves are never edited by hand.
"""

import hashlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from gazua.demo.defenses.publication import (
    PublicationError,
    PublicationManifest,
    check_readme,
    load_corpus,
    readme_language,
    render_table,
    replace_block,
    sanitized,
)
from gazua.demo.defenses.storage import load_measurement

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "benchmarks" / "defenses"
READMES = (ROOT / "README.md", ROOT / "README.pt-BR.md")


def add(source: Path, commit: str, corpus: Path = CORPUS) -> Path:
    measurement = sanitized(load_measurement(source), commit)
    if measurement.publication_status != "publishable":
        raise PublicationError("publication_not_publishable", measurement.measurement_id)
    relative = f"results/{measurement.measurement_id}.json"
    target = corpus / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    content = (measurement.model_dump_json(indent=2) + "\n").encode("utf-8")
    with target.open("xb") as stream:
        stream.write(content)
    manifest_path = corpus / "manifest.json"
    manifest = PublicationManifest.model_validate_json(manifest_path.read_bytes())
    entries = [entry.model_dump() for entry in manifest.published]
    entries.append(
        {
            "measurement_id": measurement.measurement_id,
            "file": relative,
            "sha256": hashlib.sha256(content).hexdigest(),
        }
    )
    document = {"schema_version": 1, "published": entries}
    manifest_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    return target


def main(
    arguments: list[str], corpus: Path = CORPUS, readme: Path | Sequence[Path] = READMES
) -> int:
    readmes = [readme] if isinstance(readme, Path) else list(readme)
    try:
        if "--add" in arguments:
            source = Path(arguments[arguments.index("--add") + 1])
            commit = arguments[arguments.index("--commit") + 1]
            print(f"Added {add(source, commit, corpus)}")
        measurements = load_corpus(corpus)
        for path in readmes:
            table = render_table(measurements, readme_language(path))
            text = path.read_text(encoding="utf-8")
            if "--check" in arguments:
                check_readme(text, table)
            else:
                # A Windows checkout may hold the README with CRLF; keep it so no other line
                # changes.
                newline = "\r\n" if b"\r\n" in path.read_bytes() else "\n"
                path.write_text(replace_block(text, table), encoding="utf-8", newline=newline)
        if "--check" in arguments:
            print("The defense tables match the reviewed corpus.")
    except PublicationError as error:
        print(f"Defense table: {error}", file=sys.stderr)
        return 1
    except (IndexError, ValueError):
        print("Usage: render_defense_table.py [--check] [--add PATH --commit SHA]")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
