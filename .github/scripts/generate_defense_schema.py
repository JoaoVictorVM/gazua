"""Writes the defense measurement and real provider JSON Schemas, or checks them with --check.

With --check nothing is written: a schema that differs from the models is reported and the
script exits with 1, so a drift fails the gate instead of being fixed silently.
"""

import sys
from pathlib import Path

from gazua.demo.defenses.models import (
    DEFENSE_SCHEMA_FILE,
    REAL_PROVIDER_SCHEMA_FILE,
    render_defense_json_schema,
    render_real_provider_json_schema,
)

SCHEMAS = Path(__file__).resolve().parents[2] / "src/gazua/schemas"
RENDERERS = {
    DEFENSE_SCHEMA_FILE: render_defense_json_schema,
    REAL_PROVIDER_SCHEMA_FILE: render_real_provider_json_schema,
}


def main(arguments: list[str]) -> int:
    check = "--check" in arguments
    drift = False
    for name, render in RENDERERS.items():
        path = SCHEMAS / name
        expected = render()
        if check:
            current = path.read_text(encoding="utf-8") if path.is_file() else None
            if current != expected:
                print(f"{name} differs from the models; run this script without --check.")
                drift = True
        else:
            SCHEMAS.mkdir(parents=True, exist_ok=True)
            path.write_text(expected, encoding="utf-8", newline="\n")
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
