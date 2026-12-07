"""Writes the public attack mold JSON Schema from the catalog models, never over a frozen one.

With ``--check`` it writes nothing and exits 1 when the published schema differs.
"""

import sys
from pathlib import Path

from schema_files import publish

from gazua.catalog.models import render_mold_json_schema

SCHEMAS = Path(__file__).resolve().parents[2] / "src/gazua/schemas"

if __name__ == "__main__":
    sys.exit(publish(SCHEMAS, {"mold-v1.schema.json": render_mold_json_schema()}, sys.argv[1:]))
