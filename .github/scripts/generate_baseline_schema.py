"""Writes the baseline JSON Schema, and nothing else, never over a frozen one.

With ``--check`` it writes nothing and exits 1 when the published schema differs.
"""

import sys
from pathlib import Path

from schema_files import publish

from gazua.baseline.models import BASELINE_SCHEMA_FILE, render_baseline_json_schema

SCHEMAS = Path(__file__).resolve().parents[2] / "src/gazua/schemas"

if __name__ == "__main__":
    rendered = {BASELINE_SCHEMA_FILE: render_baseline_json_schema()}
    sys.exit(publish(SCHEMAS, rendered, sys.argv[1:]))
