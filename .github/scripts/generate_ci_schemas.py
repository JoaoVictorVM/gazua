"""Writes the CI summary, pull request comment and SARIF profile JSON Schemas, never over a
frozen one.

With ``--check`` it writes nothing and exits 1 when a published schema differs.
"""

import sys
from pathlib import Path

from schema_files import publish

from gazua.ci.models import (
    CI_SUMMARY_SCHEMA_FILE,
    PR_COMMENT_SCHEMA_FILE,
    SARIF_PROFILE_SCHEMA_FILE,
    build_ci_summary_schema,
    build_pr_comment_schema,
    render_schema,
)
from gazua.ci.sarif import build_sarif_profile_schema

SCHEMAS = Path(__file__).resolve().parents[2] / "src/gazua/schemas"


def rendered() -> dict[str, str]:
    return {
        CI_SUMMARY_SCHEMA_FILE: render_schema(build_ci_summary_schema()),
        PR_COMMENT_SCHEMA_FILE: render_schema(build_pr_comment_schema()),
        SARIF_PROFILE_SCHEMA_FILE: render_schema(build_sarif_profile_schema()),
    }


if __name__ == "__main__":
    sys.exit(publish(SCHEMAS, rendered(), sys.argv[1:]))
