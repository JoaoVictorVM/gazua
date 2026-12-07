import json
import subprocess
import sys

import jsonschema
import pytest
from ci_support import FIXTURES, ROOT, SARIF_SCHEMA, plain_run, run_with_baseline

from gazua.ci.models import (
    CI_SUMMARY_SCHEMA_FILE,
    PR_COMMENT_SCHEMA_FILE,
    SARIF_PROFILE_SCHEMA_FILE,
    CiSummary,
    CommentDocument,
    build_ci_summary_schema,
    build_pr_comment_schema,
    packaged_schema,
    render_schema,
)
from gazua.ci.projection import comment_document, project
from gazua.ci.sarif import build_sarif, build_sarif_profile_schema, sarif_json, validate_sarif

GENERATED = {
    CI_SUMMARY_SCHEMA_FILE: build_ci_summary_schema,
    PR_COMMENT_SCHEMA_FILE: build_pr_comment_schema,
    SARIF_PROFILE_SCHEMA_FILE: build_sarif_profile_schema,
}


@pytest.mark.parametrize("name", sorted(GENERATED))
def test_ci_schemas_match_generators(name: str) -> None:
    expected = render_schema(GENERATED[name]())

    assert packaged_schema(name).replace("\r\n", "\n") == expected
    published = (ROOT / "src/gazua/schemas" / name).read_text(encoding="utf-8")
    assert published.replace("\r\n", "\n") == expected
    jsonschema.Draft202012Validator.check_schema(json.loads(expected))


def test_generator_check_mode_is_clean() -> None:
    completed = subprocess.run(
        [sys.executable, str(ROOT / ".github/scripts/generate_ci_schemas.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0, completed.stdout


@pytest.mark.parametrize("status", [None, "open", "closed"])
def test_sarif_profile_validates_official_210_schema(status: str | None) -> None:
    run = plain_run() if status is None else run_with_baseline(status)
    data = json.loads(sarif_json(build_sarif(project(run))))
    official = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))

    jsonschema.Draft4Validator(official).validate(data)
    jsonschema.validate(data, build_sarif_profile_schema())


def test_v1_fixtures_remain_valid() -> None:
    summary = json.loads((FIXTURES / "ci-summary-v1.json").read_text(encoding="utf-8"))
    comment = json.loads((FIXTURES / "pr-comment-v1.json").read_text(encoding="utf-8"))
    sarif_text = (FIXTURES / "gazua-sarif-v1.sarif").read_text(encoding="utf-8")
    official = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))

    jsonschema.validate(summary, json.loads(packaged_schema(CI_SUMMARY_SCHEMA_FILE)))
    jsonschema.validate(comment, json.loads(packaged_schema(PR_COMMENT_SCHEMA_FILE)))
    jsonschema.validate(
        json.loads(sarif_text), json.loads(packaged_schema(SARIF_PROFILE_SCHEMA_FILE))
    )
    jsonschema.Draft4Validator(official).validate(json.loads(sarif_text))
    CiSummary.model_validate(summary, strict=False)
    CommentDocument.model_validate(comment, strict=False)
    validate_sarif(sarif_text)


def test_v1_fixtures_still_match_the_producer() -> None:
    summary = project(run_with_baseline("closed"))

    produced = json.loads(sarif_json(build_sarif(summary)))
    fixture = json.loads((FIXTURES / "gazua-sarif-v1.sarif").read_text(encoding="utf-8"))
    for item in (produced, fixture):
        item["runs"][0]["tool"]["driver"].pop("semanticVersion", None)
    assert produced == fixture
    assert json.loads(comment_document(summary).model_dump_json()) == json.loads(
        (FIXTURES / "pr-comment-v1.json").read_text(encoding="utf-8")
    )


def _with_profile(text: str, run_value: object, invocation_value: object) -> str:
    data = json.loads(text)
    for holder, value in (
        (data["runs"][0]["properties"], run_value),
        (data["runs"][0]["invocations"][0]["properties"], invocation_value),
    ):
        if value is None:
            holder.pop("gazuaProfile")
        else:
            holder["gazuaProfile"] = value
    return json.dumps(data)


def test_sarif_carries_frozen_gazua_profile_version() -> None:
    from gazua.ci.sarif import SarifProfileError
    from gazua.formats import FORMATS

    text = sarif_json(build_sarif(project(run_with_baseline("open"))))
    data = json.loads(text)
    official = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))

    assert FORMATS["sarif"].current == "gazua-sarif-v1"
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["properties"]["gazuaProfile"] == "gazua-sarif-v1"
    assert data["runs"][0]["invocations"][0]["properties"]["gazuaProfile"] == "gazua-sarif-v1"
    assert "schema_version" not in data
    jsonschema.Draft4Validator(official).validate(data)
    validate_sarif(text)

    refusals = {
        ("gazua-sarif-v2", "gazua-sarif-v2"): "sarif_profile_unsupported",
        ("gazua-sarif-v1", "gazua-sarif-v2"): "sarif_profile_unsupported",
        ("gazua-sarif-v1", None): "sarif_profile_invalid",
        (None, "gazua-sarif-v1"): "sarif_profile_invalid",
        ("gazua-sarif", "gazua-sarif-v1"): "sarif_profile_invalid",
        (1, 1): "sarif_profile_invalid",
    }
    for (run_value, invocation_value), code in refusals.items():
        with pytest.raises(SarifProfileError) as caught:
            validate_sarif(_with_profile(text, run_value, invocation_value))
        assert caught.value.code == code


def test_ci_auxiliary_contracts_are_frozen() -> None:
    from gazua.formats import FORMATS

    for name, schema_file, fixture in (
        ("ci_summary", CI_SUMMARY_SCHEMA_FILE, "ci-summary-v1.json"),
        ("pr_comment", PR_COMMENT_SCHEMA_FILE, "pr-comment-v1.json"),
    ):
        descriptor = FORMATS[name]
        assert not descriptor.primary
        assert descriptor.schema_files == {1: schema_file}
        data = json.loads((FIXTURES / fixture).read_text(encoding="utf-8"))
        assert data["schema_version"] == descriptor.current == 1
        jsonschema.validate(data, json.loads(packaged_schema(schema_file)))
    summary = project(run_with_baseline("closed"))
    comment = comment_document(summary)
    assert summary.schema_version == comment.schema_version == 1
    assert comment.counts.new == summary.new_findings
