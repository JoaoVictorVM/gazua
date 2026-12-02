"""Strict contracts of the real-world case: unknown fields, states and committed schemas."""

from __future__ import annotations

import json
from itertools import pairwise
from typing import Any, get_args

import pytest
from benchmarks.realworld.models import (
    SCHEMA_FOLDER,
    SCHEMAS,
    CaseState,
    DisclosureRecord,
    PrivateCase,
    render_schema,
)
from benchmarks.realworld.policy import ALLOWED
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError
from realworld_support import case_document, disclosure

STATES: tuple[CaseState, ...] = get_args(CaseState)


def validate(document: dict[str, Any]) -> PrivateCase:
    return PrivateCase.model_validate_json(json.dumps(document))


def test_private_case_rejects_unknown_fields_and_invalid_transitions() -> None:
    path = ["prepared", "observed", "disclosed", "approved", "published"]
    assert validate(case_document(path)).state == "published"

    with pytest.raises(ValidationError):
        validate(case_document(path, contact="maintainer@example.org"))
    with pytest.raises(ValidationError):
        validate(case_document(["prepared", "observed", "published"]))
    with pytest.raises(ValidationError):
        validate(case_document(["observed"]))
    with pytest.raises(ValidationError):
        validate(
            case_document(["prepared", "observed", "disclosed"], approval=None, state="approved")
        )
    with pytest.raises(ValidationError):
        validate(case_document(["prepared", "observed"], disclosure=disclosure()))
    nested = case_document(path)
    nested["target"]["advisory_url"] = "https://example.org/private"
    with pytest.raises(ValidationError):
        validate(nested)
    reversed_time = case_document(path)
    reversed_time["history"][0]["at"] = "2027-12-01T15:00:00Z"
    with pytest.raises(ValidationError):
        validate(reversed_time)
    credentials = case_document(path)
    credentials["target"]["repository"] = "https://user:token@example.org/owner/agent"
    with pytest.raises(ValidationError):
        validate(credentials)


def test_disclosure_needs_a_private_channel_confirmed_delivery_and_reasoned_extension() -> None:
    assert DisclosureRecord.model_validate(disclosure()).extension_days == 0
    for changes in (
        {"channel": "none"},
        {"receipt_recorded": False},
        {"extension_days": 10},
        {"extension_reason": "fix in review"},
        {"extension_days": 31, "extension_reason": "fix in review"},
        {"fix_available_at": "2026-11-01T00:00:00Z"},
        {"embargo_until": "2026-11-01"},
        {"contact": "maintainer@example.org"},
    ):
        with pytest.raises(ValidationError):
            DisclosureRecord.model_validate(disclosure(**changes))


@given(st.lists(st.sampled_from(STATES), min_size=1, max_size=8))
def test_only_allowed_transitions_validate(states: list[CaseState]) -> None:
    path: list[str] = ["prepared", *states]
    allowed = all(after in ALLOWED[before] for before, after in pairwise(path))
    try:
        validate(case_document(path))
    except ValidationError:
        assert not allowed
    else:
        assert allowed


def test_committed_schemas_match_the_models() -> None:
    for name, model in SCHEMAS.items():
        committed = (SCHEMA_FOLDER / name).read_bytes().replace(b"\r\n", b"\n")
        assert committed.decode("utf-8") == render_schema(model), name
