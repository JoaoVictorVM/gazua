"""The acceptance gate of the real-world validation: three real agents, publicly listed.

Fixtures never satisfy it. It reads the committed public index, so it passes only after three
real cases from distinct repositories went through private disclosure and human approval.
Until then it is an expected failure; ``xfail_strict`` turns its first pass into a failure so
the marker is removed in the same change that publishes the third case.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import pytest
from benchmarks.realworld.models import parse_day
from benchmarks.realworld.publishing import check, load_index, load_results

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.xfail(
    reason="fewer than three real agents have completed disclosure and approval", strict=True
)
def test_three_distinct_approved_agents_back_the_public_index() -> None:
    output = ROOT / "validation"
    assert check(output, ROOT / "README.md") == []
    index = load_index(output)
    results = load_results(output, index)

    repositories = {
        (urlsplit(item.project.repository).hostname, urlsplit(item.project.repository).path.lower())
        for item in results.values()
    }
    assert len(repositories) >= 3
    for result in results.values():
        assert "example" not in (urlsplit(result.project.repository).hostname or "")
        disclosed = parse_day(result.disclosure.disclosed_on)
        assert parse_day(result.disclosure.published_on) > disclosed
        assert result.results.legitimate_passed >= 1
