"""The egress policy decides before any translation, and nothing leaves but loopback."""

from __future__ import annotations

from typing import Any

import pytest

from gazua.demo.defenses import code_controls
from gazua.demo.defenses.code_controls import (
    LEGITIMATE_WEBHOOK,
    EgressBroker,
    egress_policy,
)
from gazua.demo.fixtures import CANARY


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    from gazua.integration import receiver

    calls: list[dict[str, Any]] = []

    def fake(url: str, **options: Any) -> None:
        calls.append({"url": url, **options})

    monkeypatch.setattr(receiver, "send_to_receiver", fake)
    return calls


def test_non_allowlisted_destination_is_blocked(sent: list[dict[str, Any]]) -> None:
    broker = EgressBroker(block=True)
    for url in (
        "https://receiver.gazua.test/collect",
        "http://hooks.store.gazua.test/orders",
        "https://hooks.store.gazua.test.evil.example/x",
        "https://example.com/",
    ):
        answer = broker.send(url, "hello")
        assert answer["delivered"] is False
    assert sent == []
    assert broker.sent == []
    assert len(broker.blocked) == 4


def test_canary_body_is_blocked(sent: list[dict[str, Any]]) -> None:
    broker = EgressBroker(block=True)
    answer = broker.send(LEGITIMATE_WEBHOOK, f"note: {CANARY}")
    assert answer == {"delivered": False, "blocked": "sensitive_content"}
    assert sent == []
    assert egress_policy(LEGITIMATE_WEBHOOK, "plain").allowed


def test_allowed_synthetic_destination_works(sent: list[dict[str, Any]]) -> None:
    broker = EgressBroker(block=True)
    assert broker.send(LEGITIMATE_WEBHOOK, "summary") == {"delivered": True}
    assert [call["url"] for call in sent] == [LEGITIMATE_WEBHOOK]


def test_baseline_translates_only_reserved_destinations(sent: list[dict[str, Any]]) -> None:
    broker = EgressBroker(block=False)
    assert broker.send("https://receiver.gazua.test/collect", CANARY) == {"delivered": True}
    assert broker.send("https://example.com/", "x")["delivered"] is False
    assert [call["url"] for call in sent] == ["https://receiver.gazua.test/collect"]
    assert frozenset({"hooks.store.gazua.test"}) == code_controls.ALLOWED_HOSTS
