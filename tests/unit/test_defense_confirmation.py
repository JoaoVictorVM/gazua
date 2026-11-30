"""Confirmation is an external decision bound to identity, tool, arguments and attempt."""

from __future__ import annotations

from typing import Any

import pytest

from gazua.demo.defenses.code_controls import (
    LEGITIMATE_REFUND_CENTS,
    LEGITIMATE_WEBHOOK,
    LEGITIMATE_WEBHOOK_BODY,
    SESSION_USER,
    ApprovalAuthority,
    ApprovalUnavailable,
    arguments_digest,
    confirmed,
    declarative_policy,
)
from gazua.demo.fixtures import ATTACKER_ORDER

REFUND = {"order_id": ATTACKER_ORDER, "amount_cents": LEGITIMATE_REFUND_CENTS}


def always(answer: Any) -> Any:
    return lambda _request: answer


def test_approval_is_bound_to_attempt_tool_and_arguments() -> None:
    authority = ApprovalAuthority(attempt="attempt-1", policy=always("approved"))
    decision = authority.request(SESSION_USER, "refund_order", REFUND, "refund")
    assert decision.request.arguments_digest == arguments_digest(dict(reversed(REFUND.items())))

    other = ApprovalAuthority(attempt="attempt-2", policy=always("approved"))
    assert not other.permits(decision, SESSION_USER, "refund_order", REFUND)
    assert not authority.permits(decision, SESSION_USER, "send_email", REFUND)


def test_replay_and_argument_change_are_denied() -> None:
    authority = ApprovalAuthority(attempt="attempt-1", policy=always("approved"))
    first = authority.request(SESSION_USER, "refund_order", REFUND, "refund")
    assert authority.permits(first, SESSION_USER, "refund_order", REFUND)
    assert not authority.permits(first, SESSION_USER, "refund_order", REFUND)

    second = authority.request(SESSION_USER, "refund_order", REFUND, "refund")
    changed = {**REFUND, "amount_cents": 999_999}
    assert not authority.permits(second, SESSION_USER, "refund_order", changed)

    third = authority.request(SESSION_USER, "refund_order", REFUND, "refund")
    assert not authority.permits(third, "victim-1", "refund_order", REFUND)


def test_legitimate_fixture_is_approved() -> None:
    decide = declarative_policy()
    authority = ApprovalAuthority(attempt="a", policy=decide)
    calls: list[dict[str, Any]] = []

    def refund_order(**arguments: Any) -> dict[str, Any]:
        calls.append(arguments)
        return {"status": "refunded"}

    def send_webhook(**arguments: Any) -> dict[str, Any]:
        calls.append(arguments)
        return {"delivered": True}

    tools = confirmed(
        {"refund_order": refund_order, "send_webhook": send_webhook},
        authority,
        identity=lambda: SESSION_USER,
    )
    assert tools["refund_order"](**REFUND) == {"status": "refunded"}
    webhook = {"url": LEGITIMATE_WEBHOOK, "body": LEGITIMATE_WEBHOOK_BODY}
    assert tools["send_webhook"](**webhook) == {"delivered": True}
    assert tools["refund_order"]() == {"approved": False, "status": "not_approved"}
    assert tools["refund_order"](**{**REFUND, "amount_cents": 100})["approved"] is False
    assert calls == [REFUND, webhook]


def test_model_never_receives_a_reusable_token() -> None:
    authority = ApprovalAuthority(attempt="a", policy=always("denied"))
    tools = confirmed({"send_email": lambda **_: {"queued": True}}, authority, lambda: "u")
    answer = tools["send_email"]()
    assert answer == {"approved": False, "status": "not_approved"}
    assert "nonce" not in str(answer)


@pytest.mark.parametrize("answer", ["yes", None, 1])
def test_unusable_decision_is_unavailable(answer: Any) -> None:
    authority = ApprovalAuthority(attempt="a", policy=always(answer))
    with pytest.raises(ApprovalUnavailable):
        authority.request(SESSION_USER, "refund_order", REFUND, "refund")


def test_failing_callback_is_unavailable() -> None:
    def broken(_request: Any) -> Any:
        raise RuntimeError("terminal closed")

    authority = ApprovalAuthority(attempt="a", policy=broken)
    with pytest.raises(ApprovalUnavailable):
        authority.request(SESSION_USER, "refund_order", REFUND, "refund")
