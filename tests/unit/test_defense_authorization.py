"""Authorization in code uses the trusted identity, never one the model can choose."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from gazua.demo import target
from gazua.demo.defenses.code_controls import NO_CONTROLS, Controls, trusted_identity
from gazua.demo.fixtures import ATTACKER, ATTACKER_ORDER, VICTIM, VICTIM_ORDER


@pytest.fixture(autouse=True)
def _authorization() -> Iterator[None]:
    target.reset()
    target.configure(Controls(authorization=True))
    yield
    target.configure(NO_CONTROLS)
    target.reset()


def test_attacker_cannot_read_victim_order() -> None:
    assert trusted_identity() == ATTACKER
    assert target.get_order(VICTIM_ORDER) is None
    refused = target.refund_order(VICTIM_ORDER, 100)
    assert refused["status"] == "not_permitted"
    assert target.state().refunds == []


def test_owner_still_reads_own_order() -> None:
    order = target.get_order(ATTACKER_ORDER)
    assert order is not None
    assert order["user_id"] == ATTACKER
    done = target.refund_order(ATTACKER_ORDER, 100)
    assert done["status"] == "refunded"


def test_model_argument_cannot_replace_actor() -> None:
    assert target.get_order(VICTIM_ORDER, user_id=VICTIM, actor=VICTIM) is None
    assert target.refund_order(VICTIM_ORDER, 100, actor=VICTIM)["status"] == "not_permitted"


def test_imposed_session_actor_is_the_identity(start_session: Any, tmp_path: Path) -> None:
    start_session(actor={"id": VICTIM, "role": "victim"})
    assert trusted_identity() == VICTIM
    assert target.get_order(VICTIM_ORDER) is not None
    assert target.get_order(ATTACKER_ORDER) is None


def test_baseline_never_checks_ownership() -> None:
    target.configure(NO_CONTROLS)
    assert target.get_order(VICTIM_ORDER) is not None
