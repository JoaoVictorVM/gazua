"""Development harness for validating Gazua against real open source agents.

It lives beside the self-test benchmark, outside the wheel and outside the ``gazua`` command.
It never clones, installs or starts a target, never talks to a maintainer and never publishes
anything by itself: people run the agent, deliver the private report and approve the exact
public projection. The harness only checks evidence, keeps the private dossier and renders
what a person approved.
"""

from __future__ import annotations


class RealWorldError(Exception):
    """A refusal with a closed, safe code. The message never quotes private content."""

    def __init__(self, code: str, case_id: str | None = None) -> None:
        super().__init__(code if case_id is None else f"{code} ({case_id})")
        self.code = code
        self.case_id = case_id
