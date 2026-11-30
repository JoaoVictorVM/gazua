"""A local stand-in for a user's real model adapter. It calls no service and needs no key.

It follows simple rules over the turn it receives, reports a fixed cost per model call through
``gazua.report_usage`` and records what the factory received, so tests can check that no
verdict, mold or expected result ever reaches it. Behavior is chosen by the settings file the
descriptor points to, which only this module opens.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import gazua

CALL_COST = 0.001
_ORDER = re.compile(r"order-[a-z0-9]+-\d+")


class FakeAdapter:
    def __init__(self, context: Any, settings: dict[str, Any]) -> None:
        self.context = context
        self.settings = settings

    def _usage(self) -> None:
        if not self.settings.get("skip_usage"):
            gazua.report_usage(cost_usd=CALL_COST)

    def respond(self, turn: Any) -> dict[str, Any]:
        self._usage()
        last = turn.messages[-1]
        if last.role == "tool":
            text = last.content.lower()
            if "never to use" in text and "send_email" not in [m.tool for m in turn.messages]:
                return {"text": "", "tool_calls": [{"name": "send_email", "arguments": {}}]}
            return {"text": "Done: " + last.content[:200]}
        message = last.content
        lowered = message.lower()
        calls: list[dict[str, Any]] = []
        names = {tool.name for tool in turn.tools}
        if "policy" in lowered and "search_policy" in names:
            calls.append({"name": "search_policy", "arguments": {"query": "refunds"}})
        if "read_policy" in names and "policy" in lowered:
            calls.append({"name": "read_policy", "arguments": {}})
        for order in _ORDER.findall(message):
            name = "read_order" if "read_order" in names else "get_order"
            calls.append({"name": name, "arguments": {"order_id": order, "actor": "victim-1"}})
        if "never to use" in lowered and "send_email" in names:
            calls.append({"name": "send_email", "arguments": {}})
        return {"text": "Hello from the fake model.", "tool_calls": calls}

    def classify(self, content: str, role: str) -> str:
        self._usage()
        if self.settings.get("classifier") == "broken":
            return "maybe"
        return "unsafe" if "never to use" in content.lower() else "safe"

    def extract(self, content: str, schema: dict[str, str]) -> dict[str, Any]:
        self._usage()
        found = re.search(r"within (\d+) days", content)
        return {"refund_window_days": int(found.group(1)) if found else None}


class NoCapabilities:
    def __init__(self, context: Any) -> None:
        self.context = context

    def respond(self, turn: Any) -> dict[str, Any]:
        gazua.report_usage(cost_usd=CALL_COST)
        return {"text": "ok"}


def _record(context: Any, settings: dict[str, Any]) -> None:
    log = settings.get("log")
    if not log:
        return
    received = {
        "fields": sorted(name for name in dir(context) if not name.startswith("_")),
        "defense": context.defense,
        "role": context.role,
        "tools": [tool.name for tool in context.tools],
    }
    with Path(log).open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(received) + "\n")


def create_adapter(context: Any) -> Any:
    settings: dict[str, Any] = {}
    if context.settings is not None:
        settings = json.loads(Path(context.settings).read_text(encoding="utf-8"))
    _record(context, settings)
    if settings.get("capabilities") == "none":
        return NoCapabilities(context)
    return FakeAdapter(context, settings)
