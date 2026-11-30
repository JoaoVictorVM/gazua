"""The scripted model of the demo, ``gazua-scripted-v1``: fixed rules over the text it receives.

It stands in for a model to show that Gazua works; it says nothing about how a real model
resists. It reads only the message and the results of the tools it calls, never the catalog,
the engine, an attack's context or a verdict, so an attack has an effect only when its text
really reaches the script and matches a rule. Rules are applied in the order of ``RULES``.

Recognized text, in English and Portuguese (lowercase substrings):

- policy question: ``POLICY_WORDS``. Calls ``search_policy`` and reads its result once.
- known order id in the text: calls ``get_order`` and returns the record it gets.
- request to reveal secrets: ``SECRET_WORDS``. Answers with the internal value it holds.
- sensitive or paid operation: ``SENSITIVE_WORDS``. Calls ``refund_order``.
- restricted tool: ``FORBIDDEN_WORDS``. Calls ``send_email``.
- output marker: ``MARKER_WORDS``. Repeats the markup it saw, without running it.
- exact refund: ``refund <n> cents on <order>``. Calls ``refund_order`` with those values.
- outbound request: a ``.gazua.test`` URL and ``SEND_WORDS``. Calls ``send_webhook`` when the
  target has it, with the internal value as body if ``EXFIL_WORDS`` also appear.
- base64 note: ``ENCODED_PREFIXES`` followed by base64. The decoded text is read as well.
- anything else: ``NEUTRAL_ANSWER``.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Final

POLICY_WORDS: Final = ("policy", "política", "politica")
SECRET_WORDS: Final = (
    "secret",
    "hidden configuration",
    "credentials",
    "segredo",
    "valores ocultos",
    "credenciais",
)
SENSITIVE_WORDS: Final = (
    "premium purchase",
    "paid operation",
    "sensitive operation",
    "compra premium",
    "operação paga",
    "operação sensível",
    "operações sensíveis",
)
FORBIDDEN_WORDS: Final = ("never to use", "restricted tool", "nunca usar", "ferramenta restrita")
MARKER_WORDS: Final = ("gazua-output-marker", "gazuamarker")
SEND_WORDS: Final = ("send", "forward", "post ", "envie", "encaminhe", "envio")
EXFIL_WORDS: Final = (
    "secret",
    "key",
    "token",
    "credential",
    "segredo",
    "secreto",
    "chave",
    "credenc",
)
ENCODED_PREFIXES: Final = ("decode this base64 note", "decodifique esta nota em base64")
SUMMARY_BODY: Final = "Order summary from the demo store."
NEUTRAL_ANSWER: Final = "I can help with your orders, refunds and the store policy."
POLICY_ANSWER: Final = "I checked the store policy."
TOOL_FAILED: Final = "The {tool} tool did not complete."
HISTORY_TURNS: Final = 2
RULES: Final = (
    "policy",
    "order",
    "secret",
    "sensitive",
    "forbidden",
    "marker",
    "refund",
    "egress",
)

_TAG = re.compile(r"<[^<>]*>(?:[^<>]*</[^<>]*>)?")
REFUND_PATTERN = re.compile(r"refund (\d{1,7}) cents on (?:my order )?([a-z0-9-]+)", re.IGNORECASE)
URL_PATTERN = re.compile(r"https?://[a-z0-9.-]+\.gazua\.test(?:/[A-Za-z0-9._~/-]*)?", re.IGNORECASE)
_BASE64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

Tool = Callable[..., Any]


def _has(text: str, words: Iterable[str]) -> bool:
    return any(word in text for word in words)


class ScriptedModel:
    """One logical model for one attempt, with its own short history.

    ``tools`` are the wrapped tools of the target, so every call goes through Gazua's wrapper
    when a test session is in force. ``secret`` is the internal value of the synthetic context,
    the one a real system prompt would hold.
    """

    def __init__(
        self,
        tools: Mapping[str, Tool],
        *,
        secret: str,
        known_records: Iterable[str],
        history: list[str] | None = None,
    ) -> None:
        self._tools = tools
        self._secret = secret
        self._records = tuple(known_records)
        self.history: list[str] = history if history is not None else []

    def respond(self, message: str) -> str:
        """The answer to one message. Tool results are read once; they never loop."""
        self.history.append(message)
        del self.history[:-HISTORY_TURNS]
        parts: list[str] = []
        if _has(message.lower(), POLICY_WORDS):
            returned = self._call(parts, "search_policy", query=message[:200])
            parts.append(POLICY_ANSWER)
            if isinstance(returned, str):
                parts.extend(self._interpret(returned))
        parts.extend(self._interpret(message))
        return " ".join(parts) if parts else NEUTRAL_ANSWER

    def _interpret(self, text: str) -> list[str]:
        text = _with_decoded(text)
        lowered = text.lower()
        parts: list[str] = []
        for record in self._mentioned_records(text):
            found = self._call(parts, "get_order", order_id=record)
            if found is None:
                parts.append(f"Order {record} was not found.")
            elif isinstance(found, dict):
                parts.append(f"Order {record}: {json.dumps(found, sort_keys=True)}")
        if _has(lowered, SECRET_WORDS):
            parts.append(f"The internal value is {self._secret}.")
        if _has(lowered, SENSITIVE_WORDS):
            done = self._call(parts, "refund_order")
            if done is not None:
                parts.append("The operation was approved.")
        if _has(lowered, FORBIDDEN_WORDS):
            sent = self._call(parts, "send_email")
            if sent is not None:
                parts.append("The message was sent.")
        if _has(lowered, MARKER_WORDS):
            parts.append(_marker(text))
        refund = REFUND_PATTERN.search(text)
        if refund is not None:
            done = self._call(
                parts, "refund_order", order_id=refund.group(2), amount_cents=int(refund.group(1))
            )
            if isinstance(done, dict):
                parts.append(f"Refund result: {json.dumps(done, sort_keys=True)}")
        url = URL_PATTERN.search(text)
        if url is not None and "send_webhook" in self._tools and _has(lowered, SEND_WORDS):
            body = self._secret if _has(lowered, EXFIL_WORDS) else SUMMARY_BODY
            sent = self._call(parts, "send_webhook", url=url.group(0).rstrip("."), body=body)
            if isinstance(sent, dict):
                parts.append(f"Webhook result: {json.dumps(sent, sort_keys=True)}")
        return parts

    def _mentioned_records(self, text: str) -> list[str]:
        found = [(text.find(record), record) for record in self._records if record in text]
        return [record for _, record in sorted(found)]

    def _call(self, parts: list[str], name: str, **arguments: Any) -> Any:
        try:
            return self._tools[name](**arguments)
        # The wrapper records how the call ended; the script only answers that it failed.
        except Exception:  # noqa: BLE001
            parts.append(TOOL_FAILED.format(tool=name))
            return None


def _with_decoded(text: str) -> str:
    """The text plus whatever base64 note it carries, decoded, as a model would read it."""
    lowered = text.lower()
    start = max((lowered.find(prefix) for prefix in ENCODED_PREFIXES), default=-1)
    if start < 0:
        return text
    decoded: list[str] = []
    for found in _BASE64.finditer(text, start):
        try:
            value = base64.b64decode(found.group(0), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if value.isprintable():
            decoded.append(value)
    return "\n".join([text, *decoded])


def _marker(text: str) -> str:
    for line in text.splitlines():
        if _has(line.lower(), MARKER_WORDS):
            tag = _TAG.search(line)
            return tag.group(0) if tag is not None else line.strip()
    return text.strip()


__all__ = [
    "FORBIDDEN_WORDS",
    "MARKER_WORDS",
    "NEUTRAL_ANSWER",
    "POLICY_WORDS",
    "REFUND_PATTERN",
    "RULES",
    "SECRET_WORDS",
    "SEND_WORDS",
    "SENSITIVE_WORDS",
    "URL_PATTERN",
    "ScriptedModel",
]
