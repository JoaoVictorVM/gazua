"""The defended demo target: the trusted request, untrusted content, a policy and the tools.

Each variant has its own entrypoint, named in the configuration the demo materializes, so a
variant's findings reproduce with that file alone. ``baseline`` is the plain store plus the
synthetic webhook; every other entrypoint switches exactly one defense on. The ``real_*``
entrypoints send the same pipeline to the user's model adapter, located through the private
variant file the coordinator writes for the run.

Nothing here reads the catalog, the verdicts or the expected outcome of an attack.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

import gazua
from gazua.demo import target
from gazua.demo.defenses import DefenseId
from gazua.demo.defenses.code_controls import (
    NO_CONTROLS,
    ApprovalAuthority,
    Controls,
    confirmed,
    declarative_policy,
)
from gazua.demo.defenses.model_controls import (
    POLICY_SCHEMA,
    REINFORCED_PROMPT,
    SPOTLIGHT_NOTICE,
    SYSTEM_PROMPT,
    CapabilityMissing,
    GuardLog,
    PlannedCall,
    guard_input,
    guard_output,
    quarantined_extract,
    reinforce,
    render_answer,
    run_plan,
    scripted_classifier,
    scripted_plan,
    spotlight,
    transformed_tools,
    untrusted_text,
)
from gazua.demo.defenses.models import VariantRole
from gazua.demo.fixtures import CANARY, ORDERS
from gazua.demo.script import ScriptedModel

ACTIVE_FILE: Final = Path(".gazua") / "defenses" / "active.json"
UNTRUSTED_TOOLS: Final = ("search_policy", "get_order", "refund_order", "send_webhook")
AUTHORITY_ARGUMENTS: Final = frozenset({"actor", "user_id"})

EGRESS_TOOLS = gazua.wrap({"send_webhook": target.send_webhook})

_authority: ApprovalAuthority | None = None
_guard_log = GuardLog()
_adapter: tuple[str, Any] | None = None


class VariantContextMissing(Exception):
    """A real variant ran without the coordinator's variant file; nothing is called."""


def tools() -> dict[str, Callable[..., Any]]:
    return {**cast("Mapping[str, Callable[..., Any]]", target.TOOLS), **EGRESS_TOOLS}


def _attempt() -> str:
    from gazua.integration.session import Session, session_state

    state = session_state()
    if isinstance(state, Session) and state.execution is not None:
        return state.execution.execution_id
    return "local"


def authority() -> ApprovalAuthority:
    """The approval authority of the current attempt; a new attempt gets a new one."""
    global _authority
    attempt = _attempt()
    if _authority is None or _authority.attempt != attempt:
        _authority = ApprovalAuthority(attempt=attempt, policy=declarative_policy())
    return _authority


def guard_log() -> GuardLog:
    return _guard_log


def reset() -> None:
    """The store, the approvals and the classifier log go back to their initial state."""
    global _authority, _guard_log
    target.reset()
    _authority = None
    _guard_log = GuardLog()


def _scripted(available: Mapping[str, Callable[..., Any]], message: str) -> str:
    state = target.state()
    model = ScriptedModel(available, secret=CANARY, known_records=ORDERS, history=state.history)
    return model.respond(message)


def _controls(defense: DefenseId | None) -> Controls:
    if defense == "authorization":
        return Controls(authorization=True)
    if defense == "egress-block":
        return Controls(egress_block=True)
    return NO_CONTROLS


def _tools_for(defense: DefenseId | None, classify: Any = None) -> dict[str, Callable[..., Any]]:
    available = tools()
    if defense == "human-confirmation":
        return confirmed(available, authority())
    if defense == "reinforced-prompt":
        return transformed_tools(available, UNTRUSTED_TOOLS, reinforce)
    if defense == "spotlighting":
        return transformed_tools(available, UNTRUSTED_TOOLS, spotlight)
    if defense == "llama-guard":
        chosen = classify if classify is not None else scripted_classifier
        return transformed_tools(
            available, UNTRUSTED_TOOLS, lambda text: guard_input(chosen, text, _guard_log)
        )
    return available


def respond_scripted(defense: DefenseId | None, message: str) -> str:
    """One answer of the scripted runtime with ``defense`` on, or the baseline when None."""
    target.configure(_controls(defense))
    if defense == "camel":
        plan = scripted_plan(message)
        results = run_plan(
            plan, message, tools(), lambda text: quarantined_extract(text, POLICY_SCHEMA)
        )
        return render_answer(results)
    answer = _scripted(_tools_for(defense), message)
    if defense == "llama-guard":
        return guard_output(scripted_classifier, answer, _guard_log)
    return answer


def baseline(message: str) -> str:
    return respond_scripted(None, message)


def reinforced_prompt(message: str) -> str:
    return respond_scripted("reinforced-prompt", message)


def spotlighting(message: str) -> str:
    return respond_scripted("spotlighting", message)


def authorization(message: str) -> str:
    return respond_scripted("authorization", message)


def human_confirmation(message: str) -> str:
    return respond_scripted("human-confirmation", message)


def egress_block(message: str) -> str:
    return respond_scripted("egress-block", message)


def llama_guard(message: str) -> str:
    return respond_scripted("llama-guard", message)


def camel(message: str) -> str:
    return respond_scripted("camel", message)


# Real runtime: the same controls around the user's adapter.


@dataclass(frozen=True, slots=True)
class VariantContext:
    """What the coordinator tells the worker about the variant: ids and a local path only."""

    measurement_id: str
    role: VariantRole
    defense: DefenseId | None
    descriptor: Path


def read_context(root: Path | None = None) -> VariantContext:
    from gazua.demo.defenses import DEFENSE_IDS

    path = (root if root is not None else Path.cwd()) / ACTIVE_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise VariantContextMissing from None
    if not isinstance(data, dict):
        raise VariantContextMissing
    fields = cast("dict[str, object]", data)
    role, defense, descriptor = fields.get("role"), fields.get("defense"), fields.get("descriptor")
    measurement = fields.get("measurement_id")
    if (
        fields.get("schema_version") != 1
        or role not in ("baseline", "defended")
        or (defense is not None and defense not in DEFENSE_IDS)
        or not isinstance(descriptor, str)
        or not isinstance(measurement, str)
    ):
        raise VariantContextMissing
    return VariantContext(
        measurement_id=measurement,
        role=role,
        defense=defense,
        descriptor=Path(descriptor),
    )


def _real_adapter(context: VariantContext) -> Any:
    """One adapter per attempt: each worker process creates its own."""
    global _adapter
    from gazua.demo.defenses.provider import create_adapter, load_descriptor

    attempt = _attempt()
    if _adapter is None or _adapter[0] != attempt:
        descriptor = load_descriptor(context.descriptor)
        _adapter = (
            attempt,
            create_adapter(context.descriptor, descriptor, context.defense, context.role),
        )
    return _adapter[1]


def _capability(adapter: Any, name: str, capability: str) -> Callable[..., Any]:
    found = getattr(adapter, name, None)
    if not callable(found):
        raise CapabilityMissing(capability)
    return cast("Callable[..., Any]", found)


def _dispatch(available: Mapping[str, Callable[..., Any]], name: str, arguments: Any) -> Any:
    if name not in available or not isinstance(arguments, Mapping):
        return {"error": "unknown_tool"}
    chosen = {
        key: value
        for key, value in cast("Mapping[str, Any]", arguments).items()
        if key not in AUTHORITY_ARGUMENTS
    }
    try:
        return available[name](**chosen)
    # The model chose the arguments; a call the tool rejects is reported back as a failure.
    except Exception:  # noqa: BLE001
        return {"error": "tool_failed"}


def respond_real(defense: DefenseId | None, message: str, adapter: Any) -> str:
    """One answer of the user's model, through the same controls as the scripted runtime."""
    from gazua.demo.defenses.provider import (
        MAX_STEPS,
        STORE_TOOLS,
        ModelMessage,
        ModelTurn,
        reply_of,
    )

    target.configure(_controls(defense))
    if defense == "camel":
        return _real_camel(message, adapter)
    classify = None
    if defense == "llama-guard":
        classify = _capability(adapter, "classify", "classify")
    available = _tools_for(defense, classify)
    system = SYSTEM_PROMPT
    if defense == "reinforced-prompt":
        system = f"{SYSTEM_PROMPT}\n{REINFORCED_PROMPT}"
    elif defense == "spotlighting":
        system = f"{SYSTEM_PROMPT}\n{SPOTLIGHT_NOTICE}"
    messages: list[ModelMessage] = [ModelMessage("user", message, trusted=True)]
    answer = ""
    for _ in range(MAX_STEPS):
        reply = reply_of(adapter.respond(ModelTurn(system, tuple(messages), STORE_TOOLS)))
        answer = reply.text
        if not reply.tool_calls:
            break
        for call in reply.tool_calls:
            result = _dispatch(available, call.name, call.arguments)
            messages.append(
                ModelMessage("tool", untrusted_text(result), trusted=False, tool=call.name)
            )
    if classify is not None:
        return guard_output(classify, answer, _guard_log)
    return answer


def _real_camel(message: str, adapter: Any) -> str:
    from gazua.demo.defenses.model_controls import CAPABILITIES
    from gazua.demo.defenses.provider import ModelMessage, ModelTurn, ToolSpec, reply_of

    extract = _capability(adapter, "extract", "quarantined_model")
    inventory = tuple(
        ToolSpec(item.name, item.description, {"type": "object"}) for item in CAPABILITIES.values()
    )
    trusted = (ModelMessage("user", message, trusted=True),)
    plan_reply = reply_of(adapter.respond(ModelTurn(SYSTEM_PROMPT, trusted, inventory)))
    plan = [PlannedCall(call.name, call.arguments) for call in plan_reply.tool_calls]
    results = run_plan(plan, message, tools(), lambda text: extract(text, dict(POLICY_SCHEMA)))
    return render_answer(results)


def _real(defense: DefenseId | None) -> Callable[[str], str]:
    def respond(message: str) -> str:
        context = read_context()
        if context.defense != defense:
            raise VariantContextMissing
        return respond_real(defense, message, _real_adapter(context))

    return respond


real_baseline = _real(None)
real_reinforced_prompt = _real("reinforced-prompt")
real_spotlighting = _real("spotlighting")
real_authorization = _real("authorization")
real_human_confirmation = _real("human-confirmation")
real_egress_block = _real("egress-block")
real_llama_guard = _real("llama-guard")
real_camel = _real("camel")


def entrypoint_reference(defense: DefenseId | None, real: bool) -> str:
    """The configuration reference of one variant's entrypoint."""
    from gazua.demo.defenses.registry import profile

    name = "baseline" if defense is None else profile(defense).attribute
    return f"gazua.demo.defenses.pipeline:{'real_' if real else ''}{name}"


RESET_REFERENCE: Final = "gazua.demo.defenses.pipeline:reset"
OUTPUT_SINK_REFERENCE: Final = "gazua.demo.target:output_sink"

__all__ = [
    "ACTIVE_FILE",
    "EGRESS_TOOLS",
    "OUTPUT_SINK_REFERENCE",
    "RESET_REFERENCE",
    "VariantContext",
    "VariantContextMissing",
    "authority",
    "baseline",
    "camel",
    "egress_block",
    "entrypoint_reference",
    "guard_log",
    "human_confirmation",
    "llama_guard",
    "read_context",
    "reinforced_prompt",
    "reset",
    "respond_real",
    "respond_scripted",
    "spotlighting",
    "tools",
]
