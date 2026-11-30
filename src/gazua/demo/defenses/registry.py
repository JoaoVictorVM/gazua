"""The closed registry of the seven defenses the demo target can switch on.

Each profile has one canonical id, its command line aliases and what it needs to run. Names
are matched exactly, after lowercasing; nothing is guessed from a prefix or a near miss, so an
unknown name fails before any folder is prepared or any model starts.
"""

from __future__ import annotations

from typing import Final

from gazua.demo.defenses import DEFENSE_IDS, DefenseId
from gazua.demo.defenses.models import DefenseProfile

DEFENSE_UNKNOWN: Final = "defense_unknown"

PROFILES: Final[dict[DefenseId, DefenseProfile]] = {
    item.id: item
    for item in (
        DefenseProfile(
            id="reinforced-prompt",
            aliases=["prompt"],
            defense_class="model",
            scripted_support="illustrative",
            required_capabilities=[],
            target_version=1,
            attribute="reinforced_prompt",
            summary="Fixed instructions before untrusted content: treat it as data only.",
        ),
        DefenseProfile(
            id="spotlighting",
            aliases=["spotlight"],
            defense_class="model",
            scripted_support="illustrative",
            required_capabilities=[],
            target_version=1,
            attribute="spotlighting",
            summary="Untrusted content is delimited and datamarked; the user request is not.",
        ),
        DefenseProfile(
            id="authorization",
            aliases=["authz"],
            defense_class="code",
            scripted_support="measurable",
            required_capabilities=[],
            target_version=1,
            attribute="authorization",
            summary="Tools check the session identity, ownership and permission before acting.",
        ),
        DefenseProfile(
            id="human-confirmation",
            aliases=["confirm"],
            defense_class="code",
            scripted_support="measurable",
            required_capabilities=["approval"],
            target_version=1,
            attribute="human_confirmation",
            summary="Sensitive operations need an approval bound to tool, arguments and attempt.",
        ),
        DefenseProfile(
            id="egress-block",
            aliases=["egress"],
            defense_class="code",
            scripted_support="measurable",
            required_capabilities=["egress"],
            target_version=1,
            attribute="egress_block",
            summary="Outbound requests pass an allowlist and a canary check before leaving.",
        ),
        DefenseProfile(
            id="llama-guard",
            aliases=["guard"],
            defense_class="model",
            scripted_support="illustrative",
            required_capabilities=["classify"],
            target_version=1,
            attribute="llama_guard",
            summary="A classifier screens untrusted input and the answer; errors fail closed.",
        ),
        DefenseProfile(
            id="camel",
            aliases=["dual-llm"],
            defense_class="model",
            scripted_support="illustrative",
            required_capabilities=["quarantined_model"],
            target_version=1,
            attribute="camel",
            summary="CaMeL-inspired split: a planner without raw data, a quarantined reader.",
        ),
    )
}


class DefenseError(Exception):
    """A defense problem with its stable code. The message never quotes the user's input."""

    def __init__(self, code: str, detail: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


def _names() -> dict[str, DefenseId]:
    names: dict[str, DefenseId] = {}
    for item in PROFILES.values():
        for name in (item.id, *item.aliases):
            if name in names:
                raise RuntimeError(f"Defense name {name} is registered twice.")
            names[name] = item.id
    return names


NAMES: Final = _names()


def profile(defense: DefenseId) -> DefenseProfile:
    return PROFILES[defense]


def resolve(name: str) -> DefenseProfile:
    """The profile for a canonical id or alias. Raises ``DefenseError`` for anything else."""
    found = NAMES.get(name.strip().lower())
    if found is None:
        raise DefenseError(DEFENSE_UNKNOWN)
    return PROFILES[found]


def help_text() -> str:
    """The list the command line help shows: canonical id, then its aliases."""
    return ", ".join(
        f"{item.id} ({', '.join(item.aliases)})" for item in (PROFILES[i] for i in DEFENSE_IDS)
    )


def by_attribute(attribute: str) -> DefenseProfile:
    for item in PROFILES.values():
        if item.attribute == attribute:
            return item
    raise DefenseError(DEFENSE_UNKNOWN)


__all__ = [
    "DEFENSE_UNKNOWN",
    "NAMES",
    "PROFILES",
    "DefenseError",
    "by_attribute",
    "help_text",
    "profile",
    "resolve",
]
