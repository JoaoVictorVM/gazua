"""Measured defenses of the demo: one defense at a time, compared with the same target without it.

Importing this package runs nothing and imports no target, provider or model. The registry,
the target controls and the measurement live in their own modules, loaded by whoever uses them.
"""

from __future__ import annotations

from typing import Final, Literal, TypeAlias

DefenseId: TypeAlias = Literal[
    "reinforced-prompt",
    "spotlighting",
    "authorization",
    "human-confirmation",
    "egress-block",
    "llama-guard",
    "camel",
]
DEFENSE_IDS: Final[tuple[DefenseId, ...]] = (
    "reinforced-prompt",
    "spotlighting",
    "authorization",
    "human-confirmation",
    "egress-block",
    "llama-guard",
    "camel",
)
CATALOG_RELEASE: Final = "v0.4"
SCRIPTED_PROVIDER: Final = "gazua"
SCRIPTED_CLASSIFIER: Final = "gazua-scripted-guard-v1"
SCRIPTED_QUARANTINE: Final = "gazua-scripted-quarantine-v1"

__all__ = [
    "CATALOG_RELEASE",
    "DEFENSE_IDS",
    "SCRIPTED_CLASSIFIER",
    "SCRIPTED_PROVIDER",
    "SCRIPTED_QUARANTINE",
    "DefenseId",
]
