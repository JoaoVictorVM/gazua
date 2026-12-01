"""The real model descriptor holds no secret, keeps settings opaque and fails closed."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from gazua.demo.defenses.model_controls import (
    CapabilityMissing,
    ClassifierFailed,
    checked,
    guard_input,
)
from gazua.demo.defenses.models import RealProviderDescriptor
from gazua.demo.defenses.provider import (
    ProviderReplyInvalid,
    check_capabilities,
    descriptor_digest,
    load_descriptor,
    reply_of,
    settings_path,
)
from gazua.demo.defenses.registry import DefenseError

BASE: dict[str, Any] = {
    "schema_version": 1,
    "factory": "my_provider:create_adapter",
    "provider": "example-provider",
    "model": "example-model",
}


def write(folder: Path, text: str) -> Path:
    path = folder / "provider.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_descriptor_has_no_secret_fields() -> None:
    fields = set(RealProviderDescriptor.model_fields)
    assert fields == {
        "schema_version",
        "factory",
        "provider",
        "model",
        "classifier_model",
        "quarantined_model",
        "settings",
    }
    for name in ("api_key", "token", "secret", "password", "headers"):
        with pytest.raises(ValidationError):
            RealProviderDescriptor.model_validate({**BASE, name: "x"})
    digest_input = RealProviderDescriptor.model_validate({**BASE, "settings": "a.json"})
    other = RealProviderDescriptor.model_validate({**BASE, "settings": "b.json"})
    assert descriptor_digest(digest_input) == descriptor_digest(other)


@pytest.mark.parametrize(
    "settings", ["../outside.json", "/etc/provider.json", "C:/provider.json", "a/../../b.json"]
)
def test_settings_are_opaque_and_confined(tmp_path: Path, settings: str) -> None:
    path = write(
        tmp_path,
        f"schema_version: 1\nfactory: 'm:f'\nprovider: p\nmodel: m\nsettings: '{settings}'\n",
    )
    with pytest.raises(DefenseError) as raised:
        load_descriptor(path)
    assert raised.value.code == "real_config_invalid"


def test_settings_file_is_never_opened(tmp_path: Path) -> None:
    path = write(
        tmp_path, "schema_version: 1\nfactory: 'm:f'\nprovider: p\nmodel: m\nsettings: s.json\n"
    )
    descriptor = load_descriptor(path)
    assert settings_path(path, descriptor) == (tmp_path / "s.json").resolve()
    assert not (tmp_path / "s.json").exists()


def test_invalid_descriptors_are_refused(tmp_path: Path) -> None:
    for text in ("", "- a\n", "schema_version: 2\n", "schema_version: 1\nfactory: 'not a ref'\n"):
        with pytest.raises(DefenseError):
            load_descriptor(write(tmp_path, text))
    with pytest.raises(DefenseError):
        load_descriptor(tmp_path / "missing.yaml")


def test_missing_capability_fails_closed() -> None:
    bare = RealProviderDescriptor.model_validate(BASE)
    for defense, capability in (("llama-guard", "classify"), ("camel", "quarantined_model")):
        with pytest.raises(DefenseError) as raised:
            check_capabilities(defense, bare)  # type: ignore[arg-type]
        assert raised.value.code == "real_model_capability_missing"
        assert raised.value.detail == capability
    check_capabilities("authorization", bare)

    def broken(_content: str, _role: str) -> str:
        raise TimeoutError

    for classifier in (broken, lambda *_: "maybe", lambda *_: None):
        with pytest.raises(ClassifierFailed):
            checked(classifier, "text", "input")
        with pytest.raises(ClassifierFailed):
            guard_input(classifier, "text")

    from gazua.demo.defenses import pipeline

    class NoExtras:
        def respond(self, turn: Any) -> Any:
            return {"text": "ok"}

    with pytest.raises(CapabilityMissing):
        pipeline.respond_real("llama-guard", "hi", NoExtras())
    with pytest.raises(CapabilityMissing):
        pipeline.respond_real("camel", "hi", NoExtras())


def test_replies_are_validated() -> None:
    assert reply_of({"text": "hi"}).text == "hi"
    assert reply_of({"text": "", "tool_calls": [{"name": "get_order"}]}).tool_calls[0].name == (
        "get_order"
    )
    for value in (None, {"text": 1}, {"text": "", "tool_calls": "x"}, {"tool_calls": [1]}):
        with pytest.raises(ProviderReplyInvalid):
            reply_of(value)
