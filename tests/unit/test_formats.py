import importlib.util
import json
import shutil
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, get_args

import pytest
from hypothesis import given
from hypothesis import strategies as st

from gazua.baseline.models import BASELINE_SCHEMA_VERSION, BaselineDocument
from gazua.catalog.models import MOLD_SCHEMA_VERSION, Mold
from gazua.ci.models import SARIF_PROFILE, CiSummary, CommentDocument
from gazua.ci.sarif import RunProperties
from gazua.config.models import SCHEMA_VERSION, GazuaConfig
from gazua.formats import (
    FORMATS,
    PRIMARY_FORMATS,
    FormatName,
    classify_version,
    frozen_schema_files,
    version_message,
)
from gazua.reports.models import RUN_SCHEMA_VERSION, SUPPORTED_RUN_SCHEMA_VERSIONS, RunDocument

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / ".github" / "scripts"
SCHEMAS = ROOT / "src" / "gazua" / "schemas"
NAMES: tuple[FormatName, ...] = tuple(FORMATS)


def load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def gate() -> ModuleType:
    return load_script("check_stable_formats")


@pytest.fixture(scope="module")
def schema_files() -> ModuleType:
    sys.path.insert(0, str(SCRIPTS))
    try:
        return load_script("schema_files")
    finally:
        sys.path.remove(str(SCRIPTS))


def literal_of(model: Any, field: str) -> tuple[Any, ...]:
    return get_args(model.model_fields[field].annotation)


def test_primary_registry_has_exactly_five_formats() -> None:
    assert [item.name for item in PRIMARY_FORMATS] == [
        "config",
        "mold",
        "run",
        "baseline",
        "sarif",
    ]
    assert {item.name for item in FORMATS.values() if not item.primary} == {
        "ci_summary",
        "pr_comment",
    }
    for descriptor in FORMATS.values():
        assert descriptor.current in descriptor.supported
        if isinstance(descriptor.current, int):
            assert list(descriptor.supported) == sorted(int(item) for item in descriptor.supported)
        assert set(descriptor.schema_files) == set(descriptor.supported)
        assert descriptor.migration_url.startswith("https://github.com/JoaoVictorVM/gazua/")
    anchors = {item.migration_anchor for item in PRIMARY_FORMATS}
    assert len(anchors) == 5


def test_models_write_the_registered_versions() -> None:
    assert FORMATS["config"].current == SCHEMA_VERSION
    assert literal_of(GazuaConfig, "schema_version") == (FORMATS["config"].current,)
    assert FORMATS["mold"].current == MOLD_SCHEMA_VERSION
    assert literal_of(Mold, "schema_version") == (FORMATS["mold"].current,)
    assert FORMATS["run"].current == RUN_SCHEMA_VERSION
    assert SUPPORTED_RUN_SCHEMA_VERSIONS == FORMATS["run"].supported == (1, 2, 3, 4, 5, 6)
    assert literal_of(RunDocument, "schema_version") == (FORMATS["run"].current,)
    assert FORMATS["baseline"].current == BASELINE_SCHEMA_VERSION
    assert literal_of(BaselineDocument, "schema_version") == (FORMATS["baseline"].current,)
    assert FORMATS["sarif"].current == SARIF_PROFILE
    assert literal_of(RunProperties, "gazuaProfile") == (FORMATS["sarif"].current,)
    assert literal_of(CiSummary, "schema_version") == (FORMATS["ci_summary"].current,)
    assert literal_of(CommentDocument, "schema_version") == (FORMATS["pr_comment"].current,)


def test_every_registered_schema_is_published() -> None:
    for name in frozen_schema_files():
        schema = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        assert schema["$id"].endswith("/src/gazua/schemas/" + name)


@pytest.mark.parametrize(
    ("name", "value", "present", "status"),
    [
        ("config", 1, True, "current"),
        ("config", None, False, "missing"),
        ("config", None, True, "missing"),
        ("config", True, True, "invalid"),
        ("config", "1", True, "invalid"),
        ("config", 1.0, True, "invalid"),
        ("config", 0, True, "invalid"),
        ("config", -3, True, "invalid"),
        ("config", 2, True, "unsupported"),
        ("run", 1, True, "adapted"),
        ("run", 5, True, "adapted"),
        ("run", 6, True, "current"),
        ("run", 7, True, "unsupported"),
        ("sarif", "gazua-sarif-v1", True, "current"),
        ("sarif", "gazua-sarif-v2", True, "unsupported"),
        ("sarif", "gazua-sarif-1", True, "invalid"),
        ("sarif", 1, True, "invalid"),
    ],
)
def test_versions_are_classified_by_the_registry_only(
    name: FormatName, value: object, present: bool, status: str
) -> None:
    assert classify_version(name, value, present=present) == status


@given(
    name=st.sampled_from(NAMES),
    value=st.recursive(
        st.none()
        | st.booleans()
        | st.integers()
        | st.floats(allow_nan=False)
        | st.text(max_size=20)
        | st.sampled_from(["gazua-sarif-v1", "gazua-sarif-v2", "gazua-sarif-v99"]),
        lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=5), inner),
        max_leaves=5,
    ),
)
def test_unknown_versions_never_fall_back(name: FormatName, value: object) -> None:
    descriptor = FORMATS[name]
    status = classify_version(name, value)

    assert status == classify_version(name, value)
    readable = type(value) is type(descriptor.current) and value in descriptor.supported
    assert (status in ("current", "adapted")) == readable
    if status == "current":
        assert value == descriptor.current


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("status", ["missing", "invalid", "unsupported"])
def test_refusals_explain_migration_without_the_value(name: FormatName, status: Any) -> None:
    descriptor = FORMATS[name]
    message = version_message(name, status)

    assert "migration" in message
    assert descriptor.migration_url in message
    assert f"Expected {descriptor.discriminator}: {descriptor.accepted_text()}." in message
    assert "remove" not in message.lower()


def test_run_refusal_lists_every_readable_version() -> None:
    assert "Expected schema_version: 1 to 6." in version_message("run", "unsupported")
    assert "Expected schema_version: 1." in version_message("config", "unsupported")


def test_stable_format_gate_holds_on_this_checkout(gate: ModuleType) -> None:
    gate.check()
    manifest = gate.read_manifest()
    listed = {Path(item["path"]).name for item in manifest["entries"] if item["kind"] == "schema"}
    assert listed == frozen_schema_files()


def test_gate_detects_a_changed_frozen_schema(gate: ModuleType, tmp_path: Path) -> None:
    manifest = gate.read_manifest()
    for item in manifest["entries"]:
        target = tmp_path / item["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / item["path"], target)
    assert gate.manifest_problems(manifest, tmp_path) == []

    changed = tmp_path / "src/gazua/schemas/run-v1.schema.json"
    changed.write_bytes(changed.read_bytes().replace(b'"title"', b'"title" ', 1))
    (tmp_path / "src/gazua/schemas/baseline-v1.schema.json").unlink()

    assert sorted(gate.manifest_problems(manifest, tmp_path)) == [
        "format_contract_drift: src/gazua/schemas/baseline-v1.schema.json is missing",
        "format_contract_drift: src/gazua/schemas/run-v1.schema.json changed",
    ]


def test_gate_digest_ignores_line_endings(gate: ModuleType, tmp_path: Path) -> None:
    lf = tmp_path / "lf.json"
    crlf = tmp_path / "crlf.json"
    lf.write_bytes(b'{\n  "a": 1\n}\n')
    crlf.write_bytes(b'{\r\n  "a": 1\r\n}\r\n')

    assert gate.digest(lf) == gate.digest(crlf)


def test_generators_never_replace_a_frozen_schema(schema_files: ModuleType, tmp_path: Path) -> None:
    frozen = tmp_path / "run-v1.schema.json"
    frozen.write_text("published\n", encoding="utf-8")

    assert schema_files.publish(tmp_path, {"run-v1.schema.json": "changed\n"}, []) == 1
    assert frozen.read_text(encoding="utf-8") == "published\n"

    assert schema_files.publish(tmp_path, {"run-v99.schema.json": "new\n"}, ["--check"]) == 1
    assert not (tmp_path / "run-v99.schema.json").exists()
    assert schema_files.publish(tmp_path, {"run-v99.schema.json": "new\n"}, []) == 0
    assert (tmp_path / "run-v99.schema.json").read_text(encoding="utf-8") == "new\n"
    assert schema_files.publish(tmp_path, {"run-v1.schema.json": "published\n"}, ["--check"]) == 0


def copy_corpus(gate: ModuleType, root: Path) -> dict[str, Any]:
    manifest = gate.read_manifest()
    for item in manifest["entries"]:
        target = root / item["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / item["path"], target)
    return manifest


def test_every_supported_version_has_schema_fixture_and_reader(gate: ModuleType) -> None:
    manifest = gate.read_manifest()

    assert gate.coverage_problems(manifest) == []
    assert gate.reader_problems(manifest) == []
    for descriptor in FORMATS.values():
        for version in descriptor.supported:
            assert (SCHEMAS / descriptor.schema_files[version]).is_file()
    expectations = {
        (item["format"], item["reader_expectation"])
        for item in manifest["entries"]
        if item["kind"] != "schema"
    }
    for descriptor in PRIMARY_FORMATS:
        assert (descriptor.name, "rejected_unsupported") in expectations
    assert ("run", "adapted") in expectations


def test_gate_detects_a_changed_result_for_the_same_inputs(
    gate: ModuleType, tmp_path: Path
) -> None:
    manifest = copy_corpus(gate, tmp_path)
    assert gate.semantic_problems(manifest, tmp_path) == []

    path = tmp_path / "tests/compatibility/expected/semantics-v1.json"
    frozen = json.loads(path.read_text(encoding="utf-8"))
    frozen["runs"]["1"]["findings"][0]["severity"] = "low"
    path.write_text(json.dumps(frozen, indent=2, sort_keys=True), encoding="utf-8")

    assert gate.semantic_problems(manifest, tmp_path) == [
        "format_contract_drift: the corpus no longer produces "
        "tests/compatibility/expected/semantics-v1.json; the same inputs changed result"
    ]


def test_gate_detects_a_reader_that_stops_refusing(gate: ModuleType) -> None:
    manifest = gate.read_manifest()
    entry = next(item for item in manifest["entries"] if item["path"].endswith("run-v7.json"))
    lenient = {**manifest, "entries": [{**entry, "reader_expectation": "adapted"}]}

    assert gate.reader_problems(lenient) == [
        "format_contract_drift: tests/compatibility/fixtures/run-v7.json was "
        "rejected_unsupported, expected adapted"
    ]


def test_gate_finds_schemas_in_distributions(gate: ModuleType, tmp_path: Path) -> None:
    import tarfile
    import zipfile

    manifest = gate.read_manifest()
    schemas = [item for item in manifest["entries"] if item["kind"] == "schema"]
    with zipfile.ZipFile(tmp_path / "gazua-1.0.0-py3-none-any.whl", "w") as wheel:
        for item in schemas:
            wheel.write(ROOT / item["path"], "gazua/schemas/" + Path(item["path"]).name)
    with tarfile.open(tmp_path / "gazua-1.0.0.tar.gz", "w:gz") as sdist:
        for item in schemas[1:]:
            sdist.add(ROOT / item["path"], "gazua-1.0.0/" + item["path"])

    with pytest.raises(gate.DriftError) as caught:
        gate.check_dist(tmp_path, manifest)

    missing = Path(schemas[0]["path"]).name
    assert caught.value.problems == [f"format_contract_drift: gazua-1.0.0.tar.gz lacks {missing}"]
