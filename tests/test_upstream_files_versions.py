"""`upstream_files.py`: a version it reads is ASCII, bounded and exact, and JSON it reads is shallow.

A declared version and a baseline's `better-call` went through the canary's `VERSION` alone, whose
`\\d` matches non-ASCII digits and whose `\\d+` has no bound; the watch's own pattern (ASCII, at
most 64 characters) held only the versions the registry's dist-tags name. Both patterns now hold
every version, wherever it is read. JSON that nests too deep to parse is "not JSON", never a
traceback.
"""

from __future__ import annotations

import json
import pathlib
from typing import Any

import pytest

from tests.upstream_files_support import (
    CORE,
    ROOT,
    TAGS_RECORDED,
    Release,
    Workflow,
    build,
    later,
    load,
    record,
    recorded_releases,
    refused,
    workflow_files,
)

ARABIC = chr(0x661) + "." + chr(0x662) + "." + chr(0x663)
"""1.2.3 written in Arabic-Indic digits: `\\d` matches them, a URL or a summary must not hold them."""
LONG = "1" * 49 + "." + "2" * 48 + ".3"
"""A well-formed version of 100 characters: the watch's pattern stops at 64."""
UNUSABLE = {"arabic-indic-digits": ARABIC, "a-hundred-characters": LONG}


@pytest.fixture(scope="module")
def script() -> Any:
    return load()


@pytest.fixture
def workflow(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Workflow:
    return workflow_files(tmp_path, monkeypatch)


@pytest.fixture
def baseline(script: Any, tmp_path: pathlib.Path, workflow: Workflow) -> pathlib.Path:
    path = tmp_path / "upstream-baseline.json"
    record(script, path, build(recorded_releases(), TAGS_RECORDED))
    workflow.summary.write_text("", encoding="utf-8")
    return path


@pytest.mark.parametrize("version", UNUSABLE.values(), ids=UNUSABLE.keys())
def test_a_declared_better_call_that_is_not_ascii_and_bounded_is_refused(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    version: str,
) -> None:
    registry = later(Release("1.7.29", peer=version), latest="1.7.29")

    err = refused(script, baseline, registry, capsys, workflow)

    assert "does not declare an exact version of better-call" in err
    assert version not in err


@pytest.mark.parametrize("version", UNUSABLE.values(), ids=UNUSABLE.keys())
def test_a_declared_core_version_that_is_not_ascii_and_bounded_is_refused(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    version: str,
) -> None:
    """The fake serves core at that version, so only the declared value is at fault."""
    registry = later(Release("1.7.29", core=version), latest="1.7.29")

    err = refused(script, baseline, registry, capsys, workflow)

    assert f"does not declare an exact version of {CORE}" in err
    assert version not in err


@pytest.mark.parametrize("version", UNUSABLE.values(), ids=UNUSABLE.keys())
def test_a_baseline_better_call_that_is_not_ascii_and_bounded_is_refused(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    version: str,
) -> None:
    data = json.loads(baseline.read_text(encoding="utf-8"))
    data["tags"]["latest"]["better-call"] = version
    baseline.write_text(json.dumps(data), encoding="utf-8")

    err = refused(script, baseline, later(), capsys, workflow)

    assert "better-call is not an exact version" in err
    assert version not in err


def test_one_predicate_holds_every_version_the_script_reads(script: Any) -> None:
    for good in ("1.7.29", "1.8.0-beta.12", "1.6.35"):
        assert script.is_version(good)
    for bad in (ARABIC, LONG, "1.x", "^1.4.6", "1.7.29\n", "", None, 1):
        assert not script.is_version(bad)


# --- JSON that nests very deep is refused, never a traceback ----------------------------------------

DEEP = b"[" * 100_000 + b"]" * 100_000
"""Up to Python 3.13 the parser hits its recursion limit on this and the script calls it not JSON.
From 3.14 the parser reads it, and it is refused as not a JSON object. Either is a refusal in one
`::error::` line, which is what `refused` holds; a traceback is neither."""
REFUSALS = ("is not JSON", "is not a JSON object")


@pytest.mark.reaches_recursion_limit
def test_a_packument_that_nests_very_deep_is_refused(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = later()
    registry.responses[f"https://registry.npmjs.org/{ROOT}"] = DEEP

    err = refused(script, baseline, registry, capsys, workflow)

    assert any(f"the better-auth packument {refusal}" in err for refusal in REFUSALS)


@pytest.mark.reaches_recursion_limit
def test_a_baseline_that_nests_very_deep_is_refused(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline.write_bytes(DEEP)

    err = refused(script, baseline, later(), capsys, workflow)

    assert any(f"the baseline {baseline.name} {refusal}" in err for refusal in REFUSALS)
