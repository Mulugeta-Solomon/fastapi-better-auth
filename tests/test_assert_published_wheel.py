"""The published-wheel guard, and the wheel version a dispatched canary run must find.

`.github/scripts/assert_published_wheel.py` runs in every published-wheel leg before any test.
It proves the library under test is a wheel installed from the index and publishes the version
it found. Given `--expect-version` (the canary's `wheel-version` dispatch input, used after a
publish), a leg that installed anything else fails there, before it runs a test: on 2026-11-27
one leg got 0.7.0 from a stale index three minutes after 0.8.0 was uploaded, and passed.

The guard is driven here against a real installed distribution: a tiny package and its
`.dist-info` in a temporary `site-packages` directory put first on `sys.path`.
"""

from __future__ import annotations

import importlib
import pathlib
import re
import sys
from collections.abc import Iterator, Sequence
from typing import Protocol, cast

import pytest

from tests.script_loader import load_script_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
CANARY = ROOT / ".github" / "workflows" / "canary.yml"
DIST = "fake-published-wheel"
MODULE = "fake_published_wheel_mod"
INSTALLED = "1.2.3"


class GuardScript(Protocol):
    def main(self, argv: Sequence[str] | None = None) -> int: ...


@pytest.fixture(scope="module")
def script() -> GuardScript:
    return cast(GuardScript, load_script_module("assert_published_wheel"))


@pytest.fixture
def installed(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """`fake-published-wheel` 1.2.3, installed the way an index install lays it out."""
    site = tmp_path / "site-packages"
    package = site / MODULE
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    dist_info = site / f"{DIST.replace('-', '_')}-{INSTALLED}.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {DIST}\nVersion: {INSTALLED}\n", encoding="utf-8"
    )
    monkeypatch.setattr(sys, "path", [str(site), *sys.path])
    importlib.invalidate_caches()
    yield
    sys.modules.pop(MODULE, None)


@pytest.fixture
def output(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    path = tmp_path / "github-output"
    path.touch()
    monkeypatch.setenv("GITHUB_OUTPUT", str(path))
    return path


def guard(script: GuardScript, *extra: str) -> int:
    return script.main(["--dist", DIST, "--module", MODULE, *extra])


@pytest.mark.usefixtures("installed")
def test_with_no_expected_version_any_index_wheel_passes_as_today(
    script: GuardScript, output: pathlib.Path
) -> None:
    assert guard(script) == 0

    assert output.read_text(encoding="utf-8") == f"version={INSTALLED}\n"


@pytest.mark.usefixtures("installed")
def test_an_empty_expected_version_is_no_expectation(
    script: GuardScript, output: pathlib.Path
) -> None:
    """A schedule run has no dispatch inputs, so the workflow passes an empty string."""
    assert guard(script, "--expect-version", "") == 0

    assert output.read_text(encoding="utf-8") == f"version={INSTALLED}\n"


@pytest.mark.usefixtures("installed")
def test_the_expected_version_passes(script: GuardScript, output: pathlib.Path) -> None:
    assert guard(script, "--expect-version", INSTALLED) == 0


@pytest.mark.usefixtures("installed")
def test_another_version_fails_before_any_test_naming_both(
    script: GuardScript, output: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert guard(script, "--expect-version", "1.2.4") == 1

    error = capsys.readouterr().err
    assert "::error::" in error
    assert INSTALLED in error
    assert "1.2.4" in error
    # Still published, so the leg's record and its issue name the wheel it really installed.
    assert output.read_text(encoding="utf-8") == f"version={INSTALLED}\n"


@pytest.mark.usefixtures("installed")
@pytest.mark.parametrize("expected", ["latest", "1.2.3\nversion=9.9.9", "v1.2.3", " 1.2.3"])
def test_an_implausible_expected_version_is_refused_before_anything_is_read(
    script: GuardScript, output: pathlib.Path, expected: str
) -> None:
    """The wheel is installed, so the refusal is the only thing that can stop the run: without
    it the guard would read the wheel and write `version=1.2.3`."""
    with pytest.raises(SystemExit) as exited:
        guard(script, "--expect-version", expected)

    assert "--expect-version is not a plausible version" in str(exited.value.code)
    assert output.read_text(encoding="utf-8") == ""


# --- the workflow side -------------------------------------------------------------------------


def test_a_dispatch_can_name_the_wheel_version_the_run_must_find() -> None:
    head = CANARY.read_text(encoding="utf-8").split("\njobs:\n", 1)[0]
    dispatch = head.split("  workflow_dispatch:\n", 1)[1]

    assert re.search(r"^    inputs:\n      wheel-version:\n", dispatch, re.MULTILINE), dispatch
    assert "        required: false\n" in dispatch
    assert "        type: string\n" in dispatch


def test_the_guard_step_reads_the_input_through_env_and_passes_it() -> None:
    text = CANARY.read_text(encoding="utf-8")
    guard_step = text[text.index("id: guard") :].split("\n      - ", 1)[0]

    assert "EXPECTED_WHEEL_VERSION: ${{ inputs.wheel-version }}" in guard_step
    assert '--expect-version "$EXPECTED_WHEEL_VERSION"' in guard_step


@pytest.mark.usefixtures("installed", "output")
@pytest.mark.parametrize(
    ("extra", "line"),
    [
        ((), "no wheel version was required (wheel-version was empty)"),
        (("--expect-version", ""), "no wheel version was required (wheel-version was empty)"),
        (("--expect-version", INSTALLED), f"required wheel version: {INSTALLED}"),
        (("--expect-version", "1.2.4"), "required wheel version: 1.2.4"),
    ],
    ids=["absent", "empty", "met", "missed"],
)
def test_the_guard_says_which_expectation_it_enforced(
    script: GuardScript, capsys: pytest.CaptureFixture[str], extra: tuple[str, ...], line: str
) -> None:
    """An empty input and a mis-wired one look alike from outside; the log tells them apart."""
    guard(script, *extra)

    assert capsys.readouterr().out.splitlines().count(line) == 1
