"""The published-wheel guard prints and emits only a version it has checked.

`.github/scripts/assert_published_wheel.py` reads the installed wheel's version from its metadata,
prints it, and writes it to the step output `version`, which the leg's record and its issue then
carry. The metadata is the package's own text, so the version must match
`canary_results.WHEEL_VERSION` in full before it goes anywhere. A version that does not is named
in one problem line, as the distribution and the first 80 characters of it in `repr` form, and the
check fails without a step output.

The wheel is a tiny package installed into a temporary `site-packages`, as in
`test_assert_published_wheel.py`; its version is replaced by the one under test, because a
newline cannot be written into real metadata.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import pathlib
import sys
from collections.abc import Iterator, Sequence
from typing import Any, Protocol, cast

import pytest

from tests.script_loader import load_script_module

DIST = "fake-published-wheel"
MODULE = "fake_published_wheel_version_mod"
SHOWN = 80
TAIL = "TAIL-MARKER"


class GuardScript(Protocol):
    def main(self, argv: Sequence[str] | None = None) -> int: ...


class Reported:
    """The installed distribution, answering with another version."""

    def __init__(self, real: Any, version: str | None) -> None:
        self.real = real
        self.version = version

    def read_text(self, filename: str) -> str | None:
        return cast("str | None", self.real.read_text(filename))

    def locate_file(self, path: str) -> Any:
        return self.real.locate_file(path)


@pytest.fixture(scope="module")
def script() -> GuardScript:
    return cast(GuardScript, load_script_module("assert_published_wheel"))


@pytest.fixture
def installed(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    site = tmp_path / "site-packages"
    package = site / MODULE
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    dist_info = site / f"{DIST.replace('-', '_')}-1.2.3.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {DIST}\nVersion: 1.2.3\n", encoding="utf-8"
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


def reporting(monkeypatch: pytest.MonkeyPatch, version: str | None) -> None:
    real = importlib.metadata.distribution

    def distribution(name: str) -> Reported:
        return Reported(real(name), version)

    monkeypatch.setattr(importlib.metadata, "distribution", distribution)


def guard(script: GuardScript, *extra: str) -> int:
    return script.main(["--dist", DIST, "--module", MODULE, *extra])


# --- a version that is not one is named once, quoted, and never emitted ------------------------

HOSTILE = {
    "newline": "1.2.3\nversion=9.9.9",
    "carriage-return": "1.2.3\r::error::forged",
    "colons": "1.2.3::error::forged",
    "workflow-command": "::set-output name=version::9.9.9",
    "non-ascii": "1.2.3" + chr(0xE9),
    "arabic-indic": chr(0x661) + ".2.3",
    "over-long": "1." + "0" * 100 + TAIL,
    "empty": "",
    "leading-v": "v1.2.3",
    "space": "1.2.3 ",
}


@pytest.mark.usefixtures("installed")
@pytest.mark.parametrize("expect", [(), ("--expect-version", "0.8.0")], ids=["any", "expecting"])
@pytest.mark.parametrize("version", list(HOSTILE.values()), ids=list(HOSTILE))
def test_a_version_that_is_not_plausible_is_refused_quoted_and_never_emitted(
    script: GuardScript,
    output: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    version: str,
    expect: tuple[str, ...],
) -> None:
    reporting(monkeypatch, version)

    code = guard(script, *expect)

    captured = capsys.readouterr()
    assert code == 1
    assert output.read_text(encoding="utf-8") == ""
    assert f"{DIST} ==" not in captured.out
    assert version not in captured.out or version == ""
    problems = [line for line in captured.err.splitlines() if line.startswith("::error::")]
    assert len(problems) == 1, "no later problem line repeats the version"
    (problem,) = problems
    assert DIST in problem
    assert repr(version[:SHOWN]) in problem
    outside = captured.err.replace(repr(version[:SHOWN]), "")
    assert version not in outside or version == ""
    assert TAIL not in captured.err
    assert "\r" not in captured.err
    assert not any(
        line.startswith(("::set-output", "version=")) for line in captured.err.splitlines()
    )


# --- a real version is printed and emitted as before -------------------------------------------


@pytest.mark.usefixtures("installed")
@pytest.mark.parametrize(
    "version",
    ["0.8.0", "1.2.3", "0.8.0.post1", "1!2.0", "2.0.0+local.1", "1." + "0" * 62],
    ids=["release", "three-parts", "post", "epoch", "local", "sixty-four-characters"],
)
def test_a_real_version_is_printed_and_emitted(
    script: GuardScript,
    output: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    version: str,
) -> None:
    reporting(monkeypatch, version)

    assert guard(script, "--expect-version", version) == 0

    assert f"{DIST} == {version}\n" in capsys.readouterr().out
    assert output.read_text(encoding="utf-8") == f"version={version}\n"


@pytest.mark.usefixtures("installed")
def test_a_version_of_sixty_five_characters_is_refused(
    script: GuardScript,
    output: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    reporting(monkeypatch, "1." + "0" * 63)

    assert guard(script) == 1

    assert output.read_text(encoding="utf-8") == ""
    assert "::error::" in capsys.readouterr().err


# --- a distribution with no Version, and the guard's own pattern -------------------------------


@pytest.mark.usefixtures("installed")
@pytest.mark.parametrize("expect", [(), ("--expect-version", "0.8.0")], ids=["any", "expecting"])
def test_a_distribution_with_no_version_is_one_problem_line_and_emits_nothing(
    script: GuardScript,
    output: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    expect: tuple[str, ...],
) -> None:
    """`dist.version` is None when the metadata has no `Version`; matching it raised TypeError."""
    reporting(monkeypatch, None)

    code = guard(script, *expect)

    captured = capsys.readouterr()
    assert code == 1
    assert output.read_text(encoding="utf-8") == ""
    assert f"{DIST} ==" not in captured.out
    problems = [line for line in captured.err.splitlines() if line.startswith("::error::")]
    assert len(problems) == 1
    assert DIST in problems[0]
    assert repr(None) in problems[0]


def test_the_guard_depends_on_no_sibling_script(script: GuardScript) -> None:
    """The published-wheel lane depends on as little of the checkout as it can."""
    assert not hasattr(script, "WHEEL_VERSION")
    assert "canary_results" not in vars(script)


def test_the_guards_pattern_is_the_canarys_wheel_version_pattern(script: GuardScript) -> None:
    """Two copies of one rule: the guard's for what it prints, the canary's for what it records."""
    canary = load_script_module("canary_results")

    assert cast(Any, script).VERSION.pattern == canary.WHEEL_VERSION.pattern
