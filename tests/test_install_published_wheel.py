"""The published-wheel legs wait for the package index before the guard gives its verdict.

`.github/scripts/install_published_wheel.py` installs the published wheel into the leg's
environment. After a release the maintainer dispatches the canary with `wheel-version` set to the
version just uploaded, and the index can still serve the older wheel for a few minutes (it did
after 0.8.0, and on 2026-12-17 after 0.9.1). The script reads the installed version after each
install and, while it differs, waits and installs again for a bounded time. When patience runs
out it still exits 0 with the stale wheel installed: the guard step reads that version and fails
the leg, and the reporter then files nothing and prints one error. A leg that failed here instead
would be filed as an issue.

No test runs `uv`, sleeps or reaches a network: the installer, the version reader and the
sleeper are passed in.
"""

from __future__ import annotations

import importlib.metadata
import pathlib
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from typing import Protocol, cast

import pytest

from tests.script_loader import load_script_module
from tests.test_ci_guardrails import jobs, run_blocks, steps

ROOT = pathlib.Path(__file__).resolve().parents[1]
CANARY = ROOT / ".github" / "workflows" / "canary.yml"
SCRIPT = ROOT / ".github" / "scripts" / "install_published_wheel.py"
PYTHON = ".venv-published-wheel/bin/python"
DIST = "fastapi-better-auth-bridge"
REQUIREMENTS = ("fastapi-better-auth-bridge[httpx,httpx2]", "pytest>=8", "trio>=0.27")
INDEX = "https://pypi.org/simple/"
OLD = "0.9.0"
NEW = "0.9.1"
MAX_WAIT_SECONDS = 600
"""The job's own timeout is 25 minutes; the wait must leave the rest of the leg its time."""

Installer = Callable[[Sequence[str]], int]
Reader = Callable[[str, str], "str | None"]
Sleeper = Callable[[float], None]


class InstallScript(Protocol):
    ATTEMPTS: int
    WAIT_SECONDS: int
    VERSION: re.Pattern[str]
    DIST: str

    def main(
        self,
        argv: Sequence[str] | None = None,
        *,
        installer: Installer,
        reader: Reader,
        sleeper: Sleeper,
    ) -> int: ...

    def install_command(
        self, python: str, dist: str, requirements: Sequence[str], *, afresh: bool
    ) -> list[str]: ...

    def run_install(self, command: Sequence[str]) -> int: ...

    def installed_version(self, python: str, dist: str) -> str | None: ...


@pytest.fixture(scope="module")
def script() -> InstallScript:
    # The script imports the guard by its bare name, as the runner's python3 finds it beside it.
    load_script_module("assert_published_wheel")
    return cast(InstallScript, load_script_module("install_published_wheel"))


class Installs:
    """An installer that records every command and answers with the next exit code."""

    def __init__(self, *codes: int) -> None:
        self.codes = list(codes)
        self.calls: list[list[str]] = []

    def __call__(self, command: Sequence[str]) -> int:
        self.calls.append(list(command))
        return self.codes.pop(0) if self.codes else 0


class Reads:
    """A version reader that answers each time with the next version, then the last one again."""

    def __init__(self, *versions: str | None) -> None:
        self.versions = list(versions)
        self.asked: list[tuple[str, str]] = []

    def __call__(self, python: str, dist: str) -> str | None:
        self.asked.append((python, dist))
        return self.versions.pop(0) if len(self.versions) > 1 else self.versions[0]


class Sleeps:
    def __init__(self) -> None:
        self.waits: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.waits.append(seconds)


def argv(expect: str, *requirements: str) -> list[str]:
    return [
        "--python",
        PYTHON,
        "--expect-version",
        expect,
        *(requirements or REQUIREMENTS),
    ]


def run(
    script: InstallScript, expect: str, installs: Installs, reads: Reads, sleeps: Sleeps
) -> int:
    return script.main(argv(expect), installer=installs, reader=reads, sleeper=sleeps)


# --- the loop ----------------------------------------------------------------------------------


def test_a_stale_index_is_waited_out_and_the_second_install_resolves_afresh(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    installs, reads, sleeps = Installs(), Reads(OLD, NEW), Sleeps()

    assert run(script, NEW, installs, reads, sleeps) == 0

    first, second = installs.calls
    assert first == [
        "uv",
        "pip",
        "install",
        "--python",
        PYTHON,
        "--refresh",
        "--index-url",
        INDEX,
        *REQUIREMENTS,
    ]
    # A version is installed by now, so uv prefers it and asks the index nothing unless the
    # distribution is named for an upgrade (which implies a refresh of that package's data).
    assert second == [
        "uv",
        "pip",
        "install",
        "--python",
        PYTHON,
        "--refresh",
        "--upgrade-package",
        DIST,
        "--index-url",
        INDEX,
        *REQUIREMENTS,
    ]
    assert sleeps.waits == [script.WAIT_SECONDS]
    assert reads.asked == [(PYTHON, DIST), (PYTHON, DIST)]
    out = capsys.readouterr().out
    assert f"{DIST} {OLD} is installed" in out
    assert f"{DIST} {NEW}" in out
    assert "attempt 2" in out
    assert "::warning::" not in out


def test_the_expected_version_at_the_first_install_waits_for_nothing(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    installs, reads, sleeps = Installs(), Reads(NEW), Sleeps()

    assert run(script, NEW, installs, reads, sleeps) == 0

    assert len(installs.calls) == 1
    assert "--upgrade-package" not in installs.calls[0]
    assert sleeps.waits == []
    out = capsys.readouterr().out
    assert NEW in out
    assert "attempt 1" in out


def test_an_index_that_never_catches_up_ends_with_the_stale_wheel_installed_and_exit_zero(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    """The guard step is the verdict, and the reporter files a leg that failed before it."""
    installs, reads, sleeps = Installs(), Reads(OLD), Sleeps()

    assert run(script, NEW, installs, reads, sleeps) == 0

    assert len(installs.calls) == script.ATTEMPTS
    assert len(sleeps.waits) == script.ATTEMPTS - 1
    assert all(wait == script.WAIT_SECONDS for wait in sleeps.waits)
    assert installs.calls[0] == script.install_command(PYTHON, DIST, REQUIREMENTS, afresh=False)
    later = script.install_command(PYTHON, DIST, REQUIREMENTS, afresh=True)
    assert installs.calls[1:] == [later] * (script.ATTEMPTS - 1)
    # The environment is never emptied: nothing in any command removes a package.
    for command in installs.calls:
        assert command[:3] == ["uv", "pip", "install"]
    warnings = [line for line in capsys.readouterr().out.splitlines() if "::warning::" in line]
    assert len(warnings) == 1
    assert OLD in warnings[0]
    assert NEW in warnings[0]
    assert f"{(script.ATTEMPTS - 1) * script.WAIT_SECONDS} seconds" in warnings[0]


def test_the_whole_wait_stays_well_inside_the_jobs_timeout(script: InstallScript) -> None:
    assert script.ATTEMPTS >= 2
    assert (script.ATTEMPTS - 1) * script.WAIT_SECONDS <= MAX_WAIT_SECONDS


# --- no expectation ----------------------------------------------------------------------------


@pytest.mark.parametrize("spelling", [["--expect-version", ""], []], ids=["empty", "absent"])
def test_no_expectation_is_one_install_with_no_version_read_and_no_wait(
    script: InstallScript, spelling: list[str]
) -> None:
    """Every scheduled run: the inputs context is empty there."""
    installs, reads, sleeps = Installs(), Reads(OLD), Sleeps()

    code = script.main(
        ["--python", PYTHON, *spelling, *REQUIREMENTS],
        installer=installs,
        reader=reads,
        sleeper=sleeps,
    )

    assert code == 0
    assert installs.calls == [script.install_command(PYTHON, DIST, REQUIREMENTS, afresh=False)]
    assert reads.asked == []
    assert sleeps.waits == []


# --- refusals ----------------------------------------------------------------------------------


@pytest.mark.parametrize("expected", ["latest", "1.2.3\nversion=9.9.9", "v1.2.3", " 1.2.3"])
def test_an_implausible_expected_version_is_refused_before_any_install(
    script: InstallScript, expected: str
) -> None:
    installs, reads, sleeps = Installs(), Reads(NEW), Sleeps()

    with pytest.raises(SystemExit) as exited:
        run(script, expected, installs, reads, sleeps)

    assert exited.value.code != 0
    assert str(exited.value.code).startswith("::error::")
    assert "--expect-version is not a plausible version" in str(exited.value.code)
    assert installs.calls == []
    assert reads.asked == []
    assert sleeps.waits == []


def test_the_script_run_by_path_refuses_before_it_calls_uv(tmp_path: pathlib.Path) -> None:
    """The way the workflow runs it: the sibling guard is found beside the script."""
    done = subprocess.run(
        [sys.executable, str(SCRIPT), "--python", PYTHON, "--expect-version", "latest", "x"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )

    assert done.returncode != 0
    assert "::error::--expect-version is not a plausible version" in done.stderr
    assert "Traceback" not in done.stderr


@pytest.mark.parametrize("read", ["1.0\n::error::forged", "latest", "", None])
def test_an_installed_version_that_is_not_plausible_is_never_printed_and_ends_the_wait(
    script: InstallScript, capsys: pytest.CaptureFixture[str], read: str | None
) -> None:
    """The metadata is the package's own text. The guard refuses it with its own error."""
    installs, reads, sleeps = Installs(), Reads(read), Sleeps()

    assert run(script, NEW, installs, reads, sleeps) == 0

    assert len(installs.calls) == 1
    assert sleeps.waits == []
    out = capsys.readouterr()
    assert "forged" not in out.out + out.err
    assert [line for line in out.out.splitlines() if line.startswith("::warning::")] != []


# --- a failed install --------------------------------------------------------------------------


@pytest.mark.parametrize("codes", [(2,), (0, 3)], ids=["first", "later"])
def test_a_failed_install_is_the_steps_failure_with_its_own_exit_code(
    script: InstallScript, codes: tuple[int, ...]
) -> None:
    installs, reads, sleeps = Installs(*codes), Reads(OLD), Sleeps()

    code = run(script, NEW, installs, reads, sleeps)

    assert code == codes[-1]
    assert len(installs.calls) == len(codes)
    assert len(sleeps.waits) == len(codes) - 1


def test_the_default_installer_returns_the_commands_exit_code(script: InstallScript) -> None:
    assert script.run_install([sys.executable, "-c", "raise SystemExit(7)"]) == 7
    assert script.run_install([sys.executable, "-c", "pass"]) == 0


# --- the default version reader ----------------------------------------------------------------


def test_the_default_reader_reads_an_installed_version_through_that_interpreter(
    script: InstallScript,
) -> None:
    assert script.installed_version(sys.executable, "pytest") == importlib.metadata.version(
        "pytest"
    )


def test_the_default_reader_answers_none_for_a_distribution_that_is_not_installed(
    script: InstallScript,
) -> None:
    assert script.installed_version(sys.executable, "no-such-distribution-wp92") is None


# --- the guard's own pattern -------------------------------------------------------------------


def test_the_script_validates_with_the_guards_own_pattern_and_name(script: InstallScript) -> None:
    guard = load_script_module("assert_published_wheel")

    assert script.VERSION is guard.VERSION
    assert script.DIST is guard.DIST
    assert script.DIST == DIST


# --- the workflow ------------------------------------------------------------------------------


def wheel_job() -> str:
    return jobs(CANARY)["published-wheel"]


def install_step() -> str:
    (step,) = [s for s in steps(wheel_job()) if "- name: Install the published wheel" in s]
    return step


def test_the_install_step_calls_the_script_with_the_input_only_through_env() -> None:
    step = install_step()
    (block,) = run_blocks(step)

    assert 'uv venv --python 3.13 "$WHEEL_VENV"' in block
    assert "python3 .github/scripts/install_published_wheel.py" in block
    assert '--python "$WHEEL_VENV/bin/python"' in block
    assert '--expect-version "$EXPECTED_WHEEL_VERSION"' in block
    assert "EXPECTED_WHEEL_VERSION: ${{ inputs.wheel-version }}" in step
    for requirement in (
        '"fastapi-better-auth-bridge[httpx,httpx2]"',
        '"pytest>=8"',
        '"trio>=0.27"',
        '"sqlalchemy[asyncio]>=2.0"',
        '"asyncpg>=0.30"',
        '"redis>=5.0.1"',
        '"aiosqlite>=0.20"',
        '"psycopg[binary]>=3.3.6"',
        '"psycopg2-binary>=2.9.13"',
    ):
        assert requirement in block, requirement
    assert "uv pip install" not in block, "the script installs; the step does not"


def test_no_run_block_of_the_job_holds_an_expression() -> None:
    job = wheel_job()
    blocks = [block for step in steps(job) for block in run_blocks(step)]

    assert len(blocks) >= 5, "the run-block locator found too few blocks"
    for block in blocks:
        assert "${{" not in block, block
    assert job.count("${{ inputs.wheel-version }}") == 2, "the install step and the guard step"


def test_the_job_still_installs_nothing_from_the_checkout() -> None:
    for step in steps(wheel_job()):
        for block in run_blocks(step):
            assert "uv run" not in block, block
            assert "uv sync" not in block, block
            assert "--editable" not in block, block
            assert not re.search(r"pip install (?:\S+ )*-e\b", block), block
            assert not re.search(r"pip install (?:\S+ )*\.(?:\s|$)", block), block


GUARD_STEP = """\
      - name: Instrument liveness — the library under test must be the installed wheel
        id: guard
        env:
          # Empty on a schedule: the inputs context is empty there.
          EXPECTED_WHEEL_VERSION: ${{ inputs.wheel-version }}
        run: |
          "$WHEEL_VENV/bin/python" .github/scripts/assert_published_wheel.py \\
            --expect-version "$EXPECTED_WHEEL_VERSION"
"""


def test_the_guard_step_is_exactly_as_it_was() -> None:
    (guard,) = [s for s in steps(wheel_job()) if "id: guard" in s]

    assert guard == GUARD_STEP


def test_the_guard_still_runs_after_the_install_and_before_the_conformance_lane() -> None:
    names = [s.splitlines()[0] for s in steps(wheel_job())]
    install, guard, lane = (
        next(i for i, n in enumerate(names) if marker in n)
        for marker in ("Install the published wheel", "Instrument liveness", "Conformance lane")
    )

    assert install < guard < lane
