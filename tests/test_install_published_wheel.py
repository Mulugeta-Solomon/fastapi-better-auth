"""The published-wheel legs wait for the package index before the guard gives its verdict.

`.github/scripts/install_published_wheel.py` installs the published wheel into the leg's
environment. After a release the maintainer dispatches the canary with `wheel-version` set to the
version just uploaded, and the index can still serve the older wheel for a few minutes (it did
after 0.8.0, and on 2026-12-17 after 0.9.1). The script reads the installed version after each
install and, while it differs, waits and installs again until a deadline, install time included.
When patience runs out it still exits 0 with the stale wheel installed: the guard step reads that
version and fails the leg, and the reporter then files nothing and prints one error. A leg that
failed here instead would be filed as an issue, and one the job's timeout cancelled would record
nothing at all.

No test runs `uv`, sleeps or reaches a network: the installer, the version reader, the sleeper
and the clock are passed in. The default installer and reader are run against the test
interpreter.
"""

from __future__ import annotations

import importlib.metadata
import pathlib
import re
import subprocess
import sys
import venv
from collections.abc import Callable, Sequence
from typing import Protocol, cast

import pytest

from tests.script_loader import load_script_module
from tests.test_ci_guardrails import JOB_TIMEOUT, jobs, run_blocks, steps

ROOT = pathlib.Path(__file__).resolve().parents[1]
CANARY = ROOT / ".github" / "workflows" / "canary.yml"
SCRIPT = ROOT / ".github" / "scripts" / "install_published_wheel.py"
PYTHON = ".venv-published-wheel/bin/python"
DIST = "fastapi-better-auth-bridge"
REQUIREMENTS = ("fastapi-better-auth-bridge[httpx,httpx2]", "pytest>=8", "trio>=0.32")
INDEX = "https://pypi.org/simple/"
OLD = "100.0.0"
NEW = "100.0.1"
NEWER = "100.0.2"
"""Made-up versions, never this package's: the script only tests for equality, so a release
moves none of them."""
WORST_CASE_SECONDS = 13 * 60
"""The deadline plus one install's timeout: the longest the step may take."""
REST_OF_THE_LEG_SECONDS = 25 * 60
"""The job's whole timeout before the install step could wait: the harness start, the guard, the
lane and the verdict keep all of it."""
TIMEOUT_CODE = 124

Installer = Callable[[Sequence[str]], int]
Reader = Callable[[str, str], "str | None"]
Sleeper = Callable[[float], None]
Clock = Callable[[], float]


class InstallScript(Protocol):
    DEADLINE_SECONDS: int
    WAIT_SECONDS: int
    INSTALL_TIMEOUT_SECONDS: int
    READ_TIMEOUT_SECONDS: int
    READ_VERSION: str
    VERSION: re.Pattern[str]
    DIST: str

    def main(
        self,
        argv: Sequence[str] | None = None,
        *,
        installer: Installer,
        reader: Reader,
        sleeper: Sleeper,
        clock: Clock,
    ) -> int: ...

    def install_command(
        self, python: str, dist: str, requirements: Sequence[str], *, afresh: bool
    ) -> list[str]: ...

    def run_install(self, command: Sequence[str], timeout: float = ...) -> int: ...

    def installed_version(self, python: str, dist: str, timeout: float = ...) -> str | None: ...


@pytest.fixture(scope="module")
def script() -> InstallScript:
    return cast(InstallScript, load_script_module("install_published_wheel"))


class FakeClock:
    """A clock only the fakes below move."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Installs:
    """An installer that records every command, takes `took` seconds on the clock for each, and
    answers with the next exit code, then with `after` for every call beyond the list."""

    def __init__(self, clock: FakeClock, *codes: int, took: float = 0, after: int = 0) -> None:
        self.clock = clock
        self.codes = list(codes)
        self.took = took
        self.after = after
        self.calls: list[list[str]] = []

    def __call__(self, command: Sequence[str]) -> int:
        self.calls.append(list(command))
        self.clock.now += self.took
        return self.codes.pop(0) if self.codes else self.after


class Reads:
    """A version reader that answers each time with the next version, then the last one again."""

    def __init__(self, *versions: str | None) -> None:
        self.versions = list(versions)
        self.asked: list[tuple[str, str]] = []

    def __call__(self, python: str, dist: str) -> str | None:
        self.asked.append((python, dist))
        return self.versions.pop(0) if len(self.versions) > 1 else self.versions[0]


class Sleeps:
    """A sleeper that moves the clock and notes the moment each sleep ended."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.waits: list[float] = []
        self.ends: list[float] = []
        self.start = clock.now

    def __call__(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.clock.now += seconds
        self.ends.append(self.clock.now - self.start)


class Rig:
    """The four fakes, wired to one clock."""

    def __init__(
        self, *versions: str | None, codes: tuple[int, ...] = (), took: float = 0, after: int = 0
    ) -> None:
        self.clock = FakeClock()
        self.installs = Installs(self.clock, *codes, took=took, after=after)
        self.reads = Reads(*versions)
        self.sleeps = Sleeps(self.clock)

    def run(self, script: InstallScript, expect: str, *requirements: str) -> int:
        return script.main(
            ["--python", PYTHON, "--expect-version", expect, *(requirements or REQUIREMENTS)],
            installer=self.installs,
            reader=self.reads,
            sleeper=self.sleeps,
            clock=self.clock,
        )


def full_waits(script: InstallScript) -> int:
    """Sleeps in a run where no install takes time and the version never arrives."""
    return script.DEADLINE_SECONDS // script.WAIT_SECONDS


# --- the loop ----------------------------------------------------------------------------------


def test_a_stale_index_is_waited_out_and_the_second_install_resolves_afresh(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    rig = Rig(OLD, NEW)

    assert rig.run(script, NEW) == 0

    first, second = rig.installs.calls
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
    assert rig.sleeps.waits == [script.WAIT_SECONDS]
    assert rig.reads.asked == [(PYTHON, DIST), (PYTHON, DIST)]
    out = capsys.readouterr().out
    assert f"{DIST} {OLD} is installed" in out
    assert f"{DIST} {NEW}" in out
    assert "attempt 2" in out
    assert "::warning::" not in out


def test_the_expected_version_at_the_first_install_waits_for_nothing(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    rig = Rig(NEW)

    assert rig.run(script, NEW) == 0

    assert len(rig.installs.calls) == 1
    assert "--upgrade-package" not in rig.installs.calls[0]
    assert rig.sleeps.waits == []
    out = capsys.readouterr().out
    assert NEW in out
    assert "attempt 1" in out


@pytest.mark.parametrize("never", [OLD, NEWER], ids=["older", "newer"])
def test_an_index_that_never_serves_the_version_ends_with_that_wheel_installed_and_exit_zero(
    script: InstallScript, capsys: pytest.CaptureFixture[str], never: str
) -> None:
    """The guard step is the verdict, and the reporter files a leg that failed before it. A newer
    version is waited out like any other (the loop does no ordering); the guard refuses it."""
    rig = Rig(never)

    assert rig.run(script, NEW) == 0

    waits = full_waits(script)
    assert len(rig.sleeps.waits) == waits
    assert len(rig.installs.calls) == waits + 1
    assert all(wait == script.WAIT_SECONDS for wait in rig.sleeps.waits)
    assert rig.installs.calls[0] == script.install_command(PYTHON, DIST, REQUIREMENTS, afresh=False)
    later = script.install_command(PYTHON, DIST, REQUIREMENTS, afresh=True)
    assert rig.installs.calls[1:] == [later] * waits
    # The environment is never emptied: nothing in any command removes a package.
    for command in rig.installs.calls:
        assert command[:3] == ["uv", "pip", "install"]
    warnings = [line for line in capsys.readouterr().out.splitlines() if "::warning::" in line]
    assert len(warnings) == 1
    assert never in warnings[0]
    assert NEW in warnings[0]
    assert f"{script.DEADLINE_SECONDS} seconds" in warnings[0]


# --- the bound ---------------------------------------------------------------------------------


def test_install_time_counts_against_the_deadline(script: InstallScript) -> None:
    """Sleeping alone would allow twenty waits; with each install taking 100 seconds, the same
    deadline allows fewer, and no sleep begins that would end after it."""
    rig = Rig(OLD, took=100)

    assert rig.run(script, NEW) == 0

    assert len(rig.sleeps.waits) < full_waits(script)
    assert len(rig.sleeps.waits) >= 1
    assert all(end <= script.DEADLINE_SECONDS for end in rig.sleeps.ends)
    assert len(rig.installs.calls) == len(rig.sleeps.waits) + 1


def test_a_sleep_that_would_end_after_the_deadline_is_not_started(script: InstallScript) -> None:
    rig = Rig(OLD, took=script.DEADLINE_SECONDS - script.WAIT_SECONDS + 1)

    assert rig.run(script, NEW) == 0

    assert rig.sleeps.waits == []
    assert len(rig.installs.calls) == 1


def test_the_jobs_timeout_holds_the_worst_case_and_all_of_the_rest_of_the_leg(
    script: InstallScript,
) -> None:
    (minutes,) = JOB_TIMEOUT.findall(jobs(CANARY)["published-wheel"])
    # The last attempt starts by the deadline and may run one install and one read.
    worst = script.DEADLINE_SECONDS + script.INSTALL_TIMEOUT_SECONDS + script.READ_TIMEOUT_SECONDS

    assert script.DEADLINE_SECONDS + script.INSTALL_TIMEOUT_SECONDS <= WORST_CASE_SECONDS
    assert script.WAIT_SECONDS < script.DEADLINE_SECONDS
    assert int(minutes) * 60 - worst >= REST_OF_THE_LEG_SECONDS


# --- no expectation ----------------------------------------------------------------------------


@pytest.mark.parametrize("spelling", [["--expect-version", ""], []], ids=["empty", "absent"])
def test_no_expectation_is_one_install_with_no_version_read_and_no_wait(
    script: InstallScript, spelling: list[str]
) -> None:
    """Every scheduled run: the inputs context is empty there."""
    rig = Rig(OLD)

    code = script.main(
        ["--python", PYTHON, *spelling, *REQUIREMENTS],
        installer=rig.installs,
        reader=rig.reads,
        sleeper=rig.sleeps,
        clock=rig.clock,
    )

    assert code == 0
    assert rig.installs.calls == [script.install_command(PYTHON, DIST, REQUIREMENTS, afresh=False)]
    assert rig.reads.asked == []
    assert rig.sleeps.waits == []


# --- refusals ----------------------------------------------------------------------------------


@pytest.mark.parametrize("expected", ["latest", "1.2.3\nversion=9.9.9", "v1.2.3", " 1.2.3"])
def test_an_implausible_expected_version_is_refused_before_any_install(
    script: InstallScript, expected: str
) -> None:
    rig = Rig(NEW)

    with pytest.raises(SystemExit) as exited:
        rig.run(script, expected)

    assert exited.value.code != 0
    assert str(exited.value.code).startswith("::error::")
    assert "--expect-version is not a plausible version" in str(exited.value.code)
    assert rig.installs.calls == []
    assert rig.reads.asked == []
    assert rig.sleeps.waits == []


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
    rig = Rig(read)

    assert rig.run(script, NEW) == 0

    assert len(rig.installs.calls) == 1
    assert rig.sleeps.waits == []
    out = capsys.readouterr()
    assert "forged" not in out.out + out.err
    assert [line for line in out.out.splitlines() if line.startswith("::warning::")] != []


# --- a failed install --------------------------------------------------------------------------


@pytest.mark.parametrize("code", [2, TIMEOUT_CODE], ids=["failed", "timed-out"])
def test_a_first_install_that_fails_is_the_steps_failure_with_its_own_exit_code(
    script: InstallScript, capsys: pytest.CaptureFixture[str], code: int
) -> None:
    """Nothing is installed yet, so there is no wheel for the guard to judge."""
    rig = Rig(OLD, codes=(code,))

    assert rig.run(script, NEW) == code

    assert len(rig.installs.calls) == 1
    assert rig.sleeps.waits == []
    assert rig.reads.asked == []
    err = capsys.readouterr().err
    assert err.count("::error::") == 1
    assert str(code) in err


def test_a_later_install_that_fails_is_reported_and_the_wait_goes_on(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    """The older wheel is still installed, so the guard must give the verdict, not this step."""
    rig = Rig(OLD, OLD, NEW, codes=(0, 3, 0))

    assert rig.run(script, NEW) == 0

    assert len(rig.installs.calls) == 3
    assert len(rig.sleeps.waits) == 2
    out = capsys.readouterr()
    assert "exit code 3" in out.out + out.err
    assert "::error::" not in out.out + out.err


def test_later_installs_that_keep_failing_end_at_the_deadline_with_exit_zero(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    rig = Rig(OLD, codes=(0,), after=TIMEOUT_CODE)

    assert rig.run(script, NEW) == 0

    waits = full_waits(script)
    assert len(rig.installs.calls) == waits + 1
    for command in rig.installs.calls:
        assert command[:3] == ["uv", "pip", "install"]
    out = capsys.readouterr()
    failed_lines = out.out.count(f"exit code {TIMEOUT_CODE}")
    assert failed_lines == waits, "every failed attempt prints its code"
    assert "::error::" not in out.out + out.err
    warnings = [line for line in out.out.splitlines() if line.startswith("::warning::")]
    (verdict,) = [line for line in warnings if "still installed after" in line]
    assert OLD in verdict
    assert NEW in verdict
    assert f"{script.DEADLINE_SECONDS} seconds" in verdict


def test_a_failed_install_never_settles_the_wait_even_if_the_read_is_the_expected_version(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only an install that exited 0 may settle: the next one decides, here at attempt 3."""
    rig = Rig(OLD, NEW, NEW, codes=(0, 3, 0))

    assert rig.run(script, NEW) == 0

    assert len(rig.installs.calls) == 3
    assert len(rig.sleeps.waits) == 2
    out = capsys.readouterr().out
    (settled_line,) = [line for line in out.splitlines() if "is the required version" in line]
    assert "attempt 3" in settled_line


def test_a_failed_install_that_leaves_nothing_readable_does_not_end_the_wait(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    rig = Rig(OLD, None, NEW, codes=(0, TIMEOUT_CODE, 0))

    assert rig.run(script, NEW) == 0

    assert len(rig.installs.calls) == 3
    out = capsys.readouterr()
    assert not [line for line in (out.out + out.err).splitlines() if "None" in line]


def test_the_deadline_after_a_failed_install_with_the_expected_version_read_is_the_failure(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    """The guard would pass that wheel, on an install uv reported as failed."""
    rig = Rig(OLD, NEW, codes=(0,), after=3)

    assert rig.run(script, NEW) == 3

    assert len(rig.installs.calls) == full_waits(script) + 1
    out = capsys.readouterr()
    assert out.err.count("::error::") == 1
    assert "exit code 3" in out.err
    assert "is the required version" not in out.out


def test_the_deadline_after_a_failed_install_with_nothing_readable_is_the_failure(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    rig = Rig(OLD, None, codes=(0,), after=TIMEOUT_CODE)

    assert rig.run(script, NEW) == TIMEOUT_CODE

    assert len(rig.installs.calls) == full_waits(script) + 1
    out = capsys.readouterr()
    assert out.err.count("::error::") == 1
    assert not [line for line in (out.out + out.err).splitlines() if "None" in line]


def test_the_deadline_after_a_failed_install_with_an_implausible_read_never_prints_it(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    rig = Rig(OLD, "1.0\n::error::forged", codes=(0,), after=3)

    assert rig.run(script, NEW) == 3

    out = capsys.readouterr()
    assert "forged" not in out.out + out.err
    assert out.err.count("::error::") == 1


# --- the default installer and reader ----------------------------------------------------------


def test_the_default_installer_returns_the_commands_exit_code(script: InstallScript) -> None:
    assert script.run_install([sys.executable, "-c", "raise SystemExit(7)"]) == 7
    assert script.run_install([sys.executable, "-c", "pass"]) == 0


def test_the_default_installer_hands_back_the_timeout_code_for_a_command_that_outlives_it(
    script: InstallScript, capsys: pytest.CaptureFixture[str]
) -> None:
    code = script.run_install([sys.executable, "-c", "import time; time.sleep(60)"], timeout=0.5)

    assert code == TIMEOUT_CODE
    assert "timed out" in capsys.readouterr().out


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


def interpreter_holding(folder: pathlib.Path, dist: str, version_header: str) -> str:
    """An interpreter of a fresh environment with `dist` installed as metadata alone."""
    venv.EnvBuilder(symlinks=sys.platform != "win32").create(folder)
    python = folder / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    ask = "import sysconfig; print(sysconfig.get_path('purelib'))"
    purelib = subprocess.check_output([str(python), "-I", "-c", ask], text=True).strip()
    info = pathlib.Path(purelib) / f"{dist.replace('-', '_')}-1.2.3.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {dist}\nVersion: {version_header}\n", encoding="utf-8"
    )
    return str(python)


def test_the_default_reader_hands_back_every_line_of_a_version_that_spans_two(
    script: InstallScript, tmp_path: pathlib.Path
) -> None:
    """A folded `Version` header reads as two lines. A reader that kept only the first would
    hand back `1.2.3`, which settles a wait for it."""
    python = interpreter_holding(tmp_path / "env", "folded-version", "1.2.3\n version=9.9.9")

    found = script.installed_version(python, "folded-version")

    assert found is not None
    assert [line.strip() for line in found.splitlines()] == ["1.2.3", "version=9.9.9"]
    assert script.VERSION.fullmatch(found) is None


def test_the_default_reader_answers_none_when_its_command_outlives_the_timeout(
    script: InstallScript, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(script, "READ_VERSION", "import time; time.sleep(60)")

    assert script.installed_version(sys.executable, "pytest", timeout=0.5) is None


def test_the_timeouts_are_set_in_seconds_and_the_install_has_the_longer(
    script: InstallScript,
) -> None:
    assert 0 < script.READ_TIMEOUT_SECONDS < script.INSTALL_TIMEOUT_SECONDS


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
    assert '--expect-version="$EXPECTED_WHEEL_VERSION"' in block
    assert "EXPECTED_WHEEL_VERSION: ${{ inputs.wheel-version }}" in step
    for requirement in (
        '"fastapi-better-auth-bridge[httpx,httpx2]"',
        '"pytest>=8"',
        '"trio>=0.32"',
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
            --expect-version="$EXPECTED_WHEEL_VERSION"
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
