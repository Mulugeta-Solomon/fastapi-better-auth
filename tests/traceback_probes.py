"""Runs the failing probes in a subprocess and says what their output holds.

`tests/e2e/conftest.py` keeps argument and local values out of a failing live test's traceback
under `CI`, on a public log. This is the proof, in the two lanes that can give it:
`tests/test_live_tracebacks.py` on the project's pinned pytest, and
`tests/e2e/test_traceback_hygiene.py`, which the canary's published-wheel legs also run, on the
pytest they install themselves. Both call the checks below with the same cases.

`CI` is set in the subprocess explicitly, both ways: GitHub's own value must never decide which
side of the proof a case lands on. Standard library and pytest only, so the wheel legs import it.
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from typing import NamedTuple

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIVE_PROBE = ROOT / "tests" / "e2e" / "traceback_probe.py"
OUTSIDE_PROBE = ROOT / "tests" / "traceback_probe_outside.py"

TIMEOUT_SECONDS = 120
PROBE_OPTIONS = ("-q", "-p", "no:cacheprovider", "--color=no")
"""`-p no:cacheprovider` leaves no `.pytest_cache` in the checkout."""
SCRUBBED_NAMES = frozenset({"CI", "PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTEST_CURRENT_TEST"})
SCRUBBED_PREFIXES = ("COV_CORE_", "COVERAGE_")
"""What the outer run may hold that would change the inner one: options, plugins, and coverage's
hooks, which would write a data file into the checkout."""

VALUE_SUFFIX = "7f3a9c"
CARRIERS = ("argument", "member", "token", "local", "async", "async-local", "setup", "teardown")
MESSAGES: Mapping[str, str] = {
    "helper": "probe failure: the helper refused",
    "local": "probe failure: the body refused",
    "async": "probe failure: the async body refused",
    "setup": "probe failure: the fixture refused in setup",
    "teardown": "probe failure: the fixture refused in teardown",
    "outside": "probe failure: the helper outside the live lane refused",
}

LIVE_MESSAGE_KEYS = ("helper", "local", "async", "setup", "teardown")

DURATION = r"[0-9.]+s(?: \([0-9]+:[0-9]{2}:[0-9]{2}\))?"
"""A session's length as pytest prints it: past 60 seconds it appends `(H:MM:SS)`, and a probe
may run for up to `TIMEOUT_SECONDS`."""
LIVE_SUMMARY = re.compile(rf"^3 failed, 1 passed, 2 errors in {DURATION}$", re.MULTILINE)
BOTH_SUMMARY = re.compile(rf"^4 failed, 1 passed, 2 errors in {DURATION}$", re.MULTILINE)
"""The live probe's six outcomes and the one failing test of the probe outside the live lane."""
FAILED_EXIT = 1
ENDING_LINES = 8
LINE_CUT = 200

HIDING_OPTIONS: Mapping[str, tuple[str, ...]] = {
    "default": (),
    "-l": ("-l",),
    "--tb=long": ("--tb=long",),
    "--tb=long -l": ("--tb=long", "-l"),
    "--tb=native -l": ("--tb=native", "-l"),
    "--full-trace": ("--full-trace",),
    "--full-trace -l": ("--full-trace", "-l"),
}
"""Every way a developer or the workflow asks for a different traceback, under `CI=true`.
`--full-trace` is its own option: pytest renders it in the long style whatever `--tb` says."""
PRINTING_OPTIONS: Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "default": ((), ("argument",)),
    "-l": (("-l",), CARRIERS),
    "--tb=long": (("--tb=long",), ("argument",)),
    "--tb=long -l": (("--tb=long", "-l"), CARRIERS),
    "--full-trace": (("--full-trace",), ("argument",)),
}
"""Without `CI`: the options, and the carriers pytest prints under them. The default style prints
the arguments of the first and last frame, so only the helper's argument is certain there; with
`-l` every frame's locals print, and with them every value, which is what shows the proof can fail."""


class ProbeRun(NamedTuple):
    returncode: int
    output: str


def probe_value(carrier: str) -> str:
    """The made-up value one carrier holds, built at run time: no source line holds a whole one."""
    return f"probe-value-{carrier}-{VALUE_SUFFIX}"


def probe_environment(*, ci: bool) -> dict[str, str]:
    """This process's environment, with `CI` as asked and nothing that steers the inner run."""
    kept = {
        name: value
        for name, value in os.environ.items()
        if name not in SCRUBBED_NAMES and not name.startswith(SCRUBBED_PREFIXES)
    }
    kept["PYTHONIOENCODING"] = "utf-8"
    if ci:
        kept["CI"] = "true"
    return kept


def run_probe(*paths: pathlib.Path, ci: bool, options: Sequence[str] = ()) -> ProbeRun:
    """pytest on the probe files, in this order, from the repository root, as this interpreter's
    own pytest."""
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", *map(str, paths), *PROBE_OPTIONS, *options],
        cwd=ROOT,
        env=probe_environment(ci=ci),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    return ProbeRun(completed.returncode, completed.stdout + completed.stderr)


def carriers_printed(output: str) -> tuple[str, ...]:
    """The carriers whose value stands in `output`. Names, never the values."""
    return tuple(carrier for carrier in CARRIERS if probe_value(carrier) in output)


def ending(output: str) -> str:
    """The last lines of a probe run, for the message of a check that failed. A probe holds made-up
    values only, so this is safe in a public log, and it is what says why a canary leg went red."""
    lines = [line[:LINE_CUT] for line in output.splitlines() if line.strip()]
    return " | ".join(lines[-ENDING_LINES:]) or "(no output)"


def assert_ran_and_failed(run: ProbeRun, summary: re.Pattern[str], messages: Sequence[str]) -> None:
    """The run really failed the way the probe says: exit code, summary line and every message.

    Without this a probe that never ran, or broke on an import, would also print no values."""
    assert run.returncode == FAILED_EXIT, (
        f"the probe exited {run.returncode}, not a failed run; it ended: {ending(run.output)}"
    )
    assert summary.search(run.output), (
        f"the summary line is not {summary.pattern!r}; it ended: {ending(run.output)}"
    )
    absent = [message for message in messages if message not in run.output]
    assert not absent, f"these failure messages are not in the output: {absent}"


def check_ci_prints_no_values(options: Sequence[str]) -> None:
    run = run_probe(LIVE_PROBE, ci=True, options=options)

    assert_ran_and_failed(run, LIVE_SUMMARY, [MESSAGES[key] for key in LIVE_MESSAGE_KEYS])
    assert carriers_printed(run.output) == (), (
        f"under CI these values reached the output: {carriers_printed(run.output)}"
    )


def check_without_ci_prints_values(options: Sequence[str], expected: Sequence[str]) -> None:
    run = run_probe(LIVE_PROBE, ci=False, options=options)

    assert_ran_and_failed(run, LIVE_SUMMARY, [MESSAGES[key] for key in LIVE_MESSAGE_KEYS])
    missing = [carrier for carrier in expected if carrier not in carriers_printed(run.output)]
    assert not missing, f"without CI these values were not printed, as they are today: {missing}"


def check_outside_the_live_lane_ci_changes_nothing() -> None:
    """Both probes in one run, the live one first, as the unit lane loads both folders at once.

    The test outside `tests/e2e/` runs after six live reports were built. Its value prints only if
    the hook is not called for it and put every option back after each of those reports."""
    run = run_probe(LIVE_PROBE, OUTSIDE_PROBE, ci=True)

    messages = [MESSAGES[key] for key in (*LIVE_MESSAGE_KEYS, "outside")]
    assert_ran_and_failed(run, BOTH_SUMMARY, messages)
    assert carriers_printed(run.output) == (), (
        f"under CI these values reached the output: {carriers_printed(run.output)}"
    )
    assert probe_value("outside") in run.output, (
        "the hook changed how a test outside tests/e2e/ is rendered in the same run"
    )
