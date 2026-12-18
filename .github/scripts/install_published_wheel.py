"""Install the published wheel into a published-wheel leg's environment, waiting for the index.

After a release the maintainer dispatches the canary with `wheel-version` set to the version
just uploaded, and the package index can still serve the older wheel for a few minutes (it did
after 0.8.0 and again after 0.9.1). Given `--expect-version`, this script reads the installed
version of the distribution after each install and, while it differs, waits and installs again,
until a deadline that counts install time too. Empty `--expect-version` (every scheduled run):
one install, no wait.

The step ends in one of three ways:

- Exit 0, settled: an install that exited 0, then a read that is the expected version or one
  that cannot be judged (None, or not a plausible version: one warning, the guard decides).
- Exit 0, stale: the deadline came and a plausible version other than the expected one is
  installed, whether the last install exited 0 or failed. One warning names both versions. The
  next step, `assert_published_wheel.py`, reads the installed version and fails the leg with its
  own error, and the reporter files nothing for that failure and prints one error. A leg that
  failed here, before the guard had read a version, would be filed as an issue, and a leg the
  job's timeout cancelled records nothing.
- Non-zero: an install failed (uv's own exit code, or 124 when it timed out) and left nothing
  for the guard to refuse. That is a first install that fails, and it is the deadline coming
  after a later install that failed while what is installed is not a plausible other version.
  One error and that install's exit code.

Only an install that exited 0 may settle the wait: a failed one is printed and followed by
another try whatever the read says, because the read may be the expected version from an install
that uv reported as failed, or nothing at all.

A `wheel-version` the index will never serve (a typo, or a version older than the newest) costs
the whole wait on every leg before the guard refuses it: versions are compared for equality, not
for order, which would need a parser outside the standard library.

Standard library only, run by the runner's `python3`, never by the wheel's environment: it
imports the guard's `DIST` and `VERSION` from the file beside it, so the pattern that judges a
version is defined once.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from collections.abc import Callable, Sequence

from assert_published_wheel import DIST, VERSION

UV = "uv"
INDEX_URL = "https://pypi.org/simple/"
DEADLINE_SECONDS = 600
WAIT_SECONDS = 30
INSTALL_TIMEOUT_SECONDS = 180
READ_TIMEOUT_SECONDS = 30
"""A new attempt starts only if its wait ends by the deadline, and its install and read each
have a timeout, so the step takes at most the deadline plus one install's timeout and one read's,
13.5 minutes. The job's timeout is set at least that much above the 25 minutes the rest of the
leg had before this step could wait, and a test holds the two together. The two lags seen so far
were of two and three minutes."""
TIMEOUT_EXIT_CODE = 124
"""What the `timeout` command exits with: an install this script stopped."""
READ_VERSION = "import importlib.metadata, sys; print(importlib.metadata.version(sys.argv[1]))"
"""The distribution name arrives as an argument, never formatted into this code."""

Installer = Callable[[Sequence[str]], int]
Reader = Callable[[str, str], "str | None"]
Sleeper = Callable[[float], None]
Clock = Callable[[], float]


def say(line: str) -> None:
    # Flushed, so the line lands between uv's own lines in the job log.
    print(line, flush=True)


def install_command(
    python: str, dist: str, requirements: Sequence[str], *, afresh: bool
) -> list[str]:
    """One `uv pip install`. Once a version is installed uv prefers it and asks the index nothing
    about it unless it is named for an upgrade, which also refreshes that package's cached data."""
    upgrade = ["--upgrade-package", dist] if afresh else []
    return [
        UV,
        "pip",
        "install",
        "--python",
        python,
        "--refresh",
        *upgrade,
        "--index-url",
        INDEX_URL,
        *requirements,
    ]


def run_install(command: Sequence[str], timeout: float = INSTALL_TIMEOUT_SECONDS) -> int:
    """Run the command as an argument list, without a shell, and hand back its exit code."""
    try:
        return subprocess.run(list(command), check=False, timeout=timeout).returncode
    except subprocess.TimeoutExpired:
        say(f"the install timed out after {timeout} seconds")
        return TIMEOUT_EXIT_CODE


def installed_version(python: str, dist: str, timeout: float = READ_TIMEOUT_SECONDS) -> str | None:
    """The distribution's version as the environment's own interpreter reads it, else None."""
    try:
        done = subprocess.run(
            [python, "-I", "-c", READ_VERSION, dist],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def settled(found: str | None, expected: str, dist: str, attempt: int, seconds: int) -> bool:
    """True when there is nothing more to wait on: the version arrived, or cannot be judged."""
    if found == expected:
        say(f"{dist} {found} is the required version (attempt {attempt}, {seconds} seconds)")
        return True
    if found is None or not VERSION.fullmatch(found):
        # The package's own text is never printed; the guard refuses it with its own error.
        say(f"::warning::no plausible installed version of {dist} to wait on; guard decides")
        return True
    return False


def plausible_other(found: str | None, expected: str) -> str | None:
    """`found` if it is a plausible version other than `expected`; the only read worth printing."""
    if found is None or found == expected or not VERSION.fullmatch(found):
        return None
    return found


def at_deadline(dist: str, expected: str, code: int, stale: str | None, seconds: int) -> int:
    if stale is not None:
        say(
            f"::warning::{dist} {stale} is still installed after {seconds} seconds, "
            f"but this run must find {expected}; the index is still serving another wheel, "
            f"and the guard step gives the verdict"
        )
        return 0
    # Only a failed install gets here: one that exited 0 and is not settled left `stale`.
    print(
        f"::error::the install failed with exit code {code} and no other plausible wheel is "
        f"installed for the guard step to refuse, after {seconds} seconds",
        file=sys.stderr,
    )
    return code


def waiting_line(
    dist: str, expected: str, code: int, stale: str | None, attempt: int, seconds: int
) -> str:
    where = f"attempt {attempt}, {seconds} seconds"
    if code != 0 or stale is None:
        return f"waiting {WAIT_SECONDS} seconds before the next attempt ({where})"
    return (
        f"{dist} {stale} is installed, not {expected} yet ({where}); "
        f"waiting {WAIT_SECONDS} seconds for the index"
    )


def wait_for_version(
    python: str,
    dist: str,
    requirements: Sequence[str],
    expected: str,
    *,
    installer: Installer,
    reader: Reader,
    sleeper: Sleeper,
    clock: Clock,
) -> int:
    start = clock()
    attempt = 0
    while True:
        attempt += 1
        code = installer(install_command(python, dist, requirements, afresh=attempt > 1))
        if code != 0 and attempt == 1:
            print(f"::error::the install failed with exit code {code}", file=sys.stderr)
            return code
        if code != 0:
            say(
                f"::warning::install attempt {attempt} failed with exit code {code}; "
                f"the step tries again until the deadline"
            )
        elif not expected:
            say("no wheel version was required (wheel-version was empty): installed once")
            return 0
        found = reader(python, dist)
        elapsed = clock() - start
        # A failed install never settles the wait, whatever the read says.
        if code == 0 and settled(found, expected, dist, attempt, round(elapsed)):
            return 0
        # An install that exited 0 and did not settle left a plausible other version: `stale`.
        stale = plausible_other(found, expected)
        if elapsed + WAIT_SECONDS > DEADLINE_SECONDS:
            return at_deadline(dist, expected, code, stale, round(elapsed))
        say(waiting_line(dist, expected, code, stale, attempt, round(elapsed)))
        sleeper(WAIT_SECONDS)


def main(
    argv: Sequence[str] | None = None,
    *,
    installer: Installer = run_install,
    reader: Reader = installed_version,
    sleeper: Sleeper = time.sleep,
    clock: Clock = time.monotonic,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True, help="the environment's interpreter")
    parser.add_argument("--dist", default=DIST, help=f"distribution name (default: {DIST})")
    parser.add_argument(
        "--expect-version",
        default="",
        help="the version the index must serve (default: empty, install once and do not wait)",
    )
    parser.add_argument("requirements", nargs="+", help="the requirement strings to install")
    args = parser.parse_args(argv)
    expected: str = args.expect_version
    if expected and not VERSION.fullmatch(expected):
        raise SystemExit(f"::error::--expect-version is not a plausible version: {expected!r}")
    return wait_for_version(
        args.python,
        args.dist,
        args.requirements,
        expected,
        installer=installer,
        reader=reader,
        sleeper=sleeper,
        clock=clock,
    )


if __name__ == "__main__":
    raise SystemExit(main())
