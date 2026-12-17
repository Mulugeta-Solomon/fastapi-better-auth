"""Install the published wheel into a published-wheel leg's environment, waiting for the index.

After a release the maintainer dispatches the canary with `wheel-version` set to the version
just uploaded, and the package index can still serve the older wheel for a few minutes (it did
after 0.8.0 and again after 0.9.1). Given `--expect-version`, this script reads the installed
version of the distribution after each install and, while it differs, waits and installs again,
for a bounded time. Empty `--expect-version` (every scheduled run): one install, no wait.

When the time is up and the index still serves another version, this script prints one warning
and exits 0 with that wheel installed. The next step, `assert_published_wheel.py`, then reads the
installed version and fails the leg with its own error, and the reporter files nothing for that
failure and prints one error. A leg that failed here, before the guard had read a version, would
be filed as an issue. An install that fails (uv's own exit code) fails the step as it always did.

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
ATTEMPTS = 20
WAIT_SECONDS = 30
"""Nineteen waits of 30 seconds are 570 seconds, under the ten minutes this step may take: the
job's timeout is 25 minutes and the harness and the lane need the rest. The two lags seen so far
were of two and three minutes."""
READ_VERSION = "import importlib.metadata, sys; print(importlib.metadata.version(sys.argv[1]))"
"""The distribution name arrives as an argument, never formatted into this code."""

Installer = Callable[[Sequence[str]], int]
Reader = Callable[[str, str], "str | None"]
Sleeper = Callable[[float], None]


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


def run_install(command: Sequence[str]) -> int:
    """Run the command as an argument list, without a shell, and hand back its exit code."""
    return subprocess.run(list(command), check=False).returncode


def installed_version(python: str, dist: str) -> str | None:
    """The distribution's version as the environment's own interpreter reads it, else None."""
    done = subprocess.run(
        [python, "-I", "-c", READ_VERSION, dist],
        capture_output=True,
        text=True,
        check=False,
    )
    return done.stdout.strip() if done.returncode == 0 else None


def wait_for_version(
    python: str,
    dist: str,
    requirements: Sequence[str],
    expected: str,
    *,
    installer: Installer,
    reader: Reader,
    sleeper: Sleeper,
) -> int:
    for attempt in range(1, ATTEMPTS + 1):
        code = installer(install_command(python, dist, requirements, afresh=attempt > 1))
        if code != 0:
            print(f"::error::the install failed with exit code {code}", file=sys.stderr)
            return code
        if not expected:
            say("no wheel version was required (wheel-version was empty): installed once")
            return 0
        found = reader(python, dist)
        if found == expected:
            say(f"{dist} {found} is the required version (attempt {attempt} of {ATTEMPTS})")
            return 0
        if found is None or not VERSION.fullmatch(found):
            # The package's own text is never printed; the guard refuses it with its own error.
            say(f"::warning::no plausible installed version of {dist} to wait on; the guard decides")
            return 0
        if attempt == ATTEMPTS:
            waited = (attempt - 1) * WAIT_SECONDS
            say(
                f"::warning::{dist} {found} is still installed after waiting {waited} seconds, "
                f"but this run must find {expected}; the index is still serving an older wheel, "
                f"and the guard step gives the verdict"
            )
            return 0
        say(
            f"{dist} {found} is installed, not {expected} yet (attempt {attempt} of "
            f"{ATTEMPTS}); waiting {WAIT_SECONDS} seconds for the index"
        )
        sleeper(WAIT_SECONDS)
    raise AssertionError("unreachable: the last attempt returns")


def main(
    argv: Sequence[str] | None = None,
    *,
    installer: Installer = run_install,
    reader: Reader = installed_version,
    sleeper: Sleeper = time.sleep,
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
    )


if __name__ == "__main__":
    raise SystemExit(main())
