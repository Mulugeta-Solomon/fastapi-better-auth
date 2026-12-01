"""Under `CI`, a failing live test prints no argument value and no local, on the pinned pytest.

The live lane holds session cookies and tokens, and a repository's CI logs are public. pytest's
default traceback prints the arguments of a failing test's first and last frame, `-l` prints every
local, and both would carry a cookie held by a fixture or passed to a helper. The hook in
`tests/e2e/conftest.py` renders a live test's failure without either, under `CI`.

Each case runs the probe `tests/e2e/traceback_probe.py` in a subprocess, with `CI` set explicitly
both ways. Without `CI` the values must print as they do today, which is what shows the other
cases can fail. `tests/e2e/test_traceback_hygiene.py` runs the same cases in the live lane, which
the canary also runs against pytest releases of its own choosing.

This does not cover operand lines, assertion messages, exception text or captured logs.
"""

from __future__ import annotations

from collections.abc import Sequence

import pytest

from tests.traceback_probes import (
    HIDING_OPTIONS,
    PRINTING_OPTIONS,
    check_ci_prints_no_values,
    check_outside_the_live_lane_ci_changes_nothing,
    check_without_ci_prints_values,
)


@pytest.mark.parametrize("options", HIDING_OPTIONS.values(), ids=HIDING_OPTIONS.keys())
def test_under_ci_a_failing_live_test_prints_no_probe_value(options: Sequence[str]) -> None:
    check_ci_prints_no_values(options)


@pytest.mark.parametrize(
    ("options", "expected"), PRINTING_OPTIONS.values(), ids=PRINTING_OPTIONS.keys()
)
def test_without_ci_the_probe_values_print_as_they_do_today(
    options: Sequence[str], expected: Sequence[str]
) -> None:
    check_without_ci_prints_values(options, expected)


def test_outside_tests_e2e_ci_changes_nothing() -> None:
    check_outside_the_live_lane_ci_changes_nothing()
