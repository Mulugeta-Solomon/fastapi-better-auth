"""The same proof as `tests/test_live_tracebacks.py`, in the live lane.

Under `CI`, a failing live test prints no argument value and no local. The unit lane proves it on
the pytest this project pins; the canary's published-wheel legs install `pytest>=8` into an
environment of their own, and only a test that runs there shows the hook works on that pytest.

It needs no harness: the probe is a file of tests that fail on purpose, run in a subprocess. Standard
library and pytest only, so it imports on the published wheel.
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

pytestmark = pytest.mark.e2e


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
