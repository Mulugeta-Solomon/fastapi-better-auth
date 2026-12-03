"""Under `CI`, a failing live test prints no argument value and no local, on the pinned pytest.

The live lane holds session cookies and tokens, and a repository's CI logs are public. pytest's
default traceback prints the arguments of a failing test's first and last frame, `-l` prints every
local, and both would carry a cookie held by a fixture or passed to a helper. The hook in
`tests/e2e/conftest.py` renders a live test's failure without either, under `CI`.

Each case runs the probe `tests/e2e/traceback_probe.py` in a subprocess, with `CI` set explicitly
both ways. Without `CI` the values must print as they do today, which is what shows the other
cases can fail. `tests/e2e/test_traceback_hygiene.py` runs the same cases in the live lane, which
the canary also runs against pytest releases of its own choosing. `TestTheHookItself` calls the
hook directly, for the one thing a probe run cannot see: each option put back.

This does not cover operand lines, assertion messages, exception text or captured logs.
"""

from __future__ import annotations

import dataclasses
import types
from collections.abc import Generator, Sequence
from typing import cast

import pytest

from tests.e2e import conftest
from tests.traceback_probes import (
    BOTH_SUMMARY,
    HIDING_OPTIONS,
    LIVE_SUMMARY,
    PRINTING_OPTIONS,
    check_ci_prints_no_values,
    check_outside_the_live_lane_ci_changes_nothing,
    check_without_ci_prints_values,
)

REPORT = cast("pytest.TestReport", object())
CALL = cast("pytest.CallInfo[None]", object())

SUMMARIES = {
    "live": (LIVE_SUMMARY, "3 failed, 1 passed, 2 errors"),
    "both": (BOTH_SUMMARY, "4 failed, 1 passed, 2 errors"),
}
DURATIONS = ("0.85s", "59.99s", "60.00s (0:01:00)", "118.85s (0:01:58)")
"""How pytest prints a session's length: past 60 seconds it appends the minutes in brackets."""


@dataclasses.dataclass
class Options:
    """The three options the hook touches, as a developer who asked for everything set them."""

    tbstyle: str
    showlocals: bool = True
    fulltrace: bool = True

    def now(self) -> tuple[str, bool, bool]:
        return self.tbstyle, self.showlocals, self.fulltrace


def building(option: Options) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    """The hook itself, run up to the point where pytest builds the report."""
    config = types.SimpleNamespace(option=option)
    hook = conftest.pytest_runtest_makereport(
        cast("pytest.Item", types.SimpleNamespace(config=config)), CALL
    )
    next(hook)
    return hook


class TestTheHookItself:
    """Each of the three options is set only while a report is built, and each is put back.

    The probe runs below cannot see one option left behind: two of the three start switched off
    there. A live test that left `-l` off for the unit tests after it would lose their locals."""

    @pytest.mark.parametrize(
        ("style", "while_building"),
        [
            ("auto", "short"),
            ("long", "short"),
            ("short", "short"),
            ("native", "native"),
            ("line", "line"),
            ("no", "no"),
        ],
    )
    def test_under_ci_the_values_are_off_while_the_report_is_built_and_back_after(
        self, monkeypatch: pytest.MonkeyPatch, style: str, while_building: str
    ) -> None:
        monkeypatch.setenv("CI", "true")
        option = Options(style)

        hook = building(option)
        during = option.now()
        with pytest.raises(StopIteration) as finished:
            hook.send(REPORT)

        assert during == (while_building, False, False)
        assert option.now() == (style, True, True)
        assert finished.value.value is REPORT

    def test_the_options_are_put_back_when_building_the_report_raises(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CI", "true")
        option = Options("long")

        hook = building(option)
        with pytest.raises(RuntimeError, match="the report could not be built"):
            hook.throw(RuntimeError("the report could not be built"))

        assert option.now() == ("long", True, True)

    def test_without_ci_nothing_is_set(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("CI", raising=False)
        option = Options("long")

        hook = building(option)
        during = option.now()
        with pytest.raises(StopIteration):
            hook.send(REPORT)

        assert during == ("long", True, True)
        assert option.now() == ("long", True, True)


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


@pytest.mark.parametrize("duration", DURATIONS)
@pytest.mark.parametrize("which", SUMMARIES.keys())
def test_the_summary_line_matches_however_long_the_probe_ran(which: str, duration: str) -> None:
    """F44: a probe run of 60 to 120 seconds - inside its own timeout - must still be read as the
    failed run it is, not reported as a wrong summary line."""
    pattern, counts = SUMMARIES[which]

    assert pattern.search(f"{counts} in {duration}\n")


@pytest.mark.parametrize(
    "line",
    [
        "3 failed, 2 passed, 2 errors in 118.85s (0:01:58)",
        "4 failed, 1 passed, 1 error in 118.85s (0:01:58)",
        "3 failed, 1 passed, 2 errors in 118.85s (0:01:58) and more",
        "3 failed, 1 passed, 2 errors in 118.85s (soon)",
        "3 failed, 1 passed, 2 errors in 118.85s (0:1:58)",
        "4 failed, 1 passed, 2 errors in 118.85s (0:1:58)",
        "3 failed, 1 passed, 2 errors in (0:01:58)",
        "4 failed, 1 passed, 2 errors in s (0:01:58)",
        "13 failed, 1 passed, 2 errors in 0.85s",
    ],
)
def test_a_summary_line_with_other_counts_or_trailing_text_does_not_match(line: str) -> None:
    for pattern, _ in SUMMARIES.values():
        assert not pattern.search(f"{line}\n"), f"{pattern.pattern!r} matched {line!r}"
