"""Every Hypothesis test runs with no per-example deadline and no `too_slow` health check (F19).

Both are decided by the wall clock: under CPU load a correct example of
`test_remote_verifier_pipeline.py` overran Hypothesis's default 200 ms deadline, and its input
generation tripped `too_slow`, so a slow machine decided the result. Under `CI` Hypothesis's own
`ci` profile already turns both off, which is why only a local run went red. `tests/conftest.py`
loads one profile for the whole suite instead of a setting per test; these read the settings a
test really runs with. Public API only, all of it present at the declared `hypothesis>=6.100`.
"""

from __future__ import annotations

import pathlib
import re

import pytest
from hypothesis import HealthCheck, Verbosity, given, settings
from hypothesis import strategies as st

from tests.conftest import SPEED_INDEPENDENT

TESTS = pathlib.Path(__file__).resolve().parent
OVERRIDES = re.compile(
    r"\b(?:deadline\s*=(?!=)|suppress_health_check\s*=(?!=)|load_profile|register_profile)"
)
"""What undoes the profile: a `deadline=` or a `suppress_health_check=` (which replaces the
profile's list and brings `too_slow` back) in a test's own `@settings`, or a `load_profile` or
`register_profile` anywhere, which replaces the profile for every test after it. Any `deadline=`
is refused, a cancel scope's too: the search cannot tell them apart, and none is needed today. A
comparison (`==`) is not an override and is let through. This is a tripwire, not a proof: it
cannot see `@settings(**options)`, a profile's `parent=`, a `deadline` and its `=` on two lines,
or configuration outside `tests/`."""

OVERRIDING_LINES = (
    "@settings(deadline=None)",
    "@settings(max_examples=10, deadline = 500)",
    "@settings(suppress_health_check=[HealthCheck.filter_too_much])",
    'settings.load_profile("ci")',
    'hypothesis.settings.register_profile("fast", max_examples=5)',
)
HARMLESS_LINES = (
    "verifier(store, lookup_deadline=DEADLINE)",
    "assert scope.deadline == before + GUARD",
    "the deadline under test",
    "assert profile.deadline is None",
    "assert HealthCheck.too_slow in effective.suppress_health_check",
)


def searched() -> list[pathlib.Path]:
    """Every module under `tests/` but the profile's own home and this file's samples."""
    skipped = {TESTS / "conftest.py", pathlib.Path(__file__).resolve()}
    return sorted(path for path in TESTS.rglob("*.py") if path not in skipped)


DERIVED = "speed-independent-derived-in-a-test"
RESTORED = "speed-independent-restored-after-a-test"


def check_the_active_settings() -> None:
    # What is in force, never which object: `--hypothesis-verbosity` loads a profile derived
    # from ours, with the same values, so an identity check fails a valid diagnostic run.
    active = settings.default
    assert active is not None

    assert active.deadline is None
    assert HealthCheck.too_slow in active.suppress_health_check


def test_the_active_settings_have_no_deadline_and_no_too_slow_check() -> None:
    """Under `CI` the built-in `ci` profile holds the same two values, so there this cannot tell
    ours from it; `test_the_profile_has_no_deadline_and_no_too_slow_check` still needs ours
    registered, and a local run needs it loaded."""
    check_the_active_settings()


def test_the_check_holds_under_a_profile_hypothesis_derives_from_ours() -> None:
    """What Hypothesis's pytest plugin does for `--hypothesis-verbosity`: register a profile
    derived from the active one with another verbosity, and load it. The settings in force are
    the same, so the check must hold. Whatever was active before is put back afterwards."""
    active = settings.default
    assert active is not None
    settings.register_profile(DERIVED, verbosity=Verbosity.verbose)
    settings.load_profile(DERIVED)
    try:
        check_the_active_settings()
    finally:
        settings.register_profile(RESTORED, active)
        settings.load_profile(RESTORED)


def test_the_profile_has_no_deadline_and_no_too_slow_check() -> None:
    profile = settings.get_profile(SPEED_INDEPENDENT)

    assert profile.deadline is None
    assert HealthCheck.too_slow in profile.suppress_health_check


@settings(derandomize=True, max_examples=1)
@given(st.none())
def test_a_given_test_runs_with_no_deadline_and_no_too_slow_check(_: None) -> None:
    """Shaped like the suite's own Hypothesis tests: a `@settings` that names neither value
    inherits both from the profile. Inside the body, `settings.default` is the test's own."""
    effective = settings.default
    assert effective is not None

    assert effective.deadline is None
    assert HealthCheck.too_slow in effective.suppress_health_check


def test_no_module_overrides_the_profile() -> None:
    modules = searched()
    using_hypothesis = [
        path for path in modules if "hypothesis" in path.read_text(encoding="utf-8")
    ]
    found = [
        f"{path.relative_to(TESTS)}:{number}"
        for path in modules
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if OVERRIDES.search(line)
    ]

    assert len(using_hypothesis) >= 4, "the search found fewer files than use Hypothesis today"
    assert found == [], f"these lines override the profile: {found}"


@pytest.mark.parametrize("line", OVERRIDING_LINES)
def test_the_search_finds_every_way_a_module_overrides_the_profile(line: str) -> None:
    assert OVERRIDES.search(line), f"the search would miss {line!r}"


@pytest.mark.parametrize("line", HARMLESS_LINES)
def test_the_search_leaves_a_line_that_overrides_nothing(line: str) -> None:
    assert not OVERRIDES.search(line), f"the search would refuse {line!r}"


def test_the_search_reads_every_module_but_the_profile_and_this_file() -> None:
    names = {path.relative_to(TESTS).as_posix() for path in searched()}

    assert "scripted_server.py" in names, "a helper module that is not a test is not searched"
    assert "e2e/conftest.py" in names
    assert "conftest.py" not in names
    assert "test_hypothesis_profile.py" not in names
