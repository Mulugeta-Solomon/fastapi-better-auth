"""The skip rule in `tests/skips.py`: under `CI`, an incomplete environment fails instead of skipping.

Every test sets or clears `CI` through `monkeypatch`, never trusting the machine's own value. A
test that expects a failure reads the outcome through `outcome_of`, never `pytest.raises(Failed)`:
a skip raised inside `pytest.raises(Failed)` propagates, pytest reports the test itself as
skipped, and a skipped test is green.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from tests import skips

ABSENT = "a_module_no_lane_installs"
PRESENT = "json"


def outcome_of(call: Callable[[], object]) -> BaseException | None:
    """What `call` raised, caught here so a skip cannot pass for a red test."""
    try:
        call()
    except (skips.Skipped, skips.Failed) as outcome:
        return outcome
    return None


@pytest.fixture
def in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "true")


@pytest.fixture
def local(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CI", raising=False)


@pytest.mark.parametrize("value", ["", "   ", "0", "false", "FALSE", " no ", "Off"])
def test_these_values_of_ci_mean_not_ci(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("CI", value)

    assert skips.ci_enabled() is False


def test_an_unset_ci_means_not_ci(local: None) -> None:
    assert skips.ci_enabled() is False


@pytest.mark.parametrize("value", ["true", "1", "yes", "TRUE", "on", "anything-else"])
def test_any_other_value_of_ci_means_ci(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    """Fail closed: a value nobody anticipated turns the rule on, never off."""
    monkeypatch.setenv("CI", value)

    assert skips.ci_enabled() is True


class TestRequireModule:
    def test_in_ci_a_missing_module_fails_and_names_it(self, in_ci: None) -> None:
        failed = outcome_of(lambda: skips.require_module(ABSENT))

        assert isinstance(failed, skips.Failed), f"expected a failure, got {failed!r}"
        assert ABSENT in str(failed)

    def test_locally_a_missing_module_skips_with_its_reason(self, local: None) -> None:
        with pytest.raises(skips.Skipped) as skipped:
            skips.require_module(ABSENT, reason="the reason it has today")

        assert str(skipped.value) == "the reason it has today"

    def test_locally_without_a_reason_it_skips_as_importorskip_does(self, local: None) -> None:
        with pytest.raises(skips.Skipped) as skipped:
            skips.require_module(ABSENT)

        assert f"could not import '{ABSENT}'" in str(skipped.value)

    @pytest.mark.parametrize("ci", [True, False], ids=["ci", "local"])
    def test_a_present_module_passes_through(
        self, monkeypatch: pytest.MonkeyPatch, ci: bool
    ) -> None:
        if ci:
            monkeypatch.setenv("CI", "true")
        else:
            monkeypatch.delenv("CI", raising=False)

        assert skips.require_module(PRESENT).__name__ == PRESENT


class TestEnvironmentGap:
    def test_in_ci_it_fails_naming_what_is_missing_and_how_to_provide_it(self, in_ci: None) -> None:
        failed = outcome_of(
            lambda: skips.environment_gap("the harness Redis", provide="start the harness")
        )

        assert isinstance(failed, skips.Failed), f"expected a failure, got {failed!r}"
        assert "the harness Redis" in str(failed)
        assert "start the harness" in str(failed)

    def test_locally_it_skips_naming_what_is_missing(self, local: None) -> None:
        with pytest.raises(skips.Skipped) as skipped:
            skips.environment_gap("the harness Redis", provide="start the harness")

        assert "the harness Redis" in str(skipped.value)


class TestUnimportable:
    """R1: a guard's caught `ImportError` is class 2 only when the library itself lacks the name."""

    @pytest.mark.parametrize(
        "name", ["fastapi_better_auth", "fastapi_better_auth._internal.cookie_verifier"]
    )
    def test_the_library_lacking_a_name_skips_even_in_ci(self, in_ci: None, name: str) -> None:
        with pytest.raises(skips.Skipped) as skipped:
            skips.unimportable(ImportError("absent", name=name), predates="the module's reason")

        assert str(skipped.value) == "the module's reason"

    @pytest.mark.parametrize("name", ["aiosqlite", "tests.cookies", "fastapi_better_authx", None])
    def test_anything_else_fails_in_ci_naming_it(self, in_ci: None, name: str | None) -> None:
        """A `None` name is unreadable, so it is class 1: fail closed."""
        failed = outcome_of(
            lambda: skips.unimportable(
                ImportError("absent", name=name), predates="the module's reason"
            )
        )

        assert isinstance(failed, skips.Failed), f"expected a failure, got {failed!r}"
        assert str(name) in str(failed)
        assert "the module's reason" not in str(failed)

    @pytest.mark.parametrize("name", ["tests", "tests.cookies", "tests.e2e.relay"])
    def test_a_missing_test_helper_points_at_the_checkout_not_an_install(
        self, in_ci: None, name: str
    ) -> None:
        """No install line provides a `tests` module: it comes with the commit under test."""
        failed = outcome_of(
            lambda: skips.unimportable(ModuleNotFoundError("absent", name=name), predates="r")
        )

        assert isinstance(failed, skips.Failed), f"expected a failure, got {failed!r}"
        assert "checkout" in str(failed)
        assert "install it" not in str(failed)

    @pytest.mark.parametrize("name", ["aiosqlite", "testsuite", None])
    def test_anything_else_missing_is_an_install_gap(self, in_ci: None, name: str | None) -> None:
        failed = outcome_of(
            lambda: skips.unimportable(ModuleNotFoundError("absent", name=name), predates="r")
        )

        assert isinstance(failed, skips.Failed), f"expected a failure, got {failed!r}"
        assert "install it" in str(failed)

    def test_locally_anything_else_skips_naming_the_missing_module(self, local: None) -> None:
        with pytest.raises(skips.Skipped) as skipped:
            skips.unimportable(
                ModuleNotFoundError("absent", name="aiosqlite"), predates="publishes no stores"
            )

        assert "aiosqlite" in str(skipped.value)
        assert "publishes no stores" not in str(skipped.value)


class TestTheBuildAndThePlatform:
    """Classes 2 and 3 skip everywhere, `CI` or not, with the site's own reason."""

    @pytest.mark.parametrize("ci", [True, False], ids=["ci", "local"])
    def test_the_calls_skip_with_their_reason(
        self, monkeypatch: pytest.MonkeyPatch, ci: bool
    ) -> None:
        if ci:
            monkeypatch.setenv("CI", "true")
        else:
            monkeypatch.delenv("CI", raising=False)

        for call in (skips.build_predates, skips.platform_lacks):
            with pytest.raises(skips.Skipped) as skipped:
                call("the site's reason")
            assert str(skipped.value) == "the site's reason"

    def test_the_marks_are_skipif_with_the_condition_and_reason(self) -> None:
        for mark in (skips.build_predates_if, skips.platform_lacks_if):
            decorator = mark(True, reason="the site's reason")
            assert decorator.mark.name == "skipif"
            assert decorator.mark.args == (True,)
            assert decorator.mark.kwargs == {"reason": "the site's reason"}
