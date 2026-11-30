"""The skip classes, proven on real live modules imported here, with no harness and no Docker.

- A live module whose helper cannot import its third-party dependency (class 1) names that
  dependency: it fails under `CI` and skips elsewhere, never claiming the build is too old.
- A live module whose signature check reads "the build predates this" (class 2) skips, `CI` or
  not, with its own reason.

Each import runs on a copy of `sys.modules` restored by `monkeypatch`, so nothing leaks.
"""

from __future__ import annotations

import importlib
import sys
from typing import Any

import pytest

import fastapi_better_auth
from tests import skips

HELPER_DEPENDENT = "tests.e2e.test_store_statement_timeout_live"
"""Its module guard imports `tests.stores`, which imports aiosqlite."""
SIGNATURE_CHECKED = "tests.e2e.test_store_columns_live"
"""It skips itself when `SqlAlchemySessionStore` takes no `user_columns`."""
FALSE_REASON = "publishes no session stores"


def import_afresh(name: str) -> BaseException | None:
    """Import `name` as if for the first time; what it raised, caught so a skip cannot hide."""
    try:
        importlib.import_module(name)
    except (skips.Skipped, skips.Failed) as outcome:
        return outcome
    return None


@pytest.fixture
def without_aiosqlite(monkeypatch: pytest.MonkeyPatch) -> None:
    """aiosqlite unimportable, and every module that holds it imported again."""
    monkeypatch.setitem(sys.modules, "aiosqlite", None)
    for name in ("tests.stores", HELPER_DEPENDENT):
        monkeypatch.delitem(sys.modules, name, raising=False)


class PredatesUserColumns:
    """A `SqlAlchemySessionStore` as a release before `user_columns` built it."""

    def __init__(self, engine: Any) -> None:
        self.engine = engine


def test_in_ci_a_missing_helper_dependency_fails_naming_it(
    monkeypatch: pytest.MonkeyPatch, without_aiosqlite: None
) -> None:
    monkeypatch.setenv("CI", "true")

    outcome = import_afresh(HELPER_DEPENDENT)

    assert isinstance(outcome, skips.Failed)
    assert "aiosqlite" in str(outcome)
    assert FALSE_REASON not in str(outcome)


def test_locally_a_missing_helper_dependency_skips_naming_it(
    monkeypatch: pytest.MonkeyPatch, without_aiosqlite: None
) -> None:
    monkeypatch.delenv("CI", raising=False)

    outcome = import_afresh(HELPER_DEPENDENT)

    assert isinstance(outcome, skips.Skipped)
    assert "aiosqlite" in str(outcome)
    assert FALSE_REASON not in str(outcome)


@pytest.mark.parametrize("ci", ["true", None], ids=["ci", "local"])
def test_a_build_that_predates_the_feature_skips_even_in_ci(
    monkeypatch: pytest.MonkeyPatch, ci: str | None
) -> None:
    if ci is None:
        monkeypatch.delenv("CI", raising=False)
    else:
        monkeypatch.setenv("CI", ci)
    monkeypatch.setattr(fastapi_better_auth, "SqlAlchemySessionStore", PredatesUserColumns)
    monkeypatch.delitem(sys.modules, SIGNATURE_CHECKED, raising=False)

    outcome = import_afresh(SIGNATURE_CHECKED)

    assert isinstance(outcome, skips.Skipped)
    assert "predates user_columns" in str(outcome)
