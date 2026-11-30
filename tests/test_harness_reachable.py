"""The live lane's reachability checks: a harness that is down fails under `CI` and skips elsewhere.

`_reachable` (tests/e2e/conftest.py) guards every auth-server posture; `unreachable()` guards the
harness Redis in `test_redis_cut_reply_live.py`. Nothing is contacted: the probe is replaced.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from types import ModuleType
from typing import Any

import httpx
import pytest

from tests import skips
from tests.e2e import conftest

REDIS_CUT_REPLY = "tests.e2e.test_redis_cut_reply_live"


def refused(*_args: Any, **_kwargs: Any) -> httpx.Response:
    raise httpx.ConnectError("connection refused")


def outcome_of(call: Callable[[], object]) -> BaseException | None:
    """What `call` raised, caught here so a skip cannot pass for a red test."""
    try:
        call()
    except (skips.Skipped, skips.Failed) as outcome:
        return outcome
    return None


def reach_the_default_harness() -> object:
    return conftest._reachable(conftest.HARNESS_URL, label="default")  # pyright: ignore[reportPrivateUsage]


@pytest.fixture
def redis_cut_reply() -> ModuleType:
    """Imported per test, not at collection: that module skips itself where a helper's dependency
    is missing locally, and a module-level import would take every test here down with it."""
    return importlib.import_module(REDIS_CUT_REPLY)


@pytest.fixture(autouse=True)
def harness_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(httpx, "get", refused)


@pytest.mark.parametrize("value", ["true", "1"])
def test_in_ci_a_harness_that_is_down_fails(
    monkeypatch: pytest.MonkeyPatch, redis_cut_reply: ModuleType, value: str
) -> None:
    monkeypatch.setenv("CI", value)

    assert isinstance(outcome_of(reach_the_default_harness), skips.Failed)
    assert isinstance(outcome_of(lambda: redis_cut_reply.unreachable("redis down")), skips.Failed)


@pytest.mark.parametrize("value", [None, "", "false", "0", "no", "OFF"])
def test_locally_a_harness_that_is_down_skips(
    monkeypatch: pytest.MonkeyPatch, redis_cut_reply: ModuleType, value: str | None
) -> None:
    """`CI=false` is not CI: one function decides it, the one in tests/skips.py."""
    if value is None:
        monkeypatch.delenv("CI", raising=False)
    else:
        monkeypatch.setenv("CI", value)

    assert isinstance(outcome_of(reach_the_default_harness), skips.Skipped)
    assert isinstance(outcome_of(lambda: redis_cut_reply.unreachable("redis down")), skips.Skipped)


def test_the_message_names_the_posture_and_how_to_start_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CI", "true")

    outcome = outcome_of(
        lambda: conftest._reachable(  # pyright: ignore[reportPrivateUsage]
            conftest.STRICT_HARNESS_URL, label="strict-profile", profile="strict"
        )
    )

    assert "strict-profile" in str(outcome)
    assert "--profile strict" in str(outcome)
