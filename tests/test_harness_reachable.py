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


UP_COMMAND = "start it with docker compose -f harness/docker-compose.yml"
LEFT_OVER_VOLUME = "predates the serial and uuid databases"
FIRST_START_ADVICE = "down -v"


def gap_message(call: Callable[[], object]) -> str:
    """The failure `call` raises under `CI`, as text. A skip has no such text to check."""
    outcome = outcome_of(call)
    assert isinstance(outcome, skips.Failed)
    return str(outcome)


@pytest.mark.parametrize("mode", conftest.ID_MODE_DATABASES)
def test_an_id_mode_server_that_is_down_says_what_a_left_over_volume_needs(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Those two servers also fail to start on a Postgres volume made before their databases
    existed, and then the plain `up` command is the one that just failed."""
    monkeypatch.setenv("CI", "true")

    message = gap_message(lambda: conftest._id_mode_reachable(mode))  # pyright: ignore[reportPrivateUsage]

    assert f"{mode}-id harness not reachable" in message
    assert "--profile postures up -d --wait" in message
    assert LEFT_OVER_VOLUME in message
    assert FIRST_START_ADVICE in message


@pytest.mark.parametrize("mode", conftest.ID_MODE_DATABASES)
def test_the_left_over_volume_note_adds_no_compose_command(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """`tests/test_ci_guardrails.py` counts compose commands in the documents; the note must read
    as advice, not as a second command."""
    monkeypatch.setenv("CI", "true")

    message = gap_message(lambda: conftest._id_mode_reachable(mode))  # pyright: ignore[reportPrivateUsage]

    assert message.count("docker compose") == 1


@pytest.mark.parametrize("mode", conftest.ID_MODE_DATABASES)
def test_locally_the_skip_of_an_id_mode_server_carries_the_same_advice(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """A left-over volume is a developer's machine, never CI's fresh one, and a skip shows nothing
    of the start command: the advice has to be in the skip's own text."""
    monkeypatch.delenv("CI", raising=False)

    outcome = outcome_of(lambda: conftest._id_mode_reachable(mode))  # pyright: ignore[reportPrivateUsage]

    assert isinstance(outcome, skips.Skipped)
    assert f"{mode}-id harness not reachable" in str(outcome)
    assert LEFT_OVER_VOLUME in str(outcome)
    assert FIRST_START_ADVICE in str(outcome)
    assert "docker compose" not in str(outcome)


def test_a_note_follows_the_posture_and_comes_before_the_start_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read in order, the failure says to take the harness down first and then how to start it."""
    monkeypatch.setenv("CI", "true")

    message = gap_message(
        lambda: conftest._reachable(  # pyright: ignore[reportPrivateUsage]
            conftest.HARNESS_URL, label="default", note="mind the gap"
        )
    )

    assert "(ConnectError); mind the gap; start it with" in message
    assert message.endswith("up -d --wait")


@pytest.mark.parametrize(
    ("url", "label", "profile"),
    [
        (conftest.HARNESS_URL, "default", None),
        (conftest.REDIS_HARNESS_URL, "redis-profile", "redis"),
        (conftest.STRICT_HARNESS_URL, "strict-profile", "strict"),
        (conftest.COOKIES_HARNESS_URL, "cookie-posture", "postures"),
        (conftest.CUSTOM_SESSION_HARNESS_URL, "custom-session", "postures"),
    ],
)
def test_every_other_posture_keeps_its_message_and_gains_no_note(
    monkeypatch: pytest.MonkeyPatch, url: str, label: str, profile: str | None
) -> None:
    monkeypatch.setenv("CI", "true")
    flag = "" if profile is None else f" --profile {profile}"

    message = gap_message(
        lambda: conftest._reachable(url, label=label, profile=profile)  # pyright: ignore[reportPrivateUsage]
    )

    assert message.endswith(f"{UP_COMMAND}{flag} up -d --wait")
    assert LEFT_OVER_VOLUME not in message
