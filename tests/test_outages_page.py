"""The recipe in `docs/outages.md`, run as the page shows it: one alert, one all-clear.

`tests/test_readme.py` runs every fence and enters the application's lifespan. Here the recipe's own
functions are driven: `send` records what it is given, or fails the way a row says, and the bridge
is one whose verifier the row controls. asyncio only, because the recipe is written for it.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable, Coroutine
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
from fastapi import FastAPI

from fastapi_better_auth import AuthServiceUnavailable, Outage
from tests.deadlines import GUARD, until
from tests.outage_support import (
    SOURCE,
    Answering,
    Asked,
    entry,
    unavailable,
    wind_outage_clocks,
)
from tests.test_readme import DOCS, Heading, fences_under, run
from tests.tokens import Clock

RECIPE = Heading(DOCS / "outages.md", "## One alert and one all-clear")
ALERT = f"{SOURCE}: refusing, no session since 2026-12-25 09:00 UTC"
ALL_CLEAR = f"{SOURCE}: verifies again. Last refusal seen 2026-12-25 09:01 UTC"
SECOND_ALERT = ALERT.replace("09:00", "09:05")


class Undelivered(Exception):
    """The pager did not take the message."""


class Fatal(BaseException):
    """An error that is no `Exception`, so the recipe's own `except` lets it through."""


class Recipe:
    """The page's module, over a bridge whose one verifier is down or up as a row says."""

    def __init__(self, clock: Clock) -> None:
        (fence,) = fences_under(RECIPE)
        self.module = run(fence)
        self.verifier = Answering()
        self.asked = Asked(clock, self.verifier)
        self.module["auth"] = self.asked.auth
        self.module["send"] = self.send
        self.sent: list[str] = []
        self.tried = 0
        self.failing: Callable[[], Awaitable[None]] | None = None

    async def send(self, text: str) -> None:
        self.tried += 1
        if self.failing is not None:
            await self.failing()
        self.sent.append(text)

    async def down(self) -> None:
        self.verifier.error = unavailable
        await self.asked.down_for(0, 30, 60)

    async def down_again(self) -> None:
        """Another outage, five minutes after the first one began."""
        self.verifier.error = unavailable
        await self.asked.down_for(300, 330, 360)

    async def up(self) -> None:
        self.verifier.error = None
        assert await self.asked.ask() is None

    async def look(self, told: dict[str, Outage]) -> None:
        await self.module["tell_changes"](told)


@pytest.fixture
def recipe(monkeypatch: pytest.MonkeyPatch) -> Recipe:
    return Recipe(wind_outage_clocks(monkeypatch))


async def refusing_to_send() -> None:
    raise Undelivered


async def never_sending() -> None:
    await asyncio.Event().wait()


def on_asyncio(row: Callable[[], Coroutine[Any, Any, None]]) -> None:
    async def guarded() -> None:
        with anyio.fail_after(10 * GUARD):  # so a task that never ends fails a row, and hangs none
            await row()

    asyncio.run(guarded())


# ---------------------------------------------------------------- one look after another


def test_an_outage_is_one_alert_and_one_all_clear(recipe: Recipe) -> None:
    async def row() -> None:
        told: dict[str, Outage] = {}
        await recipe.look(told)
        assert recipe.sent == []

        await recipe.down()
        for _ in range(3):
            await recipe.look(told)
        assert recipe.sent == [ALERT]

        await recipe.up()
        for _ in range(3):
            await recipe.look(told)
        assert recipe.sent == [ALERT, ALL_CLEAR]
        assert told == {}

    on_asyncio(row)


def test_the_all_clear_names_the_last_refusal_and_not_the_one_the_alert_was_for(
    recipe: Recipe,
) -> None:
    async def row() -> None:
        told: dict[str, Outage] = {}
        await recipe.down()
        await recipe.look(told)
        await recipe.asked.down_for(600)
        await recipe.look(told)
        await recipe.up()
        await recipe.look(told)

        assert recipe.sent == [ALERT, ALL_CLEAR.replace("09:01", "09:10")]

    on_asyncio(row)


@pytest.mark.parametrize(
    ("failing", "error"),
    [(refusing_to_send, Undelivered), (never_sending, TimeoutError)],
    ids=["raises", "hangs"],
)
def test_a_message_that_was_not_sent_is_sent_at_the_next_look(
    recipe: Recipe,
    caplog: pytest.LogCaptureFixture,
    failing: Callable[[], Awaitable[None]],
    error: type[Exception],
) -> None:
    recipe.module["SEND_WITHIN"] = 0.01

    async def row() -> None:
        told: dict[str, Outage] = {}
        await recipe.down()
        recipe.failing = failing
        await recipe.look(told)
        assert told == {}
        recipe.failing = None
        await recipe.look(told)
        assert recipe.sent == [ALERT]

        await recipe.up()
        recipe.failing = failing
        await recipe.look(told)
        recipe.failing = None
        await recipe.look(told)
        await recipe.look(told)
        assert recipe.sent == [ALERT, ALL_CLEAR]

    on_asyncio(row)

    assert lines(caplog) == [(logging.ERROR, error)] * 2


def test_an_outage_that_ended_before_its_alert_was_sent_is_never_mentioned(recipe: Recipe) -> None:
    async def row() -> None:
        told: dict[str, Outage] = {}
        await recipe.down()
        recipe.failing = refusing_to_send
        await recipe.look(told)

        await recipe.up()
        recipe.failing = None
        await recipe.look(told)

        assert recipe.sent == []

    on_asyncio(row)


def test_an_all_clear_that_was_not_sent_outlives_the_next_outage(recipe: Recipe) -> None:
    async def row() -> None:
        told: dict[str, Outage] = {}
        await recipe.down()
        await recipe.look(told)
        await recipe.up()
        recipe.failing = refusing_to_send
        await recipe.look(told)

        await recipe.down_again()
        await recipe.look(told)
        recipe.failing = None
        for _ in range(3):
            await recipe.look(told)

        assert recipe.sent == [ALERT, ALL_CLEAR, SECOND_ALERT]

    on_asyncio(row)


def test_an_all_clear_that_is_never_taken_silences_no_alert(recipe: Recipe) -> None:
    async def picky(text: str) -> None:
        if "verifies again" in text:
            raise Undelivered
        recipe.sent.append(text)

    recipe.module["send"] = picky

    async def row() -> None:
        told: dict[str, Outage] = {}
        await recipe.down()
        await recipe.look(told)
        await recipe.up()
        await recipe.look(told)
        await recipe.down_again()
        for _ in range(3):
            await recipe.look(told)

        assert recipe.sent == [ALERT, SECOND_ALERT]

    on_asyncio(row)


def test_two_outages_with_no_look_between_them_are_two(recipe: Recipe) -> None:
    async def row() -> None:
        told: dict[str, Outage] = {}
        await recipe.down()
        await recipe.look(told)
        await recipe.up()
        await recipe.down_again()
        await recipe.look(told)

        assert recipe.sent == [ALERT, ALL_CLEAR, SECOND_ALERT]

    on_asyncio(row)


def test_a_message_that_is_not_taken_holds_up_no_other(recipe: Recipe) -> None:
    """One verifier's messages are refused for good; the other verifiers' arrive all the same."""
    listed = [entry(0, 60, 3, source) for source in ("first", "refused", "last")]
    recipe.module["auth"] = SimpleNamespace(outages=lambda: tuple(listed))

    async def picky(text: str) -> None:
        if text.startswith("refused:"):
            raise Undelivered
        recipe.sent.append(text)

    recipe.module["send"] = picky

    async def row() -> None:
        told: dict[str, Outage] = {}
        await recipe.look(told)
        assert [text.split(":")[0] for text in recipe.sent] == ["first", "last"]

        told["refused"] = listed[1]
        recipe.sent.clear()
        listed.clear()
        await recipe.look(told)
        assert [text.split(":")[0] for text in recipe.sent] == ["first", "last"]
        assert list(told) == ["refused"]

    on_asyncio(row)


# ---------------------------------------------------------------- the task, in its lifespan


def lines(caplog: pytest.LogCaptureFixture) -> list[tuple[int, type[BaseException] | None]]:
    return [
        (record.levelno, record.exc_info[0] if record.exc_info else None)
        for record in caplog.records
        if record.name == "myapp.auth"
    ]


def test_the_task_goes_on_after_a_failed_send_and_ends_with_the_application(
    recipe: Recipe, caplog: pytest.LogCaptureFixture
) -> None:
    recipe.module["LOOK_EVERY"] = 0

    async def row() -> None:
        recipe.failing = refusing_to_send
        await recipe.down()
        before = asyncio.all_tasks()
        async with recipe.module["lifespan"](FastAPI()):
            await until(lambda: recipe.tried >= 2)
            assert recipe.sent == []
            recipe.failing = None
            await until(lambda: recipe.sent == [ALERT])
            await recipe.up()
            await until(lambda: recipe.sent == [ALERT, ALL_CLEAR])
        assert asyncio.all_tasks() == before

    on_asyncio(row)

    assert recipe.sent == [ALERT, ALL_CLEAR]
    assert set(lines(caplog)) == {(logging.ERROR, Undelivered)}


def test_the_task_goes_on_after_an_error_that_is_not_from_send(
    recipe: Recipe, caplog: pytest.LogCaptureFixture
) -> None:
    recipe.module["LOOK_EVERY"] = 0
    asked = recipe.asked.auth
    errors: list[Exception] = [LookupError("one bad look")]

    def outages() -> tuple[Outage, ...]:
        if errors:
            raise errors.pop()
        return asked.outages()

    recipe.module["auth"] = SimpleNamespace(outages=outages, startup=asked.startup)

    async def row() -> None:
        await recipe.down()
        async with recipe.module["lifespan"](FastAPI()):
            await until(lambda: recipe.sent == [ALERT])

    on_asyncio(row)

    assert lines(caplog) == [(logging.ERROR, LookupError)]


def test_the_lifespan_runs_the_start_up_work_before_it_serves(recipe: Recipe) -> None:
    """The recipe stands where `lifespan=auth.lifespan` would, so it has to do what that does."""
    prepared: list[str] = []

    async def prepare() -> None:
        prepared.append("prepared")

    vars(recipe.verifier)["prepare"] = prepare

    async def row() -> None:
        async with recipe.module["lifespan"](FastAPI()):
            assert prepared == ["prepared"]

    on_asyncio(row)


def test_the_application_stops_at_the_moment_a_message_was_sent(recipe: Recipe) -> None:
    """The task is cancelled as `send` returns, before it runs again. On Python 3.10
    `asyncio.wait_for` loses that cancellation, and the lifespan then waits for ever."""
    recipe.module["LOOK_EVERY"] = 0

    async def row() -> None:
        sending = asyncio.Event()

        async def delivered() -> None:
            sending.set()

        recipe.failing = delivered
        await recipe.down()
        before = asyncio.all_tasks()
        async with recipe.module["lifespan"](FastAPI()):
            await sending.wait()
            recipe.module["LOOK_EVERY"] = 3600
        assert asyncio.all_tasks() == before

    on_asyncio(row)

    assert recipe.sent == [ALERT]


def test_the_application_stops_when_a_cancellation_is_lost(recipe: Recipe) -> None:
    """On Python 3.10 one can be lost where a deadline runs out in the same moment. Here `send`
    loses it, on every version."""
    recipe.module["LOOK_EVERY"] = 0

    async def row() -> None:
        sending = asyncio.Event()

        async def losing_it() -> None:
            sending.set()
            recipe.module["LOOK_EVERY"] = 3600
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.Event().wait()

        recipe.failing = losing_it
        await recipe.down()
        before = asyncio.all_tasks()
        async with recipe.module["lifespan"](FastAPI()):
            await sending.wait()
        assert asyncio.all_tasks() == before

    on_asyncio(row)


@pytest.mark.parametrize("fatal", [asyncio.CancelledError, Fatal])
def test_a_task_that_dies_says_so_and_the_application_goes_on(
    recipe: Recipe, caplog: pytest.LogCaptureFixture, fatal: type[BaseException]
) -> None:
    """A stray cancellation out of a client library ends a task as silently as anything can."""
    recipe.module["LOOK_EVERY"] = 0

    async def dying() -> None:
        raise fatal

    async def row() -> None:
        recipe.failing = dying
        await recipe.down()
        async with recipe.module["lifespan"](FastAPI()):
            await until(lambda: bool(lines(caplog)))
            assert isinstance(await recipe.asked.ask(), AuthServiceUnavailable)

    on_asyncio(row)

    assert recipe.tried == 1
    assert lines(caplog) == [(logging.CRITICAL, Fatal if fatal is Fatal else None)]
