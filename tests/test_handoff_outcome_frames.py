"""A database call's rows leave no library frame when its caller is cancelled (F86).

`TaskHandoff.run` awaits a store's database call on a task of its own. A caller cancelled as the
call completes, or one whose call is cancelled once and completes anyway, leaves `run` through a
`CancelledError` whose traceback holds `run`'s frame; the task is then done, and its result is the
rows: the session token and the user's columns among them. The walk reads a finished task's
result (`tests/refusal_frames.py`), so each row here finds it wherever a library frame keeps it.

The cancellation is delivered from inside the call itself, never by a timer: the call cancels its
caller and returns in the same step, or waits for a cancellation it then swallows. Every row runs
through `run` itself and through `SqlAlchemySessionStore`'s two lookups, whose rows carry the
session token and `tests/user_half.py`'s needles. `TestTheSyncAdapter` measures the same question
for `SyncStoreAdapter`, whose call runs on a worker thread instead.
"""

from __future__ import annotations

import asyncio
import pathlib
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import anyio
import pytest
from sqlalchemy.ext.asyncio import AsyncConnection

from fastapi_better_auth import SqlAlchemySessionStore
from fastapi_better_auth._internal.stores import sqlalchemy_store
from fastapi_better_auth._internal.stores.task_handoff import TaskHandoff
from tests.deadlines import GUARD, LONG, abandoned_once_inside
from tests.emit_frames import library_frames, library_locals
from tests.refusal_frames import RAISED, holding, reaches
from tests.stores import TOKEN, USER_ID, USER_ROW, StoreFixture
from tests.test_store_refusal_frames import Caught
from tests.user_half import USER_EMAIL, USER_FIELDS, USER_NAME, library_holders

ROWS: list[dict[str, Any]] = [{"session_token": TOKEN, "user_id": USER_ID, **USER_FIELDS}]
"""What a call answers in the rows through `run` itself: the joined row's three needles."""

NEEDLES = (TOKEN, USER_EMAIL, USER_NAME)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def token_holders(exc: BaseException) -> list[str]:
    """Library holders of the session token, and every exception entered that holds it."""
    owned = library_locals(exc)
    return [where for where in holding(exc, TOKEN) if where in owned or where.startswith(RAISED)]


def holders(exc: BaseException) -> dict[str, list[str]]:
    return {"user": library_holders(exc), "token": token_holders(exc)}


CLEAN: dict[str, list[str]] = {"user": [], "token": []}


async def cancelled_in(lookup: Callable[[], Awaitable[object]]) -> BaseException:
    """Run `lookup` as a task of its own, and return the `CancelledError` it left with."""
    caught = Caught()
    watched = caught.around(lookup)

    async def run() -> None:
        await watched()

    task = asyncio.get_running_loop().create_task(run())
    with anyio.fail_after(GUARD):
        done, _ = await asyncio.wait({task})
    assert task in done and task.cancelled(), "the lookup was not cancelled"
    assert caught.error is not None
    return caught.error


class LeavesAsItEnds:
    """A call's last step, which cancels the task awaiting it and returns in the same step."""

    def __init__(self) -> None:
        self.caller: asyncio.Task[Any] | None = None

    def leave(self) -> None:
        self.caller = asyncio.current_task()

    def cancel_caller(self) -> None:
        assert self.caller is not None, "the caller never said where it was"
        self.caller.cancel()


class Swallows:
    """A call's last step, which waits until it is cancelled once, swallows that, and returns."""

    def __init__(self) -> None:
        self.arrived = asyncio.Event()
        self.released = asyncio.Event()

    async def wait(self) -> None:
        self.arrived.set()
        try:
            await self.released.wait()
        except asyncio.CancelledError:
            return


async def abandoned_and_swallowed(
    handoff: TaskHandoff, swallows: Swallows, lookup: Callable[[], Awaitable[object]]
) -> BaseException:
    """`lookup` cancelled once its call has arrived; returned once the call has ended."""
    caught = Caught()
    try:
        await abandoned_once_inside(swallows.arrived.wait, caught.around(lookup))
        with anyio.fail_after(GUARD):
            await handoff.settled()
    finally:
        swallows.released.set()
    assert caught.error is not None
    return caught.error


# ---------------------------------------------------------------- `TaskHandoff.run` itself


class TestRun:
    def test_every_needle_is_in_the_rows(self) -> None:
        assert all(reaches(ROWS, needle) for needle in NEEDLES)

    @pytest.mark.anyio
    async def test_a_caller_cancelled_as_its_call_completes_holds_no_row(self) -> None:
        handoff = TaskHandoff(wind_down=LONG)
        leaving = LeavesAsItEnds()

        async def call() -> object:
            leaving.cancel_caller()
            return ROWS

        async def lookup() -> object:
            leaving.leave()
            return await handoff.run(call)

        error = await cancelled_in(lookup)

        assert "task_handoff.py:run" in library_frames(error)
        assert handoff.winding_down == 0, "the call was not done when its caller left"
        assert holders(error) == CLEAN

    @pytest.mark.anyio
    async def test_a_call_that_swallows_its_one_cancellation_leaves_no_row_held(self) -> None:
        """Cancelled once, the call returns its rows anyway. Once it has ended, neither a frame
        of the caller's cancellation nor the hand-off reaches them; the task itself, kept here as
        the positive control, still does."""
        handoff = TaskHandoff(wind_down=LONG)
        swallows = Swallows()
        kept: list[asyncio.Task[Any] | None] = []

        async def call() -> object:
            kept.append(asyncio.current_task())
            await swallows.wait()
            return ROWS

        async def lookup() -> object:
            return await handoff.run(call)

        error = await abandoned_and_swallowed(handoff, swallows, lookup)

        assert "task_handoff.py:run" in library_frames(error)
        assert handoff.winding_down == 0
        assert holders(error) == CLEAN
        assert [reaches(handoff, needle) for needle in NEEDLES] == [False] * len(NEEDLES)
        assert [reaches(kept, needle) for needle in NEEDLES] == [True] * len(NEEDLES)


# ---------------------------------------------------------------- `SqlAlchemySessionStore`


@pytest.fixture
async def store(tmp_path: pathlib.Path) -> AsyncIterator[SqlAlchemySessionStore]:
    """A connected async store over the shared seed, its user row carrying both user needles.

    Connected before any row patches `_returned`, so discovery's own close is the real one.
    """
    fixture = StoreFixture(tmp_path, "async")
    built, _ = fixture(None, users=({**USER_ROW, **USER_FIELDS},))
    assert isinstance(built, SqlAlchemySessionStore)
    await built.connect()
    yield built
    await fixture.aclose()


Closing = Callable[[AsyncConnection], Awaitable[None]]


def last_step(monkeypatch: pytest.MonkeyPatch, after: Callable[[], Awaitable[None]]) -> None:
    """Run `after` once the store's call has closed its connection, its rows already read: the
    call's last await, after which it returns its rows."""
    original: Closing = sqlalchemy_store._returned  # pyright: ignore[reportPrivateUsage]

    async def closed_then(connection: AsyncConnection) -> None:
        await original(connection)
        await after()

    monkeypatch.setattr(sqlalchemy_store, "_returned", closed_then)


LOOKUPS: dict[str, Callable[[SqlAlchemySessionStore], Awaitable[object]]] = {
    "by token": lambda store: store.fetch_session_by_token(TOKEN),
    "by id": lambda store: store.fetch_user_by_id(USER_ID),
}

LOOKUP_FRAMES = {
    "by token": "sqlalchemy_store.py:fetch_session_by_token",
    "by id": "sqlalchemy_store.py:fetch_user_by_id",
}


def handoff_of(store: SqlAlchemySessionStore) -> TaskHandoff:
    return store._handoff  # pyright: ignore[reportPrivateUsage]


class TestSqlAlchemyStore:
    @pytest.mark.anyio
    @pytest.mark.parametrize("lookup", list(LOOKUPS))
    async def test_the_seed_answers_with_the_user_needles(
        self, store: SqlAlchemySessionStore, lookup: str
    ) -> None:
        found = await LOOKUPS[lookup](store)

        assert [reaches(found, needle) for needle in (USER_EMAIL, USER_NAME)] == [True, True]

    @pytest.mark.anyio
    @pytest.mark.parametrize("lookup", list(LOOKUPS))
    async def test_a_caller_cancelled_as_its_call_completes_holds_no_row(
        self, store: SqlAlchemySessionStore, monkeypatch: pytest.MonkeyPatch, lookup: str
    ) -> None:
        leaving = LeavesAsItEnds()

        async def cancel_caller() -> None:
            leaving.cancel_caller()

        last_step(monkeypatch, cancel_caller)

        async def looked_up() -> object:
            leaving.leave()
            return await LOOKUPS[lookup](store)

        error = await cancelled_in(looked_up)

        assert {LOOKUP_FRAMES[lookup], "task_handoff.py:run"} <= set(library_frames(error))
        assert handoff_of(store).winding_down == 0, "the call was not done when its caller left"
        assert holders(error) == CLEAN

    @pytest.mark.anyio
    @pytest.mark.parametrize("lookup", list(LOOKUPS))
    async def test_a_call_that_swallows_its_one_cancellation_leaves_no_row_held(
        self, store: SqlAlchemySessionStore, monkeypatch: pytest.MonkeyPatch, lookup: str
    ) -> None:
        swallows = Swallows()
        last_step(monkeypatch, swallows.wait)

        error = await abandoned_and_swallowed(
            handoff_of(store), swallows, lambda: LOOKUPS[lookup](store)
        )

        assert {LOOKUP_FRAMES[lookup], "task_handoff.py:run"} <= set(library_frames(error))
        assert holders(error) == CLEAN
        assert [reaches(store, needle) for needle in NEEDLES] == [False] * len(NEEDLES)
