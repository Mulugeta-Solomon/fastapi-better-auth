"""A database call's rows leave no library frame when its caller is cancelled (F86).

`TaskHandoff.run` awaits a store's database call on a task of its own. A caller cancelled as the
call completes, or one whose call is cancelled once and completes anyway, leaves `run` through a
`CancelledError` whose traceback holds `run`'s frame; the task is then done, and its result is the
rows: the session token and the user's columns among them. The walk reads a finished task's
result (`tests/refusal_frames.py`), so each row here finds it wherever a library frame keeps it.

The cancellation is delivered from inside the call itself, never by a timer: the call cancels its
caller and returns in the same step, or waits for a cancellation it then swallows. Every row runs
through `run` itself and through `SqlAlchemySessionStore`'s two lookups, whose rows carry the
session token and `tests/user_half.py`'s needles. `TestTheSyncAdapter` measures one shape of it
for `SyncStoreAdapter`, whose call runs on a worker thread instead: a caller that leaves while the
call runs.
"""

from __future__ import annotations

import asyncio
import pathlib
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any, cast

import anyio
import pytest
from sqlalchemy import Engine
from sqlalchemy.ext.asyncio import AsyncConnection

from fastapi_better_auth import SqlAlchemySessionStore, SyncStoreAdapter
from fastapi_better_auth._internal.stores import sqlalchemy_store
from fastapi_better_auth._internal.stores.task_handoff import TaskHandoff
from tests.deadlines import GUARD, LONG, DriverGate, abandoned_once_inside, every_slot_returned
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

    @pytest.mark.anyio
    async def test_a_call_s_error_is_raised_and_nothing_else_keeps_it(self) -> None:
        """The error a call ends with is raised in the caller, its own args and all: that hit is
        the error itself. `run` keeps neither the outcome that carried it nor the task."""

        async def call() -> object:
            raise LookupError(ROWS)

        with pytest.raises(LookupError) as caught:
            await TaskHandoff(wind_down=LONG).run(call)

        assert "task_handoff.py:run" in library_frames(caught.value)
        assert holders(caught.value) == {
            "user": ["(raised):LookupError"],
            "token": ["(raised):LookupError"],
        }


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
        """The hand-off is read directly: through the store, the rows would sit one level past
        the walk's depth limit (counted: store, hand-off, registry, task, outcome, rows, row,
        value), so a check on the store could not fail. The task, kept from inside
        the call, is the positive control."""
        swallows = Swallows()
        kept: list[asyncio.Task[Any] | None] = []

        async def kept_then_swallowed() -> None:
            kept.append(asyncio.current_task())
            await swallows.wait()

        last_step(monkeypatch, kept_then_swallowed)

        error = await abandoned_and_swallowed(
            handoff_of(store), swallows, lambda: LOOKUPS[lookup](store)
        )

        user = (USER_EMAIL, USER_NAME)
        assert {LOOKUP_FRAMES[lookup], "task_handoff.py:run"} <= set(library_frames(error))
        assert holders(error) == CLEAN
        assert [reaches(handoff_of(store), needle) for needle in user] == [False, False]
        assert [reaches(kept, needle) for needle in user] == [True, True]


# ---------------------------------------------------------------- `SyncStoreAdapter`


class TestTheSyncAdapter:
    """The sync adapter's call runs on a worker thread, which answers its rows after the caller
    left (`abandon_on_cancel`). Measured with the walk as it now reads a finished future: once
    the thread has ended and its slot is back, no frame of the caller's cancellation, library or
    thread runner, reaches them. `run_in_worker` returns the thread runner's answer without
    binding it, and anyio's runner gives an abandoned call's answer to no one (`kept` is the
    positive control: the rows the call answered carry every needle). Only this shape is measured
    here: the caller leaves while the call runs."""

    @pytest.fixture(params=["asyncio", "trio"])
    def anyio_backend(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    @pytest.mark.anyio
    @pytest.mark.parametrize("lookup", list(LOOKUPS))
    async def test_an_abandoned_call_s_rows_reach_no_frame_once_its_thread_ends(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, lookup: str
    ) -> None:
        fixture = StoreFixture(tmp_path, "sync")
        store, _ = fixture(None, users=({**USER_ROW, **USER_FIELDS},))
        assert isinstance(store, SyncStoreAdapter)
        await store.connect()
        engine = fixture.engines[-1]
        assert isinstance(engine, Engine)
        kept = answered_rows(store, monkeypatch)
        gate = DriverGate(engine, monkeypatch)
        caught = Caught()
        run = cast("Callable[[Any], Awaitable[object]]", LOOKUPS[lookup])

        try:
            await abandoned_once_inside(lambda: gate.entered(1), caught.around(lambda: run(store)))
        finally:
            gate.release.set()
            await every_slot_returned(store)
            await fixture.aclose()

        assert caught.error is not None
        assert {LOOKUP_FRAMES[lookup], "thread_handoff.py:run_in_worker"} <= set(
            library_frames(caught.error)
        )
        assert holders(caught.error) == CLEAN
        assert everywhere(caught.error) == []
        assert [reaches(kept, needle) for needle in (USER_EMAIL, USER_NAME)] == [True, True]


def answered_rows(store: SyncStoreAdapter, monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Keep what the adapter's worker-thread call answers, as the positive control."""
    kept: list[object] = []
    original = store._queried  # pyright: ignore[reportPrivateUsage]

    def queried(statement: Any, params: Any) -> Any:
        rows = original(statement, params)
        kept.append(rows)
        return rows

    monkeypatch.setattr(store, "_queried", queried)
    return kept


def everywhere(exc: BaseException) -> list[str]:
    """Every holder of any needle, library or not: the thread runner's frames included."""
    return sorted({where for needle in NEEDLES for where in holding(exc, needle)})
