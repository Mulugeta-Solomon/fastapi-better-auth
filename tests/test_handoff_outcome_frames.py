"""A database call's rows leave no library frame when its caller is cancelled (F86).

`TaskHandoff.run` awaits a store's database call on a task of its own. A caller cancelled as the
call completes, or one whose call is cancelled once and completes anyway, leaves `run` through a
`CancelledError` whose traceback holds `run`'s frame; the task is then done, and the rows wait for
the caller in `run`'s holder: the session token and the user's columns among them. The walk reads
a finished task's result and every slot (`tests/refusal_frames.py`), so each row here finds them
wherever a library frame keeps them.

The cancellation is delivered from inside the call itself, never by a timer: the call cancels its
caller and returns in the same step, or waits for a cancellation it then swallows. Every row runs
through `run` itself and through `SqlAlchemySessionStore`'s two lookups, whose rows carry the
session token and `tests/user_half.py`'s needles.

`SyncStoreAdapter`'s call runs on a worker thread instead, through anyio's thread runner, which
keeps what the worker returns in its own frames (F88). `TestRunInWorker` and `TestTheSyncAdapter`
measure every way its caller can leave, on asyncio and trio: while the call runs (walked at the
cancellation and again once the thread has ended), and in the loop turn in which the call's
result or error comes back. That turn is reached by events, not timers: the loop is held until the
worker has posted its result (`WorkerPosts`), and the cancellation is queued behind it. Those rows
walk every frame, the runner's included (`everywhere`), not only the library's. On trio, whether
the walk sees the posted result depends on the order trio runs its woken tasks in, which it picks
at random, so there those rows are guards rather than proof. `TestTheSlotOnItsOwn` drives the
slot directly, the caller leaving in each gap the worker's side could leave.

Which of the worker-thread rows prove and which guard. Red before the fix: the asyncio params of the rows for a caller
cancelled as its call completes or raising as it is cancelled, and the row for an error's own
traceback. Guards, green before the fix: the trio params of those rows (ids `trio, a guard`),
the abandoned-call rows, the driver refusal, the answers of nothing, and the slot on its own
(its row for what `start` returns included); each says what makes it fail. The `StopIteration`
row pins what the module did and does.

An outcome that cannot be wrapped (WP-81's second round). Red at `e31ac46`, both params of each:
the rows for a waiting caller, for a caller gone mid-call, and for what `start` hands the runner.
Guards, green at `e31ac46`: the slot's rows for what is no `Exception` (it fails with
`except Exception` in `_Slot.start`) and for an exception the call returns. `run_in_worker`'s row
for what is no `Exception` failed with `except Exception` only while the swap to done came after
the `try`; it is a guard of the token's return now. The row for the wrapper's instance dictionary
was red at `21d9284` and fails without `slots=True`. The row for a call in the wrapper's
`__init__` was red at `bb3a914` and fails if `_Returned` is frozen.
"""

from __future__ import annotations

import asyncio
import dis
import pathlib
import threading
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Sequence
from typing import Any, cast

import anyio
import anyio.to_thread
import pytest
from sqlalchemy import Engine
from sqlalchemy.ext.asyncio import AsyncConnection

from fastapi_better_auth import AuthServiceUnavailable, SqlAlchemySessionStore, SyncStoreAdapter
from fastapi_better_auth._internal.stores import sqlalchemy_store, task_handoff, thread_handoff
from fastapi_better_auth._internal.stores.task_handoff import TaskHandoff
from fastapi_better_auth._internal.stores.thread_handoff import run_in_worker
from tests.deadlines import (
    GUARD,
    LONG,
    WEDGE_BACKSTOP,
    DriverGate,
    abandoned_once_inside,
    every_slot_returned,
)
from tests.emit_frames import library_frames, library_locals
from tests.refusal_frames import RAISED, holding, reaches
from tests.stores import TOKEN, USER_ID, USER_ROW, DeniedError, DriverFault, StoreFixture
from tests.test_store_refusal_frames import Caught
from tests.user_half import USER_EMAIL, USER_FIELDS, USER_NAME, library_holders

ROWS: list[dict[str, Any]] = [{"session_token": TOKEN, "user_id": USER_ID, **USER_FIELDS}]
"""What a call answers in the rows through `run` itself: the joined row's three needles."""

NEEDLES = (TOKEN, USER_EMAIL, USER_NAME)

BACKENDS = ["asyncio", pytest.param("trio", id="trio, a guard")]
"""For the rows whose trio param is a guard, not proof: see `_behind_the_result_on_trio`."""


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

    def test_a_holder_of_the_rows_is_reached_through_its_slots_and_an_empty_one_is_not(
        self,
    ) -> None:
        """The control for the rows below that find nothing: the walk goes from a kept holder
        through its outcome to the rows, and finds nothing in the same holder once it is empty."""
        full = task_handoff._Holder[object]()  # pyright: ignore[reportPrivateUsage]
        full.outcome = task_handoff._Returned(ROWS)  # pyright: ignore[reportPrivateUsage]
        empty = task_handoff._Holder[object]()  # pyright: ignore[reportPrivateUsage]
        empty.outcome = None

        assert [reaches([full], needle) for needle in NEEDLES] == [True] * len(NEEDLES)
        assert [reaches([empty], needle) for needle in NEEDLES] == [False] * len(NEEDLES)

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
        of the caller's cancellation, nor the hand-off, nor the task itself, kept from inside the
        call, reaches them: the task ends with nothing (`test_every_needle_is_in_the_rows` is the
        walk's own control)."""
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
        assert [reaches(kept, needle) for needle in NEEDLES] == [False] * len(NEEDLES)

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
        """The hand-off is read directly, one level nearer than through the store, so whatever
        it still holds is walked within the depth limit. The task, kept from inside the call,
        reaches the rows neither: it ends with nothing
        (`test_the_seed_answers_with_the_user_needles` is the walk's own control)."""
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
        assert [reaches(kept, needle) for needle in user] == [False, False]


# ---------------------------------------------------------------- `SyncStoreAdapter`


@pytest.fixture
async def sync_store(tmp_path: pathlib.Path) -> AsyncIterator[tuple[SyncStoreAdapter, Engine]]:
    """A connected sync adapter over the shared seed, its user row carrying both user needles.

    Connected before any row patches `_queried`, so discovery's own worker call is the real one.
    Closed only once every slot is back: every worker thread has ended."""
    fixture = StoreFixture(tmp_path, "sync")
    store, _ = fixture(None, users=({**USER_ROW, **USER_FIELDS},))
    assert isinstance(store, SyncStoreAdapter)
    await store.connect()
    engine = fixture.engines[-1]
    assert isinstance(engine, Engine)
    try:
        yield store, engine
    finally:
        await every_slot_returned(store)
        await fixture.aclose()


SyncStore = tuple[SyncStoreAdapter, Engine]

USER = (USER_EMAIL, USER_NAME)


def looked_up(store: SyncStoreAdapter, lookup: str) -> Callable[[], Awaitable[object]]:
    run = cast("Callable[[Any], Awaitable[object]]", LOOKUPS[lookup])
    return lambda: run(store)


class TestTheSyncAdapter:
    """The sync adapter's call runs on a worker thread, through anyio's thread runner, and a
    caller may leave before, while or just as it ends (`abandon_on_cancel`). However it leaves,
    no frame of what it receives, library or thread runner, reaches the rows. `kept` is the
    positive control: the rows the call answered carry the user needles."""

    @pytest.fixture(params=["asyncio", "trio"])
    def anyio_backend(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    @pytest.mark.anyio
    @pytest.mark.parametrize("lookup", list(LOOKUPS))
    async def test_an_abandoned_call_s_rows_reach_no_frame_then_or_once_its_thread_ends(
        self, sync_store: SyncStore, monkeypatch: pytest.MonkeyPatch, lookup: str
    ) -> None:
        """Walked at the cancellation, while the thread is still inside the call, and again once
        the thread has ended and its slot is back, the cancellation still held.

        A guard, green before the fix: the runner never carried an abandoned call's outcome. It
        fails if `start` keeps the outcome for a caller that already left."""
        store, engine = sync_store
        kept = answered_rows(store, monkeypatch)
        gate = DriverGate(engine, monkeypatch)
        walked = Walked()

        try:
            await abandoned_once_inside(
                lambda: gate.entered(1), walked.around(looked_up(store, lookup))
            )
        finally:
            gate.release.set()
        await every_slot_returned(store)

        assert {LOOKUP_FRAMES[lookup], "thread_handoff.py:run_in_worker"} <= set(
            library_frames(walked.caught)
        )
        assert holders(walked.caught) == CLEAN
        assert {
            "when caught": walked.found,
            "once the thread ended": everywhere(walked.caught),
        } == {
            "when caught": [],
            "once the thread ended": [],
        }
        assert [reaches(kept, needle) for needle in USER] == [True, True]

    @pytest.mark.anyio
    @pytest.mark.parametrize("anyio_backend", BACKENDS)
    @pytest.mark.parametrize("lookup", list(LOOKUPS))
    async def test_a_caller_cancelled_as_its_call_completes_holds_no_row(
        self,
        sync_store: SyncStore,
        monkeypatch: pytest.MonkeyPatch,
        anyio_backend: str,
        lookup: str,
    ) -> None:
        """The asyncio param is the proof: red before the fix. The trio param is a guard: it was
        never seen red on `main`, for the order trio runs its woken tasks in is picked at random
        (`_behind_the_result_on_trio`)."""
        store, engine = sync_store
        posts = WorkerPosts(anyio_backend, monkeypatch)
        settled = settled_states(monkeypatch)
        kept = answered_rows(store, monkeypatch, posts)
        gate = DriverGate(engine, monkeypatch)

        walked = await cancelled_as_it_completes(
            anyio_backend,
            looked_up(store, lookup),
            lambda: gate.entered(1),
            gate.release.set,
            posts,
        )

        assert settled == ["done"], "the caller was not cancelled as its call completed"
        assert {LOOKUP_FRAMES[lookup], "thread_handoff.py:run_in_worker"} <= set(
            library_frames(walked.caught)
        )
        assert holders(walked.caught) == CLEAN
        assert (walked.found, everywhere(walked.caught)) == ([], [])
        assert [reaches(kept, needle) for needle in USER] == [True, True]

    @pytest.mark.anyio
    @pytest.mark.parametrize("anyio_backend", BACKENDS)
    @pytest.mark.parametrize("lookup", list(LOOKUPS))
    async def test_a_call_that_raises_its_rows_as_its_caller_is_cancelled_is_reached_by_no_frame(
        self,
        sync_store: SyncStore,
        monkeypatch: pytest.MonkeyPatch,
        anyio_backend: str,
        lookup: str,
    ) -> None:
        """The asyncio param is the proof: red before the fix. The trio param is a guard: on
        `main` it was red only in some runs, for the order trio runs its woken tasks in is picked
        at random (`_behind_the_result_on_trio`)."""
        store, engine = sync_store
        posts = WorkerPosts(anyio_backend, monkeypatch)
        settled = settled_states(monkeypatch)
        kept = answered_rows(store, monkeypatch, posts, raising=True)
        gate = DriverGate(engine, monkeypatch)

        walked = await cancelled_as_it_completes(
            anyio_backend,
            looked_up(store, lookup),
            lambda: gate.entered(1),
            gate.release.set,
            posts,
        )

        assert settled == ["done"], "the caller was not cancelled as its call completed"
        assert (walked.found, everywhere(walked.caught)) == ([], [])
        assert [reaches(kept, needle) for needle in USER] == [True, True]

    @pytest.mark.anyio
    @pytest.mark.parametrize("lookup", list(LOOKUPS))
    async def test_a_driver_refusal_reaches_its_caller_as_itself(
        self, sync_store: SyncStore, monkeypatch: pytest.MonkeyPatch, lookup: str
    ) -> None:
        """The refusal the worker raised is the one the caller gets, chain and all.

        A guard, green before the fix: the runner carried the same object. It fails if `answer`
        raises a stand-in for the error instead of the error."""
        store, engine = sync_store
        DriverFault(engine, monkeypatch).error = DeniedError
        sent = refusals_sent(store, monkeypatch)

        received = await raised_by(looked_up(store, lookup))

        assert len(sent) == 1
        refusal, chain = sent[0]
        assert (received is refusal, type(received)) == (True, AuthServiceUnavailable)
        assert (received.__cause__, received.__context__, received.__suppress_context__) == chain
        assert everywhere(received, ignore=[sent]) == []

    @pytest.mark.anyio
    async def test_an_answer_of_nothing_answers_nothing(self, sync_store: SyncStore) -> None:
        """A guard, green before the fix. What the worker answers here is an empty list of rows,
        never a bare `None`; it fails if an empty answer reads as no outcome in the slot."""
        store, _ = sync_store

        assert await store.fetch_session_by_token("no-such-session-token") is None
        assert await store.fetch_user_by_id("no-such-user") is None


Chain = tuple[object, object, bool]


def refusals_sent(
    store: SyncStoreAdapter, monkeypatch: pytest.MonkeyPatch
) -> list[tuple[BaseException, Chain]]:
    """Each exception the adapter's worker-thread call raised, with its chain as it left the
    call. This frame is on that exception's traceback, so a walk passes the list in `ignore`."""
    sent: list[tuple[BaseException, Chain]] = []
    original = store._queried  # pyright: ignore[reportPrivateUsage]

    def queried(statement: Any, params: Any) -> Any:
        try:
            return original(statement, params)
        except BaseException as exc:
            sent.append((exc, (exc.__cause__, exc.__context__, exc.__suppress_context__)))
            raise
        finally:
            params = {}  # this frame is on the refusal's traceback

    monkeypatch.setattr(store, "_queried", queried)
    return sent


def answered_rows(
    store: SyncStoreAdapter,
    monkeypatch: pytest.MonkeyPatch,
    posts: WorkerPosts | None = None,
    *,
    raising: bool = False,
) -> list[object]:
    """Keep what the adapter's worker-thread call answers, as the positive control.

    `posts` is told which thread the call runs on. `raising` makes the call raise its rows, in a
    `LookupError`, instead of answering them: a call that fails with the user in its error."""
    kept: list[object] = []
    original = store._queried  # pyright: ignore[reportPrivateUsage]

    def queried(statement: Any, params: Any) -> Any:
        if posts is not None:
            posts.here()
        rows = original(statement, params)
        kept.append(rows)
        if raising:
            raise LookupError(rows)
        return rows

    monkeypatch.setattr(store, "_queried", queried)
    return kept


def everywhere(exc: BaseException, ignore: Sequence[object] = ()) -> list[str]:
    """Every holder of any needle, library or not: the thread runner's frames included."""
    return sorted({where for needle in NEEDLES for where in holding(exc, needle, ignore=ignore)})


# ---------------------------------------------------------------- a caller cancelled as it ends


class WorkerPosts:
    """When the call's worker thread has handed the thread runner its result for the loop.

    A runner posts that result from the worker thread once the call has returned (asyncio's
    `call_soon_threadsafe`, trio's `TrioToken.run_sync_soon`), so the first post from the call's
    own thread (`here`) is it: nothing else posts from there while its caller still waits. Keyed
    on the thread, never on a runner's own names.
    """

    def __init__(self, backend: str, monkeypatch: pytest.MonkeyPatch) -> None:
        self.posted = threading.Event()
        self._thread: int | None = None
        if backend == "asyncio":
            self._watch_asyncio(monkeypatch)
        else:
            self._watch_trio(monkeypatch)

    def here(self) -> None:
        """Said by the call, on its worker thread."""
        self._thread = threading.get_ident()

    def wait(self) -> None:
        """Block the loop until the result is posted: queued for the loop, not yet taken in."""
        if not self.posted.wait(GUARD):
            pytest.fail(f"the worker thread posted no result in {GUARD}s")

    def _seen(self) -> None:
        if threading.get_ident() == self._thread:
            self.posted.set()

    def _watch_asyncio(self, monkeypatch: pytest.MonkeyPatch) -> None:
        loop = asyncio.get_running_loop()
        original = loop.call_soon_threadsafe

        def call_soon_threadsafe(callback: Any, *args: Any, context: Any = None) -> Any:
            handle = original(callback, *args, context=context)
            self._seen()
            return handle

        monkeypatch.setattr(loop, "call_soon_threadsafe", call_soon_threadsafe)

    def _watch_trio(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import trio

        token_type = type(trio.lowlevel.current_trio_token())
        original = token_type.run_sync_soon

        def run_sync_soon(token: Any, sync_fn: Any, *args: Any, idempotent: bool = False) -> None:
            original(token, sync_fn, *args, idempotent=idempotent)
            self._seen()

        monkeypatch.setattr(token_type, "run_sync_soon", run_sync_soon)


Watched = Callable[[], Coroutine[Any, Any, None]]


class Walked:
    """The cancellation a caller left with, walked for every needle the moment it is caught:
    before the loop has taken in anything a worker posted after it."""

    def __init__(self) -> None:
        self.error: BaseException | None = None
        self.found: list[str] | None = None

    @property
    def caught(self) -> BaseException:
        assert self.error is not None, "the caller was not cancelled"
        return self.error

    def around(self, call: Callable[[], Awaitable[object]]) -> Watched:
        async def watched() -> None:
            try:
                await call()
            except anyio.get_cancelled_exc_class() as exc:
                self.error = exc
                self.found = everywhere(exc)
                raise

        return watched


def settled_states(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The state each slot was in as its caller left it: `done` is a caller cancelled once its
    call had ended, which is the race the rows below are about."""
    states: list[str] = []
    slot_type = thread_handoff._Slot  # pyright: ignore[reportPrivateUsage]
    original = slot_type.settle

    def settle(slot: Any) -> None:
        states.append(slot._state.value)
        original(slot)

    monkeypatch.setattr(slot_type, "settle", settle)
    return states


async def cancelled_as_it_completes(
    backend: str,
    lookup: Callable[[], Awaitable[object]],
    held: Callable[[], Awaitable[object]],
    release: Callable[[], None],
    posts: WorkerPosts,
) -> Walked:
    """Run `lookup`; once its call is held, let the call end, and cancel the caller in the loop
    turn in which the runner's result is taken in: the call is done, its caller not yet woken."""
    walked = Walked()
    try:
        if backend == "asyncio":
            await _behind_the_result_on_asyncio(walked.around(lookup), held, release, posts)
        else:
            await _behind_the_result_on_trio(walked.around(lookup), held, release, posts)
    finally:
        release()
    assert walked.error is not None
    return walked


async def _behind_the_result_on_asyncio(
    watched: Watched,
    held: Callable[[], Awaitable[object]],
    release: Callable[[], None],
    posts: WorkerPosts,
) -> None:
    """A raw `Task.cancel`, queued behind the posted result. An anyio scope would not do: it
    skips a task whose waiter is already done (`CancelScope._deliver_cancellation`)."""
    loop = asyncio.get_running_loop()
    task = loop.create_task(watched())
    await held()
    release()
    posts.wait()
    loop.call_soon(task.cancel)
    with anyio.fail_after(GUARD):
        await asyncio.wait({task})
    assert task.cancelled(), "the caller was not cancelled"


async def _behind_the_result_on_trio(
    watched: Watched,
    held: Callable[[], Awaitable[object]],
    release: Callable[[], None],
    posts: WorkerPosts,
) -> None:
    """The scope is cancelled while the result waits in trio's entry queue. Whether the walk
    sees that queue depends on the order trio runs the woken caller and the queue's own task in,
    which it picks at random; so on trio this row is a guard, never proof of the race."""
    caller = anyio.CancelScope()

    async def run() -> None:
        with caller:
            await watched()

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            group.start_soon(run)
            await held()
            release()
            posts.wait()
            caller.cancel()
    assert caller.cancelled_caught, "the caller was not cancelled"


class HeldCall:
    """A worker-thread call that says where it runs, waits to be released, then answers or
    raises: `answer` is its value, or the exception it raises."""

    def __init__(self, posts: WorkerPosts | None, answer: object) -> None:
        self.entered = threading.Event()
        self.released = threading.Event()
        self._posts = posts
        self._answer = answer

    def __call__(self) -> object:
        if self._posts is not None:
            self._posts.here()
        self.entered.set()
        if not self.released.wait(WEDGE_BACKSTOP):
            raise RuntimeError("HeldCall was never released; the test wedged")
        answer, self._answer = self._answer, None
        if not isinstance(answer, BaseException):
            return answer
        try:
            raise answer
        finally:
            del answer  # this frame is on the error's own traceback

    async def held(self) -> None:
        if not await anyio.to_thread.run_sync(self.entered.wait, GUARD):
            pytest.fail(f"the call did not start in {GUARD}s")

    def release(self) -> None:
        self.released.set()


async def slot_back(limiter: anyio.CapacityLimiter) -> None:
    """Wait until `limiter`'s one token is back: the worker thread holding it has ended."""
    probe = object()
    with anyio.fail_after(GUARD):
        await limiter.acquire_on_behalf_of(probe)
    limiter.release_on_behalf_of(probe)


ANSWER = TOKEN
"""What a call answers through `run_in_worker` itself: the needle, bare, so that a holder as deep
as the walk reaches (trio's entry queue, six levels down) still finds it."""


def needled_error() -> LookupError:
    """An error carrying the needle, with a cause and a context: what the caller gets is checked
    against all three. Built, not raised, so no frame of this module is on its chain."""
    inner = KeyError("the driver's own error")
    error = LookupError(ANSWER)
    error.__cause__ = inner
    error.__context__ = inner
    return error


async def raised_by(call: Callable[[], Awaitable[object]]) -> Exception:
    """What `call` raised. Caught here, so no frame of the test that walks it is on it."""
    try:
        await call()
    except Exception as exc:  # noqa: BLE001 - every row checks the type it expects
        return exc
    pytest.fail("the call raised nothing")


async def raised_whatever(call: Callable[[], Awaitable[object]]) -> BaseException:
    """What `call` raised, even what is no `Exception`. Caught here, as `raised_by` does."""
    try:
        await call()
    except BaseException as exc:  # noqa: BLE001 - the rows below send what is no Exception
        return exc
    pytest.fail("the call raised nothing")


class CallStopped(BaseException):
    """Raised by a call, and no `Exception`: what an `except Exception` in the worker misses."""


WRAPPERS = ("_Returned", "_Raised")
"""Every outcome wrapper `thread_handoff` has had, by name. Planted with `raising=False`, so a
row still means something once a name is gone."""


def unbuildable_outcomes(monkeypatch: pytest.MonkeyPatch) -> list[MemoryError]:
    """Make every outcome wrapper fail to build, as an allocation can, and return each failure."""
    failures: list[MemoryError] = []

    class Unbuildable:
        def __init__(self, *args: object) -> None:
            failure = MemoryError("no room to wrap the outcome")
            failures.append(failure)
            raise failure

    for name in WRAPPERS:
        monkeypatch.setattr(thread_handoff, name, Unbuildable, raising=False)
    return failures


def posts_counted(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Each callback a slot's worker thread posts to the loop."""
    posted: list[object] = []
    original = thread_handoff._post_to_this_loop  # pyright: ignore[reportPrivateUsage]

    def counted() -> thread_handoff.Post:
        post = original()

        def counting(callback: Callable[[], object]) -> object:
            posted.append(callback)
            return post(callback)

        return counting

    monkeypatch.setattr(thread_handoff, "_post_to_this_loop", counted)
    return posted


def releases_counted(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Each slot that gives its token back, once per release."""
    released: list[object] = []
    slot_type = thread_handoff._Slot  # pyright: ignore[reportPrivateUsage]
    original = slot_type._release  # pyright: ignore[reportPrivateUsage]

    def release(slot: Any) -> None:
        released.append(slot)
        original(slot)

    monkeypatch.setattr(slot_type, "_release", release)
    return released


async def token_back(limiter: anyio.CapacityLimiter) -> bool:
    """Whether `limiter`'s one token comes back within the guard: `slot_back`, as a verdict."""
    try:
        await slot_back(limiter)
    except TimeoutError:
        return False
    return True


def handed_to_the_runner(start: Callable[[], object]) -> tuple[str, object]:
    """What `start` gives the thread runner: what it returned, or the type of what it raised."""
    try:
        return ("returned", start())
    except BaseException as exc:  # noqa: BLE001 - the verdict names whatever it was
        return ("raised", type(exc).__name__)


class TestRunInWorker:
    """`run_in_worker` itself, on both backends: however a call ends, what the caller receives
    holds the call's answer only where the caller receives it."""

    @pytest.fixture(params=["asyncio", "trio"])
    def anyio_backend(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    @pytest.mark.anyio
    @pytest.mark.parametrize("anyio_backend", BACKENDS)
    async def test_a_caller_cancelled_as_its_call_completes_holds_no_answer(
        self, anyio_backend: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The asyncio param is the proof: red before the fix. The trio param is a guard: on
        `main` it was red only in some runs, for the order trio runs its woken tasks in is picked
        at random (`_behind_the_result_on_trio`)."""
        posts = WorkerPosts(anyio_backend, monkeypatch)
        settled = settled_states(monkeypatch)
        call = HeldCall(posts, ANSWER)
        limiter = anyio.CapacityLimiter(1)

        walked = await cancelled_as_it_completes(
            anyio_backend, lambda: run_in_worker(limiter, call), call.held, call.release, posts
        )
        await slot_back(limiter)

        assert settled == ["done"], "the caller was not cancelled as its call completed"
        assert "thread_handoff.py:run_in_worker" in library_frames(walked.caught)
        assert (walked.found, everywhere(walked.caught)) == ([], [])

    @pytest.mark.anyio
    @pytest.mark.parametrize("anyio_backend", BACKENDS)
    async def test_a_call_that_raises_as_its_caller_is_cancelled_is_reached_by_no_frame(
        self, anyio_backend: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The asyncio param is the proof: red before the fix. The trio param is a guard: on
        `main` it was red only in some runs, for the order trio runs its woken tasks in is picked
        at random (`_behind_the_result_on_trio`)."""
        posts = WorkerPosts(anyio_backend, monkeypatch)
        settled = settled_states(monkeypatch)
        call = HeldCall(posts, needled_error())
        limiter = anyio.CapacityLimiter(1)

        walked = await cancelled_as_it_completes(
            anyio_backend, lambda: run_in_worker(limiter, call), call.held, call.release, posts
        )
        await slot_back(limiter)

        assert settled == ["done"], "the caller was not cancelled as its call completed"
        assert (walked.found, everywhere(walked.caught)) == ([], [])

    @pytest.mark.anyio
    async def test_a_caller_cancelled_while_its_call_runs_holds_no_answer_then_or_after(
        self, anyio_backend: str
    ) -> None:
        """Walked at the cancellation, while the thread is still inside the call, and again once
        the thread has ended and its slot is back, the cancellation still held.

        A guard, green before the fix: the runner never carried an abandoned call's outcome. It
        fails if `start` keeps the outcome for a caller that already left."""
        call = HeldCall(None, ANSWER)
        limiter = anyio.CapacityLimiter(1)
        walked = Walked()

        try:
            await abandoned_once_inside(
                call.held, walked.around(lambda: run_in_worker(limiter, call))
            )
        finally:
            call.release()

        await slot_back(limiter)

        assert "thread_handoff.py:run_in_worker" in library_frames(walked.caught)
        assert {
            "when caught": walked.found,
            "once the thread ended": everywhere(walked.caught),
        } == {
            "when caught": [],
            "once the thread ended": [],
        }

    @pytest.mark.anyio
    async def test_a_call_s_error_reaches_its_caller_as_itself_and_nothing_else_holds_it(
        self,
    ) -> None:
        """The caller gets the very error the call raised, its cause and context with it. Only
        that error holds the needle: no frame on its traceback keeps it, or what carried it."""
        error = needled_error()
        chain = (error.__cause__, error.__context__, error.__suppress_context__)
        call = HeldCall(None, error)
        call.release()
        limiter = anyio.CapacityLimiter(1)

        received = await raised_by(lambda: run_in_worker(limiter, call))

        # This frame keeps `error`, and is not on what `raised_by` caught.
        assert (received is error, type(received)) == (True, LookupError)
        assert (received.__cause__, received.__context__, received.__suppress_context__) == chain
        assert "thread_handoff.py:run_in_worker" in library_frames(received)
        assert everywhere(received) == ["(raised):LookupError"]
        assert limiter.borrowed_tokens == 0

    @pytest.mark.anyio
    async def test_a_call_that_raises_what_is_no_exception_reaches_its_caller_and_frees_the_slot(
        self,
    ) -> None:
        """The worker keeps whatever the call raised, `BaseException`s included, for its caller,
        and the token comes back. A guard: it fails if the slot is left running on any path out
        of the call. It no longer fails with `except Exception` once the swap to done is in a
        `finally` (the object then reaches the caller through the runner); the slot's row for
        what is no `Exception` is the one that does."""
        stopped = CallStopped("the call's own stop")
        call = HeldCall(None, stopped)
        call.release()
        limiter = anyio.CapacityLimiter(1)

        received = await raised_whatever(lambda: run_in_worker(limiter, call))

        assert received is stopped
        assert limiter.borrowed_tokens == 0, "the token was never given back"

    @pytest.mark.anyio
    @pytest.mark.parametrize("raises", [True, False], ids=["the call raises", "the call returns"])
    async def test_an_outcome_that_cannot_be_wrapped_reaches_the_waiting_caller_and_frees_the_slot(
        self, raises: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every outcome wrapper fails to build. A call that raised reaches its caller as that
        error itself, for nothing is built on the error path; a call that returned reaches it as
        the wrapper's own failure, never as a value. Either way the token comes back.

        Red at `e31ac46`, both params: the wrapper's failure left `start` with the slot still
        running, so `settle` handed the slot to a thread that had gone and the token stayed
        borrowed. It fails if anything is built on the error path, or if the swap to done is not
        reached on every path out of the call."""
        failures = unbuildable_outcomes(monkeypatch)
        error = needled_error()
        call = HeldCall(None, error if raises else ANSWER)
        call.release()
        limiter = anyio.CapacityLimiter(1)

        received = await raised_whatever(lambda: run_in_worker(limiter, call))

        expected = error if raises else failures[0]
        assert (received is expected, limiter.borrowed_tokens) == (True, 0)

    @pytest.mark.anyio
    @pytest.mark.parametrize("raises", [True, False], ids=["the call raises", "the call returns"])
    async def test_an_outcome_that_cannot_be_wrapped_once_its_caller_left_is_released_once(
        self, raises: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The caller is cancelled while the call runs; the call then ends, and every outcome
        wrapper fails to build. The worker posts the release exactly once, and the token is back.

        Red at `e31ac46`, both params: the wrapper's failure left `start` before the swap, so the
        thread that had been handed the slot never posted its release. It fails if the swap and
        the abandoned release are not reached on every path out of the call."""
        unbuildable_outcomes(monkeypatch)
        posted = posts_counted(monkeypatch)
        released = releases_counted(monkeypatch)
        call = HeldCall(None, needled_error() if raises else ANSWER)
        limiter = anyio.CapacityLimiter(1)

        try:
            await abandoned_once_inside(call.held, lambda: run_in_worker(limiter, call))
        finally:
            call.release()
        back = await token_back(limiter)

        assert {"token back": back, "posted": len(posted), "released": len(released)} == {
            "token back": True,
            "posted": 1,
            "released": 1,
        }

    @pytest.mark.anyio
    async def test_a_call_that_raises_stop_iteration_reaches_its_caller_as_a_runtime_error(
        self,
    ) -> None:
        """A coroutine cannot raise `StopIteration` (PEP 479): `run_in_worker` raises it out of
        `answer`, so the caller gets a `RuntimeError` with the `StopIteration` as its cause, as it
        does on `main`, where the runner carries it. Either way the slot is given back.

        A guard: green on `main` and at the head, and under every mutant tried. It pins what
        both modules do."""
        stopped = StopIteration("the call ran out")
        call = HeldCall(None, stopped)
        call.release()
        limiter = anyio.CapacityLimiter(1)

        received = await raised_whatever(lambda: run_in_worker(limiter, call))

        assert (type(received), received.__cause__ is stopped) == (RuntimeError, True)
        assert limiter.borrowed_tokens == 0, "the token was never given back"

    @pytest.mark.anyio
    async def test_an_answer_of_nothing_answers_nothing(self) -> None:
        """A guard, green before the fix. It fails if a bare `None` answer reads as no outcome in
        the slot, which is an error."""
        limiter = anyio.CapacityLimiter(1)

        assert await run_in_worker(limiter, lambda: None) is None
        assert limiter.borrowed_tokens == 0

    @pytest.mark.anyio
    async def test_a_runner_that_returns_without_running_the_call_is_no_answer_of_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The runner's own return value is never the answer: one that comes back without having
        run the call is refused, and the slot is still given back."""
        limiter = anyio.CapacityLimiter(1)
        ran: list[bool] = []

        async def returned_at_once(*args: object, **kwargs: object) -> None:
            return None

        monkeypatch.setattr(thread_handoff, "run_sync", returned_at_once)

        with pytest.raises(RuntimeError):
            await run_in_worker(limiter, lambda: ran.append(True))

        assert ran == []
        assert limiter.borrowed_tokens == 0


class GapLock:
    """A `_Slot`'s lock which lets the caller leave (`settle`) just before the `at`th acquisition
    made once the call has returned: each gap the thread's side could leave between reading the
    caller's state and keeping the outcome for it."""

    def __init__(self, slot: Any, at: int) -> None:
        self.left = False
        self.returned = False
        self._slot = slot
        self._at = at
        self._count = 0
        self._lock = threading.Lock()

    def __enter__(self) -> None:
        if self.returned and not self.left:
            self._count += 1
            if self._count == self._at:
                self.left = True
                self._slot.settle()
        self._lock.acquire()

    def __exit__(self, *exc_info: object) -> None:
        self._lock.release()


class TestTheSlotOnItsOwn:
    @pytest.mark.anyio
    @pytest.mark.parametrize("at", [1, 2, 3])
    async def test_a_caller_leaving_at_any_point_after_the_call_leaves_no_outcome_kept(
        self, at: int
    ) -> None:
        """The caller leaves before the `at`th acquisition after the call returned, or after the
        thread's side is done if there is none. Either way the slot keeps nothing, and its token
        comes back exactly once.

        A guard, green before the fix: it drives the slot's cell, which `main`'s slot lacks. It
        fails if `settle` leaves the outcome in the cell (`at` 2 and 3), or if `start` keeps it
        for a caller that left (`at` 1)."""
        limiter = anyio.CapacityLimiter(1)
        posted: list[Callable[[], object]] = []
        slot = thread_handoff._Slot(limiter, posted.append)  # pyright: ignore[reportPrivateUsage]
        await limiter.acquire_on_behalf_of(slot)
        lock = GapLock(slot, at)
        slot._lock = lock  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]

        def call() -> object:
            lock.returned = True
            return ANSWER

        slot.hold(call)
        slot.start()
        lock.returned = False  # the thread's side is done: what follows is the caller's
        if not lock.left:
            slot.settle()
        for release in posted:
            release()

        assert not reaches(slot, ANSWER)
        assert limiter.borrowed_tokens == 0

    @pytest.mark.anyio
    @pytest.mark.parametrize("raises", [False, True], ids=["returns a value", "raises an error"])
    async def test_start_returns_nothing_and_answer_gives_the_caller_the_outcome(
        self, raises: bool
    ) -> None:
        """`start` returns `None` and raises nothing, whether the held call returns or raises:
        the thread runner is handed back exactly that, so the outcome is not in what it keeps.
        `answer` then gives the caller that same value, or raises that same error object.

        Deterministic and needs no backend: no thread, no cancellation, the slot on its own. A
        proof of `start`'s return, which the asyncio walk rows only catch through a traceback.
        It fails if `start` returns the call's value as well as keeping it, and if it re-raises
        the call's error as well as keeping it."""
        limiter = anyio.CapacityLimiter(1)
        slot = thread_handoff._Slot(limiter, lambda _callback: None)  # pyright: ignore[reportPrivateUsage]
        await limiter.acquire_on_behalf_of(slot)
        value = object()
        error = needled_error()

        def call() -> object:
            if raises:
                raise error
            return value

        slot.hold(call)
        returned = slot.start()
        assert returned is None, "start must hand the thread runner nothing"

        if raises:
            with pytest.raises(LookupError) as caught:
                slot.answer()
            assert caught.value is error
        else:
            assert slot.answer() is value
        assert limiter.borrowed_tokens == 0

    @pytest.mark.anyio
    @pytest.mark.parametrize("raises", [True, False], ids=["the call raises", "the call returns"])
    async def test_start_hands_the_runner_nothing_when_the_outcome_cannot_be_wrapped(
        self, raises: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every outcome wrapper fails to build. `start` still returns `None` and raises nothing,
        so nothing of the call goes through the thread runner; `answer` then raises the kept
        error: the call's own, or the wrapper's failure for a call that returned.

        Red at `e31ac46`, both params: `start` raised the wrapper's failure to the runner, its
        context the call's own error. It fails if anything is built on the error path, or if
        `start` re-raises what it kept."""
        failures = unbuildable_outcomes(monkeypatch)
        limiter = anyio.CapacityLimiter(1)
        slot = thread_handoff._Slot(limiter, lambda _callback: None)  # pyright: ignore[reportPrivateUsage]
        await limiter.acquire_on_behalf_of(slot)
        error = needled_error()

        def call() -> object:
            if raises:
                raise error
            return ANSWER

        slot.hold(call)
        handed = handed_to_the_runner(slot.start)
        assert handed == ("returned", None), "start must hand the thread runner nothing"

        with pytest.raises((LookupError, MemoryError)) as caught:
            slot.answer()
        assert caught.value is (error if raises else failures[0])
        assert limiter.borrowed_tokens == 0

    @pytest.mark.anyio
    async def test_start_keeps_what_is_no_exception_and_hands_the_runner_nothing(self) -> None:
        """A call that raises what is no `Exception`: `start` keeps it and returns `None`, and
        `answer` raises that same object.

        A guard, green at `e31ac46`. It fails with `except Exception` in `start`, which then
        raises the object to the runner (`run_in_worker`'s row for it stays green once the swap
        to done is in a `finally`: the object still reaches the caller and the token comes back,
        by way of the runner)."""
        limiter = anyio.CapacityLimiter(1)
        slot = thread_handoff._Slot(limiter, lambda _callback: None)  # pyright: ignore[reportPrivateUsage]
        await limiter.acquire_on_behalf_of(slot)
        stopped = CallStopped("the call's own stop")

        def call() -> object:
            raise stopped

        slot.hold(call)
        assert handed_to_the_runner(slot.start) == ("returned", None)

        with pytest.raises(CallStopped) as caught:
            slot.answer()
        assert (caught.value is stopped, limiter.borrowed_tokens) == (True, 0)

    @pytest.mark.anyio
    async def test_an_exception_the_call_returns_is_answered_as_a_value(self) -> None:
        """A call that returns an exception object, not raises it: the caller is given it back,
        and nothing is raised.

        A guard, green at `e31ac46`. It fails if a returned value is kept unwrapped, for then an
        exception object kept reads as the error the call raised."""
        limiter = anyio.CapacityLimiter(1)
        slot = thread_handoff._Slot(limiter, lambda _callback: None)  # pyright: ignore[reportPrivateUsage]
        await limiter.acquire_on_behalf_of(slot)
        returned = needled_error()

        slot.hold(lambda: returned)
        slot.start()

        assert (slot.answer() is returned, limiter.borrowed_tokens) == (True, 0)

    def test_the_wrapper_of_a_returned_value_has_no_instance_dictionary(self) -> None:
        """A wrapper with an instance dictionary allocates it inside its own `__init__` on Python
        3.10. If that allocation fails, the `__init__` frame, and with it the call's value, is on
        the traceback of the error the waiting caller receives. Slots take that allocation away; the
        next row takes away the other one, a call.

        Red at `21d9284`. It fails if `slots=True` is dropped from `_Returned`."""
        wrapper = thread_handoff._Returned(ANSWER)  # pyright: ignore[reportPrivateUsage]

        assert (wrapper.value is ANSWER, hasattr(wrapper, "__dict__")) == (True, False)

    def test_building_the_wrapper_of_a_returned_value_makes_no_call(self) -> None:
        """The wrapper's `__init__` is one store into a slot. A call inside it (a frozen
        dataclass sets its field through `object.__setattr__`) can allocate its arguments, and an
        allocation that fails there leaves from inside `__init__`, whose frame holds the call's
        value.

        Red at `bb3a914`. It fails if `_Returned` is frozen, or is given an `__init__` that
        makes a call."""
        init = thread_handoff._Returned.__init__  # pyright: ignore[reportPrivateUsage]

        assert [step.opname for step in dis.get_instructions(init) if "CALL" in step.opname] == []
