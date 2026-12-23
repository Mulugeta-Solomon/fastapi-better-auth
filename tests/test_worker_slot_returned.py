"""A worker thread's slot comes back when a caller leaves as it takes one or as its answer is handed
over, and no frame names the call.

`run_in_worker` takes one of its limiter's tokens for each call, and the token is given back once
the call has ended. These rows cancel the caller, or put an error, as the token is taken, as the
caller takes the answer and as the token is given back. The caller gets that cancellation or that
error, the token is back, given back once, and the next lookup is answered. A row for the worker
thread puts an error in whatever function it enters once the call has returned: it enters none,
and the caller gets the rows.

The last rows read this package's frames while the call runs, and while its caller takes the
answer. The call is a `partial` of the lookup's parameters, so a frame with a name for it shows
the session token to whatever reads the frame.
"""

from __future__ import annotations

import asyncio
import dataclasses
import pathlib
import sys
import threading
from collections.abc import AsyncIterator, Callable
from types import FunctionType
from typing import Any

import anyio
import anyio.lowlevel
import pytest

from fastapi_better_auth import SyncStoreAdapter
from fastapi_better_auth._internal.stores import thread_handoff
from fastapi_better_auth._internal.stores.thread_handoff import run_in_worker
from tests.deadlines import GUARD
from tests.emit_frames import function_of, is_library, library_locals
from tests.planted import Planted
from tests.refusal_frames import holding, reaches
from tests.stores import SESSION_ID, TOKEN, StoreFixture
from tests.test_handoff_outcome_frames import Walked, everywhere, raised_whatever

SLOT = thread_handoff._Slot  # pyright: ignore[reportPrivateUsage]


@pytest.fixture
async def store(tmp_path: pathlib.Path) -> AsyncIterator[SyncStoreAdapter]:
    """A connected adapter with one slot: losing it would leave none for the next lookup."""
    fixture = StoreFixture(tmp_path, "sync")
    built, _ = fixture(store_options={"max_concurrency": 1})
    assert isinstance(built, SyncStoreAdapter)
    await built.connect()
    yield built
    await fixture.aclose()


def limiter_of(store: SyncStoreAdapter) -> anyio.CapacityLimiter:
    return store._get_limiter()  # pyright: ignore[reportPrivateUsage]


def given_back(limiter: anyio.CapacityLimiter, patch: pytest.MonkeyPatch) -> list[object]:
    """Whoever gives one of `limiter`'s tokens back, once for each time."""
    seen: list[object] = []
    owner = type(limiter)
    original = owner.release_on_behalf_of

    def release_on_behalf_of(self: anyio.CapacityLimiter, borrower: object) -> None:
        if self is limiter:
            seen.append(borrower)
        original(self, borrower)

    patch.setattr(owner, "release_on_behalf_of", release_on_behalf_of)
    return seen


def fails_once(patch: pytest.MonkeyPatch, name: str, error: BaseException) -> None:
    """The first call of the slot's method `name` raises before its first line."""
    original = getattr(SLOT, name)
    left = [error]

    def method(slot: Any, *args: Any) -> Any:
        if left:
            raise left.pop()
        return original(slot, *args)

    patch.setattr(SLOT, name, method)


def limiter_fails_once(
    limiter: anyio.CapacityLimiter,
    patch: pytest.MonkeyPatch,
    error: BaseException,
    *,
    taken: bool,
) -> None:
    """The first release raises `error`: before the token is back (`taken`), or just after."""
    owner = type(limiter)
    original = owner.release_on_behalf_of
    left = [error]

    def release_on_behalf_of(self: anyio.CapacityLimiter, borrower: object) -> None:
        fails = self is limiter and bool(left)
        if not (fails and taken):
            original(self, borrower)
        if fails:
            raise left.pop()

    patch.setattr(owner, "release_on_behalf_of", release_on_behalf_of)


async def raised_by(store: SyncStoreAdapter) -> BaseException | None:
    try:
        with anyio.fail_after(GUARD):
            await store.fetch_session_by_token(TOKEN)
    except (Planted, MemoryError, RecursionError) as error:
        return error
    return None


def in_our_frames(error: BaseException) -> list[str]:
    """Every local of this package's frames on `error` that reaches the session token or the row."""
    ours = library_locals(error)
    found = [where for needle in (TOKEN, SESSION_ID) for where in holding(error, needle)]
    return [where for where in found if where in ours]


async def serves_again(store: SyncStoreAdapter) -> bool:
    with anyio.fail_after(GUARD):
        found = await store.fetch_session_by_token(TOKEN)
    return found is not None and found.payload["id"] == SESSION_ID


@pytest.mark.anyio
@pytest.mark.parametrize("kind", [Planted, MemoryError, RecursionError])
@pytest.mark.parametrize("name", ["answer", "_release", "the limiter", "the limiter, after"])
async def test_the_token_is_back_when_the_caller_s_side_fails_once(
    store: SyncStoreAdapter,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    kind: type[BaseException],
) -> None:
    """The call has returned its rows. Taking them out fails, or giving the token back does. No
    frame of this package on the error has the rows, or the parameters they were read with."""
    limiter = limiter_of(store)
    releases = given_back(limiter, monkeypatch)
    error = kind()
    if name.startswith("the limiter"):
        limiter_fails_once(limiter, monkeypatch, error, taken=name == "the limiter")
    else:
        fails_once(monkeypatch, name, error)

    raised = await raised_by(store)

    assert raised is error
    assert (limiter.borrowed_tokens, len(releases)) == (0, 1)
    assert in_our_frames(error) == []
    assert await serves_again(store)


# ---------------------------------------------------------------- a caller that leaves early


def leaves_as_it_takes_a_token(
    limiter: anyio.CapacityLimiter, patch: pytest.MonkeyPatch, leave: Callable[[], object]
) -> None:
    """The caller is cancelled as it takes a free token of `limiter`'s, whose own `acquire` then
    does what anyio's did on asyncio before 4.16: it gives back the token of the running task,
    which holds none, and not the borrower's."""
    owner = type(limiter)
    take = owner.acquire_on_behalf_of_nowait

    def acquire_on_behalf_of_nowait(self: anyio.CapacityLimiter, borrower: object) -> None:
        take(self, borrower)
        if self is limiter:
            leave()

    async def acquire_on_behalf_of(self: anyio.CapacityLimiter, borrower: object) -> None:
        self.acquire_on_behalf_of_nowait(borrower)
        try:
            await anyio.lowlevel.checkpoint()
        except BaseException:
            self.release()
            raise

    patch.setattr(owner, "acquire_on_behalf_of_nowait", acquire_on_behalf_of_nowait)
    patch.setattr(owner, "acquire_on_behalf_of", acquire_on_behalf_of)


@pytest.mark.anyio
async def test_a_caller_cancelled_as_it_takes_a_free_token_gives_it_back(
    store: SyncStoreAdapter, anyio_backend_name: str
) -> None:
    """On asyncio by the task's own `cancel`, as `asyncio.timeout` and `wait_for` cancel. The
    caller leaves with its cancellation, the thread runner is never asked, the token is back."""
    limiter = limiter_of(store)
    left: list[BaseException] = []
    asked: list[bool] = []
    run_sync = thread_handoff.run_sync

    async def runner(*args: Any, **options: Any) -> Any:
        asked.append(True)
        return await run_sync(*args, **options)

    async def caller() -> None:
        with anyio.CancelScope() as scope:
            task = asyncio.current_task() if anyio_backend_name == "asyncio" else None
            leaves_as_it_takes_a_token(limiter, patch, task.cancel if task else scope.cancel)
            try:
                await store.fetch_session_by_token(TOKEN)
            except BaseException as error:  # noqa: BLE001 - the row is about what leaves
                left.append(error)

    with pytest.MonkeyPatch.context() as patch, anyio.fail_after(GUARD):
        patch.setattr(thread_handoff, "run_sync", runner)
        releases = given_back(limiter, patch)
        async with anyio.create_task_group() as group:
            group.start_soon(caller)

    assert [type(error) for error in left] == [anyio.get_cancelled_exc_class()]
    assert (limiter.borrowed_tokens, len(releases), asked) == (0, 1, [])
    assert in_our_frames(left[0]) == []
    assert await serves_again(store)


@pytest.mark.anyio
async def test_a_wait_that_fails_once_it_has_the_token_gives_it_back(
    store: SyncStoreAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one token is taken, so the lookup waits for it; the wait gets it, and then raises."""
    limiter = limiter_of(store)
    owner = type(limiter)
    acquire = owner.acquire_on_behalf_of
    error = Planted()

    async def acquire_on_behalf_of(self: anyio.CapacityLimiter, borrower: object) -> None:
        await acquire(self, borrower)
        if self is limiter:
            raise error

    raised: list[BaseException | None] = []

    async def caller() -> None:
        raised.append(await raised_by(store))

    limiter.acquire_on_behalf_of_nowait(limiter)
    with monkeypatch.context() as patch:
        patch.setattr(owner, "acquire_on_behalf_of", acquire_on_behalf_of)
        async with anyio.create_task_group() as group:
            group.start_soon(caller)
            await anyio.wait_all_tasks_blocked()
            assert limiter.statistics().tasks_waiting == 1, "the lookup is not waiting"
            limiter.release_on_behalf_of(limiter)

    assert raised == [error]
    assert limiter.borrowed_tokens == 0
    assert await serves_again(store)


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["trio"])
async def test_a_lookup_waits_for_a_full_limiter_whatever_a_refused_try_would_raise(
    store: SyncStoreAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On trio, older versions of anyio let trio's own `WouldBlock` out of the call that takes a
    token without waiting, and it is no `anyio.WouldBlock`."""
    import trio

    limiter = limiter_of(store)
    take = type(limiter).acquire_on_behalf_of_nowait

    def acquire_on_behalf_of_nowait(self: anyio.CapacityLimiter, borrower: object) -> None:
        try:
            take(self, borrower)
        except anyio.WouldBlock:
            raise trio.WouldBlock from None

    limiter.acquire_on_behalf_of_nowait(limiter)
    monkeypatch.setattr(type(limiter), "acquire_on_behalf_of_nowait", acquire_on_behalf_of_nowait)
    served: list[bool] = []

    async def caller() -> None:
        served.append(await serves_again(store))

    async with anyio.create_task_group() as group:
        group.start_soon(caller)
        await anyio.wait_all_tasks_blocked()
        assert limiter.statistics().tasks_waiting == 1, "the lookup is not waiting"
        limiter.release_on_behalf_of(limiter)

    assert (served, limiter.borrowed_tokens) == ([True], 0)


@pytest.mark.anyio
async def test_a_lookup_queues_behind_one_that_waits_though_a_token_is_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A waiter already told of a token has not taken it on every version of anyio, so a free token
    is not proof that nobody comes first: with anybody waiting, the lookup waits its turn."""
    limiter = anyio.CapacityLimiter(1)
    owner = type(limiter)
    statistics, acquire = owner.statistics, owner.acquire_on_behalf_of
    waited: list[object] = []

    def one_waiting(self: anyio.CapacityLimiter) -> anyio.CapacityLimiterStatistics:
        return dataclasses.replace(statistics(self), tasks_waiting=1)

    async def acquire_on_behalf_of(self: anyio.CapacityLimiter, borrower: object) -> None:
        if self is limiter:
            waited.append(borrower)
        await acquire(self, borrower)

    monkeypatch.setattr(owner, "statistics", one_waiting)
    monkeypatch.setattr(owner, "acquire_on_behalf_of", acquire_on_behalf_of)

    assert await run_in_worker(limiter, lambda: "the answer") == "the answer"
    assert (len(waited), limiter.borrowed_tokens) == (1, 0)


class HeldAsItIsTakenOut(list[Any]):
    """The slot's held call, which the worker thread waits to take out until it is let go."""

    def __init__(self) -> None:
        super().__init__()
        self.reached = threading.Event()
        self.released = threading.Event()

    def pop(self, *args: Any) -> Any:
        self.reached.set()
        assert self.released.wait(GUARD)
        return super().pop(*args)


@pytest.mark.anyio
async def test_a_caller_that_leaves_before_the_thread_takes_the_call_out_leaves_it_nowhere(
    store: SyncStoreAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The thread has said it runs the call, and has not taken it out. The slot, which the thread
    runner's frames on the cancellation reach, lets the call go; it never runs."""
    limiter = limiter_of(store)
    releases = given_back(limiter, monkeypatch)
    calls = HeldAsItIsTakenOut()
    hold = SLOT.hold
    ran: list[bool] = []
    held: list[bool] = []

    def held_here(slot: Any, call: Any) -> None:
        slot._calls = calls
        hold(slot, call)
        held.append(reaches(slot, TOKEN))

    def queried(statement: Any, params: Any) -> Any:
        del statement, params
        ran.append(True)

    monkeypatch.setattr(SLOT, "hold", held_here)
    monkeypatch.setattr(store, "_queried", queried)
    walked = Walked()

    try:
        with anyio.fail_after(GUARD):
            async with anyio.create_task_group() as group:
                group.start_soon(walked.around(lambda: store.fetch_session_by_token(TOKEN)))
                while not calls.reached.is_set():
                    await anyio.sleep(0.001)
                group.cancel_scope.cancel()
        while_held = limiter.borrowed_tokens
    finally:
        calls.released.set()
    with anyio.fail_after(GUARD):
        while limiter.borrowed_tokens:
            await anyio.sleep(0.001)

    assert (held, walked.found, everywhere(walked.caught)) == ([True], [], [])
    assert (ran, while_held, len(releases)) == ([], 1, 1)


# ---------------------------------------------------------------- the worker thread's side


def fails_on_the_thread_once_the_call_ended(
    store: SyncStoreAdapter, patch: pytest.MonkeyPatch, error: BaseException
) -> threading.Event:
    """Any function of the module, or method of the slot's, that the worker thread enters after its
    call has returned raises `error` before its first line. The event is set when the call returns."""
    ended = threading.Event()
    worker: list[int] = []
    queried = store._queried  # pyright: ignore[reportPrivateUsage]

    def call(statement: Any, params: Any) -> Any:
        rows = queried(statement, params)
        worker.append(threading.get_ident())
        ended.set()
        return rows

    def guarded(original: Callable[..., Any]) -> Callable[..., Any]:
        def function(*args: Any) -> Any:
            if threading.get_ident() in worker:
                raise error
            return original(*args)

        return function

    patch.setattr(store, "_queried", call)
    for owner in (SLOT, thread_handoff):
        for name, each in vars(owner).copy().items():
            if isinstance(each, FunctionType) and each.__module__ == thread_handoff.__name__:
                patch.setattr(owner, name, guarded(each))
    return ended


@pytest.mark.anyio
async def test_the_thread_keeps_the_outcome_without_entering_another_function(
    store: SyncStoreAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Between the call's return and the slot being done, the thread enters no function of this
    module, whose frame there might be no memory for: the caller waiting gets the rows."""
    limiter = limiter_of(store)
    releases = given_back(limiter, monkeypatch)
    ended = fails_on_the_thread_once_the_call_ended(store, monkeypatch, Planted())

    raised = await raised_by(store)

    assert ended.is_set()
    assert (raised, limiter.borrowed_tokens, len(releases)) == (None, 0, 1)


@pytest.mark.anyio
async def test_a_call_s_own_error_gives_the_token_back_once(
    store: SyncStoreAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing fails in the hand-over: the call raises, and its caller gets that same object."""
    limiter = limiter_of(store)
    releases = given_back(limiter, monkeypatch)
    error = Planted()

    def queried(statement: Any, params: Any) -> Any:
        raise error

    monkeypatch.setattr(store, "_queried", queried)

    assert await raised_by(store) is error
    assert (error.__cause__, error.__context__) == (None, None)
    assert (limiter.borrowed_tokens, len(releases)) == (0, 1)


@pytest.mark.anyio
async def test_a_runner_that_returns_while_the_call_runs_leaves_the_token_with_the_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """There is no outcome to take yet, so the caller gets an error. The token stays taken until
    the call has ended, and is then given back once."""
    call = Bearing("waits")
    limiter = anyio.CapacityLimiter(1)
    releases = given_back(limiter, monkeypatch)
    threads: list[threading.Thread] = []

    async def returned_early(start: Callable[[], None], **options: object) -> None:
        threads.append(threading.Thread(target=start))
        threads[0].start()
        while not call.entered.is_set():
            await anyio.sleep(0.001)

    monkeypatch.setattr(thread_handoff, "run_sync", returned_early)

    try:
        with anyio.fail_after(GUARD), pytest.raises(RuntimeError, match="without the call's"):
            await run_in_worker(limiter, call)
        while_it_ran = limiter.borrowed_tokens
    finally:
        call.released.set()
        for thread in threads:
            thread.join(GUARD)
    with anyio.fail_after(GUARD):
        while limiter.borrowed_tokens:
            await anyio.sleep(0.001)

    assert (while_it_ran, len(releases)) == (1, 1)


class Untaken:
    """A lock nobody may take."""

    def __enter__(self) -> None:
        raise AssertionError("the caller took the slot's lock to take its answer")

    def __exit__(self, *exc_info: object) -> None:
        raise AssertionError("never entered")


@pytest.mark.anyio
async def test_the_answer_is_taken_out_of_the_slot_without_the_lock() -> None:
    """An error there is followed by `settle`, on the event loop, which waits for the lock. The
    slot keeps nothing of what it answered."""
    limiter = anyio.CapacityLimiter(1)
    slot = SLOT(limiter, lambda _callback: None)
    await limiter.acquire_on_behalf_of(slot)
    slot.hold(lambda: TOKEN)
    slot.start()
    slot._lock = Untaken()  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]

    assert reaches(slot, TOKEN)
    answered = slot.answer() == TOKEN

    assert (answered, limiter.borrowed_tokens, reaches(slot, TOKEN)) == (True, 0, False)


@pytest.mark.anyio
async def test_a_slot_started_again_runs_nothing_and_keeps_its_answer() -> None:
    """A slot is started once: a second start is refused, as a withdrawn one is."""
    limiter = anyio.CapacityLimiter(1)
    slot = SLOT(limiter, lambda _callback: None)
    await limiter.acquire_on_behalf_of(slot)
    slot.hold(lambda: "the answer")
    slot.start()

    with pytest.raises(thread_handoff.AbandonedBeforeStartError):
        slot.start()

    assert (slot.answer(), limiter.borrowed_tokens) == ("the answer", 0)


# ---------------------------------------------------------------- no frame has a name for the call


def naming(frame: Any, needle: str) -> list[str]:
    """Every local of this package's frames, from `frame` outwards, that reaches `needle`."""
    found: list[str] = []
    while frame is not None:
        if is_library(frame):
            held = [name for name, value in frame.f_locals.items() if reaches(value, needle)]
            found += [f"{function_of(frame)}.{name}" for name in held]
        frame = frame.f_back
    return found


@pytest.mark.anyio
async def test_the_thread_s_frame_has_no_name_for_the_call_while_it_runs(
    store: SyncStoreAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the frame does not hold while the call runs, it does not hold as the call's error
    passes through it, when another request may be logging the same error object."""
    queried = store._queried  # pyright: ignore[reportPrivateUsage]
    ran: list[bool] = []
    found: list[str] = []

    def call(statement: Any, params: Any) -> Any:
        ran.append(reaches(params, TOKEN))
        found.extend(naming(sys._getframe(1), TOKEN))  # pyright: ignore[reportPrivateUsage]
        return queried(statement, params)

    monkeypatch.setattr(store, "_queried", call)

    assert await serves_again(store)
    assert (ran, found) == ([True], [])


class Bearing:
    """A call that carries the needle, and answers, raises, or waits to be let go."""

    def __init__(self, does: str) -> None:
        self.needle = TOKEN
        self.does = does
        self.entered = threading.Event()
        self.released = threading.Event()

    def __call__(self) -> None:
        self.entered.set()
        if self.does == "waits":
            assert self.released.wait(GUARD)
        if self.does == "raises":
            raise Planted


@pytest.mark.anyio
@pytest.mark.parametrize("does", ["answers", "raises", "waits"])
async def test_the_caller_s_frame_has_no_name_for_the_call_once_the_slot_holds_it(
    does: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read as the caller takes the answer, and as it settles when it leaves with an error."""
    found: dict[str, list[str]] = {}

    def reading(name: str) -> None:
        original = getattr(SLOT, name)

        def method(slot: Any) -> Any:
            found[name] = naming(sys._getframe(1), TOKEN)  # pyright: ignore[reportPrivateUsage]
            return original(slot)

        monkeypatch.setattr(SLOT, name, method)

    reading("answer")
    reading("settle")
    call = Bearing(does)
    assert reaches(call, TOKEN)
    limiter = anyio.CapacityLimiter(1)

    async def caller() -> None:
        try:
            await run_in_worker(limiter, call)
        except Planted:
            assert does == "raises"

    try:
        with anyio.fail_after(GUARD):
            async with anyio.create_task_group() as group:
                group.start_soon(caller)
                while does == "waits" and not call.entered.is_set():
                    await anyio.sleep(0.001)
                if does == "waits":
                    group.cancel_scope.cancel()
    finally:
        call.released.set()
    with anyio.fail_after(GUARD):
        while limiter.borrowed_tokens:
            await anyio.sleep(0.001)

    assert found
    assert [each for each in found.values() if each] == []


@pytest.mark.anyio
async def test_the_caller_s_frame_lets_its_slot_go_when_settling_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The slot still holds the call then, so a frame that kept the slot would lead to it."""
    error = MemoryError()
    slots: list[object] = []

    async def no_thread(*args: object, **options: object) -> None:
        raise Planted

    def settle(slot: object) -> None:
        slots.append(slot)
        raise error

    monkeypatch.setattr(thread_handoff, "run_sync", no_thread)
    monkeypatch.setattr(SLOT, "settle", settle)
    limiter = anyio.CapacityLimiter(1)

    raised = await raised_whatever(lambda: run_in_worker(limiter, Bearing("answers")))

    assert (raised is error, [reaches(slot, TOKEN) for slot in slots]) == (True, [True])
    assert "thread_handoff.py:run_in_worker.slot" in library_locals(raised)
    assert in_our_frames(raised) == []
