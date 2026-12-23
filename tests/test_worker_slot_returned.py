"""A worker thread's slot comes back when handing the answer over fails, and no frame names the call.

`run_in_worker` takes one of its limiter's tokens for each call, and the token is given back once
the call has ended. These rows put an error where the answer is handed over: as the caller takes
it, as the token is given back, and on the worker thread once the call has returned. The caller
then gets that error, the token is back, given back once, and the next lookup is answered.

The last rows read this package's frames while the call runs, and while its caller takes the
answer. The call is a `partial` of the lookup's parameters, so a frame with a name for it shows
the session token to whatever reads the frame.
"""

from __future__ import annotations

import pathlib
import sys
import threading
from collections.abc import AsyncIterator, Callable
from types import FunctionType
from typing import Any

import anyio
import pytest

from fastapi_better_auth import SyncStoreAdapter
from fastapi_better_auth._internal.stores import thread_handoff
from fastapi_better_auth._internal.stores.thread_handoff import run_in_worker
from tests.deadlines import GUARD
from tests.emit_frames import function_of, is_library
from tests.planted import Planted
from tests.refusal_frames import reaches
from tests.stores import SESSION_ID, TOKEN, StoreFixture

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
    """The call has returned its rows. Taking them out fails, or giving the token back does."""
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
    assert await serves_again(store)


def fails_on_the_thread_once_the_call_ended(
    store: SyncStoreAdapter, patch: pytest.MonkeyPatch, error: BaseException
) -> threading.Event:
    """Any method of the slot's that the worker thread enters after its call has returned raises
    `error` before its first line. The event is set when the call returns."""
    ended = threading.Event()
    worker: list[int] = []
    queried = store._queried  # pyright: ignore[reportPrivateUsage]

    def call(statement: Any, params: Any) -> Any:
        rows = queried(statement, params)
        worker.append(threading.get_ident())
        ended.set()
        return rows

    def guarded(original: Callable[..., Any]) -> Callable[..., Any]:
        def method(slot: Any, *args: Any) -> Any:
            if threading.get_ident() in worker:
                raise error
            return original(slot, *args)

        return method

    patch.setattr(store, "_queried", call)
    for name, method in vars(SLOT).copy().items():
        if isinstance(method, FunctionType) and name != "__init__":
            patch.setattr(SLOT, name, guarded(method))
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
    """Its call was taken out when it ran, so a second start is refused as a withdrawn one is."""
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

    assert await store.fetch_session_by_token(TOKEN) is not None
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
