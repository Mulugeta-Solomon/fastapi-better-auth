"""The lock a key-set fetch and the readiness probe take their turns under: newest, then oldest.

`test_key_set_and_probe_turn.py` proves what the order is for; this pins the primitive on both anyio
backends. Hand-overs go to the newest waiter and to the oldest in turn, so a waiter with `k` older
ones ahead holds the lock by hand-over `2 * (k + 1)`, whoever arrives after it. A waiter cancelled
just as it is handed the turn passes it on, and that hand-over counts. Every wait is on an event or
bounded by `GUARD`.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import anyio
import anyio.abc
import anyio.lowlevel
import pytest

from fastapi_better_auth._internal.newest_first import NewestThenOldestLock
from tests.deadlines import GUARD


class CountedLock(NewestThenOldestLock):
    """The lock itself, counting every turn it hands to a waiter."""

    __slots__ = ("handed_over",)

    def __init__(self) -> None:
        super().__init__()
        self.handed_over = 0

    def release(self) -> None:
        self.handed_over += 1 if self.waiting else 0
        super().release()


class Line:
    """Waiters of one lock: `served` says who held it, and at which hand-over."""

    def __init__(self, newcomers: int = 0) -> None:
        self.lock = CountedLock()
        self.served: dict[str, int] = {}
        self.scopes: dict[str, anyio.CancelScope] = {}
        self.cut_at: tuple[int, str] | None = None
        """Which hand-over's holder cancels whom just before it releases, with no checkpoint between."""
        self._newcomers = newcomers
        self._group: anyio.abc.TaskGroup | None = None

    @asynccontextmanager
    async def held(self) -> AsyncGenerator[None, None]:
        """The lock is held while waiters join; it is released, and all of them served, after."""
        with anyio.fail_after(GUARD):
            async with anyio.create_task_group() as self._group:
                await self.lock.acquire()
                yield
                self.lock.release()

    async def join(self, name: str) -> None:
        assert self._group is not None
        self.scopes[name] = anyio.CancelScope()
        self._group.start_soon(self._wait, name)
        before = self.lock.waiting
        while self.lock.waiting == before:
            await anyio.lowlevel.checkpoint()

    async def newcomer(self) -> None:
        """One more waiter, as long as there are any left to come."""
        if self._newcomers:
            self._newcomers -= 1
            await self.join(f"newcomer-{self._newcomers}")

    async def _wait(self, name: str) -> None:
        with self.scopes[name]:
            async with self.lock:
                self.served[name] = self.lock.handed_over
                await self.newcomer()
                if self.cut_at is not None and self.cut_at[0] == self.lock.handed_over:
                    self.scopes[self.cut_at[1]].cancel()


async def free_again(lock: NewestThenOldestLock) -> None:
    """Take and give back the lock, or fail the test if it is still held."""
    assert lock.waiting == 0
    with anyio.fail_after(GUARD):
        async with lock:
            pass


async def in_line(lock: NewestThenOldestLock, count: int) -> None:
    while lock.waiting != count:
        await anyio.lowlevel.checkpoint()


def starve_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """The next look at which task is running fails to allocate its answer; the one after does not."""
    real = anyio.get_current_task

    def starved() -> anyio.TaskInfo:
        monkeypatch.setattr(anyio, "get_current_task", real)
        raise MemoryError

    monkeypatch.setattr(anyio, "get_current_task", starved)


def test_it_is_built_outside_any_event_loop() -> None:
    """Verifiers are built in synchronous setup, before the loop exists."""
    assert NewestThenOldestLock().waiting == 0


@pytest.mark.anyio
async def test_one_holder_at_a_time() -> None:
    lock = NewestThenOldestLock()
    inside = peak = 0

    async def hold() -> None:
        nonlocal inside, peak
        async with lock:
            inside += 1
            peak = max(peak, inside)
            await anyio.wait_all_tasks_blocked()
            inside -= 1

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            for _ in range(3):
                group.start_soon(hold)
    assert peak == 1


@pytest.mark.anyio
async def test_the_turn_goes_to_the_newest_waiter_and_to_the_oldest_in_turn() -> None:
    line = Line()
    async with line.held():
        for name in ("first", "second", "third", "fourth", "fifth"):
            await line.join(name)
        assert line.lock.waiting == 5
    assert list(line.served) == ["fifth", "first", "fourth", "second", "third"]
    await free_again(line.lock)


@pytest.mark.anyio
async def test_each_line_starts_with_its_newest_waiter() -> None:
    """The line before ended after one hand-over; what it would have done next is forgotten."""
    line = Line()
    for names in (["alone"], ["older", "newer"]):
        async with line.held():
            for name in names:
                await line.join(name)
    assert list(line.served) == ["alone", "newer", "older"]


@pytest.mark.anyio
@pytest.mark.parametrize("older", [0, 1, 2, 5])
async def test_a_waiter_holds_it_within_a_number_of_hand_overs_set_by_who_is_older(
    older: int,
) -> None:
    """A newcomer joins while each holder has the turn, so the newest is always somebody else: the
    worst case, and it takes exactly the number the lock promises."""
    promised = 2 * (older + 1)
    line = Line(newcomers=promised * 3)
    async with line.held():
        for index in range(older):
            await line.join(f"older-{index}")
        await line.join("waiter")
        await line.newcomer()
    assert line.served["waiter"] == promised, line.served
    await free_again(line.lock)


@pytest.mark.anyio
async def test_the_newest_cancelled_as_it_is_handed_the_turn_passes_it_to_the_oldest() -> None:
    line = Line(newcomers=6)
    async with line.held():
        await line.join("waiter")
        await line.join("leaving")
        line.scopes["leaving"].cancel()
    assert line.scopes["leaving"].cancelled_caught
    assert "leaving" not in line.served
    assert line.served["waiter"] == 2, line.served
    await free_again(line.lock)


@pytest.mark.anyio
async def test_the_oldest_cancelled_as_it_is_handed_the_turn_passes_it_to_the_newest() -> None:
    """The one behind it had one older waiter ahead, so it holds the lock by the fourth hand-over:
    the newest, the one that left, the newest again, and then it."""
    line = Line(newcomers=6)
    async with line.held():
        await line.join("leaving")
        await line.join("waiter")
        await line.newcomer()
        line.cut_at = (1, "leaving")
    assert line.scopes["leaving"].cancelled_caught
    assert "leaving" not in line.served
    assert list(line.served)[:3] == ["newcomer-5", "newcomer-4", "waiter"]
    assert line.served["waiter"] == 4, line.served
    await free_again(line.lock)


@pytest.mark.anyio
@pytest.mark.parametrize("turn", ["newest", "oldest"])
async def test_a_turn_handed_to_the_last_waiter_as_it_leaves_is_free_again(turn: str) -> None:
    lock = NewestThenOldestLock()
    leaving = anyio.CancelScope()

    async def waits(scope: anyio.CancelScope) -> None:
        with scope:
            async with lock:
                await anyio.wait_all_tasks_blocked()

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            await lock.acquire()
            group.start_soon(waits, leaving)
            await anyio.wait_all_tasks_blocked()
            if turn == "oldest":
                group.start_soon(taken_then, lock, leaving)
                await anyio.wait_all_tasks_blocked()
            else:
                leaving.cancel()
            lock.release()
    assert leaving.cancelled_caught
    await free_again(lock)


async def taken_then(lock: NewestThenOldestLock, leaving: anyio.CancelScope) -> None:
    """Hold the turn, then cancel a waiter and hand over in one step, with no checkpoint between."""
    async with lock:
        leaving.cancel()


@pytest.mark.anyio
async def test_a_waiter_cancelled_while_it_waits_leaves_the_line() -> None:
    line = Line()
    async with line.held():
        for name in ("first", "leaves", "last"):
            await line.join(name)
        line.scopes["leaves"].cancel()
        await anyio.wait_all_tasks_blocked()
        assert line.lock.waiting == 2
    assert list(line.served) == ["last", "first"]
    await free_again(line.lock)


@pytest.mark.anyio
async def test_waiters_join_in_the_order_they_came() -> None:
    """The checkpoint before the turn is asked for costs each the same one pass of the loop."""
    lock = NewestThenOldestLock()
    order: list[int] = []

    async def take(index: int) -> None:
        async with lock:
            order.append(index)

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            await lock.acquire()
            for index in range(4):
                group.start_soon(take, index)
                await anyio.lowlevel.checkpoint()
            await anyio.wait_all_tasks_blocked()
            lock.release()
    assert order == [3, 0, 2, 1]


@pytest.mark.anyio
async def test_taking_a_free_turn_lets_other_tasks_run() -> None:
    """The second time at the latest: trio runs the tasks of one pass in any order."""
    lock = NewestThenOldestLock()
    ran: list[bool] = []

    async def other() -> None:
        ran.append(True)

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            group.start_soon(other)
            for _ in range(2):
                async with lock:
                    pass
            assert ran == [True]


@pytest.mark.anyio
async def test_a_cancellation_that_came_first_takes_no_turn() -> None:
    lock = NewestThenOldestLock()
    with anyio.fail_after(GUARD), anyio.CancelScope() as gone:
        gone.cancel()
        await lock.acquire()
    assert gone.cancelled_caught
    await free_again(lock)


@pytest.mark.anyio
async def test_without_waiting_it_takes_a_free_turn_and_no_other() -> None:
    lock = NewestThenOldestLock()
    lock.acquire_nowait()
    with pytest.raises(anyio.WouldBlock):
        lock.acquire_nowait()
    lock.release()
    await free_again(lock)


@pytest.mark.anyio
async def test_without_waiting_it_never_takes_a_turn_that_was_handed_over() -> None:
    """Handed over and not yet picked up: nobody is in the line, and nobody has run inside. The
    turn is released once, so the waiter runs only if it was really handed it."""
    lock = NewestThenOldestLock()
    served: list[str] = []

    async def waits() -> None:
        async with lock:
            served.append("waiter")

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            await lock.acquire()
            group.start_soon(waits)
            await in_line(lock, 1)
            lock.release()
            assert (lock.waiting, served) == (0, [])
            with pytest.raises(anyio.WouldBlock):
                lock.acquire_nowait()
    assert served == ["waiter"]
    await free_again(lock)


@pytest.mark.anyio
@pytest.mark.parametrize("taken", ["waiting", "without waiting", "handed over"])
async def test_the_holder_asking_again_is_an_error_and_not_a_hang(taken: str) -> None:
    lock = NewestThenOldestLock()

    async def ask_twice() -> None:
        if taken == "without waiting":
            lock.acquire_nowait()
        else:
            await lock.acquire()
        try:
            with pytest.raises(RuntimeError, match="already holds"):
                await lock.acquire()
        finally:
            lock.release()

    with anyio.fail_after(GUARD):
        if taken == "handed over":
            async with anyio.create_task_group() as group:
                await lock.acquire()
                group.start_soon(ask_twice)
                await in_line(lock, 1)
                lock.release()
        else:
            await ask_twice()
    await free_again(lock)


@pytest.mark.anyio
async def test_a_holder_that_handed_the_turn_over_may_ask_again_at_once() -> None:
    """In the same step, before the waiter has run: it is a holder no longer, and gets in line."""
    lock = NewestThenOldestLock()
    served: list[str] = []

    async def waits() -> None:
        async with lock:
            served.append("waiter")

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            await lock.acquire()
            group.start_soon(waits)
            await in_line(lock, 1)
            lock.release()
            async with lock:
                served.append("asked again")
    assert served == ["waiter", "asked again"]
    await free_again(lock)


@pytest.mark.anyio
@pytest.mark.parametrize("asked", ["waiting", "without waiting"])
async def test_a_failed_allocation_takes_no_turn(
    asked: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = NewestThenOldestLock()
    starve_once(monkeypatch)
    with anyio.fail_after(GUARD), pytest.raises(MemoryError):
        if asked == "waiting":
            await lock.acquire()
        else:
            lock.acquire_nowait()
    await free_again(lock)


@pytest.mark.anyio
async def test_a_holder_that_raises_releases_it() -> None:
    lock = NewestThenOldestLock()
    with anyio.fail_after(GUARD), pytest.raises(LookupError):
        async with lock:
            raise LookupError("the fetch failed")
    await free_again(lock)
