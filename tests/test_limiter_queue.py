"""A slot that comes back goes to the caller next in line, and never to one caller too many.

`SyncStoreAdapter` bounds its worker threads, and `RemoteVerifier` its requests to the auth server,
with an `anyio.CapacityLimiter`. Both promises are anyio's to keep on asyncio, and older versions
did not: these rows are red on a version below the floor in `pyproject.toml`. Trio's limiter is its
own, so they run on asyncio alone.

* Up to 4.9, a waiter whose deadline ended in the loop turn a slot came back took the wake-up with
  it. The slot was free, nobody was told, and everybody who came later queued behind the others.
* Up to 4.14.1, a waiter that had been woken was not counted until it ran, so a caller that asked
  in between got the same slot: one call too many for every slot that came back.

Every row uses one slot, and no timer decides one: what happens in one loop turn is put in asyncio's
queue in one step of the test, and the queue is run in order.
"""

from __future__ import annotations

import pathlib
from collections.abc import AsyncIterator, Mapping
from typing import Protocol

import anyio
import pytest
from sqlalchemy import Engine

from fastapi_better_auth import SyncStoreAdapter, TransportResponse
from tests import remote_fixtures
from tests.deadlines import (
    GUARD,
    DriverGate,
    abandoned_once_inside,
    every_slot_returned,
    until,
)
from tests.stores import TOKEN, StoreFixture
from tests.test_handoff_outcome_frames import WorkerPosts, answered_rows
from tests.transports import ScriptedTransport, json_reply


class OneSlot(Protocol):
    """One of the two that hold a limiter, built with a limit of one, its one slot taken."""

    @property
    def limiter(self) -> anyio.CapacityLimiter: ...

    @property
    def arrived(self) -> int:
        """The calls that have reached the database, or the auth server, after the holder's."""
        ...

    @property
    def peak(self) -> int:
        """The most calls there at once, the holder's included."""
        ...

    async def ask(self) -> object:
        """One request, by the public call."""
        ...

    def slot_comes_back(self) -> None:
        """Queue the slot's return as the event loop's next step. Later calls are still held."""
        ...

    def let_go(self) -> None:
        """Let every call through."""
        ...


class HeldServer(ScriptedTransport):
    """An auth server that holds the first request, and then the others, until it is told."""

    def __init__(self) -> None:
        super().__init__(json_reply(remote_fixtures.document()))
        self.first = anyio.Event()
        self.others = anyio.Event()
        self.inside = 0
        self.entries = 0
        self.peak = 0

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int
    ) -> TransportResponse:
        held = self.others if self.entries else self.first
        self.entries += 1
        self.inside += 1
        self.peak = max(self.peak, self.inside)
        try:
            await held.wait()
            return await super().get(url, headers=headers, max_bytes=max_bytes)
        finally:
            self.inside -= 1


class Remote:
    def __init__(self) -> None:
        self._server = HeldServer()
        self._verifier = remote_fixtures.verifier(self._server, concurrency=1, queue_timeout=30.0)

    @property
    def limiter(self) -> anyio.CapacityLimiter:
        return self._verifier._limiter()  # pyright: ignore[reportPrivateUsage]

    @property
    def arrived(self) -> int:
        return self._server.entries - 1

    @property
    def peak(self) -> int:
        return self._server.peak

    async def ask(self) -> object:
        return await remote_fixtures.run(self._verifier, remote_fixtures.with_cookie())

    def slot_comes_back(self) -> None:
        self._server.first.set()

    def let_go(self) -> None:
        self._server.first.set()
        self._server.others.set()


class Store:
    """The slot's holder was cancelled while the database held its call, so the worker thread gives
    the slot back, by a callback it posts to the loop."""

    def __init__(self, store: SyncStoreAdapter, gate: DriverGate, posts: WorkerPosts) -> None:
        self._store = store
        self._gate = gate
        self._posts = posts

    @property
    def limiter(self) -> anyio.CapacityLimiter:
        return self._store._get_limiter()  # pyright: ignore[reportPrivateUsage]

    @property
    def arrived(self) -> int:
        return self._gate.entries - 1

    @property
    def peak(self) -> int:
        return self._gate.peak

    async def ask(self) -> object:
        return await self._store.fetch_session_by_token(TOKEN)

    def slot_comes_back(self) -> None:
        self._gate.release.set()
        self._posts.wait()
        self._gate.release.clear()

    def let_go(self) -> None:
        self._gate.release.set()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(params=["SyncStoreAdapter", "RemoteVerifier"])
async def one_slot(
    request: pytest.FixtureRequest, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[OneSlot]:
    if request.param == "RemoteVerifier":
        remote = Remote()
        async with anyio.create_task_group() as group:
            group.start_soon(remote.ask)
            await until(lambda: remote.arrived == 0)
            yield remote
            remote.let_go()
        return
    fixture = StoreFixture(tmp_path, "sync")
    store, _ = fixture(store_options={"max_concurrency": 1})
    assert isinstance(store, SyncStoreAdapter)
    await store.connect()
    engine = fixture.engines[-1]
    assert isinstance(engine, Engine)
    posts = WorkerPosts("asyncio", monkeypatch)
    answered_rows(store, monkeypatch, posts)
    gate = DriverGate(engine, monkeypatch)
    try:
        await abandoned_once_inside(
            lambda: gate.entered(1), lambda: store.fetch_session_by_token(TOKEN)
        )
        yield Store(store, gate, posts)
    finally:
        gate.release.set()
        await every_slot_returned(store)
        await fixture.aclose()


def waiting(held: OneSlot) -> int:
    return held.limiter.statistics().tasks_waiting


@pytest.mark.anyio
async def test_the_next_in_line_is_served_when_a_waiter_s_deadline_ends_as_the_slot_comes_back(
    one_slot: OneSlot,
) -> None:
    leaving = anyio.CancelScope()
    told = False
    served: list[object] = []

    async def leaves() -> None:
        with leaving:
            await one_slot.ask()

    async def next_in_line() -> None:
        served.append(await one_slot.ask())

    async with anyio.create_task_group() as group:
        group.start_soon(leaves)
        await until(lambda: waiting(one_slot) == 1)
        group.start_soon(next_in_line)
        await until(lambda: waiting(one_slot) == 2)

        one_slot.slot_comes_back()
        leaving.deadline = anyio.current_time()

        with anyio.move_on_after(GUARD):
            while not one_slot.arrived:
                await anyio.sleep(0.001)
            told = True
        one_slot.let_go()
        if not told:
            group.cancel_scope.cancel()

    assert leaving.cancelled_caught, "the first waiter was not the one to leave"
    assert told, "the slot is free, and the next in line was never told"
    assert [each is not None for each in served] == [True]


@pytest.mark.anyio
async def test_a_caller_that_asks_as_a_waiter_is_woken_waits_its_turn(one_slot: OneSlot) -> None:
    served: list[object] = []

    async def asks() -> None:
        served.append(await one_slot.ask())

    async with anyio.create_task_group() as group:
        group.start_soon(asks)
        await until(lambda: waiting(one_slot) == 1)

        one_slot.slot_comes_back()
        group.start_soon(asks)

        # Both have asked: each of them is in its call, or waits for the slot.
        await until(lambda: one_slot.arrived + waiting(one_slot) == 2)
        one_slot.let_go()

    assert one_slot.peak == 1, "more calls at once than the limit"
    assert [each is not None for each in served] == [True, True]
