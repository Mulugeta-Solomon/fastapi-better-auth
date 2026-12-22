"""Two requests share one exception object, and the record of one leaves the other alone.

A driver may raise the same instance twice. The first request is then still unwinding, closing its
connection, when the second raises the instance again: the traceback the library logs for the
second leads to frames of the first, and one of those has not finished: a suspended coroutine of
the asynchronous store, a function still running on a worker thread of the synchronous one.
Clearing it is safe only where Python refuses to: it refuses for a running frame, and from 3.13 for
a suspended one; below 3.13 it closes the coroutine, so the request it belongs to never ends.
So that frame has let the lookup's parameters go before it closes its connection, and neither
record finds the token or the user id in a frame of this library.

asyncio only, as the asynchronous store is.
"""

from __future__ import annotations

import asyncio
import pathlib
import threading
from dataclasses import dataclass, field

import pytest
from sqlalchemy import Connection
from sqlalchemy.ext.asyncio import AsyncConnection

from fastapi_better_auth import InvalidCredential, SqlAlchemySessionStore, SyncStoreAdapter
from tests import cookies, stores
from tests.deadlines import every_slot_returned
from tests.emit_frames import Emitted, watching
from tests.planted import (
    Asked,
    Asks,
    Planted,
    asks_for,
    held_by_the_library,
    left_by,
    sql,
    through_the_dispatcher,
)

GUARD = 10.0
UNFINISHED = {"async": "sqlalchemy_store.py:_queried", "sync": "sync_store.py:_queried"}
"""The library's own frame the first request is held in, closing its connection."""

Store = SqlAlchemySessionStore | SyncStoreAdapter


@dataclass
class Shared:
    """How the two requests ended, and what each one's record held."""

    left: dict[str, BaseException | None] = field(default_factory=dict[str, BaseException | None])
    closed: int = 0
    emitted: list[Emitted] = field(default_factory=list[Emitted], repr=False)


def looked_up(store: Store, lookup: str) -> tuple[Asked, str]:
    """The lookup to ask for, and what its parameters carry."""
    if lookup == "session":
        return asks_for(store, stores.TOKEN), stores.TOKEN
    return lambda: store.fetch_user_by_id(stores.USER_ID), stores.USER_ID


def hold_the_close(
    patch: pytest.MonkeyPatch, seen: Shared, closing: asyncio.Event
) -> threading.Event:
    """The synchronous store: every statement raises one error, and the first connection to be
    closed waits, on its worker thread, for the event this returns."""
    shared, release = Planted(), threading.Event()
    loop, really_close = asyncio.get_running_loop(), Connection.close
    held: list[Connection] = []

    def execute(self: Connection, *args: object, **kwargs: object) -> None:
        raise shared

    def close(self: Connection) -> None:
        if not held:
            held.append(self)
            loop.call_soon_threadsafe(closing.set)
            assert release.wait(GUARD), "the first request was never let go"
        really_close(self)
        seen.closed += 1

    patch.setattr(Connection, "execute", execute)
    patch.setattr(Connection, "close", close)
    return release


def suspend_the_close(
    patch: pytest.MonkeyPatch, seen: Shared, closing: asyncio.Event
) -> asyncio.Event:
    """The same for the asynchronous store, whose close waits on the event loop."""
    shared, release = Planted(), asyncio.Event()
    really_close = AsyncConnection.close

    async def execute(self: AsyncConnection, *args: object, **kwargs: object) -> None:
        raise shared

    async def close(self: AsyncConnection) -> None:
        if not closing.is_set():
            closing.set()
            await release.wait()
        await really_close(self)
        seen.closed += 1

    patch.setattr(AsyncConnection, "execute", execute)
    patch.setattr(AsyncConnection, "close", close)
    return release


async def two_requests(store: Store, patch: pytest.MonkeyPatch, lookup: str = "session") -> Shared:
    """The first is held in the close of its connection until the second has been logged. It is
    let go and waited for whatever happens, so that no row leaves a thread behind."""
    seen, closing = Shared(), asyncio.Event()
    holding = hold_the_close if isinstance(store, SyncStoreAdapter) else suspend_the_close
    release = holding(patch, seen, closing)
    ask, needle = looked_up(store, lookup)
    verifier = Asks(ask)

    async def request(name: str) -> None:
        seen.left[name] = await left_by(through_the_dispatcher(verifier, cookies.http()))

    with watching([needle], ignore=[store]) as seen.emitted:
        first = asyncio.create_task(request("first"))
        try:
            await asyncio.wait_for(closing.wait(), GUARD)
            await asyncio.wait_for(request("second"), GUARD)
            assert "first" not in seen.left, "the first request was not held"
        finally:
            release.set()
            await asyncio.wait({first}, timeout=GUARD)
            if isinstance(store, SyncStoreAdapter):
                await every_slot_returned(store)
        assert first.done(), "the first request never finished"
    return seen


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
@pytest.mark.parametrize("lookup", ["session", "user"])
@pytest.mark.parametrize("flavour", stores.FLAVOURS)
async def test_both_requests_finish_with_their_usual_answers_and_neither_record_holds_a_parameter(
    flavour: str, lookup: str, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On 3.10 to 3.12 a clean-up that ignored the version rule fails the asynchronous rows: it
    closes the first request's coroutine, and that request never finishes. `test_own_frames.py`
    shows the closing."""
    async with sql(tmp_path, flavour) as store:
        seen = await two_requests(store, monkeypatch, lookup)
        monkeypatch.undo()

    assert {name: type(left) for name, left in seen.left.items()} == {
        "first": InvalidCredential,
        "second": InvalidCredential,
    }
    assert {getattr(left, "reason", None) for left in seen.left.values()} == {
        "Planted escaped Asks.verify"
    }
    assert seen.closed == 2, "a request did not close its connection"
    assert [each.message for each in seen.emitted] == ["Asks.verify raised"] * 2
    at_the_second = seen.emitted[0].library_frames
    assert at_the_second.count(UNFINISHED[flavour]) == 2, (
        "the record never led to the first request"
    )
    assert [held_by_the_library(each) for each in seen.emitted] == [[], []]
