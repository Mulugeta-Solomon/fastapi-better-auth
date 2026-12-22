"""Two requests share one exception object, and the record of one leaves the other alone.

A driver may raise the same instance twice. The first request is then suspended while it unwinds,
closing its connection, when the second raises the instance again: the traceback the library logs
for the second leads to frames of the first, and one of those is a coroutine that has not
finished. Clearing it is safe only where Python refuses to: from 3.13 `frame.clear()` raises for a
suspended frame, and below 3.13 it closes the coroutine, so the request it belongs to never ends.

asyncio only, as the asynchronous store is.
"""

from __future__ import annotations

import asyncio
import pathlib
from dataclasses import dataclass, field

import pytest
from sqlalchemy.ext.asyncio import AsyncConnection

from fastapi_better_auth import InvalidCredential, SqlAlchemySessionStore
from tests import cookies, stores
from tests.emit_frames import Emitted, watching
from tests.planted import (
    Asks,
    Planted,
    asks_for,
    held_by_the_library,
    left_by,
    sql,
    through_the_dispatcher,
)

GUARD = 10.0
SUSPENDED = "sqlalchemy_store.py:_queried"
"""The library's own coroutine the first request is suspended in, closing its connection."""


@dataclass
class Shared:
    """How the two requests ended, and what the second one's record held."""

    left: dict[str, BaseException | None] = field(default_factory=dict[str, BaseException | None])
    closed: int = 0
    emitted: list[Emitted] = field(default_factory=list[Emitted], repr=False)


async def two_requests(store: SqlAlchemySessionStore, patch: pytest.MonkeyPatch) -> Shared:
    """The first is held in the close of its connection until the second has been logged."""
    shared, seen = Planted(), Shared()
    closing, release = asyncio.Event(), asyncio.Event()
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
    verifier = Asks(asks_for(store, stores.TOKEN))

    async def request(name: str) -> None:
        seen.left[name] = await left_by(through_the_dispatcher(verifier, cookies.http()))

    with watching([stores.TOKEN], ignore=[store]) as seen.emitted:
        first = asyncio.create_task(request("first"))
        await asyncio.wait_for(closing.wait(), GUARD)
        await asyncio.wait_for(request("second"), GUARD)
        assert "first" not in seen.left, "the first request was not suspended"
        release.set()
        await asyncio.wait({first}, timeout=GUARD)
        assert first.done(), "the first request never finished"
    return seen


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
async def test_both_requests_finish_with_their_usual_answers(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On 3.10 to 3.12 a clean-up that ignored the version rule fails here: it closes the first
    request's coroutine, and that request never finishes. `test_own_frames.py` shows the closing."""
    async with sql(tmp_path, "async") as store:
        assert isinstance(store, SqlAlchemySessionStore)
        seen = await two_requests(store, monkeypatch)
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
    assert at_the_second.count(SUSPENDED) == 2, "the record never led to the first request"
    # The record of the last one to be logged: no frame of either request is suspended by then.
    assert held_by_the_library(seen.emitted[1]) == []
