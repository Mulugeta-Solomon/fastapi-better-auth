"""An adapter has let what it was handed go before the response it read is closed.

Closing a response can wait on the network. An application may use the client it lent the adapter
for requests of its own, and a client can raise one exception object twice: the application's own
request is then logged, by the gate it ran in, with a traceback that leads to the adapter's frame,
which is still closing its response. That frame holds no header, no body and no response by then.

`httpx`, and `httpx2` before 2.12, close the response where the adapter's `async with` ends, so the
first rows hold that close open, with `httpx`, and read the record. From 2.12 `httpx2` closes it
inside the body's iterator, before the error reaches a frame of this library, and the adapter's own
close then finds it closed and returns at once; there is nothing to hold open. So the rows after it
read the frame at every call that closes the response, on both libraries, and pin that the body is
closed once.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Any

import anyio
import httpx
import httpx2
import pytest

from fastapi_better_auth import Httpx2Transport, HttpxTransport, NotAuthorized
from fastapi_better_auth._internal.transport import Transport, TransportFailure, TransportResponse
from tests import remote_fixtures
from tests.emit_frames import library_frames, watching
from tests.planted import Planted, held_by_the_library, left_by, through_a_lookup
from tests.test_transport_cancel_frames import reached_in_library

GUARD = 10.0
FETCH = "httpx_transports.py:_fetch"
COOKIE = f"{remote_fixtures.COOKIE_NAME}={remote_fixtures.COOKIE_VALUE}"
POSTED = "made-up-posted-body-0123456789"
NEEDLES = {"the cookie": remote_fixtures.TOKEN, "the body": POSTED}
URL = f"{remote_fixtures.ORIGIN}/api/auth/get-session"
METHODS = pytest.mark.parametrize("method", ["get", "post"])


@dataclass
class Upstream:
    """One response body: what its first read does, and what its close waits for, if anything."""

    error: BaseException | None = None
    held: bool = False
    closing: anyio.Event = field(default_factory=anyio.Event)
    release: anyio.Event = field(default_factory=anyio.Event)
    closed: int = 0

    async def body(self) -> AsyncIterator[bytes]:
        if self.error is not None:
            raise self.error
        yield b"{}"

    async def close(self) -> None:
        self.closed += 1
        if self.held and not self.closing.is_set():
            self.closing.set()
            await self.release.wait()


class HttpxBody(httpx.AsyncByteStream):
    def __init__(self, upstream: Upstream) -> None:
        self._upstream = upstream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._upstream.body():
            yield chunk

    async def aclose(self) -> None:
        await self._upstream.close()


class Httpx2Body(httpx2.AsyncByteStream):
    def __init__(self, upstream: Upstream) -> None:
        self._upstream = upstream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._upstream.body():
            yield chunk

    async def aclose(self) -> None:
        await self._upstream.close()


@dataclass(frozen=True)
class Library:
    """One shipped adapter, its library, and a stream of that library over an `Upstream`."""

    name: str
    module: Any
    adapter: Callable[..., Transport]
    body: Callable[[Upstream], Any]

    def client(self, upstream: Upstream) -> Any:
        def answer(request: object) -> Any:
            return self.module.Response(200, stream=self.body(upstream))

        return self.module.AsyncClient(transport=self.module.MockTransport(answer))


HTTPX = Library("httpx", httpx, HttpxTransport, HttpxBody)
LIBRARIES = (HTTPX, Library("httpx2", httpx2, Httpx2Transport, Httpx2Body))


@pytest.fixture(params=LIBRARIES, ids=[each.name for each in LIBRARIES])
def library(request: pytest.FixtureRequest) -> Library:
    chosen = request.param
    assert isinstance(chosen, Library)
    return chosen


async def sent(adapter: Transport, method: str) -> TransportResponse:
    headers = {"cookie": COOKIE}
    if method == "get":
        return await adapter.get(URL, headers=headers, max_bytes=64)
    return await adapter.post(URL, headers=headers, content=POSTED.encode(), max_bytes=64)


@pytest.mark.anyio
@METHODS
async def test_a_record_that_leads_to_an_adapter_still_closing_its_response_finds_nothing(
    method: str,
) -> None:
    upstream = Upstream(error=Planted(), held=True)
    left: dict[str, BaseException | None] = {}
    async with HTTPX.client(upstream) as client:
        adapter = HTTPX.adapter(client=client)

        async def first() -> None:
            left["first"] = await left_by(lambda: sent(adapter, method))

        async def own_request() -> object:
            return await client.get("https://api.example.com/membership")

        with watching(list(NEEDLES.values())) as emitted, anyio.fail_after(GUARD):
            async with anyio.create_task_group() as group:
                group.start_soon(first)
                try:
                    await upstream.closing.wait()
                    left["second"] = await left_by(through_a_lookup(own_request))
                    assert "first" not in left, "the adapter was not held in the close"
                finally:
                    upstream.release.set()

    assert {name: type(error) for name, error in left.items()} == {
        "first": TransportFailure,
        "second": NotAuthorized,
    }
    [record] = [each for each in emitted if each.logged is not None]
    assert record.message == "the membership lookup raised"
    assert FETCH in record.library_frames, "the record never led to the adapter"
    assert held_by_the_library(record) == []


@pytest.mark.anyio
@METHODS
async def test_the_adapter_s_frame_holds_nothing_whenever_the_response_is_closed(
    library: Library, method: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    error = Planted()
    upstream = Upstream(error=error)
    really_close = library.module.Response.aclose
    at_a_close: list[tuple[bool, dict[str, list[str]]]] = []

    async def aclose(self: Any) -> None:
        reached = reached_in_library(error, NEEDLES)
        at_a_close.append((FETCH in library_frames(error), reached))
        await really_close(self)

    monkeypatch.setattr(library.module.Response, "aclose", aclose)
    async with library.client(upstream) as client:
        left = await left_by(lambda: sent(library.adapter(client=client), method))

    assert type(left) is TransportFailure
    assert "[Planted]" in left.reason
    assert (left.__cause__, left.__context__) == (None, None)
    assert at_a_close[-1][0], "the adapter's own close is the last, and its frame is there"
    assert [reached for _, reached in at_a_close if reached] == []
    assert upstream.closed == 1


@pytest.mark.anyio
@METHODS
async def test_an_answer_is_whole_and_its_body_is_closed_once(
    library: Library, method: str
) -> None:
    upstream = Upstream()
    async with library.client(upstream) as client:
        answer = await sent(library.adapter(client=client), method)

    assert (answer.status_code, answer.content) == (200, b"{}")
    assert upstream.closed == 1


@pytest.mark.anyio
@METHODS
@pytest.mark.parametrize("failed", [False, True], ids=["a whole body", "a failed one"])
async def test_a_cancellation_that_lands_in_the_close_is_what_leaves(
    library: Library, method: str, failed: bool
) -> None:
    upstream = Upstream(error=Planted() if failed else None, held=True)
    caught: list[BaseException] = []
    async with library.client(upstream) as client:
        adapter = library.adapter(client=client)

        async def request() -> None:
            try:
                await sent(adapter, method)
            except anyio.get_cancelled_exc_class() as cancelled:
                caught.append(cancelled)
                raise

        with anyio.fail_after(GUARD):
            async with anyio.create_task_group() as group:
                group.start_soon(request)
                await upstream.closing.wait()
                group.cancel_scope.cancel()

    [cancelled] = caught
    assert FETCH in library_frames(cancelled)
    assert reached_in_library(cancelled, NEEDLES) == {}
    assert upstream.closed == 1
