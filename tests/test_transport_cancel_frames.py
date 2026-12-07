"""A get-session fetch cancelled while its body streams leaves the forwarded cookie in no frame here.

`RemoteVerifier` forwards the session cookie upstream in a `cookie:` header, and the shipped
adapters hand that header to the client library, whose response keeps the request it answered
(`response.request`). A timeout, the size cap and a failed connection are each replaced by a fresh
refusal raised outside the failing `except`; a cancellation is not an `Exception`, so it is never
caught and leaves through every frame it was raised through. These rows cancel the request while
the body is streaming and walk the cancellation the caller catches: no frame of this library may
reach any part of the cookie, through the object graph and not only through a `repr`. The part of
the body already read counts too: a get-session answer names the session token.

The upstream is the client library's own `MockTransport`, behind the real adapter and the real
client: it answers the headers and the first chunk of the body, then waits on an event. It says
when the adapter has taken that chunk and asked for the next, which a socket cannot, so the
cancellation lands mid-body every time; each row also checks that both adapter frames it is about
are on the traceback, so a cancellation that landed anywhere else would fail, not pass.

Frames of `httpx`, `httpx2` and `anyio` are outside this package and are not asserted on. The
connection is the credential's carrier and out of scope, as in `tests/refusal_frames.py`.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any

import anyio
import httpx
import httpx2
import pytest
from starlette.requests import HTTPConnection

from fastapi_better_auth import BetterAuth, CsrfDisabled, Httpx2Transport, HttpxTransport
from fastapi_better_auth._internal.remote_verifier import RemoteVerifier
from fastapi_better_auth._internal.transport import Transport
from tests import remote_fixtures
from tests.deadlines import GUARD
from tests.emit_frames import chained, is_library, library_frames, traceback_frames, where
from tests.fakes import resolver_of
from tests.refusal_frames import reaches
from tests.user_half import USER_FIELDS, USER_NEEDLES

NEEDLES = {
    "token": remote_fixtures.TOKEN,
    "cookie": remote_fixtures.COOKIE_VALUE,
    "signature": remote_fixtures.COOKIE_VALUE.rpartition(".")[2],
}
"""Every part of the forwarded cookie, by name. Module constants, never rendered by `pytest -l`."""

USER = dict(USER_NEEDLES)
"""The user half's email and name (`tests/user_half.py`), which the body read so far carries."""

FIRST_CHUNK = json.dumps(remote_fixtures.document(**USER_FIELDS)).encode()[:-1]
"""All of a real get-session answer but its last byte: upstream names the session token in it,
and the user half's needles."""

ADAPTER_FRAMES = ("httpx_transports.py:_fetch", "httpx_transports.py:_capped")

ANSWERED_HEADERS = {"content-type": "application/json", "set-cookie": remote_fixtures.SET_COOKIE}
"""What upstream answers before the body: a `set-cookie` naming the session cookie whole too."""


class Stall:
    """The body upstream is part way through: one chunk, then a wait on `release`.

    `reading` is set when the consumer asks for the second chunk, which is after the adapter has
    taken the first: the response is bound and the capped read is running.
    """

    def __init__(self) -> None:
        self.reading = anyio.Event()
        self.release = anyio.Event()

    async def body(self) -> AsyncIterator[bytes]:
        yield FIRST_CHUNK
        self.reading.set()
        await self.release.wait()


class HttpxStalled(httpx.AsyncByteStream):
    def __init__(self, stall: Stall) -> None:
        self._stall = stall

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stall.body():
            yield chunk


class Httpx2Stalled(httpx2.AsyncByteStream):
    def __init__(self, stall: Stall) -> None:
        self._stall = stall

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stall.body():
            yield chunk


def httpx_client(stall: Stall) -> httpx.AsyncClient:
    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers=ANSWERED_HEADERS, stream=HttpxStalled(stall))

    return httpx.AsyncClient(transport=httpx.MockTransport(answer))


def httpx2_client(stall: Stall) -> httpx2.AsyncClient:
    def answer(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, headers=ANSWERED_HEADERS, stream=Httpx2Stalled(stall))

    return httpx2.AsyncClient(transport=httpx2.MockTransport(answer))


@dataclass(frozen=True)
class Library:
    """One shipped adapter, and a client of its library that answers with a stalled body."""

    name: str
    client: Callable[[Stall], Any]
    adapter: Callable[..., Transport]


LIBRARIES = (
    Library("httpx", httpx_client, HttpxTransport),
    Library("httpx2", httpx2_client, Httpx2Transport),
)


@pytest.fixture(params=LIBRARIES, ids=[each.name for each in LIBRARIES])
def library(request: pytest.FixtureRequest) -> Library:
    chosen = request.param
    assert isinstance(chosen, Library)
    return chosen


def deployed(transport: Transport) -> RemoteVerifier:
    verifier = RemoteVerifier(
        base_url=remote_fixtures.ORIGIN,
        transport=transport,
        csrf=CsrfDisabled(reason="this row is about a cancelled fetch, not cross-site requests"),
        secure_cookies=False,
    )
    # As `remote_fixtures.verifier`: the stalled upstream would hold the readiness probe instead.
    verifier._probed_ok = True  # pyright: ignore[reportPrivateUsage]
    return verifier


def reached_in_library(
    exc: BaseException, needles: dict[str, str] = NEEDLES
) -> dict[str, list[str]]:
    """Per needle, every `file:function.local` of a library frame that reaches it.

    `self` is a local like any other: a reporter that captures locals serializes it.
    """
    found: dict[str, list[str]] = {}
    for name, needle in needles.items():
        hits = {
            where(frame, local)
            for current in chained(exc)
            for frame in traceback_frames(current)
            if is_library(frame)
            for local, value in list(frame.f_locals.items())
            if not isinstance(value, HTTPConnection) and reaches(value, needle)
        }
        if hits:
            found[name] = sorted(hits)
    return found


async def cancelled_mid_body(library: Library) -> BaseException:
    """Send one request through the dispatcher, cancel it once the body is streaming, and
    return the cancellation its caller caught."""
    stall = Stall()
    caught: list[BaseException] = []
    async with library.client(stall) as http:
        verifier = deployed(library.adapter(client=http))
        resolve = resolver_of(BetterAuth(verifiers=[verifier]).current_session())

        async def request() -> None:
            try:
                await resolve(remote_fixtures.with_cookie())
            except anyio.get_cancelled_exc_class() as exc:
                caught.append(exc)
                raise

        with anyio.fail_after(GUARD):
            async with anyio.create_task_group() as group:
                group.start_soon(request)
                await stall.reading.wait()
                group.cancel_scope.cancel()
    [cancelled] = caught
    return cancelled


@pytest.mark.anyio
async def test_a_fetch_cancelled_mid_body_leaves_the_cookie_in_no_library_frame(
    library: Library,
) -> None:
    cancelled = await cancelled_mid_body(library)

    walked = library_frames(cancelled)
    assert [frame for frame in ADAPTER_FRAMES if frame not in walked] == [], (
        "the cancellation did not land while the adapter was reading the body"
    )
    assert reached_in_library(cancelled) == {}


@pytest.mark.anyio
async def test_a_fetch_cancelled_mid_body_leaves_the_user_in_no_library_frame(
    library: Library,
) -> None:
    """The body read so far carries the user half too. The adapters are not among the frames
    the user-half promise names (the verifiers' and the stores'); this row measures them."""
    assert all(needle.encode() in FIRST_CHUNK for needle in USER.values())

    cancelled = await cancelled_mid_body(library)

    walked = library_frames(cancelled)
    assert [frame for frame in ADAPTER_FRAMES if frame not in walked] == []
    assert reached_in_library(cancelled, USER) == {}


@pytest.mark.anyio
async def test_the_walk_checks_an_adapter_frame_s_self() -> None:
    """`reached_in_library`, proved on `self`: a client built with the cookie among its default
    headers is reached through the adapter each frame runs on. A cap below one refuses before any
    request is sent, so nothing but `self` carries the cookie."""

    def answer(request: httpx.Request) -> httpx.Response:  # pragma: no cover - never sent
        return httpx.Response(200)

    cookie = {"cookie": f"n={NEEDLES['cookie']}"}
    async with httpx.AsyncClient(headers=cookie, transport=httpx.MockTransport(answer)) as http:
        adapter = HttpxTransport(client=http)
        with pytest.raises(ValueError, match="max_bytes") as caught:
            await adapter.get(remote_fixtures.URI, max_bytes=0)

    expected = ["httpx_transports.py:_fetch.self", "httpx_transports.py:get.self"]
    assert reached_in_library(caught.value) == {name: expected for name in NEEDLES}


def test_the_walk_reaches_the_cookie_through_a_response_the_adapter_was_handed() -> None:
    """The instrument, proved: a client response reaches the forwarded cookie by its request,
    which is the path the row above holds every library frame to."""
    request = httpx.Request(
        "GET", remote_fixtures.URI, headers={"cookie": f"n={NEEDLES['cookie']}"}
    )
    response = httpx.Response(200, request=request)

    assert all(reaches(response, needle) for needle in NEEDLES.values())
    assert not reaches(httpx.Response(200), NEEDLES["cookie"])
