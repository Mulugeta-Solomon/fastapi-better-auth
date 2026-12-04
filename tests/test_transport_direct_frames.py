"""A direct caller of a shipped adapter gets a refusal that reaches none of what it sent.

`HttpxTransport` and `Httpx2Transport` are public, and code other than `RemoteVerifier` calls
them: a caller that forwards a session cookie in its own `headers`, and posts a body. The
verifier clears its header dict in place and translates every refusal `from None` (`_get`), so
through it these frames are empty or never reach the application; a direct caller receives the
adapter's own exception, raised through `get` or `post`, `_fetch`, `_capped` and
`_reject_content_encoding`, whichever it passed. Each row has the real adapter refuse one answer,
on both libraries and both backends, and walks every library frame of the exception the caller
receives by reach (round 1's `reached_in_library`): no part of the cookie, and nothing of the
posted body. The caller keeps its own mapping and never clears it, so the walk sees exactly what
the library itself kept.

The upstream is the library's own `MockTransport` behind the real client. A timeout and a failed
connection are the library's own exceptions raised from it, so no row waits on a clock.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import httpx2
import pytest

from fastapi_better_auth import Httpx2Transport, HttpxTransport
from fastapi_better_auth._internal.transport import (
    ContentEncodingRejected,
    ResponseTooLarge,
    Transport,
    TransportFailure,
)
from tests import remote_fixtures
from tests.emit_frames import library_frames
from tests.test_store_refusal_frames import reaches
from tests.test_transport_cancel_frames import NEEDLES, reached_in_library

COOKIE = f"{remote_fixtures.COOKIE_NAME}={remote_fixtures.COOKIE_VALUE}"
POSTED = json.dumps({"token": remote_fixtures.TOKEN}).encode()
"""A body a caller posts that names the session token."""
WHOLE = json.dumps(remote_fixtures.document()).encode()
JSON = "application/json"
SET_COOKIE = remote_fixtures.SET_COOKIE
"""Where upstream answers, it also sets the session cookie, whole, in a header."""
SMALL_CAP = 16
"""Well under the answer's length, so the capped read aborts."""

ADAPTER = "httpx_transports.py"


@dataclass(frozen=True)
class Library:
    """One shipped adapter, its library, and a stream of that library that carries the answer."""

    name: str
    module: Any
    adapter: Callable[..., Transport]
    body: Callable[[], Any]


class HttpxBody(httpx.AsyncByteStream):
    """The answer as a stream: a `content=` body is already read, and `aiter_raw` refuses it."""

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield WHOLE


class Httpx2Body(httpx2.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield WHOLE


def encoded(library: Library, request: Any) -> Any:
    headers = {"content-type": JSON, "content-encoding": "gzip", "set-cookie": SET_COOKIE}
    return library.module.Response(200, headers=headers, stream=library.body())


def whole(library: Library, request: Any) -> Any:
    headers = {"content-type": JSON, "set-cookie": SET_COOKIE}
    return library.module.Response(200, headers=headers, stream=library.body())


def timed_out(library: Library, request: Any) -> Any:
    raise library.module.ReadTimeout("upstream stalled", request=request)


def unreachable(library: Library, request: Any) -> Any:
    raise library.module.ConnectError("upstream refused the connection", request=request)


@dataclass(frozen=True)
class Refusal:
    """One answer the adapter refuses: what upstream does, the cap, what the caller receives and
    the adapter frames below `get` or `post` it must have left through."""

    answer: Callable[[Library, Any], Any]
    max_bytes: int
    raised: type[BaseException]
    frames: tuple[str, ...]


REFUSALS = {
    "a content encoding": Refusal(
        encoded,
        4096,
        ContentEncodingRejected,
        ("_fetch", "_capped", "_reject_content_encoding"),
    ),
    "a body over the cap": Refusal(whole, SMALL_CAP, ResponseTooLarge, ("_fetch", "_capped")),
    "a timeout": Refusal(timed_out, 4096, TimeoutError, ("_fetch",)),
    "a failed connection": Refusal(unreachable, 4096, TransportFailure, ("_fetch",)),
    "a cap below one": Refusal(whole, 0, ValueError, ("_fetch", "_validate_cap")),
}


LIBRARIES = (
    Library("httpx", httpx, HttpxTransport, HttpxBody),
    Library("httpx2", httpx2, Httpx2Transport, Httpx2Body),
)


@pytest.fixture(params=LIBRARIES, ids=[each.name for each in LIBRARIES])
def library(request: pytest.FixtureRequest) -> Library:
    chosen = request.param
    assert isinstance(chosen, Library)
    return chosen


async def received(adapter: Transport, method: str, max_bytes: int) -> BaseException:
    """What a direct caller of `method` receives. Its own `headers` stays bound here and is never
    cleared; this frame is the caller's, not the library's, and is not asserted on."""
    headers = {"cookie": COOKIE, "accept": JSON}
    try:
        if method == "get":
            await adapter.get(remote_fixtures.URI, headers=headers, max_bytes=max_bytes)
        else:
            await adapter.post(
                remote_fixtures.URI, headers=headers, content=POSTED, max_bytes=max_bytes
            )
    except Exception as exc:  # noqa: BLE001 - every row asserts what was raised
        return exc
    raise AssertionError("the adapter did not refuse")


async def refused(library: Library, refusal: Refusal, method: str) -> BaseException:
    module = library.module

    def answer(request: Any) -> Any:
        return refusal.answer(library, request)

    async with module.AsyncClient(transport=module.MockTransport(answer)) as http:
        return await received(library.adapter(client=http), method, refusal.max_bytes)


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["get", "post"])
@pytest.mark.parametrize("label", list(REFUSALS))
async def test_a_refusal_a_direct_caller_receives_reaches_nothing_it_sent(
    library: Library, label: str, method: str
) -> None:
    refusal = REFUSALS[label]

    exc = await refused(library, refusal, method)

    assert type(exc) is refusal.raised, f"the caller received {type(exc).__name__}"
    walked = library_frames(exc)
    expected = [f"{ADAPTER}:{name}" for name in (method, *refusal.frames)]
    assert [frame for frame in expected if frame not in walked] == [], (
        "the refusal did not leave through the adapter frames this row is about"
    )
    assert reached_in_library(exc) == {}


@pytest.mark.parametrize("library", LIBRARIES, ids=[each.name for each in LIBRARIES])
def test_the_walk_reaches_a_posted_body_through_the_response(library: Library) -> None:
    """The instrument, proved for the `post` rows: with no cookie sent, a client response still
    reaches the posted body by its request, so a frame that kept the response would be found.
    Round 1's `test_the_walk_reaches_the_cookie_through_a_response_the_adapter_was_handed`
    proves the same for the cookie."""
    module = library.module
    request = module.Request("POST", remote_fixtures.URI, content=POSTED)

    assert reaches(module.Response(200, request=request), NEEDLES["token"], set())
    assert reaches(POSTED, NEEDLES["token"], set())
    assert not reaches(module.Response(200), NEEDLES["token"], set())
