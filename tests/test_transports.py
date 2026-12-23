"""One conformance suite, run against every adapter this library ships.

`httpx` and `httpx2` are the same API under two names, so the adapters differ by an import
and nothing else — which is exactly the situation where a fix lands in one and not the other.
Every obligation in the `Transport` docstring is asserted here once and parameterized over
both, against a real socket: an in-process ASGI double cannot show that a redirect was not
followed, that an oversized body was abandoned mid-stream, or that a stalled read raises a
timeout.
"""

from __future__ import annotations

import gc
import gzip
import inspect
import pickle
import sys
import tracemalloc
import warnings
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from dataclasses import dataclass
from types import TracebackType
from typing import TYPE_CHECKING, Any, Protocol, cast

import anyio
import anyio.lowlevel
import httpx
import httpx2
import pytest
from trio.testing import MockClock
from typing_extensions import Self

from fastapi_better_auth import (
    ConfigurationError,
    ContentEncodingRejected,
    Httpx2Transport,
    HttpxTransport,
    ResponseTooLarge,
    Transport,
)
from fastapi_better_auth._internal.httpx_transports import (
    _capped,  # pyright: ignore[reportPrivateUsage]
)
from fastapi_better_auth._internal.transport import TransportFailure
from tests.conftest import ANYIO_BACKENDS
from tests.deadlines import GUARD, LONG, LeapingClock
from tests.held_interpreter import Neighbour, allocating_beside, interpreter_held
from tests.scripted_server import (
    encoded,
    hangup,
    replaying,
    replying,
    scripted_server,
    stalling,
    trickling,
    unframed,
)

CAP = 4096
OVERSIZED = 8 * 1024 * 1024
REDIRECTS = (301, 302, 303, 307, 308)
STALL_TIMEOUT = 0.25
PROMISED_GRACE = 0.5
"""What the library promises after `timeout` before the whole-exchange deadline lands. Stated
here, not imported from `httpx_transports.DEADLINE_GRACE`, so a grace changed there goes red."""
# The trickling test moves the clock in two steps around a `timeout=LONG` fetch's deadline,
# `LONG` plus a grace of 0.5 s. Real time passes on that clock as well, so a slow machine may
# turn a red into a green but never a green into a red, except by outrunning a guard, which
# goes red and says which wait it was: the first step plus every real wait
# before the "not ended" check is bounded below the deadline (1/4 + 1/2 + 1/8 of `LONG`, 52.5 s
# of 60.5 s), and the second step only has to be past it, which real time can only help. The
# server's bytes are released by the test, never paced by a timer, so after a step the only
# timers on the loop are deadlines and the loop goes quiet by order.
SHORT_OF_THE_DEADLINE = LONG / 4
"""The first step: a deadline that lands by then is set far too early."""
FIRST_BYTE_GUARD = LONG / 2
"""Bounds the connect and the first byte, the one wait behind real sockets and a first use."""
SETTLE_GUARD = LONG / 8
"""Bounds letting every task that is due run, after the first step."""
LOOP_TURNS = 3
"""Turns of the event loop after a leap: one fires every timer it passed; the rest are slack."""
PAST_THE_DEADLINE = LONG + 1.0
"""Where the second step takes the clock in all: just past `LONG` and its grace, so a grace of
several seconds or a multiplied timeout is still pending there, and the test goes red."""
# A gzip stream that expands ~1000x: the wire body is tiny, the decoded body is not.
BOMB_DECODED = 64 * 1024 * 1024
GZIP_BOMB = gzip.compress(b"\0" * BOMB_DECODED)
GIANT_CHUNK = b"x" * (16 * 1024 * 1024)


class Adapter(Transport, Protocol):
    """A shipped adapter: the protocol, plus the lifecycle the protocol deliberately omits."""

    async def aclose(self) -> None: ...

    async def __aenter__(self) -> Self: ...

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None: ...


@dataclass(frozen=True)
class Library:
    """One adapter and the library behind it."""

    name: str
    build: Callable[..., Adapter]
    connect: Callable[..., Any]
    timeout_error: type[Exception]
    disconnect_error: type[Exception]


LIBRARIES = (
    Library(
        name="httpx",
        build=HttpxTransport,
        connect=httpx.AsyncClient,
        timeout_error=httpx.TimeoutException,
        disconnect_error=httpx.RemoteProtocolError,
    ),
    Library(
        name="httpx2",
        build=Httpx2Transport,
        connect=httpx2.AsyncClient,
        timeout_error=httpx2.TimeoutException,
        disconnect_error=httpx2.RemoteProtocolError,
    ),
)


@pytest.fixture(params=LIBRARIES, ids=[each.name for each in LIBRARIES])
def library(request: pytest.FixtureRequest) -> Library:
    chosen = request.param
    assert isinstance(chosen, Library)
    return chosen


class _OneChunk:
    """A response whose whole body arrives in a single `aiter_raw()` chunk — the shape a
    socket never produces (it reads in blocks) but the cap must survive anyway."""

    status_code = 200

    def __init__(self, chunk: bytes) -> None:
        self._chunk = chunk
        self.headers: dict[str, str] = {}

    def aiter_raw(self) -> AsyncIterator[bytes]:
        async def _one() -> AsyncIterator[bytes]:
            yield self._chunk

        return _one()


def _max_bytes_is_required_by_type(
    protocol: Transport, one: HttpxTransport, two: Httpx2Transport
) -> None:
    """B5 typing pin: calling `get`/`post` without `max_bytes` must be a type error on the
    Protocol AND both adapters. Under `reportUnnecessaryTypeIgnoreComment`, a default creeping
    onto `max_bytes` makes the call valid, both suppressed codes vanish, and the now-unused
    ignore fails the type gate. Never executed — accessed under `TYPE_CHECKING` below."""
    _ = protocol.get("x")  # pyright: ignore[reportCallIssue, reportUnknownVariableType]
    _ = protocol.post("x")  # pyright: ignore[reportCallIssue, reportUnknownVariableType]
    _ = one.get("x")  # pyright: ignore[reportCallIssue, reportUnknownVariableType]
    _ = one.post("x")  # pyright: ignore[reportCallIssue, reportUnknownVariableType]
    _ = two.get("x")  # pyright: ignore[reportCallIssue, reportUnknownVariableType]
    _ = two.post("x")  # pyright: ignore[reportCallIssue, reportUnknownVariableType]


if TYPE_CHECKING:
    _ = _max_bytes_is_required_by_type  # accessed so pyright does not call it unused


def test_both_adapters_are_shipped() -> None:
    """A suite parameterized over one adapter would prove nothing about the other."""
    assert {each.name for each in LIBRARIES} == {"httpx", "httpx2"}


def test_an_adapter_satisfies_the_protocol(library: Library) -> None:
    assert isinstance(library.build(), Transport)


@pytest.mark.parametrize("method", ["get", "post"])
def test_the_adapters_require_max_bytes_at_runtime_too(library: Library, method: str) -> None:
    """B5, the runtime half of the typing pin: `max_bytes` has no default on either adapter,
    so an accidental default is caught even where pyright is not run."""
    parameter = inspect.signature(getattr(library.build, method)).parameters["max_bytes"]

    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


@pytest.mark.anyio
async def test_the_status_headers_and_body_come_back_intact(library: Library) -> None:
    answer = replying(200, headers={"X-Key-Set": "yes"}, body=b'{"keys": []}')

    async with scripted_server(answer) as served, library.build() as transport:
        response = await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    assert response.status_code == 200
    assert response.headers["x-key-set"] == "yes"
    assert response.content == b'{"keys": []}'


@pytest.mark.anyio
async def test_the_method_target_and_headers_reach_the_server(library: Library) -> None:
    async with scripted_server(replying(200)) as served, library.build() as transport:
        await transport.get(
            f"{served.origin()}/api/auth/jwks", headers={"X-Probe": "value"}, max_bytes=CAP
        )

    request = served.requests[0]
    assert request.method == "GET"
    assert request.target == "/api/auth/jwks"
    assert request.headers["x-probe"] == "value"


@pytest.mark.anyio
async def test_the_body_is_never_compressed(library: Library) -> None:
    """`identity` is asked for so that the cap counts the bytes that actually arrive: a
    decompressing read would let a small response expand past the cap after it was checked."""
    async with scripted_server(replying(200)) as served, library.build() as transport:
        await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    assert served.requests[0].headers["accept-encoding"] == "identity"


@pytest.mark.anyio
@pytest.mark.parametrize("status", REDIRECTS)
async def test_a_redirect_is_returned_unfollowed(library: Library, status: int) -> None:
    """The pinned URL is the whole security of the fetch. A transport that followed a
    `Location` header would let whoever answers that origin move the fetch somewhere else."""
    answer = replying(status, headers={"Location": "http://127.0.0.1:1/elsewhere"})

    async with scripted_server(answer) as served, library.build() as transport:
        response = await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    assert response.status_code == status
    assert response.headers["location"] == "http://127.0.0.1:1/elsewhere"
    assert len(served.requests) == 1


@pytest.mark.anyio
async def test_an_injected_client_that_follows_redirects_is_still_forced_off(
    library: Library,
) -> None:
    """The one piece of an injected client's configuration the adapter overrules. It is
    passed per request, so no amount of client-level configuration can turn it back on."""
    answer = replying(302, headers={"Location": "http://127.0.0.1:1/elsewhere"})
    client = library.connect(follow_redirects=True)

    try:
        async with scripted_server(answer) as served:
            transport = library.build(client=client)
            response = await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)
    finally:
        await client.aclose()

    assert response.status_code == 302
    assert len(served.requests) == 1


@pytest.mark.anyio
async def test_a_body_exactly_at_the_cap_is_accepted(library: Library) -> None:
    """Off-by-one in the safe direction is a refused key set and a dead deployment."""
    answer = replying(200, body=b"x" * CAP)

    async with scripted_server(answer) as served, library.build() as transport:
        response = await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    assert len(response.content) == CAP


@pytest.mark.anyio
async def test_an_oversized_body_that_arrives_all_at_once_is_still_refused(
    library: Library,
) -> None:
    """The other half of the abort: a framed body one byte over the cap arrives in a single
    chunk and the stream ends immediately, so the cancellation is never actually delivered.
    The refusal has to come from the scope having been *asked* to cancel, not from catching
    the cancellation."""
    answer = replying(200, body=b"x" * (CAP + 1))

    async with scripted_server(answer) as served, library.build() as transport:
        with pytest.raises(ResponseTooLarge):
            await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)


@pytest.mark.anyio
async def test_an_oversized_body_with_no_content_length_aborts_the_read(library: Library) -> None:
    """The response is framed by the connection close, so there is no `Content-Length` to
    consult: only a cap counted *during* the read can stop this. `written` proves the server
    never finished sending, which is what "the read was abandoned" has to mean."""
    written: list[int] = []
    answer = unframed(total=OVERSIZED, written=written)

    async with scripted_server(answer) as served, library.build() as transport:
        with pytest.raises(ResponseTooLarge) as caught:
            await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    assert caught.value.max_bytes == CAP
    assert written and written[0] < OVERSIZED


@pytest.mark.anyio
async def test_a_gzip_bomb_is_refused_without_ever_decompressing(library: Library) -> None:
    """B1: the cap counts WIRE bytes and a Content-Encoding we did not ask for is refused
    before any decode, so a tiny compressed stream cannot expand to exhaust memory. Reproduced
    at 260 KB wire -> ~400 MB peak before this fix. `accept-encoding: identity` is only a
    request hint; both libraries decode off the RESPONSE's Content-Encoding regardless."""
    bomb = scripted_server(encoded(body=GZIP_BOMB, encoding="gzip"))
    tracemalloc.start()
    try:
        async with bomb as served, library.build() as transport:
            with pytest.raises(ContentEncodingRejected) as caught:
                await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert caught.value.encoding == "gzip"
    assert peak < BOMB_DECODED // 8, f"peaked at {peak} bytes — the bomb was decompressed"


@pytest.mark.anyio
async def test_capped_holds_the_buffer_to_the_cap_even_on_one_giant_chunk() -> None:
    """B2: the cap is checked AFTER `body += chunk`, so a single chunk far larger than the cap
    blows the bound before the check lands. Slicing each chunk to `cap - len + 1` keeps the
    buffer at cap+1 whatever the chunk size. The giant chunk is allocated OUTSIDE the traced
    region, so what tracemalloc sees is `_capped`'s own buffer, not the source."""
    peak = await _peak_while_capping(_OneChunk(GIANT_CHUNK))

    assert peak < len(GIANT_CHUNK) // 8, f"buffer grew to {peak} bytes — the chunk was not sliced"


async def _peak_while_capping(response: _OneChunk) -> int:
    """The traced peak while `_capped` refused `response`. It never suspends on such a one, so
    the interpreter can be held: a reading around a socket, as the gzip bomb's, cannot be."""
    with interpreter_held():
        tracemalloc.start()
        try:
            with pytest.raises(ResponseTooLarge):
                await _capped(response, CAP)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    return peak


class _CueingChunk(_OneChunk):
    """A `_OneChunk` that keeps the interpreter until a neighbour has had its chance."""

    def __init__(self, chunk: bytes, neighbour: Neighbour) -> None:
        super().__init__(chunk)
        self._neighbour = neighbour

    def aiter_raw(self) -> AsyncIterator[bytes]:
        async def _one() -> AsyncIterator[bytes]:
            self._neighbour.meet(cue=True)
            yield self._chunk

        return _one()


@pytest.mark.anyio
async def test_the_capped_buffer_s_reading_leaves_out_an_allocating_thread() -> None:
    held: list[bytearray] = []

    with allocating_beside(lambda: held.append(bytearray(len(GIANT_CHUNK) // 4))) as neighbour:
        peak = await _peak_while_capping(_CueingChunk(GIANT_CHUNK, neighbour))
        neighbour.wait_until_it_acted()

    assert peak < len(GIANT_CHUNK) // 8, f"the reading is {peak} bytes; the thread's are in it"


@pytest.mark.anyio
async def test_duplicate_headers_arrive_comma_joined(library: Library) -> None:
    """B3: both libraries comma-join repeated header names, and `TransportResponse` keeps that.
    It is correct for a `WWW-Authenticate` a caller reads as one value, and it is exactly why
    `Set-Cookie` must never be read off this mapping — a join hides a smuggled second cookie
    behind a comma."""
    answer = replaying(
        [
            ("www-authenticate", "Bearer"),
            ("www-authenticate", 'Basic realm="x"'),
            ("set-cookie", "a=1"),
            ("set-cookie", "b=2"),
        ],
        body=b"{}",
    )

    async with scripted_server(answer) as served, library.build() as transport:
        response = await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    assert response.headers["www-authenticate"] == 'Bearer, Basic realm="x"'
    assert response.headers["set-cookie"] == "a=1, b=2"


@pytest.mark.anyio
async def test_an_upstream_set_cookie_is_never_replayed_owned(library: Library) -> None:
    """Phase-3 R10. Both libraries keep a live cookie jar on the client, so a `Set-Cookie`
    from the pinned origin was stored and sent back on every later fetch.

    Nothing this adapter does has a session: a key set is public, and a get-session call
    carries its credential in the body. So a cookie coming *back* from upstream is state this
    library never asked for, and replaying it means a compromised or misbehaving auth origin
    can pin per-process state onto the auth path itself.
    """
    answer = replying(200, headers={"Set-Cookie": "a=b; Path=/"}, body=b"{}")

    async with scripted_server(answer) as served, library.build() as transport:
        await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)
        await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    assert len(served.requests) == 2, "the second fetch never happened; this proves nothing"
    assert "cookie" not in served.requests[1].headers


@pytest.mark.anyio
async def test_an_upstream_set_cookie_is_never_replayed_injected(library: Library) -> None:
    """The same, on a client the adapter did not build. An injected client is the case that
    matters most: its jar outlives any one fetch and is shared with whatever else the
    application does with it, so a cookie stored through the auth path would leak sideways."""
    answer = replying(200, headers={"Set-Cookie": "a=b; Path=/"}, body=b"{}")
    client = library.connect()

    try:
        async with scripted_server(answer) as served:
            transport = library.build(client=client)
            await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)
            await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)
    finally:
        await client.aclose()

    assert len(served.requests) == 2, "the second fetch never happened; this proves nothing"
    assert "cookie" not in served.requests[1].headers
    assert len(client.cookies.jar) == 0


@pytest.mark.anyio
async def test_a_stalled_response_before_headers_raises_builtin_timeout_error(
    library: Library,
) -> None:
    """B4: a per-phase read timeout fires before any header arrives. The adapter translates
    the library's own `TimeoutException` into a builtin `TimeoutError`, so the Protocol's
    timeout contract does not leak which library is underneath. The verifier above turns the
    builtin into `AuthServiceUnavailable`."""
    stalled = library.build(timeout=STALL_TIMEOUT)

    async with scripted_server(stalling()) as served, stalled as transport:
        with pytest.raises(TimeoutError):
            await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)


@pytest.mark.anyio
async def test_a_timeout_is_never_the_libraries_own_exception_type(library: Library) -> None:
    """The other half of B4, stated as a negative so it cannot silently regress: the thing a
    caller catches is `TimeoutError`, and never `httpx(2).TimeoutException`."""
    stalled = library.build(timeout=STALL_TIMEOUT)

    async with scripted_server(stalling()) as served, stalled as transport:
        with pytest.raises(TimeoutError) as caught:
            await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    assert not isinstance(caught.value, library.timeout_error)


@pytest.mark.anyio
async def test_a_non_timeout_network_error_becomes_a_transport_failure(library: Library) -> None:
    """R13 (fix round 2). A server that disconnects without answering used to propagate the
    library's own `RemoteProtocolError` - whose `.request` holds every outbound header. Now
    every non-timeout failure is translated to a `TransportFailure` raised OUTSIDE the failing
    `except`, so the exception a caller sees names only the failure's type and the URL, is
    never the library's own error type, and chains nothing (no `__cause__`, no `__context__`)
    that could carry the request out."""
    async with scripted_server(hangup()) as served, library.build() as transport:
        url = f"{served.origin()}/api/auth/jwks"
        with pytest.raises(TransportFailure) as caught:
            await transport.get(url, max_bytes=CAP)

    assert not isinstance(caught.value, library.disconnect_error)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert url in caught.value.reason
    assert library.disconnect_error.__name__ in caught.value.reason


# The outbound header a failing fetch must never let out. Distinctive enough that any
# appearance anywhere in a raised exception is this cookie and nothing incidental.
OUTBOUND_COOKIE = "session=leak-canary-" + "z" * 48


def _getattr(obj: object, name: str) -> object:
    """`getattr` guarded: httpx's `.request` is a property that raises `RuntimeError` when
    unset rather than returning a default, so a bare `getattr(exc, "request", None)` throws."""
    try:
        return getattr(obj, name, None)
    except Exception:  # noqa: BLE001 - an attribute that cannot be read carries nothing
        return None


def _appears_in(secret: str, obj: object, seen: set[int]) -> bool:
    """Whether `secret` shows up in how an error reporter would serialize `obj`: strings and
    bytes searched directly, containers walked, everything else taken as its `repr` - which is
    what a Sentry-style frame-locals capture records for it."""
    if id(obj) in seen:
        return False
    seen.add(id(obj))
    if isinstance(obj, str):
        return secret in obj
    if isinstance(obj, (bytes, bytearray)):
        return secret.encode() in bytes(obj)
    if isinstance(obj, Mapping):
        mapping = cast("Mapping[object, object]", obj)
        return any(
            _appears_in(secret, key, seen) or _appears_in(secret, value, seen)
            for key, value in mapping.items()
        )
    if isinstance(obj, (list, tuple, set, frozenset)):
        members = cast("Iterable[object]", obj)
        return any(_appears_in(secret, item, seen) for item in members)
    try:
        return secret in repr(obj)
    except Exception:  # noqa: BLE001 - an object whose repr raises hides nothing
        return False


def _carried_request_leaks(secret: str, carried: object) -> bool:
    """A carried httpx request/response redacts sensitive headers in its `repr`, so the raw,
    undecoded header list and the body are what have to be searched - that is where a `cookie`
    header actually lives once it is on a `Request`."""
    headers = _getattr(carried, "headers")
    raw = _getattr(headers, "raw")
    if raw is not None and _appears_in(secret, raw, set()):
        return True
    if raw is None and headers is not None and _appears_in(secret, headers, set()):
        return True
    content = _getattr(carried, "content")
    return content is not None and _appears_in(secret, content, set())


def _request_reachable(secret: str, error: BaseException) -> bool:
    """Walk everything an error reporter would touch that the *transport* is responsible for:
    the whole `__cause__`/`__context__` chain, every exception's `.request`/`.response`, and
    every traceback frame's locals - except this test module's own frames. The caller of a
    fetch legitimately holds the credential it is verifying (and the scripted server holds the
    request it received), so a frame in this file carrying the secret is not a transport leak."""
    seen: set[int] = set()
    chain: list[BaseException] = []
    exc: BaseException | None = error
    while exc is not None and all(exc is not link for link in chain):
        chain.append(exc)
        exc = exc.__cause__ or exc.__context__
    for link in chain:
        if _appears_in(secret, link.args, seen):
            return True
        for name in ("request", "response"):
            carried = _getattr(link, name)
            if carried is not None and _carried_request_leaks(secret, carried):
                return True
        frame = link.__traceback__
        while frame is not None:
            if frame.tb_frame.f_code.co_filename != __file__ and _appears_in(
                secret, frame.tb_frame.f_locals, seen
            ):
                return True
            frame = frame.tb_next
    return False


@pytest.mark.anyio
@pytest.mark.parametrize("scenario", ["stalling", "hangup", "connect-refused", "over-cap"])
async def test_no_fetch_failure_carries_the_outbound_request(
    library: Library, scenario: str
) -> None:
    """R13 (fix round 2), the phase-3 prerequisite. The JWKS fetch sends `accept` only, but
    the day `RemoteVerifier` posts get-session it sends `cookie: <session>` through this same
    transport. A fetch that fails must not smuggle that outbound header out in the exception it
    raises - not as a chained httpx exception whose `.request` holds every header verbatim, and
    not in a frame local a Sentry-style capture would serialize. Reproduced 4/4 before the fix:
    the timeout chained the httpx error as `__cause__`; the non-timeout failures propagated the
    raw httpx error; every path left the outbound `headers` in `_fetch`'s frame unscrubbed.
    """
    # The cookie is passed *inline*, never bound to a local here: the caller legitimately holds
    # the credential it is verifying, so this test's own frame holding it would be a false
    # positive. What is under test is that the transport does not retain or chain it out.
    error: BaseException | None = None

    if scenario == "connect-refused":
        async with library.build() as transport:
            try:
                await transport.get(
                    "http://127.0.0.1:1/api/auth/jwks",
                    headers={"cookie": OUTBOUND_COOKIE},
                    max_bytes=CAP,
                )
            except Exception as exc:  # noqa: BLE001 - inspect whatever the fetch raised
                error = exc
    else:
        responder = {
            "stalling": stalling(),
            "hangup": hangup(),
            "over-cap": replying(200, body=b"x" * (CAP + 1)),
        }[scenario]
        built = library.build(timeout=STALL_TIMEOUT) if scenario == "stalling" else library.build()
        async with scripted_server(responder) as served, built as transport:
            try:
                await transport.get(
                    f"{served.origin()}/api/auth/jwks",
                    headers={"cookie": OUTBOUND_COOKIE},
                    max_bytes=CAP,
                )
            except Exception as exc:  # noqa: BLE001 - inspect whatever the fetch raised
                error = exc

    assert error is not None, f"{scenario}: the fetch was supposed to fail and did not"
    assert not _request_reachable(OUTBOUND_COOKIE, error), (
        f"{scenario}: the outbound cookie is reachable from the raised {type(error).__name__}"
    )


def test_a_transport_failure_names_only_its_reason_and_survives_a_pickle() -> None:
    """The internal `TransportFailure` carries only a `[type] url` reason - never the request -
    and, like the untrusted-response errors, keeps it through the pickle an error reporter does
    (a keyword-only `__init__` and the default `__reduce__` would not)."""
    error = TransportFailure(reason="[ConnectError] https://auth.example.com/api/auth/jwks")

    assert "ConnectError" in error.reason
    assert "ConnectError" in repr(error)
    restored = pickle.loads(pickle.dumps(error))
    assert isinstance(restored, TransportFailure)
    assert restored.reason == error.reason


@pytest.mark.anyio
async def test_the_whole_exchange_deadline_is_the_timeout_and_half_a_second_from_the_start(
    library: Library,
) -> None:
    """When the deadline lands, exactly and by order. `_fetch` makes its client call inside its
    scope, so the injected client's request hook reads the deadline in force there. The scope
    is entered between `before` and that reading, so `before + budget <= deadline <= inside +
    budget` holds on any machine, and a deadline early, late or missing (`inf`) breaks one side.
    No scope of the test's encloses the fetch, so the nearest deadline the hook sees is its own.
    """
    budget = LONG + PROMISED_GRACE
    readings: list[tuple[float, float]] = []

    async def record(request: object) -> None:
        readings.append((anyio.current_effective_deadline(), anyio.current_time()))

    async with (
        scripted_server(replying(200, body=b"{}")) as served,
        library.connect(timeout=None, event_hooks={"request": [record]}) as client,
        library.build(timeout=LONG, client=client) as transport,
    ):
        before = anyio.current_time()
        await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    ((deadline, inside),) = readings
    assert before + budget <= deadline <= inside + budget, (
        f"the deadline is {deadline - before:.3f}s after the fetch started, not {budget}s"
    )


async def every_due_task_has_run() -> None:
    """Return once every timer the clock has passed has fired and every task it woke is blocked
    again or done. `wait_all_tasks_blocked` alone is not enough on asyncio: right after a leap
    every task is still blocked, because the loop moves a due timer to its ready queue only at
    the top of its next turn. So the loop is turned first, then the woken tasks run out.

    It needs a loop where no task wakes on a timer of its own: anyio polls for a quiet instant
    on asyncio, and a server paced by a sleep could keep it from ever finding one."""
    for _ in range(LOOP_TURNS):
        await anyio.lowlevel.checkpoint()
    await anyio.wait_all_tasks_blocked()


class Dribble:
    """The trickling server's pace, held by the test: each `one_byte()` lets one more byte of
    the body go and waits until it has been sent."""

    def __init__(self) -> None:
        self.sent = 0
        self._release = anyio.Event()
        self._went = anyio.Event()

    async def pace(self) -> None:
        await self._release.wait()
        self._release = anyio.Event()

    def one_sent(self) -> None:
        self.sent += 1
        self._went.set()
        self._went = anyio.Event()

    async def one_byte(self) -> None:
        went = self._went
        self._release.set()
        await went.wait()


class TestTheWholeExchangeDeadline:
    """The deadline, and nothing else, ends a response that keeps trickling; when it lands is
    pinned exactly by the test above. Here it lands where the test says, on any machine (F19):
    the fetch runs under a deadline no case waits out (`LONG`), and once the response is
    trickling the test moves the clock - short of the deadline, where the fetch must still be
    running, then just past it, where it must end. `LeapingClock` on asyncio, trio's `MockClock`
    on trio, passed to the backend as its clock and running at real speed so a guard still
    bounds every wait."""

    @pytest.fixture
    def trio_clock(self) -> MockClock:
        return MockClock(rate=1.0)

    @pytest.fixture(params=ANYIO_BACKENDS)
    def anyio_backend(self, request: pytest.FixtureRequest, trio_clock: MockClock) -> object:
        return ("trio", {"clock": trio_clock}) if request.param == "trio" else "asyncio"

    @pytest.mark.anyio
    async def test_a_trickling_response_is_cut_off_by_the_whole_exchange_deadline(
        self,
        library: Library,
        anyio_backend: object,
        trio_clock: MockClock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The library's own timeouts are per operation and reset on every byte that arrives,
        so a server dribbling one byte at a time is never late by their reckoning and holds the
        request that needed the fetch open for as long as it likes. `TimeoutError`, not the
        library's error, because this deadline is ours.

        This covers an injected client with no per-operation timeout at all, not
        `library.build(timeout=...)`: then nothing but the whole-exchange deadline can end the
        fetch, which is how the test tells the two apart - `_fetch` raises the same
        `TimeoutError` for both. A deadline far too early ends the fetch before the first step's
        check; one too late, or none, leaves it running past the second and a guard fails."""
        leap = LeapingClock(monkeypatch).leap if anyio_backend == "asyncio" else trio_clock.jump
        dribble = Dribble()
        ended = anyio.Event()

        async def fetch(transport: Adapter, origin: str) -> None:
            with pytest.raises(TimeoutError):
                await transport.get(f"{origin}/api/auth/jwks", max_bytes=CAP)
            ended.set()

        async with (
            scripted_server(trickling(pace=dribble.pace, sent=dribble.one_sent)) as served,
            library.connect(timeout=None) as client,
            library.build(timeout=LONG, client=client) as transport,
        ):
            assert client.timeout.read is None, "the adapter changed the injected client's timeout"
            async with anyio.create_task_group() as group:
                group.start_soon(fetch, transport, served.origin())
                # Each guard is entered after a leap or left before it (`LeapingClock`).
                with anyio.fail_after(FIRST_BYTE_GUARD):
                    await dribble.one_byte()
                leap(SHORT_OF_THE_DEADLINE)
                with anyio.fail_after(SETTLE_GUARD):
                    await every_due_task_has_run()
                assert not ended.is_set(), "the deadline landed far short of the timeout"
                with anyio.fail_after(SETTLE_GUARD):
                    await dribble.one_byte()
                leap(PAST_THE_DEADLINE - SHORT_OF_THE_DEADLINE)
                with anyio.fail_after(GUARD):
                    await ended.wait()
            assert dribble.sent == 2, "the response did not trickle on both sides of the step"


@pytest.mark.anyio
async def test_post_sends_its_content_bytes(library: Library) -> None:
    async with scripted_server(replying(200, body=b"ok")) as served, library.build() as transport:
        response = await transport.post(
            f"{served.origin()}/api/auth/get-session", content=b'{"token": "t"}', max_bytes=CAP
        )

    request = served.requests[0]
    assert request.method == "POST"
    assert request.body == b'{"token": "t"}'
    assert request.headers["content-length"] == "14"
    assert response.content == b"ok"


@pytest.mark.anyio
async def test_post_defaults_to_an_empty_body(library: Library) -> None:
    async with scripted_server(replying(200)) as served, library.build() as transport:
        await transport.post(f"{served.origin()}/api/auth/get-session", max_bytes=CAP)

    assert served.requests[0].body == b""


@pytest.mark.parametrize(
    "timeout",
    [0, -1.0, float("nan"), float("inf"), "5", True, None],
    ids=["zero", "negative", "nan", "infinite", "string", "bool", "none"],
)
def test_an_unusable_timeout_is_refused_at_construction(library: Library, timeout: Any) -> None:
    """A verifier's dependencies are validated while the application is being built, never
    on the request that would have needed them."""
    with pytest.raises(ConfigurationError):
        library.build(timeout=timeout)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "cap", [0, -1, 1.5, True, None], ids=["zero", "negative", "float", "bool", "none"]
)
async def test_an_unusable_cap_is_refused_before_anything_is_sent(
    library: Library, cap: Any
) -> None:
    """A cap of zero would refuse every response; a negative one would refuse them faster.
    Both fail closed, which is exactly why they would go unnoticed."""
    async with scripted_server(replying(200)) as served, library.build() as transport:
        with pytest.raises(ValueError):
            await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=cap)

    assert served.requests == []


def test_constructing_without_the_library_names_the_extra_to_install(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tested by blocking the import rather than by uninstalling: the failure has to be a
    startup `ConfigurationError` that says what to do, not an `ImportError` at first fetch."""
    monkeypatch.setitem(sys.modules, library.name, None)

    with pytest.raises(ConfigurationError) as caught:
        library.build()

    assert f"fastapi-better-auth-bridge[{library.name}]" in str(caught.value)


def test_an_injected_client_needs_no_import_at_all(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The extra buys the client, not the adapter. A deployment that brings its own is not
    made to install a second copy of the same library."""
    client = library.connect()
    monkeypatch.setitem(sys.modules, library.name, None)

    assert isinstance(library.build(client=client), Transport)


@pytest.mark.anyio
async def test_closing_the_adapter_leaves_an_injected_client_open(library: Library) -> None:
    """Lifecycle belongs to whoever built the client. Closing a shared pool out from under
    the application that lent it to us would be an outage well beyond this library."""
    client = library.connect()

    async with library.build(client=client) as transport:
        assert isinstance(transport, Transport)
    assert not client.is_closed

    await client.aclose()


@pytest.mark.anyio
async def test_closing_the_adapter_closes_the_client_it_built(library: Library) -> None:
    """A fetch on the closed client fails. Under the fix-round-2 contract every non-timeout
    failure - the library's `RuntimeError` for a closed client included - is translated to a
    `TransportFailure`, so what proves the client is shut is the failure, not its exact type."""
    transport = library.build()
    await transport.aclose()

    with pytest.raises(TransportFailure) as caught:
        await transport.get("http://127.0.0.1:1/api/auth/jwks", max_bytes=CAP)
    assert "RuntimeError" in caught.value.reason


@pytest.mark.anyio
async def test_a_finished_adapter_leaves_nothing_behind(library: Library) -> None:
    """`filterwarnings = error` turns a leaked socket into a failure in whichever unlucky
    test the collector happens to be running when it is finally garbage-collected."""
    answer = replying(200, body=b"ok")

    async with scripted_server(answer) as served, library.build() as transport:
        await transport.get(f"{served.origin()}/api/auth/jwks", max_bytes=CAP)

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        gc.collect()
