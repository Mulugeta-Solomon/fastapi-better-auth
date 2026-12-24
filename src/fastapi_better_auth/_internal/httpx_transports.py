"""The two shipped transports: `httpx`, and `httpx2` — the same API under two names."""

from __future__ import annotations

import http.cookiejar
import math
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from types import MappingProxyType, TracebackType
from typing import TYPE_CHECKING, Protocol, TypeVar

import anyio

from .errors import ConfigurationError
from .frameless import frameless
from .transport import (
    ContentEncodingRejected,
    ResponseTooLarge,
    Transport,
    TransportFailure,
    TransportResponse,
    UntrustedResponse,
)
from .urls import is_loopback_host

if TYPE_CHECKING:
    import httpx
    import httpx2

DEADLINE_GRACE = 0.5
DEFAULT_TIMEOUT = 5.0
REQUEST_HEADERS: Mapping[str, str] = MappingProxyType({"accept-encoding": "identity"})
NO_PROXY_MOUNTS: Mapping[str, None] = MappingProxyType(
    {"all://": None, "http://": None, "https://": None}
)
"""Every scheme routed to the client's own connection pool. Both libraries lay `mounts` over the
routes they built from the environment's proxies, and those take no other proxy keys, so these
three replace every one of them. `SSL_CERT_FILE` and `SSL_CERT_DIR` are in the TLS context that both
of the adapter's clients share."""

MISSING = (
    "{adapter} needs the {library} package, which is not installed. Install it with:"
    ' pip install "fastapi-better-auth-bridge[{library}]" - or use {sibling}() instead, which'
    ' needs the other extra: pip install "fastapi-better-auth-bridge[{sibling_library}]".'
)
HTTPX_MISSING = MISSING.format(
    adapter="HttpxTransport", library="httpx", sibling="Httpx2Transport", sibling_library="httpx2"
)
HTTPX2_MISSING = MISSING.format(
    adapter="Httpx2Transport", library="httpx2", sibling="HttpxTransport", sibling_library="httpx"
)
DEFAULT_MISSING = (
    "{verifier} was given no transport=, so it builds its default HttpxTransport at construction"
    " - on purpose: a missing HTTP client stops the application from starting instead of failing"
    " its first request - and the httpx package is not installed. Install it with:"
    ' pip install "fastapi-better-auth-bridge[httpx]", or pass transport=Httpx2Transport() and'
    ' install that extra instead: pip install "fastapi-better-auth-bridge[httpx2]".'
)
NOT_A_TRANSPORT = (
    "{verifier} built a default transport that is a {actual}, not a Transport, so nothing could"
    " fetch with it. Pass transport=HttpxTransport(), Httpx2Transport(), or an adapter of your own."
)

TransportT = TypeVar("TransportT", bound="_HttpxFamilyTransport")


class _StreamedResponse(Protocol):
    """What this adapter reads off a response. Read-only, so a property satisfies it too.

    `aiter_raw`, never `aiter_bytes`: the raw stream is the undecoded wire, and counting it is
    what keeps a gzip bomb from decompressing before any length is compared (D-079).
    """

    @property
    def status_code(self) -> int: ...

    @property
    def headers(self) -> Mapping[str, str]: ...

    def aiter_raw(self) -> AsyncIterator[bytes]: ...


class _Cookies(Protocol):
    """The cookie store hanging off an `AsyncClient`, in both libraries alike."""

    @property
    def jar(self) -> http.cookiejar.CookieJar: ...


class _Client(Protocol):
    """The slice of `AsyncClient` this adapter uses — identical in both libraries."""

    @property
    def cookies(self) -> _Cookies: ...

    def stream(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        content: bytes,
        follow_redirects: bool,
    ) -> AbstractAsyncContextManager[_StreamedResponse]: ...

    async def aclose(self) -> None: ...


def _import_httpx(missing: str = HTTPX_MISSING):
    try:
        import httpx
    except ImportError as exc:
        raise ConfigurationError(missing) from exc
    return httpx


def _import_httpx2():
    try:
        import httpx2
    except ImportError as exc:
        raise ConfigurationError(HTTPX2_MISSING) from exc
    return httpx2


def _httpx_timeout_error() -> type[BaseException]:
    """The library's own timeout type; asked once, at construction, by `_timeout_types`."""
    import httpx

    return httpx.TimeoutException


def _httpx2_timeout_error() -> type[BaseException]:
    import httpx2

    return httpx2.TimeoutException


def _timeout_types(
    load: Callable[[], type[BaseException]],
) -> tuple[type[BaseException], ...]:
    """The builtin timeout and the client library's, resolved before any request is in flight.

    A library that cannot be imported has no timeout type of its own to catch - the client is
    duck-typed - so that is the builtin alone, never an import attempted while matching a failure
    (whose `__context__` would then be the client's error, request and all).
    """
    try:
        return (TimeoutError, load())
    except ImportError:
        return (TimeoutError,)


def _validated_timeout(timeout: object) -> float:
    """`timeout` is annotated `float`; the value comes from an operator's configuration."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ConfigurationError(
            f"timeout must be a number of seconds; got {type(timeout).__name__}."
            " Pass something like timeout=5.0."
        )
    if not math.isfinite(timeout) or timeout <= 0:
        raise ConfigurationError(
            f"timeout must be a positive, finite number of seconds; got {timeout!r}. A fetch"
            " with no deadline holds the request that needed it open for as long as the"
            " other end feels like trickling bytes."
        )
    return float(timeout)


def _validate_cap(max_bytes: object) -> None:
    """Annotated `int`, and every caller of a public protocol was written by someone else."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError(
            f"max_bytes must be a positive integer number of bytes; got {max_bytes!r}."
            " A cap below one refuses every response, silently and forever."
        )


def _request_headers(headers: Mapping[str, str] | None) -> Mapping[str, str]:
    """`identity` first, so the caller can still override it deliberately."""
    merged = dict(REQUEST_HEADERS)
    if headers is not None:
        merged.update({key.lower(): value for key, value in headers.items()})
    return merged


def _reject_content_encoding(response: _StreamedResponse) -> None:
    """We asked for `identity`; a `Content-Encoding` means the server ignored that.

    Refuse rather than decode: an undecoded body is capped by the wire read below, but once a
    `Content-Encoding` is present the caller would eventually decompress it, so the honest
    answer is that this response cannot be trusted at all (D-079).
    """
    try:
        encoding = response.headers.get("content-encoding")
    finally:
        # D-094: `response.request` carries the forwarded `cookie:`, and a direct caller of
        # the adapter receives the refusal below with this frame on it.
        del response
    if encoding is not None:
        raise ContentEncodingRejected(encoding=encoding)


async def _capped(response: _StreamedResponse, max_bytes: int) -> bytes:
    """Count WIRE bytes, capped during the read. `Content-Length` is never consulted - it can
    be absent, or a lie.

    `aiter_raw` is the undecoded stream. Reading the *decoded* one (`aiter_bytes`) would let a
    server that answers the pinned origin decompress a whole gzip bomb in one call before any
    length was compared - 260 KB of wire expanding to 256 MB against a 4 KB cap (D-079). Each
    chunk is sliced to what is left of the cap plus one before it is appended, so the buffer is
    bounded by cap+1 whatever the chunk size, and regardless of when the cancellation lands.

    The abort is a cancellation, not a `break`: a body arrives through a stack of five nested
    async generators, and walking out of the loop abandons every one mid-yield - a
    `ResourceWarning` under trio, a silent late finalization under asyncio. Cancelling unwinds
    the whole stack, the same path a timeout takes.
    """
    body = bytearray()
    chunk = b""
    try:
        _reject_content_encoding(response)
        with anyio.CancelScope() as abort:
            async for chunk in response.aiter_raw():
                body += chunk[: max_bytes - len(body) + 1]
                if len(body) > max_bytes:
                    abort.cancel()
        if abort.cancel_called:
            raise ResponseTooLarge(max_bytes=max_bytes)
        return bytes(body)
    finally:
        # D-094: `response.request` carries the forwarded `cookie:`, and the body read so far
        # can name the session token; an outer cancellation mid-body is not translated by
        # `_fetch`, so it leaves with this frame on it. The return value is built before this.
        del response
        body = bytearray()
        chunk = b""


def _shut_the_cookie_jar(client: _Client) -> None:
    """Leave the client unable to store a cookie, or to send one.

    Nothing this adapter does has a session: a key set is public, and a get-session call
    carries its credential in the body. So a `Set-Cookie` coming back is state the library
    never asked for, and both libraries would keep it on the client and replay it on every
    later fetch - which lets whoever answers the pinned origin pin state onto the auth path.

    A policy that allows no domain refuses to store and refuses to send; the jar is emptied
    too, since an injected client may arrive with cookies already in it.
    """
    client.cookies.jar.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=()))
    client.cookies.jar.clear()


@dataclass(frozen=True)
class _LoopbackRoute:
    """The client a loopback URL is sent through, which uses no proxy, and the library's own
    reading of a URL's host - the same reading its routing makes, so the two cannot disagree."""

    client: _Client
    host_of: Callable[[str], str]


class _HttpxFamilyTransport:
    """Everything the two adapters share, which is everything except one import."""

    def __init__(
        self,
        client: _Client,
        *,
        timeout: float,
        timeout_error: Callable[[], type[BaseException]],
        owned: bool,
        loopback: _LoopbackRoute | None = None,
    ) -> None:
        self._client = client
        self._timeout = timeout
        self._timeouts = _timeout_types(timeout_error)
        self._owned = owned
        self._loopback = loopback
        _shut_the_cookie_jar(client)
        if loopback is not None:
            _shut_the_cookie_jar(loopback.client)

    def _client_for(self, url: str) -> _Client:
        """The loopback client for a loopback host, when this adapter built one (F84).

        `http` is accepted for loopback only because that traffic stays on the machine, and a
        proxy from the environment or the system would carry it off in clear text. Raises what
        the library raises for a URL it cannot parse, inside `_fetch`'s translation.
        """
        if self._loopback is not None and is_loopback_host(self._loopback.host_of(url)):
            return self._loopback.client
        return self._client

    async def _fetch(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None,
        content: bytes,
        max_bytes: int,
    ) -> TransportResponse:
        timed_out = False
        failed = ""
        client_error: type[BaseException] | None = None
        try:
            # Inside the outer `try` only: the cap's `ValueError` is the caller's mistake and
            # must reach it as itself, not as the `TransportFailure` the inner `except` makes.
            _validate_cap(max_bytes)
            try:
                with anyio.fail_after(self._timeout + DEADLINE_GRACE):
                    async with self._client_for(url).stream(
                        method,
                        url,
                        headers=_request_headers(headers),
                        content=content,
                        follow_redirects=False,
                    ) as response:
                        try:
                            return TransportResponse(
                                status_code=response.status_code,
                                headers=response.headers,
                                content=await _capped(response, max_bytes),
                            )
                        finally:
                            # Before the response is closed: that can wait, and a record of the
                            # application's own request can lead to this frame meanwhile.
                            headers = None
                            content = b""
                            response = None
            except UntrustedResponse:
                raise
            except self._timeouts:
                timed_out = True
            except Exception as exc:  # noqa: BLE001 - translated below so no request rides it out
                failed = type(exc).__name__
                client_error = type(exc)
        finally:
            # D-094: this frame is the one a locals-capturing reporter would blame us for. The
            # response keeps the request it answered, forwarded headers and all, and a
            # cancellation is never caught above, so it is dropped here too.
            headers = None
            content = b""
            response = None
        if timed_out:
            raise TimeoutError(f"{method} {url} timed out after {self._timeout}s")
        raise TransportFailure(reason=f"[{failed}] {url}", client_error=client_error)

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int
    ) -> TransportResponse:
        """Fetch `url`, reading at most `max_bytes` of body. See `Transport.get`."""
        starved: MemoryError | None = None
        try:
            try:
                return await self._fetch(
                    "GET", url, headers=headers, content=b"", max_bytes=max_bytes
                )
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            url = ""
            headers = None  # D-094: this frame is in the traceback too.
            starved = None

    async def post(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes = b"",
        max_bytes: int,
    ) -> TransportResponse:
        """Send `content` to `url`, reading at most `max_bytes` of body. See `Transport.post`."""
        starved: MemoryError | None = None
        try:
            try:
                return await self._fetch(
                    "POST", url, headers=headers, content=content, max_bytes=max_bytes
                )
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            url = ""
            headers = None  # D-094: this frame is in the traceback too.
            content = b""
            starved = None

    async def aclose(self) -> None:
        """Close the clients this adapter built. An injected one is left alone: its lifetime
        belongs to whoever built it, and closing a shared pool is an outage well beyond us."""
        if not self._owned:
            return
        try:
            await self._client.aclose()
        finally:
            if self._loopback is not None:
                await self._loopback.client.aclose()

    # `typing.Self` is 3.11+, and typing-extensions is not a runtime dependency of this
    # library; the TypeVar is the 3.10-compatible spelling of the same thing.
    async def __aenter__(self: TransportT) -> TransportT:  # noqa: PYI019
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()


class HttpxTransport(_HttpxFamilyTransport):
    """A `Transport` backed by `httpx`. Needs the `[httpx]` extra.

        auth_transport = HttpxTransport(timeout=5.0)

        async with HttpxTransport() as transport:
            response = await transport.get(jwks_url, max_bytes=64 * 1024)

    Redirects are refused twice over: the client is built with `follow_redirects=False`, and
    every request passes it again explicitly, so an injected client configured to follow them
    still does not. That is deliberate - the URL being pinned is the whole security of the
    fetch, and a transport that could be bounced elsewhere makes the pin decorative.

    **The cookie jar is shut, on an injected client as well.** Nothing here has a session -
    a key set is public and a get-session call carries its credential in the body - so a
    `Set-Cookie` from upstream is state this library never asked for, and the library
    underneath would otherwise store it and replay it on every later fetch. The client is
    given a policy that allows no domain and its jar is emptied at construction, so a client
    lent to this adapter stops carrying cookies for its other callers too: hand over a client
    that is only used for this, or let the adapter build its own.

    Those two are the whole of what this adapter overrules. Everything else about an injected
    client - proxies, TLS verification, the connection pool, and its own timeout
    configuration - is left exactly as it was handed over. So a loopback request through an
    injected client that trusts the environment still goes to the environment's proxy: build it
    with `trust_env=False` if that is not wanted.

    **A loopback host is never sent through a proxy by the client this adapter builds.** `http`
    is accepted for `localhost`, 127.0.0.0/8 and ::1 only because that traffic stays on the
    machine, and a proxy named by `HTTP_PROXY` or the system setting would carry the key-set
    fetch and the session lookup off it in clear text, and could answer in the auth server's
    place. So the adapter builds a second client, alike in every other way, that uses no proxy,
    and sends each request whose host is loopback through it. Every other host takes the
    environment's proxy as before, and `SSL_CERT_FILE` and `SSL_CERT_DIR` are honoured by both.

    The cap counts *wire* bytes: the undecoded stream is read, so a server that answers with a
    `Content-Encoding` we did not ask for cannot decompress a gzip bomb past the cap. Such a
    response is refused outright as `ContentEncodingRejected`, since the transport requested
    `identity` and a server that ignored that is not one to trust the body of.

    `timeout` is a deadline for the *whole* exchange, not a per-operation budget. The
    library's own connect, read, write and pool timeouts are set to it as well - but those
    reset on every byte that arrives, so they alone cannot stop a server trickling a response
    out forever. An `anyio` deadline covers the whole call for that case, a short grace after
    the per-phase budget. Either way the timeout a caller sees is a builtin `TimeoutError`:
    the whole-exchange deadline raises one directly, and the library's own `TimeoutException`
    from a stalled phase is translated to one at this boundary, so the timeout contract does
    not leak which library is underneath. Every other failure - a refused connection, a TLS
    error, a mid-response disconnect - is translated too, to a `TransportFailure` naming only
    the failure's type and the URL. Both replacements are raised *outside* the failing
    `except`, so nothing of the outbound request rides out: the library's own exception holds a
    `.request` with every header, and the day this transport carries a `cookie: <session>` that
    would be the credential leaking into a traceback.

    An injected client's per-phase timeouts are then whatever it was built with rather than
    `timeout`, while the whole-exchange deadline still applies.

    Args:
        timeout: Seconds. The deadline for one fetch, and the client's per-phase budget when
            this adapter builds its clients. Must be positive and finite.
        client: An `httpx.AsyncClient` to borrow instead of building one. When given, this
            adapter never closes it, and the `[httpx]` extra is not needed: the extra buys
            the client, not the adapter.

    Raises:
        ConfigurationError: If `httpx` is not installed and no client was passed, or if
            `timeout` is not a usable number of seconds. Raised while the application is
            being built, never on the request that would have needed the fetch.
    """

    def __init__(
        self, *, timeout: float = DEFAULT_TIMEOUT, client: httpx.AsyncClient | None = None
    ) -> None:
        checked = _validated_timeout(timeout)
        owned = client is None
        loopback = None
        if client is None:
            module = _import_httpx()
            # Shared: otherwise every transport makes its own, the one built for each proxy too.
            context = module.create_ssl_context()
            client = module.AsyncClient(
                timeout=module.Timeout(checked), follow_redirects=False, verify=context
            )
            direct = module.AsyncClient(
                timeout=module.Timeout(checked),
                follow_redirects=False,
                verify=context,
                mounts=NO_PROXY_MOUNTS,
            )
            loopback = _LoopbackRoute(direct, lambda url: module.URL(url).host)
        super().__init__(
            client,
            timeout=checked,
            timeout_error=_httpx_timeout_error,
            owned=owned,
            loopback=loopback,
        )


def default_transport(verifier: str) -> HttpxTransport:
    """The transport a verifier builds when it is handed none - eagerly, at its construction.

    Eager so that a Mode B or Mode C deployment missing `httpx` never finishes starting, and the
    refusal names the verifier that needed it, since that is the line the operator wrote.
    """
    _import_httpx(DEFAULT_MISSING.format(verifier=verifier))
    return HttpxTransport()


def usable_default(built: object, verifier: str) -> Transport:
    """What a default builder handed back, refused in the verifier's name unless it can fetch.

    Checked by the verifier rather than trusted, so no verifier is ever built without a transport
    whatever the builder becomes - the eager invariant does not rest on one call raising. Held to
    this module's own family, not to the runtime `Transport` Protocol: that checks only that the
    two names exist, and a default is always one of the adapters defined here.
    """
    if not isinstance(built, _HttpxFamilyTransport):
        raise ConfigurationError(
            NOT_A_TRANSPORT.format(verifier=verifier, actual=type(built).__name__)
        )
    return built


class Httpx2Transport(_HttpxFamilyTransport):
    """A `Transport` backed by `httpx2`. Needs the `[httpx2]` extra.

        auth_transport = Httpx2Transport(timeout=5.0)

        async with Httpx2Transport() as transport:
            response = await transport.get(jwks_url, max_bytes=64 * 1024)

    `httpx2` is the maintained continuation of `httpx` under a different import name, and it
    is API-continuous with it: this adapter is `HttpxTransport` with one import changed, and
    both are held to one shared conformance suite so that neither can quietly drift. Which
    one to install is a deployment question, not a behavioural one.

    Every guarantee is `HttpxTransport`'s, and for the same reasons: redirects are refused
    per request as well as per client, so an injected client cannot turn them back on; the
    client's cookie jar is shut at construction, injected or not, so an upstream `Set-Cookie`
    is neither stored nor replayed; a loopback host is never sent through a proxy by the client
    this adapter builds, while an injected client keeps its own proxies; the cap counts wire
    bytes and a `Content-Encoding` is refused as `ContentEncodingRejected`; `timeout` bounds the
    whole exchange and surfaces as a builtin `TimeoutError` whichever clock fired; and every
    other failure is translated to a `TransportFailure`, raised outside the failing `except` so
    no outbound header rides out.

    Args:
        timeout: Seconds. The deadline for one fetch, and the client's per-phase budget when
            this adapter builds its clients. Must be positive and finite.
        client: An `httpx2.AsyncClient` to borrow instead of building one. When given, this
            adapter never closes it, and the `[httpx2]` extra is not needed.

    Raises:
        ConfigurationError: If `httpx2` is not installed and no client was passed, or if
            `timeout` is not a usable number of seconds. Raised while the application is
            being built, never on the request that would have needed the fetch.
    """

    def __init__(
        self, *, timeout: float = DEFAULT_TIMEOUT, client: httpx2.AsyncClient | None = None
    ) -> None:
        checked = _validated_timeout(timeout)
        owned = client is None
        loopback = None
        if client is None:
            module = _import_httpx2()
            # Shared: otherwise every transport makes its own, the one built for each proxy too.
            # Both clients and the proxies' pools connect through it at once: needs truststore>=0.10.5.
            context = module.create_ssl_context()
            client = module.AsyncClient(
                timeout=module.Timeout(checked), follow_redirects=False, verify=context
            )
            direct = module.AsyncClient(
                timeout=module.Timeout(checked),
                follow_redirects=False,
                verify=context,
                mounts=NO_PROXY_MOUNTS,
            )
            loopback = _LoopbackRoute(direct, lambda url: module.URL(url).host)
        super().__init__(
            client,
            timeout=checked,
            timeout_error=_httpx2_timeout_error,
            owned=owned,
            loopback=loopback,
        )
