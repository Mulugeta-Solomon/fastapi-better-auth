"""An adapter that built its own client sends a loopback request directly, never to a proxy (F84).

`normalize_base_url` accepts `http` for a loopback host only, because that traffic is taken not
to leave the machine. A proxy named by the environment or the system would carry it off in clear
text - the key set, and Mode C's lookup with the caller's session cookie in it - and could answer
in the auth server's place. So the client an adapter builds goes straight to a loopback address
whatever the proxy variables say, and every other host takes the environment's proxy as before.
A client the application hands over is left exactly as it was.

Every row plants its own proxy and builds its client after the plant: a client reads its proxies
once, when it is built. Most rows plant through the environment (`tests/proxies.py`); one plants
the operating system's setting, with no variable set, by replacing the function that reads it.
The machine's own proxy setting is never read.

No row can send a packet beyond this machine, whatever becomes of the rule under test. A row that
fetches uses a host that cannot leave (`localhost`, a numeric loopback address, or a name), and
builds its URL through `url_on`, which refuses any other. A name is looked up through
`socket.getaddrinfo`, which every backend and both libraries call (asyncio through the loop's
`getaddrinfo`, trio through `trio.socket.getaddrinfo`), and an autouse stub refuses all but
`localhost` at once. A numeric address is not looked up on asyncio at all, so `url_on` and the
static row `test_every_host_a_fetching_row_can_use_cannot_leave_the_machine` are what keep one
out. The whole host table is run through rows that open no socket.
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import socket
import ssl
import sys
from collections.abc import AsyncGenerator, Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anyio
import httpx
import httpx2
import pytest
from anyio.abc import SocketAttribute, SocketStream

from fastapi_better_auth import ConfigurationError, Httpx2Transport, HttpxTransport
from fastapi_better_auth._internal.transport import (
    Transport,
    TransportFailure,
    TransportResponse,
)
from fastapi_better_auth._internal.urls import is_loopback_host, normalize_base_url
from tests.client_pools import context_of, pools_of, record_clients
from tests.proxies import (
    NO_PROXY_SPELLINGS,
    SYSTEM_SOURCES,
    SystemSource,
    clear_no_proxy,
    clear_proxies,
    plant_proxy,
    plant_system_proxy,
)
from tests.scripted_server import Responder, Served, replying, scripted_server
from tests.skips import platform_lacks, platform_lacks_if

CAP = 4096
PATH = "/api/auth/jwks"
DIRECT = b"answered at the address"
PROXIED = b"answered by the proxy"
POSTED = b'{"token": "t"}'
SHORT = 0.3
"""The timeout of a row whose loopback fetch must fail: a refused connection takes two seconds
on Windows, and the row only needs to know where the request went."""
UNREACHED_PORT = 1
OUTSIDE = "auth.test"
"""A name that is not loopback and resolves nowhere, so only a proxy can answer it."""
MAPPED = "[::ffff:127.0.0.1]"
UNSENT = (TimeoutError, TransportFailure)
"""How a fetch to a loopback port nothing listens on ends: refused, or out of time first."""
REFUSED_LOOKUP = socket.EAI_NONAME
TLS_HANDSHAKE = b"\x16"
"""The first byte of a TLS record that carries a handshake message: a ClientHello, here."""

Loaded = tuple[str | None, str | None]


@dataclass(frozen=True)
class Library:
    """One shipped adapter, and the library it builds its clients from."""

    name: str
    build: Callable[..., Any]
    module: Any


LIBRARIES = (
    Library("httpx", HttpxTransport, httpx),
    Library("httpx2", Httpx2Transport, httpx2),
)


@pytest.fixture(params=LIBRARIES, ids=[each.name for each in LIBRARIES])
def library(request: pytest.FixtureRequest) -> Library:
    chosen = request.param
    assert isinstance(chosen, Library)
    return chosen


@dataclass(frozen=True)
class Spelling:
    """One way to write a loopback host in a URL, and the address a server listens on for it."""

    in_url: str
    listen_on: str


SPELLINGS = {
    "127.0.0.1": Spelling("127.0.0.1", "127.0.0.1"),
    "another 127/8 address": Spelling("127.0.0.2", "127.0.0.2"),
    # Served on 127.0.0.1 alone: where the name resolves to ::1 first, the client falls back.
    "localhost": Spelling("localhost", "127.0.0.1"),
    "[::1]": Spelling("[::1]", "::1"),
}

HOSTS = {
    "127.0.0.1": True,
    "127.0.0.2": True,
    "127.255.255.254": True,
    "localhost": True,
    "LOCALHOST": True,
    "localhost.": True,
    "127.0.0.1.": True,
    "[::1]": True,
    "[0:0:0:0:0:0:0:1]": True,
    "128.0.0.1": False,
    "126.255.255.255": False,
    "0.0.0.0": False,
    "192.0.2.1": False,
    "[::2]": False,
    "[::]": False,
    "auth.test": False,
    "localhost.test": False,
    "127.0.0.1.test": False,
    "xlocalhost": False,
}
"""The loopback rule as one table: each host, and whether it is loopback. `is_loopback_host`
on what each library reads, `normalize_base_url` and the adapter's choice of client are all run
against it by rows that open no socket, so the three cannot drift apart. No fetching row uses it:
most of its hosts would leave the machine if the rule broke."""

FETCHED_HOSTS = (
    *(each.in_url for each in SPELLINGS.values()),
    *(each.listen_on for each in SPELLINGS.values()),
    "127.0.0.1",
    MAPPED,
    OUTSIDE,
)
"""Every host a row that fetches can put in a URL or listen on. `url_on` refuses any other."""


def _is_name(host: str) -> bool:
    """A name, as a resolver reads it: its last label starts with a letter, so no spelling of a
    number (`2130706433`, `0x7f.1`) passes for one."""
    return re.fullmatch(r"(?:[a-z0-9-]+\.)*[a-z][a-z0-9-]*", host) is not None


def _numeric_loopback(host: str) -> bool:
    """An address literal in 127.0.0.0/8 or `::1`, read here and not by the rule under test, so a
    broken rule cannot switch the guard off. An IPv4-mapped address is read by what it maps."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped.is_loopback
    return address.is_loopback


def cannot_leave(host: str) -> bool:
    """Whether a fetch to `host` stays on this machine or ends at the lookup stub: `localhost`, a
    numeric loopback address, or a name. A trailing dot makes a name of `localhost.`, which is
    refused, so it is no loopback spelling here."""
    bare = host.removeprefix("[").removesuffix("]")
    return bare == "localhost" or _numeric_loopback(bare) or _is_name(bare)


def url_on(host: str, port: int | None = None, *, scheme: str = "http") -> str:
    """The URL of a fetching row. Refuses a host that is not in `FETCHED_HOSTS` or can leave."""
    assert host in FETCHED_HOSTS, f"{host!r} is not in FETCHED_HOSTS, which the static row checks"
    assert cannot_leave(host), f"{host!r} could leave this machine"
    return f"{scheme}://{host}{'' if port is None else f':{port}'}{PATH}"


@dataclass
class Lookups:
    """What the lookup stub was asked, and what it refused."""

    asked: list[str] = field(default_factory=list[str])
    refused: list[str] = field(default_factory=list[str])

    def take_refused(self) -> list[str]:
        taken = list(self.refused)
        self.refused.clear()
        return taken


@pytest.fixture(autouse=True)
def lookups(monkeypatch: pytest.MonkeyPatch) -> Iterator[Lookups]:
    """No name leaves this machine to be resolved: `localhost` and numeric loopback hosts go to
    the real function, everything else raises `gaierror` at once. A refusal the row did not
    expect fails the row at its end, with the names the stub refused."""
    real = socket.getaddrinfo
    seen = Lookups()

    def refuse_beyond_loopback(host: bytes | str | None, *args: Any, **kwargs: Any) -> Any:
        name = host.decode("ascii") if isinstance(host, bytes) else host
        seen.asked.append(str(name))
        if name is not None and (name == "localhost" or _numeric_loopback(name)):
            return real(host, *args, **kwargs)
        seen.refused.append(str(name))
        raise socket.gaierror(REFUSED_LOOKUP, "a lookup beyond loopback, refused by the test")

    monkeypatch.setattr(socket, "getaddrinfo", refuse_beyond_loopback)
    yield seen
    assert not seen.refused, f"the lookup stub refused {seen.refused}"


def can_listen_on(address: str) -> bool:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family) as probe:
            probe.bind((address, 0))
    except OSError:
        return False
    return True


@contextlib.asynccontextmanager
async def planted(
    monkeypatch: pytest.MonkeyPatch, answer: Responder | None = None
) -> AsyncGenerator[Served, None]:
    """A proxy that answers everything, named by every proxy variable, with `NO_PROXY` cleared."""
    async with scripted_server(answer or replying(200, body=PROXIED)) as proxy:
        plant_proxy(monkeypatch, proxy.origin())
        clear_no_proxy(monkeypatch)
        yield proxy


async def send(transport: Transport, method: str, url: str) -> TransportResponse:
    if method == "GET":
        return await transport.get(url, max_bytes=CAP)
    return await transport.post(url, content=POSTED, max_bytes=CAP)


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("spelling", SPELLINGS.values(), ids=SPELLINGS.keys())
async def test_a_loopback_request_goes_to_its_address_and_never_to_the_proxy(
    library: Library, spelling: Spelling, method: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Seen arriving where it was addressed, in origin form, not only absent from the proxy."""
    if not can_listen_on(spelling.listen_on):
        platform_lacks(f"this machine cannot listen on {spelling.listen_on}")
    direct = scripted_server(replying(200, body=DIRECT), host=spelling.listen_on)

    async with planted(monkeypatch) as proxy, direct as served, library.build() as transport:
        response = await send(transport, method, url_on(spelling.in_url, served.port))

    assert proxy.requests == []
    assert response.content == DIRECT
    [request] = served.requests
    assert (request.method, request.target) == (method, PATH)
    assert request.body == (POSTED if method == "POST" else b"")


@dataclass(frozen=True)
class HungUp:
    """A listener that hangs up on every connection, and the first bytes each one sent."""

    port: int
    first_bytes: list[bytes]


@contextlib.asynccontextmanager
async def hanging_up_on_the_first_bytes() -> AsyncGenerator[HungUp, None]:
    """A handshake sent here fails at once, in the client's own error path, which closes its
    socket. One left to wait out a timeout could be cancelled mid-handshake by the adapter's
    deadline instead, when a busy machine stalls the loop past both; httpcore then drops the
    half-open socket unclosed, and the collector reports it in whichever test runs next."""
    listener = await anyio.create_tcp_listener(local_host="127.0.0.1")
    hung_up = HungUp(port=listener.extra(SocketAttribute.local_port), first_bytes=[])

    async def hang_up(stream: SocketStream) -> None:
        async with stream:
            with contextlib.suppress(anyio.EndOfStream, anyio.BrokenResourceError):
                hung_up.first_bytes.append(await stream.receive())

    async with listener, anyio.create_task_group() as group:
        group.start_soon(listener.serve, hang_up)
        try:
            yield hung_up
        finally:
            group.cancel_scope.cancel()


@pytest.mark.anyio
async def test_a_loopback_https_request_is_not_tunnelled_through_the_proxy(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every scheme: an `https` loopback origin would otherwise be a `CONNECT` to the proxy. The
    handshake is seen arriving at the address, which hangs up on it, so the fetch fails at once
    instead of waiting out a deadline; a server that listens also saves the two seconds Windows
    takes to refuse."""
    async with (
        planted(monkeypatch) as proxy,
        hanging_up_on_the_first_bytes() as address,
        library.build() as transport,
    ):
        with pytest.raises(TransportFailure):
            await transport.get(url_on("127.0.0.1", address.port, scheme="https"), max_bytes=CAP)

    assert proxy.requests == []
    assert [each[:1] for each in address.first_bytes] == [TLS_HANDSHAKE]


@pytest.mark.anyio
async def test_an_ipv4_mapped_loopback_address_is_loopback_too(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`normalize_base_url` refuses this spelling, but the adapter is public and other callers
    hand it URLs. Python answers `is_loopback` for it differently before and after 3.13; the rule
    decides it itself, so this row means the same on every interpreter."""
    url = url_on(MAPPED, UNREACHED_PORT)
    async with planted(monkeypatch) as proxy, library.build(timeout=SHORT) as transport:
        with pytest.raises(UNSENT):
            await transport.get(url, max_bytes=CAP)

    assert proxy.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_any_other_host_still_takes_the_environment_s_proxy(
    library: Library, method: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name, so that a broken rule ends at the lookup stub and no packet leaves the machine."""
    async with planted(monkeypatch) as proxy, library.build() as transport:
        response = await send(transport, method, url_on(OUTSIDE))

    assert response.content == PROXIED
    [request] = proxy.requests
    assert (request.method, request.target) == (method, url_on(OUTSIDE))


@pytest.mark.anyio
async def test_a_host_named_in_no_proxy_is_not_sent_to_the_environment_s_proxy(
    library: Library, lookups: Lookups, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client that takes the environment's proxy takes its exemptions too. The row above is
    the control; here the client looks the name up itself, and the stub ends the fetch there."""
    async with planted(monkeypatch) as proxy:
        for spelling in NO_PROXY_SPELLINGS:
            monkeypatch.setenv(spelling, OUTSIDE)
        async with library.build() as transport:
            with pytest.raises(TransportFailure):
                await transport.get(url_on(OUTSIDE), max_bytes=CAP)

    assert proxy.requests == []
    assert set(lookups.take_refused()) == {OUTSIDE}


@contextlib.asynccontextmanager
async def system_planted(
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncGenerator[tuple[Served, SystemSource], None]:
    """A proxy that answers everything, named by the operating system's setting alone: no proxy
    variable is set, and the function that reads the real setting is replaced before it is called."""
    async with scripted_server(replying(200, body=PROXIED)) as proxy:
        yield proxy, plant_system_proxy(monkeypatch, proxy.origin())


@pytest.mark.anyio
@pytest.mark.parametrize("spelling", SPELLINGS.values(), ids=SPELLINGS.keys())
@platform_lacks_if(
    sys.platform not in SYSTEM_SOURCES,
    reason="no operating-system proxy setting to plant here: only Windows and macOS have one",
)
async def test_a_loopback_request_goes_direct_when_the_proxy_comes_from_the_system_setting(
    library: Library, spelling: Spelling, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The half of F84 the variables cannot reach: with no proxy variable set at all, Python asks
    the system for its proxy, and the client built from that answer must still skip loopback. The
    plant is proven first, by a name that only the proxy can answer."""
    if not can_listen_on(spelling.listen_on):
        platform_lacks(f"this machine cannot listen on {spelling.listen_on}")
    direct = scripted_server(replying(200, body=DIRECT), host=spelling.listen_on)

    async with (
        system_planted(monkeypatch) as (proxy, system),
        direct as served,
        library.build() as transport,
    ):
        outside = await transport.get(url_on(OUTSIDE), max_bytes=CAP)
        assert system.reads >= 1, "the system setting was never read; the plant did nothing"
        assert outside.content == PROXIED, "the plant did nothing"
        assert [each.target for each in proxy.requests] == [url_on(OUTSIDE)]

        response = await transport.get(url_on(spelling.in_url, served.port), max_bytes=CAP)

    assert [each.target for each in proxy.requests] == [url_on(OUTSIDE)]
    assert response.content == DIRECT
    assert [each.target for each in served.requests] == [PATH]


@pytest.mark.anyio
async def test_an_injected_client_that_trusts_the_environment_sends_loopback_to_the_proxy(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Left exactly as it was handed over: its proxies are its owner's to configure."""
    async with (
        planted(monkeypatch) as proxy,
        scripted_server(replying(200)) as served,
        library.module.AsyncClient() as client,
    ):
        transport = library.build(client=client)
        response = await transport.get(f"{served.origin()}{PATH}", max_bytes=CAP)

    assert response.content == PROXIED
    assert served.requests == []
    [request] = proxy.requests
    assert request.target == f"{served.origin()}{PATH}"


@pytest.mark.anyio
async def test_an_injected_client_that_ignores_the_environment_sends_the_proxy_nothing(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The opt-out for a client of one's own: `trust_env=False`."""
    direct = scripted_server(replying(200, body=DIRECT))
    async with (
        planted(monkeypatch) as proxy,
        direct as served,
        library.module.AsyncClient(trust_env=False) as client,
    ):
        transport = library.build(client=client)
        response = await transport.get(f"{served.origin()}{PATH}", max_bytes=CAP)

    assert response.content == DIRECT
    assert proxy.requests == []
    assert [request.target for request in served.requests] == [PATH]


@pytest.mark.anyio
async def test_the_client_that_takes_the_proxy_replays_no_cookie_either(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The shut jar, on the client that serves every host but loopback: the conformance suite's
    own row fetches from a loopback address."""
    answer = replying(200, headers={"Set-Cookie": "a=b; Path=/"}, body=b"{}")
    async with planted(monkeypatch, answer) as proxy, library.build() as transport:
        await transport.get(url_on(OUTSIDE), max_bytes=CAP)
        await transport.get(url_on(OUTSIDE), max_bytes=CAP)

    assert len(proxy.requests) == 2, "the second fetch never happened; this proves nothing"
    assert "cookie" not in proxy.requests[1].headers


@pytest.mark.anyio
async def test_closing_the_adapter_closes_the_client_of_each_route(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fetch by either route fails as a closed client fails: not refused, not proxied."""
    async with planted(monkeypatch) as proxy:
        transport = library.build()
        await transport.aclose()
        for url in (url_on("127.0.0.1", UNREACHED_PORT), url_on(OUTSIDE)):
            with pytest.raises(TransportFailure) as caught:
                await transport.get(url, max_bytes=CAP)
            assert "RuntimeError" in caught.value.reason

    assert proxy.requests == []


@pytest.mark.anyio
async def test_a_url_the_library_cannot_parse_still_fails_as_a_transport_failure(
    library: Library,
) -> None:
    """The route is chosen from the library's own reading of the URL, inside the translation."""
    async with library.build() as transport:
        with pytest.raises(TransportFailure) as caught:
            await transport.get("http://[::1/api/auth/jwks", max_bytes=CAP)

    assert caught.value.__context__ is None


def path_of(location: str | os.PathLike[str] | None) -> str | None:
    return None if location is None else os.fspath(location)


def record_loads(monkeypatch: pytest.MonkeyPatch) -> list[tuple[ssl.SSLContext, Loaded]]:
    """Every CA location a TLS context is told to load, beside that context. Recorded, not
    loaded: nothing here makes a handshake."""
    loads: list[tuple[ssl.SSLContext, Loaded]] = []

    def load(
        context: ssl.SSLContext, cafile: Any = None, capath: Any = None, cadata: Any = None
    ) -> None:
        loads.append((context, (path_of(cafile), path_of(capath))))

    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", load)
    return loads


@pytest.mark.anyio
async def test_every_client_the_adapter_builds_is_built_alike_and_closed(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    record_loads(monkeypatch)
    built = record_clients(monkeypatch, library.module)

    transport = library.build(timeout=SHORT)
    assert built, "the adapter built no client through its library's AsyncClient"
    for each in built:
        assert each.trust_env is True
        assert each.follow_redirects is False
        assert each.timeout == library.module.Timeout(SHORT)
    await transport.aclose()

    assert all(each.is_closed for each in built)


@pytest.mark.parametrize("variable", ["SSL_CERT_FILE", "SSL_CERT_DIR"])
def test_every_client_the_adapter_builds_reads_the_certificate_variables(
    library: Library, variable: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The loopback client too: an `https` loopback origin behind a private CA keeps working.
    Asserted on what was loaded into the context of every pool each client has, whoever made that
    context and whenever, and not on a handshake: the location the variable names, and no other."""
    if variable == "SSL_CERT_FILE":
        planted_at = tmp_path / "ca.pem"
        planted_at.write_bytes(b"")
        expected: Loaded = (str(planted_at), None)
    else:
        planted_at = tmp_path / "certs"
        planted_at.mkdir()
        expected = (None, str(planted_at))
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(variable, str(planted_at))
    plant_proxy(monkeypatch, f"http://127.0.0.1:{UNREACHED_PORT}")
    clear_no_proxy(monkeypatch)
    loads = record_loads(monkeypatch)
    built = record_clients(monkeypatch, library.module)

    library.build()

    assert built, "the adapter built no client through its library's AsyncClient"
    for client in built:
        for context in map(context_of, pools_of(client)):
            assert [loaded for owner, loaded in loads if owner is context] == [expected]


@pytest.mark.parametrize(("host", "loopback"), HOSTS.items(), ids=HOSTS.keys())
def test_normalize_base_url_accepts_http_for_exactly_the_loopback_hosts(
    host: str, loopback: bool
) -> None:
    if loopback:
        assert normalize_base_url(f"http://{host}").startswith("http://")
        return
    with pytest.raises(ConfigurationError, match="uses http"):
        normalize_base_url(f"http://{host}")


@pytest.mark.parametrize(("host", "loopback"), HOSTS.items(), ids=HOSTS.keys())
def test_is_loopback_host_answers_the_table_for_the_host_each_library_reads(
    library: Library, host: str, loopback: bool
) -> None:
    """The rule is handed the host as the library's own URL type reads it, which is what the
    adapter does with a URL it is about to fetch. No socket is opened."""
    read = library.module.URL(f"http://{host}:{UNREACHED_PORT}{PATH}").host

    assert is_loopback_host(read) is loopback


@dataclass(frozen=True)
class Idle:
    """An adapter built once for its library, to be asked which client it would use."""

    library: Library
    transport: HttpxTransport | Httpx2Transport


@pytest.fixture(scope="module", params=LIBRARIES, ids=[each.name for each in LIBRARIES])
def idle(request: pytest.FixtureRequest) -> Iterator[Idle]:
    chosen = request.param
    assert isinstance(chosen, Library)
    transport = chosen.build()
    yield Idle(chosen, transport)
    anyio.run(transport.aclose)


@pytest.mark.parametrize(("host", "loopback"), HOSTS.items(), ids=HOSTS.keys())
def test_the_adapter_chooses_the_client_that_uses_no_proxy_for_exactly_the_loopback_hosts(
    idle: Idle, host: str, loopback: bool
) -> None:
    """The choice, made from the whole table and the library's own reading of the URL, with no
    request sent: a host that would leave the machine if the choice broke is never fetched."""
    transport = idle.transport
    direct = transport._loopback  # pyright: ignore[reportPrivateUsage]
    assert direct is not None, "the adapter built no second client"
    main = transport._client  # pyright: ignore[reportPrivateUsage]
    assert direct.client is not main

    chosen = transport._client_for(  # pyright: ignore[reportPrivateUsage]
        f"http://{host}:{UNREACHED_PORT}{PATH}"
    )

    assert chosen is (direct.client if loopback else main)


NOT_LOOPBACK = ("128.0.0.1", "126.255.255.255", "192.0.2.1", "10.0.0.1", "0.0.0.0", "[::2]", "[::]")


@pytest.mark.parametrize("host", NOT_LOOPBACK)
def test_a_numeric_address_that_is_not_loopback_is_no_host_for_a_fetching_row(host: str) -> None:
    """The guard itself: the hosts the rule's own table calls outside, and a few more."""
    assert not cannot_leave(host)
    with pytest.raises(AssertionError, match="is not in FETCHED_HOSTS"):
        url_on(host, 80)


def test_every_host_a_fetching_row_can_use_cannot_leave_the_machine() -> None:
    """The static proof. A numeric address is never looked up on asyncio, so the stub cannot stop
    one: what a fetching row may name is held here, and `url_on` refuses the rest."""
    can_leave = [host for host in FETCHED_HOSTS if not cannot_leave(host)]

    assert FETCHED_HOSTS, "no host registered: this proves nothing"
    assert can_leave == [], f"a fetching row can reach {can_leave}"


def test_a_machine_without_the_address_family_cannot_listen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A kernel without IPv6 refuses the socket itself, before any bind. That reads as "cannot
    listen", so the `::1` rows skip there instead of failing."""

    def refuse(*_: object) -> socket.socket:
        raise OSError("address family not supported by protocol")

    monkeypatch.setattr(socket, "socket", refuse)

    assert can_listen_on("::1") is False


@pytest.mark.anyio
async def test_the_lookup_stub_sees_a_direct_fetch_of_localhost(
    library: Library, lookups: Lookups
) -> None:
    """The stub is on the path: `localhost` is looked up through it, passed to the real function,
    and the request is answered by the server this row listens with. Nothing is sent anywhere
    else, and nothing was refused."""
    async with (
        scripted_server(replying(200, body=DIRECT)) as served,
        library.build() as transport,
    ):
        response = await transport.get(url_on("localhost", served.port), max_bytes=CAP)

    assert response.content == DIRECT
    assert "localhost" in lookups.asked
    assert lookups.refused == []


@pytest.mark.anyio
async def test_the_lookup_stub_ends_the_fetch_of_a_name_at_the_lookup(
    library: Library, lookups: Lookups, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no proxy named, a name is looked up by the client itself: refused at once, so nothing
    leaves the machine, and the adapter reports a failed fetch."""
    clear_proxies(monkeypatch)
    async with library.build() as transport:
        with pytest.raises(TransportFailure):
            await transport.get(url_on(OUTSIDE), max_bytes=CAP)

    assert set(lookups.take_refused()) == {OUTSIDE}


@pytest.mark.parametrize("host", ["localhost.", "127.0.0.1."])
def test_a_trailing_dot_does_not_make_a_loopback_host_something_else(host: str) -> None:
    """The libraries read `localhost.` as it is written, so the rule is handed the dot. (The
    table rows of `normalize_base_url` never reach it: that function drops the dot itself and
    returns `http://localhost`, which the same table accepts.)"""
    assert is_loopback_host(host) is True


@pytest.mark.parametrize("host", ["LOCALHOST", "LocalHost"])
def test_the_rule_reads_a_host_in_any_case(host: str) -> None:
    """The libraries lower-case a host before the rule sees it, so only a direct call pins this:
    the rule is public to the adapters and `normalize_base_url`, and a caller may hand it any."""
    assert is_loopback_host(host) is True


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("::ffff:127.0.0.1", True),
        ("::ffff:127.255.255.254", True),
        ("::ffff:128.0.0.1", False),
        ("::ffff:192.0.2.1", False),
    ],
)
def test_an_ipv4_mapped_address_is_decided_by_the_address_it_maps(
    host: str, loopback: bool
) -> None:
    """Python answers `is_loopback` for a mapped address differently before and after 3.13, so the
    rule reads the mapped IPv4 address itself and means the same on every interpreter."""
    assert is_loopback_host(host) is loopback


def only_the_one_address(address: ipaddress.IPv6Address) -> bool:
    """`IPv6Address.is_loopback` as interpreters without the fix answer it: true for ::1 alone."""
    return int(address) == 1


def test_an_ipv4_mapped_address_is_decided_the_same_where_the_interpreter_answers_otherwise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An interpreter without the fix says a mapped loopback address is not loopback. That answer
    is planted here, on whatever interpreter runs the row, and the rule still reads the mapped
    IPv4 address.

    Every interpreter the suite runs on has the fix, so the row above passes with or without the
    rule's own branch for a mapped address. This row is the one that fails without it."""
    monkeypatch.setattr(ipaddress.IPv6Address, "is_loopback", property(only_the_one_address))
    assert ipaddress.ip_address("::ffff:127.0.0.1").is_loopback is False, "the plant did not take"

    answers = [is_loopback_host(host) for host in ("::ffff:127.0.0.1", "::ffff:128.0.0.1", "::1")]

    assert answers == [True, False, True]


class FirstCloseFailed(Exception):
    """What the first client's `aclose` raises in `test_aclose_closes_the_second_client_...`."""


@pytest.mark.anyio
async def test_aclose_closes_the_second_client_when_the_first_one_fails_to_close(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No real network: the first close raises, the second client is closed all the same, and the
    error is the caller's to see."""
    transport = library.build()
    main = transport._client
    direct = transport._loopback
    assert direct is not None, "the adapter built no second client"
    close_for_real = main.aclose

    async def fail_to_close() -> None:
        raise FirstCloseFailed

    monkeypatch.setattr(main, "aclose", fail_to_close)
    try:
        with pytest.raises(FirstCloseFailed):
            await transport.aclose()
        assert direct.client.is_closed
    finally:
        await close_for_real()
