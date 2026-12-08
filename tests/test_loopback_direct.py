"""An adapter that built its own client sends a loopback request directly, never to a proxy (F84).

`normalize_base_url` accepts `http` for a loopback host only, because that traffic is taken not
to leave the machine. A proxy named by the environment or the system would carry it off in clear
text - the key set, and Mode C's lookup with the caller's session cookie in it - and could answer
in the auth server's place. So the client an adapter builds goes straight to a loopback address
whatever the proxy variables say, and every other host takes the environment's proxy as before.
A client the application hands over is left exactly as it was.

Every row plants its own proxy through the environment (`tests/proxies.py`) and builds its client
after the plant: a client reads the environment once, when it is built. The machine's own proxy
setting is never read.
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import socket
import ssl
from collections.abc import AsyncGenerator, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import httpx2
import pytest

from fastapi_better_auth import ConfigurationError, Httpx2Transport, HttpxTransport
from fastapi_better_auth._internal.transport import (
    Transport,
    TransportFailure,
    TransportResponse,
)
from fastapi_better_auth._internal.urls import normalize_base_url
from tests.proxies import clear_no_proxy, plant_proxy
from tests.scripted_server import Responder, Served, replying, scripted_server
from tests.skips import platform_lacks

CAP = 4096
PATH = "/api/auth/jwks"
DIRECT = b"answered at the address"
PROXIED = b"answered by the proxy"
POSTED = b'{"token": "t"}'
SHORT = 0.3
"""The timeout of a row whose loopback fetch must fail: a refused connection takes two seconds
on Windows, and the row only needs to know where the request went."""
PATIENT = 5.0
"""The timeout of a row whose fetch is answered: long enough for `localhost` to fall back from a
refused ::1 to the 127.0.0.1 a row listens on."""
UNREACHED_PORT = 1
OUTSIDE = "http://auth.test"
"""A host that is not loopback and resolves nowhere, so only a proxy can answer it."""
UNSENT = (TimeoutError, TransportFailure)
"""How a fetch to a loopback port nothing listens on ends: refused, or out of time first."""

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
"""The loopback rule as one table: each host, and whether it is loopback. `normalize_base_url`
and the adapter's choice of client are both run against it, so the two cannot drift apart."""


def can_listen_on(address: str) -> bool:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family) as probe:
        try:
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
        response = await send(transport, method, f"http://{spelling.in_url}:{served.port}{PATH}")

    assert proxy.requests == []
    assert response.content == DIRECT
    [request] = served.requests
    assert (request.method, request.target) == (method, PATH)
    assert request.body == (POSTED if method == "POST" else b"")


@pytest.mark.anyio
async def test_a_loopback_https_request_is_not_tunnelled_through_the_proxy(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every scheme: an `https` loopback origin would otherwise be a `CONNECT` to the proxy. The
    address answers in plain text, so the handshake waits out the timeout; where it went is what
    the row needs, and a server that listens saves the two seconds Windows takes to refuse."""
    async with (
        planted(monkeypatch) as proxy,
        scripted_server(replying(200)) as served,
        library.build(timeout=SHORT) as transport,
    ):
        with pytest.raises(UNSENT):
            await transport.get(f"https://127.0.0.1:{served.port}{PATH}", max_bytes=CAP)

    assert proxy.requests == []


@pytest.mark.anyio
async def test_an_ipv4_mapped_loopback_address_is_loopback_too(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`normalize_base_url` refuses this spelling, but the adapter is public and other callers
    hand it URLs. Python answers `is_loopback` for it differently before and after 3.13; the rule
    decides it itself, so this row means the same on every interpreter."""
    url = f"http://[::ffff:127.0.0.1]:{UNREACHED_PORT}{PATH}"
    async with planted(monkeypatch) as proxy, library.build(timeout=SHORT) as transport:
        with pytest.raises(UNSENT):
            await transport.get(url, max_bytes=CAP)

    assert proxy.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_any_other_host_still_takes_the_environment_s_proxy(
    library: Library, method: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with planted(monkeypatch) as proxy, library.build() as transport:
        response = await send(transport, method, f"{OUTSIDE}{PATH}")

    assert response.content == PROXIED
    [request] = proxy.requests
    assert (request.method, request.target) == (method, f"{OUTSIDE}{PATH}")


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
        await transport.get(f"{OUTSIDE}{PATH}", max_bytes=CAP)
        await transport.get(f"{OUTSIDE}{PATH}", max_bytes=CAP)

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
        for url in (f"http://127.0.0.1:{UNREACHED_PORT}{PATH}", f"{OUTSIDE}{PATH}"):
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


@dataclass(frozen=True)
class Built:
    """A client the adapter built, and the CA locations loaded while it was being built."""

    client: Any
    loaded: list[Loaded]


def path_of(location: str | os.PathLike[str] | None) -> str | None:
    return None if location is None else os.fspath(location)


def record_clients(monkeypatch: pytest.MonkeyPatch, library: Library) -> list[Built]:
    """Every client the adapter builds through its library's own `AsyncClient`. A CA location is
    recorded, not loaded: these clients make no handshake."""
    loads: list[Loaded] = []
    built: list[Built] = []
    real = library.module.AsyncClient

    def load(_context: ssl.SSLContext, cafile: Any = None, capath: Any = None, *_: Any) -> None:
        loads.append((path_of(cafile), path_of(capath)))

    def build(*args: Any, **kwargs: Any) -> Any:
        start = len(loads)
        client = real(*args, **kwargs)
        built.append(Built(client, loads[start:]))
        return client

    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", load)
    monkeypatch.setattr(library.module, "AsyncClient", build)
    return built


@pytest.mark.anyio
async def test_every_client_the_adapter_builds_is_built_alike_and_closed(
    library: Library, monkeypatch: pytest.MonkeyPatch
) -> None:
    built = record_clients(monkeypatch, library)

    transport = library.build(timeout=SHORT)
    assert built, "the adapter built no client through its library's AsyncClient"
    for each in built:
        assert each.client.trust_env is True
        assert each.client.follow_redirects is False
        assert each.client.timeout == library.module.Timeout(SHORT)
    await transport.aclose()

    assert all(each.client.is_closed for each in built)


@pytest.mark.parametrize("variable", ["SSL_CERT_FILE", "SSL_CERT_DIR"])
def test_every_client_the_adapter_builds_reads_the_certificate_variables(
    library: Library, variable: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The loopback client too: an `https` loopback origin behind a private CA keeps working.
    Asserted on what each client loaded while it was being built, not on a handshake."""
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
    built = record_clients(monkeypatch, library)

    library.build()

    assert built, "the adapter built no client through its library's AsyncClient"
    assert [expected in each.loaded for each in built] == [True] * len(built)


@pytest.mark.parametrize(("host", "loopback"), HOSTS.items(), ids=HOSTS.keys())
def test_normalize_base_url_accepts_http_for_exactly_the_loopback_hosts(
    host: str, loopback: bool
) -> None:
    if loopback:
        assert normalize_base_url(f"http://{host}").startswith("http://")
        return
    with pytest.raises(ConfigurationError, match="uses http"):
        normalize_base_url(f"http://{host}")


def listen_address(host: str) -> str:
    """Where a server for the loopback `host` of the table listens."""
    bare = host.strip("[]").lower()
    return "127.0.0.1" if bare == "localhost" else ipaddress.ip_address(bare).compressed


@pytest.mark.anyio
@pytest.mark.parametrize(("host", "loopback"), HOSTS.items(), ids=HOSTS.keys())
async def test_the_adapter_sends_the_proxy_exactly_what_is_not_loopback(
    library: Library, host: str, loopback: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A loopback host is answered at its address, where this machine can listen on it, and is
    kept from the proxy where it cannot (macOS configures 127.0.0.1 alone): a fetch that must be
    refused gets a short timeout, since Windows takes two seconds to refuse one."""
    listening = loopback and can_listen_on(listen_address(host))
    async with contextlib.AsyncExitStack() as stack:
        proxy = await stack.enter_async_context(planted(monkeypatch))
        port = UNREACHED_PORT
        if listening:
            direct = scripted_server(replying(200, body=DIRECT), host=listen_address(host))
            port = (await stack.enter_async_context(direct)).port
        unsent = loopback and not listening
        timeout = SHORT if unsent else PATIENT
        transport = await stack.enter_async_context(library.build(timeout=timeout))
        url = f"http://{host}:{port}{PATH}"
        if unsent:
            with pytest.raises(UNSENT):
                await transport.get(url, max_bytes=CAP)
        else:
            response = await transport.get(url, max_bytes=CAP)
            assert response.content == (DIRECT if loopback else PROXIED)

    assert len(proxy.requests) == (0 if loopback else 1)
