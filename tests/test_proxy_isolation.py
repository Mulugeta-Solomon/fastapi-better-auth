"""The test session does not depend on the machine's proxy setting (F83).

The shipped transports build their HTTP clients with the library defaults, and those trust the
environment: a system proxy makes a fetch to `127.0.0.1` reach the proxy, which answers, so a
connection that must be refused or hung up on is not. The session therefore names the loopback
hosts in `NO_PROXY` before any test builds a client. Stated here, not imported from
`tests/conftest.py`, so a name dropped there goes red.

The machine's real proxy is never read. A proxy is planted on a loopback socket and pointed at
through the environment, which is the shape a machine with a proxy gives the library.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable

import pytest

from fastapi_better_auth import Httpx2Transport, HttpxTransport
from fastapi_better_auth._internal.transport import TransportFailure
from tests.scripted_server import replying, scripted_server

LOOPBACK = ("127.0.0.1", "localhost", "::1")
SPELLINGS = ("NO_PROXY", "no_proxy")
PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
REFUSED_URL = "http://127.0.0.1:1/api/auth/jwks"
CAP = 4096
CHILD_CHECK = (
    "import os, sys; "
    "names = [each.strip() for each in os.environ.get('NO_PROXY', '').split(',')]; "
    f"sys.exit(0 if all(host in names for host in {LOOPBACK!r}) else 1)"
)

Builder = Callable[[], HttpxTransport | Httpx2Transport]
BUILDERS = (
    pytest.param(HttpxTransport, id="httpx"),
    pytest.param(Httpx2Transport, id="httpx2"),
)


def _names_in(spelling: str) -> list[str]:
    return [each.strip() for each in os.environ.get(spelling, "").split(",")]


def _plant_proxy(monkeypatch: pytest.MonkeyPatch, origin: str) -> None:
    # Both spellings: on a Linux machine the lowercase one wins, on Windows they are one variable.
    for name in PROXY_VARIABLES:
        monkeypatch.setenv(name, origin)
        monkeypatch.setenv(name.lower(), origin)


def _clear_no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    # Deleted outright, not edited: a `*` left on some machine would switch every proxy off and
    # turn the positive control red.
    for spelling in SPELLINGS:
        monkeypatch.delenv(spelling, raising=False)


@pytest.mark.parametrize("spelling", SPELLINGS)
def test_the_session_names_the_loopback_hosts_in_no_proxy(spelling: str) -> None:
    """Red on every machine until the session sets it itself: a machine that happens to hold a
    proxy-free setting, CI included, gives no cover."""
    names = _names_in(spelling)

    missing = [host for host in LOOPBACK if host not in names]
    assert not missing, f"{spelling} does not name {missing}"


def test_a_child_process_inherits_the_loopback_exemption() -> None:
    """Some tests start a subprocess; the real environment, not a patched function, reaches it."""
    finished = subprocess.run(
        [sys.executable, "-I", "-c", CHILD_CHECK], capture_output=True, timeout=60, check=False
    )

    assert finished.returncode == 0


@pytest.mark.anyio
@pytest.mark.parametrize("build", BUILDERS)
async def test_a_planted_proxy_takes_the_fetch_when_loopback_is_not_exempt(
    build: Builder, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The positive control: it shows the plant reproduces the machine's fault. Without the
    exemption a fetch that must be refused is answered by the proxy instead."""
    async with scripted_server(replying(200)) as proxy:
        _plant_proxy(monkeypatch, proxy.origin())
        _clear_no_proxy(monkeypatch)
        async with build() as transport:
            response = await transport.get(REFUSED_URL, max_bytes=CAP)

    assert response.status_code == 200
    assert len(proxy.requests) == 1
    assert proxy.requests[0].target.startswith("http://127.0.0.1:1/")


@pytest.mark.anyio
@pytest.mark.parametrize("build", BUILDERS)
async def test_a_planted_proxy_is_never_sent_a_loopback_fetch_under_the_session(
    build: Builder, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the session's own `NO_PROXY` in place, the same fetch goes to the loopback address,
    is refused there, and the proxy is sent nothing."""
    async with scripted_server(replying(200)) as proxy:
        _plant_proxy(monkeypatch, proxy.origin())
        async with build() as transport:
            with pytest.raises(TransportFailure) as caught:
                await transport.get(REFUSED_URL, max_bytes=CAP)

    assert REFUSED_URL in caught.value.reason
    assert "ConnectError" in caught.value.reason
    assert proxy.requests == []
