"""The clients an adapter builds, and the connection pools inside them.

The one place in the suite that reads a client library's private attributes. What an adapter must
not change about TLS and connections - the context each pool verifies with, the HTTP versions it
offers, its limits - is on the pool, and neither library shows it publicly.
"""

from __future__ import annotations

import ssl
from typing import Any

import pytest


def record_clients(monkeypatch: pytest.MonkeyPatch, module: Any) -> list[Any]:
    """Every client built through the library's own `AsyncClient` from here on."""
    built: list[Any] = []
    real = module.AsyncClient

    def build(*args: Any, **kwargs: Any) -> Any:
        client = real(*args, **kwargs)
        built.append(client)
        return client

    monkeypatch.setattr(module, "AsyncClient", build)
    return built


def pool_of(transport: Any) -> Any:
    """The connection pool one of the library's own transports sends through."""
    return transport._pool


def pools_of(client: Any) -> list[Any]:
    """Every pool a client can send through: its own, and one for each proxy it took."""
    mounted = [each for each in client._mounts.values() if each is not None]
    return [pool_of(each) for each in (client._transport, *mounted)]


def context_of(pool: Any) -> ssl.SSLContext:
    """What the pool makes a TLS connection to an origin with, through a proxy's tunnel too."""
    return pool._ssl_context


def store_owner(context: ssl.SSLContext) -> ssl.SSLContext:
    """The context certificates are loaded into: truststore's holds the real one inside itself."""
    return getattr(context, "_ctx", context)


def versions_of(pool: Any) -> tuple[bool, bool]:
    """Whether the pool offers HTTP/1.1, and whether it offers HTTP/2."""
    return pool._http1, pool._http2


def limits_of(pool: Any) -> tuple[int | None, int | None, float | None]:
    return pool._max_connections, pool._max_keepalive_connections, pool._keepalive_expiry
