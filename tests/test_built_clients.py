"""The clients an adapter builds itself verify, trust and connect as the library's own default does.

`HttpxTransport()` and `Httpx2Transport()` build two clients (`tests/test_loopback_direct.py` says
why). Neither may differ from what the library would have built: certificate verification on, the
library's own trust store, its HTTP versions, its key log file, its connection limits. Each row
reads every pool of every client the adapter built, the pools for proxies included, and compares
it with the pool of a transport the library builds with no argument at all. So a row names no
certificate store and no number, and holds on `certifi` and on the system's store alike.

No row opens a connection. The proxies are made up, and the machine's own setting is never read.
"""

from __future__ import annotations

import ssl
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import httpx2
import pytest

from fastapi_better_auth import Httpx2Transport, HttpxTransport
from tests.client_pools import (
    context_of,
    limits_of,
    pool_of,
    pools_of,
    record_clients,
    versions_of,
)
from tests.proxies import NO_PROXY_SPELLINGS, PROXY_VARIABLES, clear_proxies, plant_proxy

MADE_UP_PROXY = "http://127.0.0.1:9"
CERTIFICATE_VARIABLES = ("SSL_CERT_FILE", "SSL_CERT_DIR")


@dataclass(frozen=True)
class Library:
    """One shipped adapter, and the library it builds its clients from."""

    build: Callable[[], object]
    module: Any


@pytest.fixture(
    params=[Library(HttpxTransport, httpx), Library(Httpx2Transport, httpx2)],
    ids=["httpx", "httpx2"],
)
def library(request: pytest.FixtureRequest) -> Library:
    chosen = request.param
    assert isinstance(chosen, Library)
    return chosen


@pytest.fixture(params=[0, len(PROXY_VARIABLES)], ids=["no proxy", "three proxies"])
def proxies(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> int:
    """How many proxies the environment names. No variable names a certificate store or a key log."""
    for name in (*CERTIFICATE_VARIABLES, "SSLKEYLOGFILE"):
        monkeypatch.delenv(name, raising=False)
    clear_proxies(monkeypatch)
    if request.param:
        plant_proxy(monkeypatch, MADE_UP_PROXY)
        # A `*` left on some machine would switch the planted proxies off.
        for spelling in NO_PROXY_SPELLINGS:
            monkeypatch.setenv(spelling, "exempt.test")
    return request.param


def default_pool(library: Library) -> Any:
    """The pool of a transport the library builds by itself."""
    return pool_of(library.module.AsyncHTTPTransport())


def built_pools(library: Library, proxies: int, monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Every pool of every client the adapter builds, the ones for the planted proxies included."""
    clients = record_clients(monkeypatch, library.module)
    library.build()
    assert len(clients) > 1, "the adapter built no second client through its library"
    pools = [pool for client in clients for pool in pools_of(client)]
    assert len(pools) == len(clients) + proxies, "a pool was missed, or the plant did nothing"
    return pools


def trust_store_of(context: ssl.SSLContext) -> tuple[type, list[bytes] | None]:
    """The authorities loaded into a context; for one that asks the system, its type says so."""
    try:
        loaded = sorted(context.get_ca_certs(binary_form=True))
    except NotImplementedError:  # truststore: the system decides, during the handshake
        loaded = None
    return type(context), loaded


def load_nothing(*_: object, **__: object) -> None:
    """Stands in for loading a certificate file these rows leave empty."""


def test_every_pool_verifies_the_certificate_and_the_host_name(
    library: Library, proxies: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read off the context itself: certificates that were loaded prove nothing once it is told
    not to check them."""
    contexts = [context_of(each) for each in built_pools(library, proxies, monkeypatch)]

    assert {each.verify_mode for each in contexts} == {ssl.CERT_REQUIRED}
    assert {each.check_hostname for each in contexts} == {True}


def test_every_pool_trusts_what_the_library_trusts_by_default(
    library: Library, proxies: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = trust_store_of(context_of(default_pool(library)))

    stores = [
        trust_store_of(context_of(each)) for each in built_pools(library, proxies, monkeypatch)
    ]

    assert [each == expected for each in stores] == [True] * len(stores)


def test_every_pool_offers_the_http_versions_the_library_offers_by_default(
    library: Library, proxies: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both clients alike: for each connection, the library writes the versions its pool offers
    onto the TLS context it was given, so clients that share one must not differ."""
    pools = built_pools(library, proxies, monkeypatch)

    assert {versions_of(each) for each in pools} == {versions_of(default_pool(library))}


def test_every_pool_has_the_library_s_default_connection_limits(
    library: Library, proxies: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    pools = built_pools(library, proxies, monkeypatch)

    assert {limits_of(each) for each in pools} == {limits_of(default_pool(library))}


@pytest.mark.parametrize("named_store", [False, True], ids=["default store", "SSL_CERT_FILE"])
def test_every_pool_writes_the_key_log_the_library_writes_by_default(
    library: Library,
    proxies: int,
    named_store: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`SSLKEYLOGFILE` works, or does not, as it does on the library's own transport. That differs
    by library, by version and by store: a context that asks the system's store takes no key log.
    With a store named, every version takes it, so that row cannot pass on nothing at all."""
    key_log = tmp_path / "keys.log"
    monkeypatch.setenv("SSLKEYLOGFILE", str(key_log))
    if named_store:
        store = tmp_path / "ca.pem"
        store.write_bytes(b"")
        monkeypatch.setenv("SSL_CERT_FILE", str(store))
        monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", load_nothing)
    expected = context_of(default_pool(library)).keylog_filename
    assert expected == str(key_log) or not named_store, "the plant did nothing"

    contexts = [context_of(each) for each in built_pools(library, proxies, monkeypatch)]

    assert {each.keylog_filename for each in contexts} == {expected}


def test_building_an_adapter_makes_as_many_tls_contexts_as_one_bare_call_does(
    library: Library, proxies: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Making a context, and loading certificates into it, is nearly the whole cost of building an
    adapter on `httpx`. Counted, not timed, and against the library's own call: one context may be
    two objects (truststore's holds another inside)."""
    made: list[type] = []
    real = ssl.SSLContext.__new__

    def count(cls: type[ssl.SSLContext], *args: Any, **kwargs: Any) -> ssl.SSLContext:
        made.append(cls)
        return real(cls, *args, **kwargs)

    monkeypatch.setattr(ssl.SSLContext, "__new__", staticmethod(count))
    library.module.create_ssl_context()
    one_call = len(made)
    assert one_call, "no context was counted; this proves nothing"
    made.clear()

    built_pools(library, proxies, monkeypatch)

    assert len(made) == one_call
