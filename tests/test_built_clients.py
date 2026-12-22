"""The clients an adapter builds itself verify, trust and connect as the library's own default does.

`HttpxTransport()` and `Httpx2Transport()` build two clients (`tests/test_loopback_direct.py` says
why). Neither may differ from what the library would have built: certificate verification on, the
library's own trust store, its HTTP versions, its key log file, its connection limits. Each row
reads every pool of every client the adapter built, the pools for proxies included, and compares
it with the pool of a transport the library builds with no argument at all, so no row names a
certificate store or a number. A store is compared by what the context was told to load as well as
by the certificates it lists: one that is a folder lists none until a handshake uses it, and one
that asks the operating system (truststore's) never lists any.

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
    store_owner,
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


STORE_CALLS = ("load_verify_locations", "load_default_certs", "set_default_verify_paths")
"""Every way a context is given authorities to trust."""

StoreCall = tuple[str, tuple[object, ...], tuple[tuple[str, object], ...]]


@dataclass(frozen=True)
class TrustStore:
    """What a context trusts: its kind, what it was told to load, and what it lists."""

    kind: type
    told: list[StoreCall]
    listed: list[bytes]


class StoreCalls:
    """Every call that gives a TLS context authorities, recorded beside the context and made."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.made: list[tuple[ssl.SSLContext, StoreCall]] = []
        for name in STORE_CALLS:
            monkeypatch.setattr(ssl.SSLContext, name, self._recorded(name))

    def _recorded(self, name: str) -> Callable[..., object]:
        real = getattr(ssl.SSLContext, name)

        def call(context: ssl.SSLContext, *args: object, **kwargs: object) -> object:
            self.made.append((context, (name, args, tuple(sorted(kwargs.items())))))
            return real(context, *args, **kwargs)

        return call

    def store_of(self, context: ssl.SSLContext) -> TrustStore:
        owner = store_owner(context)
        told = [call for each, call in self.made if each is owner]
        return TrustStore(type(context), told, sorted(owner.get_ca_certs(binary_form=True)))


def tls_settings_of(context: ssl.SSLContext) -> dict[str, object]:
    """What a context accepts from a server, apart from whom it trusts."""
    return {
        "minimum_version": context.minimum_version,
        "maximum_version": context.maximum_version,
        "options": context.options,
        "verify_flags": context.verify_flags,
        "security_level": context.security_level,
        "ciphers": [each["name"] for each in context.get_ciphers()],
    }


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
    """The same authorities, from the same place, and nothing beside them."""
    calls = StoreCalls(monkeypatch)
    expected = calls.store_of(context_of(default_pool(library)))
    assert expected.told or expected.kind is not ssl.SSLContext, "no load seen; this proves nothing"

    stores = [
        calls.store_of(context_of(each)) for each in built_pools(library, proxies, monkeypatch)
    ]

    assert [each == expected for each in stores] == [True] * len(stores)


def test_every_pool_accepts_the_tls_versions_ciphers_and_flags_the_library_accepts_by_default(
    library: Library, proxies: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = tls_settings_of(context_of(default_pool(library)))

    for pool in built_pools(library, proxies, monkeypatch):
        assert tls_settings_of(context_of(pool)) == expected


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
