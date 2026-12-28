"""Async test infrastructure for every lane.

`anyio_backend` is parameterized, so a single `@pytest.mark.anyio` test runs twice —
once per backend. Starlette supports Trio, so an asyncio-only suite would leave half
of our supported surface untested.
"""

from __future__ import annotations

import gc
import importlib.util
import os
from collections.abc import Generator

import pytest

from tests.recursion_limit import REACHES_RECURSION_LIMIT, collector_paused
from tests.windows_loop import drop_aborted_self_pipe_reads

ANYIO_BACKENDS = ("asyncio", "trio")

SPEED_INDEPENDENT = "speed-independent"
"""The Hypothesis profile every test runs under: no per-example deadline and no `too_slow` health
check, the two outcomes a slow machine decides on its own (F19). Built on whichever profile is
active, so under `CI` the built-in `ci` profile keeps its other values. Loaded here, before any
test module is imported, because a `@settings(...)` takes what it does not name from the profile
active when it is created."""


def _load_the_speed_independent_profile() -> None:
    # The published-wheel canary leg loads this file and installs no Hypothesis.
    if importlib.util.find_spec("hypothesis") is None:
        return
    from hypothesis import HealthCheck, settings

    settings.register_profile(
        SPEED_INDEPENDENT, deadline=None, suppress_health_check=[HealthCheck.too_slow]
    )
    settings.load_profile(SPEED_INDEPENDENT)


_load_the_speed_independent_profile()
drop_aborted_self_pipe_reads()

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
NO_PROXY_SPELLINGS = ("NO_PROXY", "no_proxy")


def no_proxy_with_loopback(*held: str) -> str:
    """Every name in the comma lists in `held`, in order and once each, then the loopback
    hosts that none of them named."""
    names = dict.fromkeys(
        name.strip() for value in held for name in value.split(",") if name.strip()
    )
    return ",".join([*names, *(host for host in LOOPBACK_HOSTS if host not in names)])


def exempt_loopback_from_proxies() -> None:
    """Keep the machine's proxy setting out of the unit tests (F83).

    A client a test builds and lends to an adapter trusts the environment, so a machine with a
    proxy sends its fetch to `127.0.0.1` through it (an adapter's own client goes direct for
    loopback, F84). A non-empty `NO_PROXY` also makes Python read the proxy settings from
    the environment alone, never from the system. Both spellings get the union of what either held
    (the lowercase one wins on Linux, so seeding one alone would drop the other's entries), and
    the real environment is set so that a child process inherits it."""
    merged = no_proxy_with_loopback(*(os.environ.get(each, "") for each in NO_PROXY_SPELLINGS))
    for spelling in NO_PROXY_SPELLINGS:
        os.environ[spelling] = merged


exempt_loopback_from_proxies()


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        f"{REACHES_RECURSION_LIMIT}: the test drives the interpreter to its recursion limit;"
        " automatic garbage collection is paused for it (tests/recursion_limit.py)",
    )


def _make_hypothesis_random() -> None:
    """Run one property, so that Hypothesis has made its own random source.

    It asks `gc.get_referrers` once who holds that source, and warns if nobody does. A holder that
    is frozen by then is not named, and the warning fails whichever property test runs first."""
    if importlib.util.find_spec("hypothesis") is None:
        return
    from hypothesis import given, settings
    from hypothesis import strategies as st

    @settings(max_examples=1, database=None)
    @given(st.none())
    def draws_once(_value: None) -> None: ...

    draws_once()


def pytest_collection_finish() -> None:
    # A test's `gc.collect()`, and hundreds call it, reads everything pytest made while collecting.
    # Frozen once, after a full collection, those objects are not read again.
    _make_hypothesis_random()
    gc.collect()
    gc.freeze()


@pytest.fixture(autouse=True)
def _collector_paused_at_the_recursion_limit(
    request: pytest.FixtureRequest,
) -> Generator[None, None, None]:
    """Applies `collector_paused()` to every test marked `reaches_recursion_limit`."""
    if request.node.get_closest_marker(REACHES_RECURSION_LIMIT) is None:
        yield
        return
    with collector_paused():
        yield


@pytest.fixture(params=ANYIO_BACKENDS)
def anyio_backend(request: pytest.FixtureRequest) -> str:
    backend = request.param
    assert isinstance(backend, str)
    return backend


@pytest.fixture(params=ANYIO_BACKENDS)
def client_backend(request: pytest.FixtureRequest) -> str:
    """The backend a `TestClient` runs the app on.

    Separate from `anyio_backend` because a `TestClient` test is synchronous — it drives
    the app from a worker thread rather than running inside the loop, so it cannot take
    the async fixture. Without this the whole FastAPI integration surface, which is where
    a backend difference would actually show up, would be asyncio-only.
    """
    backend = request.param
    assert isinstance(backend, str)
    return backend
