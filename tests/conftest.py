"""Async test infrastructure for every lane.

`anyio_backend` is parameterized, so a single `@pytest.mark.anyio` test runs twice —
once per backend. Starlette supports Trio, so an asyncio-only suite would leave half
of our supported surface untested.
"""

from __future__ import annotations

import importlib.util
from collections.abc import Generator

import pytest

from tests.recursion_limit import REACHES_RECURSION_LIMIT, collector_paused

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


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        f"{REACHES_RECURSION_LIMIT}: the test drives the interpreter to its recursion limit;"
        " automatic garbage collection is paused for it (tests/recursion_limit.py)",
    )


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
