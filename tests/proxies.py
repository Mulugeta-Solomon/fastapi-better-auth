"""A proxy planted through the environment, the shape a machine with a proxy gives the library.

The machine's own proxy setting is never read. A test names a scripted server in every proxy
variable and clears `NO_PROXY`, so what the HTTP library is told is the test's alone: with a proxy
variable set, Python reads the environment and not the system setting. A client reads all of this
once, when it is built, so plant first and build after.
"""

from __future__ import annotations

import pytest

PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
NO_PROXY_SPELLINGS = ("NO_PROXY", "no_proxy")


def plant_proxy(monkeypatch: pytest.MonkeyPatch, origin: str) -> None:
    """Name `origin` as the proxy for every scheme."""
    # Both spellings: on a Linux machine the lowercase one wins, on Windows they are one variable.
    for name in PROXY_VARIABLES:
        monkeypatch.setenv(name, origin)
        monkeypatch.setenv(name.lower(), origin)


def clear_no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Take the session's loopback exemption (`tests/conftest.py`) away for one test."""
    # Deleted outright, not edited: a `*` left on some machine would switch every proxy off and
    # turn a positive control red.
    for spelling in NO_PROXY_SPELLINGS:
        monkeypatch.delenv(spelling, raising=False)
