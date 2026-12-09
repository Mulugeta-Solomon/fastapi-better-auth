"""A proxy planted for the HTTP library, the shape a machine with a proxy gives it.

The machine's own proxy setting is never read. A test names a scripted server in every proxy
variable and clears `NO_PROXY`, so what the HTTP library is told is the test's alone: with a proxy
variable set, Python reads the environment and not the system setting. Or, for the machine that
has no variable at all, `plant_system_proxy` replaces the function that reads the system setting.
A client reads all of this once, when it is built, so plant first and build after.
"""

from __future__ import annotations

import os
import sys
import urllib.request
from collections.abc import Callable

import pytest

PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
NO_PROXY_SPELLINGS = ("NO_PROXY", "no_proxy")
SYSTEM_SOURCES = {"win32": "getproxies_registry", "darwin": "getproxies_macosx_sysconf"}
"""The function in `urllib.request` that reads the operating system's proxy setting, by platform.
`urllib.request.getproxies` calls it only when the environment names no proxy; Linux has none."""
SYSTEM_SCHEMES = ("http", "https", "ftp")
"""The schemes the registry reader names for a single proxy, and what the macOS one names too."""


def plant_proxy(monkeypatch: pytest.MonkeyPatch, origin: str) -> None:
    """Name `origin` as the proxy for every scheme."""
    # Both spellings: on a Linux machine the lowercase one wins, on Windows they are one variable.
    for name in PROXY_VARIABLES:
        monkeypatch.setenv(name, origin)
        monkeypatch.setenv(name.lower(), origin)


def clear_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    """Name no proxy at all, so a client built after this reaches every host itself."""
    # `NO_PROXY` stays: a non-empty one keeps Python from reading the system's setting instead.
    for name in PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)


def clear_no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Take the session's loopback exemption (`tests/conftest.py`) away for one test."""
    # Deleted outright, not edited: a `*` left on some machine would switch every proxy off and
    # turn a positive control red.
    for spelling in NO_PROXY_SPELLINGS:
        monkeypatch.delenv(spelling, raising=False)


def clear_every_proxy_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Name no proxy in the environment at all, `NO_PROXY` included, so that Python falls through
    to the system setting."""
    clear_proxies(monkeypatch)
    clear_no_proxy(monkeypatch)
    # Python reads any variable ending in `_proxy` (`FTP_PROXY`, a tool's own), and one left set
    # would keep it from the system source. Names only: no value is read or shown.
    for name in [each for each in os.environ if each.lower().endswith("_proxy")]:
        monkeypatch.delenv(name, raising=False)


class SystemSource:
    """The operating system's proxy setting as a test plants it, and how often it was read."""

    def __init__(self, origin: str) -> None:
        self.origin = origin
        self.reads = 0

    def read(self) -> dict[str, str]:
        self.reads += 1
        return dict.fromkeys(SYSTEM_SCHEMES, self.origin)


def plant_system_proxy(monkeypatch: pytest.MonkeyPatch, origin: str) -> SystemSource:
    """Name `origin` as the proxy of the operating system's own setting, with no proxy variable
    set at all. The reader of the real setting is replaced before anything can call it."""
    source = SystemSource(origin)
    reader: Callable[[], dict[str, str]] = source.read
    monkeypatch.setattr(urllib.request, SYSTEM_SOURCES[sys.platform], reader)
    clear_every_proxy_variable(monkeypatch)
    return source
