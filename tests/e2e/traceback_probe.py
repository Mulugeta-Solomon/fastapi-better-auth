"""Tests that fail on purpose, shaped like the live lane, to see what a failure prints.

NEVER COLLECTED: the file name matches neither `test_*.py` nor `*_test.py`, so `pytest tests/e2e`
(the canary's published-wheel leg) skips it. `tests/traceback_probes.py` runs it by its path, in a
subprocess, with `CI` set both ways and with `tests/e2e/conftest.py` in force, because it sits in
the same folder. It stands for `admin`, `signed_in`, `Signed`, `upstream_accepts(base, cookie,
token)` and `sign_out(base, cookie)`: values held as fixtures, as a `NamedTuple`'s members, as helper
arguments and as locals.

Every probe value is built at run time from parts (`probe_value`), so none stands in a source line
pytest could print. Each failure carries a fixed message the proof looks for; no failure compares
a value, because a comparison prints its operands and the hook does not cover those.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import NamedTuple

import pytest

from tests.traceback_probes import MESSAGES, probe_value

BASE = "http://probe.invalid"


class Signed(NamedTuple):
    cookie: str
    token: str


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def cookie() -> str:
    return probe_value("argument")


@pytest.fixture
def signed() -> Signed:
    return Signed(cookie=probe_value("member"), token=probe_value("token"))


@pytest.fixture
def async_cookie() -> str:
    return probe_value("async")


@pytest.fixture
def setup_cookie() -> str:
    return probe_value("setup")


@pytest.fixture
def teardown_cookie() -> str:
    return probe_value("teardown")


def upstream_accepts(base: str, cookie: str, token: str) -> bool:
    raise AssertionError(MESSAGES["helper"])


def sign_out(base: str, cookie: str) -> None:
    raise AssertionError(MESSAGES["teardown"])


@pytest.fixture
def broken_setup(setup_cookie: str) -> str:
    raise AssertionError(MESSAGES["setup"])


@pytest.fixture
def broken_teardown(teardown_cookie: str) -> Iterator[str]:
    yield "signed in"
    sign_out(BASE, teardown_cookie)


def test_a_helper_that_received_the_values_fails(cookie: str, signed: Signed) -> None:
    upstream_accepts(BASE, cookie, signed.token)


def test_a_value_held_in_a_local_fails() -> None:
    held = probe_value("local")
    assert held, "the probe value is empty"
    raise AssertionError(MESSAGES["local"])


@pytest.mark.anyio
async def test_an_async_test_fails_with_the_values_in_an_argument_and_a_local(
    async_cookie: str,
) -> None:
    held = probe_value("async-local")
    assert held, "the probe value is empty"
    raise AssertionError(MESSAGES["async"])


def test_a_fixture_that_fails_in_setup(broken_setup: str) -> None:
    raise AssertionError("not reached: the fixture failed first")


def test_a_fixture_that_fails_in_teardown(broken_teardown: str) -> None:
    assert broken_teardown
