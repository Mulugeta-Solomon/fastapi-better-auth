"""The shipped CSRF policies and `CsrfFacts`: a memory failure beneath them leaves with nothing
beneath the method that was called, and that method's own frame holds no session token and no
header that carries a token.

Driven as a custom verifier or a route calls them directly; on a request they run inside the
shipped verifiers, whose rows are in `test_memory_sites_verifiers.py`. `tests/memory_sites.py`
has the plant and the checks.
"""

from __future__ import annotations

from typing import Any

import pytest
from starlette.datastructures import Headers
from starlette.requests import HTTPConnection

from fastapi_better_auth import CsrfFacts, OriginCheck, SignedDoubleSubmit
from fastapi_better_auth._internal import csrf
from tests.cookies import APP, CSRF_SECRET
from tests.memory_sites import (
    ERRORS,
    OTHER_ERRORS,
    Plant,
    covers,
    frameless_from,
    left_by,
    stack_kept,
)

SESSION_TOKEN = "memory-csrf-session-token-4f1d9a"
DOUBLE_SUBMIT = SignedDoubleSubmit(secret=CSRF_SECRET, allowed_origins=[APP])
CSRF_TOKEN = DOUBLE_SUBMIT.token_for(SESSION_TOKEN)
FACTS = CsrfFacts(
    method="POST",
    origin=APP,
    header_name=DOUBLE_SUBMIT.required_header,
    header_value=CSRF_TOKEN,
)
NEEDLES = [SESSION_TOKEN, CSRF_TOKEN]


def policy(name: str) -> OriginCheck | SignedDoubleSubmit:
    if name == "OriginCheck":
        return OriginCheck(allowed_origins=[APP], require_header=DOUBLE_SUBMIT.required_header)
    return DOUBLE_SUBMIT


BENEATH = {"OriginCheck": "_presented_header", "SignedDoubleSubmit": "_reject_forged_token"}


@covers(("csrf.py", "OriginCheck.check"), ("csrf.py", "SignedDoubleSubmit.check"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("name", list(BENEATH))
async def test_check(kind: str, name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    monkeypatch.setattr(csrf, BENEATH[name], plant.function())
    checking = policy(name)

    left = await left_by(lambda: checking.check(FACTS, SESSION_TOKEN))

    site = "csrf.py:check"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        assert frameless_from(left, plant, site, NEEDLES, ignore=[FACTS]) == []


@pytest.mark.anyio
@pytest.mark.parametrize("name", list(BENEATH))
async def test_check_drops_the_facts_it_was_handed(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The facts carry the submitted header, which for `SignedDoubleSubmit` is the token."""
    plant = Plant("MemoryError")
    monkeypatch.setattr(csrf, BENEATH[name], plant.function())
    checking = policy(name)

    left = await left_by(lambda: checking.check(FACTS, SESSION_TOKEN))

    assert frameless_from(left, plant, "csrf.py:check", NEEDLES) == []


@covers(("csrf.py", "SignedDoubleSubmit.token_for"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
async def test_token_for(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    monkeypatch.setattr(csrf, "_digest", plant.function())

    left = await left_by(lambda: DOUBLE_SUBMIT.token_for(SESSION_TOKEN))

    site = "csrf.py:token_for"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        assert frameless_from(left, plant, site, NEEDLES) == []


# ---------------------------------------------------------------- CsrfFacts.from_connection


def firing_connection(plant: Plant) -> HTTPConnection:
    """A request whose headers are read through a mapping that raises the plant's error once the
    scope and the headers are bound in `from_connection`."""

    class FiringHeaders(Headers):
        def getlist(self, key: str) -> list[str]:
            plant.fire(key)

    class FiringConnection(HTTPConnection):
        @property
        def headers(self) -> Headers:
            return FiringHeaders(scope=self.scope)

    raw = [
        (b"cookie", f"better-auth.session_token={SESSION_TOKEN}".encode()),
        (DOUBLE_SUBMIT.required_header.encode(), CSRF_TOKEN.encode()),
        (b"origin", APP.encode()),
    ]
    return FiringConnection({"type": "http", "method": "POST", "path": "/", "headers": raw})


@covers(("csrf.py", "CsrfFacts.from_connection"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
async def test_from_connection(kind: str) -> None:
    plant = Plant(kind)
    connection = firing_connection(plant)
    ignored: list[Any] = [connection]

    left = await left_by(lambda: CsrfFacts.from_connection(connection, policy=DOUBLE_SUBMIT))

    site = "csrf.py:from_connection"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        assert frameless_from(left, plant, site, NEEDLES, ignore=ignored) == []
