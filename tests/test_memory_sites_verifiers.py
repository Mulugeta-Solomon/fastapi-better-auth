"""The shipped verifiers: a `MemoryError` that leaves `extract`, `verify` or `prepare` has nothing beneath
the method, and the method's own frame holds no credential, claim or cookie.

Driven as a custom verifier composing a shipped one calls it, directly. On a request both run
inside the dispatcher, whose rows are in `test_memory_sites_core.py`. `tests/memory_sites.py`
has the plant and the checks.
"""

from __future__ import annotations

from typing import Any

import pytest
from starlette.datastructures import Headers
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    CookieVerifier,
    CsrfDisabled,
    RemoteVerifier,
    SignedDoubleSubmit,
    User,
)
from fastapi_better_auth._internal import cookie_verifier, jwt_verifier, remote_verifier
from fastapi_better_auth._internal.jwks import JwksClient
from tests import refusal_frames, remote_fixtures
from tests.cookies import APP, CSRF_SECRET
from tests.memory_sites import (
    ERRORS,
    OTHER_ERRORS,
    OddClass,
    Plant,
    covers,
    frameless_from,
    left_by,
    raising_text,
    stack_kept,
)
from tests.tokens import claims
from tests.transports import ScriptedTransport, json_reply

EMAIL = "seed@example.com"
"""In the stored user, in the upstream document and in the token's claims."""


def cookie_mode() -> tuple[CookieVerifier, HTTPConnection]:
    verifier = CookieVerifier(
        secret=refusal_frames.SECRET,
        store=refusal_frames.Store(session=refusal_frames.stored_session()),
        csrf=CsrfDisabled(reason="these rows are not about cross-site request forgery"),
        secure_cookies=False,
    )
    cookie = f"{refusal_frames.COOKIE_NAME}={refusal_frames.COOKIE_VALUE}"
    return verifier, refusal_frames.request(cookies=[cookie])


def remote_mode() -> tuple[RemoteVerifier, HTTPConnection, ScriptedTransport]:
    transport = ScriptedTransport(json_reply(remote_fixtures.document()))
    return remote_fixtures.verifier(transport), remote_fixtures.with_cookie(), transport


COOKIE_NEEDLES = [refusal_frames.TOKEN, refusal_frames.COOKIE_VALUE]
REMOTE_NEEDLES = [remote_fixtures.TOKEN, remote_fixtures.COOKIE_VALUE]


# ---------------------------------------------------------------- extract
#
# Beneath the credential's constructor, a row holds every class but `MemoryError` to leaving as
# itself: the memory guard does not touch it.


@covers(("cookie_verifier.py", "CookieVerifier.extract"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("beneath", ["cookie_pairs", "CookieCredential"])
async def test_cookie_extract(kind: str, beneath: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    stand_in = plant.function() if beneath == "cookie_pairs" else plant.stand_in_class()
    monkeypatch.setattr(cookie_verifier, beneath, stand_in)
    verifier, connection = cookie_mode()

    left = await left_by(lambda: verifier.extract(connection))

    site = "cookie_verifier.py:extract"
    if kind in OTHER_ERRORS:
        assert left is plant.only
        assert stack_kept(plant, site) == [] or beneath == "CookieCredential"
    else:
        ignored: list[Any] = [connection, verifier]
        assert frameless_from(left, plant, site, COOKIE_NEEDLES, ignore=ignored) == []


@covers(("remote_verifier.py", "RemoteVerifier.extract"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("beneath", ["cookie_pairs", "RemoteCredential"])
async def test_remote_extract(kind: str, beneath: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    stand_in = plant.function() if beneath == "cookie_pairs" else plant.stand_in_class()
    monkeypatch.setattr(remote_verifier, beneath, stand_in)
    verifier, connection, transport = remote_mode()

    left = await left_by(lambda: verifier.extract(connection))

    site = "remote_verifier.py:extract"
    if kind in OTHER_ERRORS:
        assert left is plant.only
        assert stack_kept(plant, site) == [] or beneath == "RemoteCredential"
    else:
        ignored: list[Any] = [connection, verifier, transport]
        assert frameless_from(left, plant, site, REMOTE_NEEDLES, ignore=ignored) == []


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["cookie", "remote"])
async def test_extract_drops_the_csrf_facts_it_read(
    mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under double submit the facts carry the submitted CSRF token, a value derived from the
    session token: `extract` holds them once they are read, so its `finally` drops them too."""
    plant = Plant("MemoryError")
    policy = SignedDoubleSubmit(secret=CSRF_SECRET, allowed_origins=[APP])
    if mode == "cookie":
        monkeypatch.setattr(cookie_verifier, "CookieCredential", plant.stand_in_class())
        verifier: Any = CookieVerifier(
            secret=refusal_frames.SECRET,
            store=refusal_frames.Store(session=refusal_frames.stored_session()),
            csrf=policy,
            secure_cookies=False,
        )
        cookie = f"{refusal_frames.COOKIE_NAME}={refusal_frames.COOKIE_VALUE}"
        token = refusal_frames.TOKEN
    else:
        monkeypatch.setattr(remote_verifier, "RemoteCredential", plant.stand_in_class())
        verifier = remote_fixtures.verifier(ScriptedTransport(json_reply(None)), csrf=policy)
        cookie = f"{remote_fixtures.COOKIE_NAME}={remote_fixtures.COOKIE_VALUE}"
        token = remote_fixtures.TOKEN
    submitted = policy.token_for(token)
    connection = refusal_frames.request(
        "POST", cookies=[cookie], origin=APP, **{policy.required_header: submitted}
    )

    left = await left_by(lambda: verifier.extract(connection))

    site = f"{mode}_verifier.py:extract"
    ignored: list[Any] = [connection, verifier]
    assert frameless_from(left, plant, site, [submitted], ignore=ignored) == []


def bearer() -> str:
    """A token current now: minted per row, so a slow run cannot present an expired one."""
    return refusal_frames.SIGNER.sign(claims())


def bearer_connection(plant: Plant, token: str, *, where: str) -> HTTPConnection:
    """A request whose `Authorization` header raises the plant's error: as its headers are read
    (`where="getlist"`), or on `extract`'s own line, once it holds the header (`"partition"`)."""

    class FiringHeaders(Headers):
        def getlist(self, key: str) -> list[str]:
            if where == "getlist":
                plant.fire(key)
            return [raising_text(f"Bearer {token}", plant)]

    class FiringConnection(HTTPConnection):
        @property
        def headers(self) -> Headers:
            return FiringHeaders(scope=self.scope)

    return FiringConnection({"type": "http", "method": "GET", "path": "/", "headers": []})


@covers(("jwt_verifier.py", "JwtVerifier.extract"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("where", ["getlist", "partition"])
async def test_jwt_extract(kind: str, where: str) -> None:
    plant = Plant(kind)
    verifier = refusal_frames.jwt_verifier(json_reply(refusal_frames.KEY_SET))
    token = bearer()
    connection = bearer_connection(plant, token, where=where)

    left = await left_by(lambda: verifier.extract(connection))

    site = "jwt_verifier.py:extract"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        ignored: list[Any] = [connection, verifier]
        assert frameless_from(left, plant, site, [token], ignore=ignored) == []


# ---------------------------------------------------------------- verify


@covers(("cookie_verifier.py", "CookieVerifier.verify"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("beneath", ["verify_signature", "_session"])
async def test_cookie_verify(kind: str, beneath: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    monkeypatch.setattr(cookie_verifier, beneath, plant.function())
    verifier, connection = cookie_mode()
    credential = verifier.extract(connection)

    left = await left_by(lambda: verifier.verify(credential, User))

    site = "cookie_verifier.py:verify"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        needles = [*COOKIE_NEEDLES, EMAIL]
        assert frameless_from(left, plant, site, needles, ignore=[verifier]) == []


@covers(("remote_verifier.py", "RemoteVerifier.verify"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("beneath", ["enforce_policy", "parse_user"])
async def test_remote_verify(kind: str, beneath: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    monkeypatch.setattr(remote_verifier, beneath, plant.function())
    verifier, connection, transport = remote_mode()
    credential = verifier.extract(connection)

    left = await left_by(lambda: verifier.verify(credential, User))

    site = "remote_verifier.py:verify"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        needles = [*REMOTE_NEEDLES, EMAIL]
        ignored: list[Any] = [verifier, transport]
        assert frameless_from(left, plant, site, needles, ignore=ignored) == []


@covers(("jwt_verifier.py", "JwtVerifier.verify"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("beneath", ["_checked_shape", "_session"])
async def test_jwt_verify(kind: str, beneath: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    monkeypatch.setattr(jwt_verifier, beneath, plant.function())
    verifier = refusal_frames.jwt_verifier(json_reply(refusal_frames.KEY_SET))
    transport = verifier.transport
    token = bearer()

    left = await left_by(lambda: verifier.verify(token, User))

    site = "jwt_verifier.py:verify"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        ignored: list[Any] = [verifier, transport]
        assert frameless_from(left, plant, site, [token, EMAIL], ignore=ignored) == []


# ---------------------------------------------------------------- prepare


@covers(("cookie_verifier.py", "CookieVerifier.prepare"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
async def test_cookie_prepare(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    monkeypatch.setattr(cookie_verifier, "prove", plant.coroutine_function())
    verifier, _ = cookie_mode()

    left = await left_by(verifier.prepare)

    site = "cookie_verifier.py:prepare"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        assert frameless_from(left, plant, site, ignore=[verifier]) == []


@covers(("jwt_verifier.py", "JwtVerifier.prepare"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
async def test_jwt_prepare(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    verifier = refusal_frames.jwt_verifier(json_reply(refusal_frames.KEY_SET))
    monkeypatch.setattr(JwksClient, "prove", plant.coroutine_function())

    left = await left_by(verifier.prepare)

    site = "jwt_verifier.py:prepare"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        assert frameless_from(left, plant, site, ignore=[verifier, verifier.transport]) == []


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["cookie", "remote"])
async def test_a_credential_that_is_not_the_verifier_s_own(mode: str) -> None:
    """The type check on the credential reads its `__class__`, an attribute the object chose."""
    plant = Plant("MemoryError")
    odd = OddClass(refusal_frames.TOKEN, plant)
    verifier: Any = cookie_mode()[0] if mode == "cookie" else remote_mode()[0]

    left = await left_by(lambda: verifier.verify(odd, User))

    site = f"{mode}_verifier.py:verify"
    assert frameless_from(left, plant, site, [refusal_frames.TOKEN], ignore=[verifier]) == []
