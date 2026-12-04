"""While a contained accident is being logged, the dispatcher's frames hold no credential, and
once it is logged they keep no refusal.

`core._contained` and `authz._contained` log with `logger.exception` from inside the `except`
that caught the accident, so a handler's `emit` runs while the frame that caught it is still
live: a locals-capturing reporter reads that frame then, before any `finally` has run. Every row
here drives a real application and reads the frames at `emit` (`tests/emit_frames.py`, proved in
`test_emit_frames.py`), or, for what a frame keeps, after the request.

The stand-in verifiers drop their own parameter before they raise: their frames are their own to
scrub, so every frame on the logged traceback can be held to "nothing", the library's included.

Each row also pins the behaviour around it: the status, exactly one record, and its message, so
a row cannot pass because nothing was logged. Assertions are bool-first and every helper returns
names, never values.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import CoroutineType
from typing import Any, TypeVar

import anyio
import pytest
from fastapi import FastAPI
from pydantic import model_validator
from starlette.requests import HTTPConnection
from typing_extensions import Self

from fastapi_better_auth import BetterAuth, Session, User, Verifier
from tests import cookies
from tests.emit_frames import Emitted, watching
from tests.fakes import GOOD_CREDENTIAL, RaisingExtractVerifier, client, session_app
from tests.refusal_frames import KEY_SET, SIGNER, jwt_verifier
from tests.test_authz import HEADER, Member, guarded_app, one_verifier
from tests.test_authz_membership import CALLED, membership_app
from tests.test_refusal_clock_contained import BROKEN, COOKIE_SIGNED, NEEDLES, deployed
from tests.tokens import claims
from tests.transports import json_reply

UserModelT = TypeVar("UserModelT", bound=User)

STAND_IN_HEADER = "x-stand-in"
STAND_IN_CREDENTIAL = "stand-in-credential-0123456789abcdefXYZ"
REQUIRED = "/required"
GUARDED = "/editor"


# ---------------------------------------------------------------- the stand-in verifiers


class StandIn:
    """A custom verifier whose credential is a plain `str`, so `repr` shows it wherever it is."""

    credential_source = f"header:{STAND_IN_HEADER}"

    def extract(self, connection: HTTPConnection) -> str | None:
        return connection.headers.get(STAND_IN_HEADER)


class AsyncRaising(StandIn):
    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        del credential
        raise RuntimeError("the stand-in's backend broke")


class SyncRaising(StandIn):
    """A plain `def verify` that raises before it has an awaitable to return."""

    def verify(
        self, credential: str, user_model: type[UserModelT]
    ) -> CoroutineType[Any, Any, Session[UserModelT]]:
        del credential
        raise RuntimeError("the stand-in failed before it returned its coroutine")


async def _child_breaks() -> None:
    raise RuntimeError("a child task broke")


class OneChildBreaks(StandIn):
    """The accident arrives as a single-leaf group: a leaf that is no refusal stays contained."""

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        del credential
        async with anyio.create_task_group() as group:
            group.start_soon(_child_breaks)
        raise NotImplementedError


class TwoChildrenBreak(StandIn):
    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        del credential
        async with anyio.create_task_group() as group:
            group.start_soon(_child_breaks)
            group.start_soon(_child_breaks)
        raise NotImplementedError


STAND_INS: dict[str, type[Verifier]] = {
    "async-def": AsyncRaising,
    "plain-def": SyncRaising,
    "one-child-group": OneChildBreaks,
    "two-child-group": TwoChildrenBreak,
}


# ---------------------------------------------------------------- the deployments


@dataclass
class Exchange:
    """One request against one app, and every record the library logged while it ran."""

    status: int
    emitted: list[Emitted] = field(repr=False)

    @property
    def messages(self) -> list[str]:
        return [each.message for each in self.emitted]

    def only(self) -> Emitted:
        [record] = self.emitted
        return record


def exchanged(
    app: FastAPI,
    backend: str,
    path: str,
    headers: dict[str, str],
    *,
    needles: list[str],
    ignore: list[object] | None = None,
) -> Exchange:
    with watching(needles, ignore=ignore or []) as emitted, client(app, backend) as http:
        status = http.get(path, headers=headers).status_code
    return Exchange(status, emitted)


def stand_in(kind: str, backend: str) -> Exchange:
    auth = BetterAuth(verifiers=[STAND_INS[kind]()])
    return exchanged(
        session_app(auth),
        backend,
        REQUIRED,
        {STAND_IN_HEADER: STAND_IN_CREDENTIAL},
        needles=[STAND_IN_CREDENTIAL],
    )


class Refusing(User):
    """The operator's own user model, whose validator raises something that is no refusal."""

    @model_validator(mode="after")
    def _broken(self) -> Self:
        raise RuntimeError("the operator's validator broke")


def bearer(backend: str) -> Exchange:
    issued = datetime.now(timezone.utc) - timedelta(minutes=1)
    token = SIGNER.sign(claims(issued_at=int(issued.timestamp())))
    auth = BetterAuth(verifiers=[jwt_verifier(json_reply(KEY_SET))])
    return exchanged(
        session_app(auth, user_model=Refusing),
        backend,
        REQUIRED,
        {"authorization": f"Bearer {token}"},
        needles=[token, token.rpartition(".")[2], token.split(".")[1]],
    )


def broken_rule(_session: Session[Member]) -> bool:
    raise RuntimeError("the policy table could not be read")


async def broken_lookup(_resource_id: str, _session: Session[Member]) -> str:
    raise RuntimeError("the membership table could not be read")


def cookie_mode() -> tuple[BetterAuth, cookies.FakeStore, dict[str, str]]:
    store = cookies.FakeStore(
        sessions={cookies.CAPTURED_TOKEN: cookies.stored_session(cookies.CAPTURED_TOKEN)}
    )
    auth = BetterAuth(verifiers=[cookies.verifier(store=store)])
    return auth, store, {"cookie": f"{cookies.COOKIE}={COOKIE_SIGNED}"}


# ---------------------------------------------------------------- F65: at emit, nothing held


@pytest.mark.parametrize("mode", ["cookie", "remote"])
def test_a_built_in_verifier_s_accident_is_logged_while_no_frame_holds_the_credential(
    mode: str, client_backend: str
) -> None:
    deployment = deployed(mode, BROKEN["raises"][0])

    with watching(list(deployment.needles.values()), ignore=deployment.held) as emitted:
        status = deployment.request(client_backend).status_code

    assert (status, [each.message for each in emitted]) == (
        401,
        [f"{deployment.owner}.verify raised"],
    )
    assert "core.py:_verified" in emitted[0].library_frames
    assert emitted[0].held == ()


def test_a_bearer_token_is_neither_shown_nor_held_by_a_library_frame_while_logged(
    client_backend: str,
) -> None:
    exchange = bearer(client_backend)

    assert (exchange.status, exchange.messages) == (401, ["JwtVerifier.verify raised"])
    assert "core.py:_verified" in exchange.only().library_frames
    seen = exchange.only()
    assert {"shown": seen.shown.everywhere, "held": seen.held_in_library} == {
        "shown": (),
        "held": (),
    }


@pytest.mark.parametrize("kind", list(STAND_INS))
def test_a_custom_verifier_s_plain_credential_is_neither_shown_nor_held_while_logged(
    kind: str, client_backend: str
) -> None:
    exchange = stand_in(kind, client_backend)

    assert (exchange.status, exchange.messages) == (
        401,
        [f"{STAND_INS[kind].__name__}.verify raised"],
    )
    assert "core.py:_verified" in exchange.only().library_frames
    seen = exchange.only()
    assert {"held": seen.held, "shown": seen.shown.everywhere} == {"held": (), "shown": ()}


# ---------------------------------------------------------------- F66: after it, nothing kept


def test_an_extract_accident_s_logged_traceback_keeps_no_refusal(client_backend: str) -> None:
    auth = BetterAuth(verifiers=[RaisingExtractVerifier("x-raise")])

    exchange = exchanged(
        session_app(auth), client_backend, REQUIRED, {"x-raise": "anything"}, needles=[]
    )

    assert (exchange.status, exchange.messages) == (401, ["RaisingExtractVerifier.extract raised"])
    assert "core.py:_extracted" in exchange.only().library_frames
    assert exchange.only().kept() == []


def test_a_verify_accident_s_logged_traceback_keeps_no_refusal(client_backend: str) -> None:
    exchange = stand_in("async-def", client_backend)

    assert (exchange.status, exchange.messages) == (401, ["AsyncRaising.verify raised"])
    assert "core.py:_verified" in exchange.only().library_frames
    assert exchange.only().kept() == []


def test_a_rule_s_accident_s_logged_traceback_keeps_no_refusal(client_backend: str) -> None:
    _verifier, auth = one_verifier()

    exchange = exchanged(
        guarded_app(auth, broken_rule),
        client_backend,
        GUARDED,
        {HEADER: GOOD_CREDENTIAL},
        needles=[],
    )

    assert (exchange.status, exchange.messages) == (403, ["the authorization predicate raised"])
    assert "authz.py:permitted" in exchange.only().library_frames
    assert exchange.only().kept() == []


def test_a_lookup_s_accident_s_logged_traceback_keeps_no_refusal(client_backend: str) -> None:
    _verifier, auth = one_verifier()

    exchange = exchanged(
        membership_app(auth, broken_lookup),
        client_backend,
        CALLED,
        {HEADER: GOOD_CREDENTIAL},
        needles=[],
    )

    assert (exchange.status, exchange.messages) == (403, ["the membership lookup raised"])
    assert "authz.py:granted" in exchange.only().library_frames
    assert exchange.only().kept() == []


# ---------------------------------------------------------------- authz: at emit, nothing shown


def test_a_rule_s_accident_shows_no_cookie_material_in_a_library_frame_while_logged(
    client_backend: str,
) -> None:
    """Pins what holds today: the rule's frame holds the session, whose `repr` masks the token."""
    auth, store, headers = cookie_mode()

    exchange = exchanged(
        guarded_app(auth, broken_rule),
        client_backend,
        GUARDED,
        headers,
        needles=list(NEEDLES["CookieVerifier"].values()),
        ignore=[store],
    )

    assert (exchange.status, exchange.messages) == (403, ["the authorization predicate raised"])
    assert "authz.py:permitted" in exchange.only().library_frames
    assert exchange.only().shown.in_library == ()


def test_a_lookup_s_accident_shows_no_cookie_material_in_a_library_frame_while_logged(
    client_backend: str,
) -> None:
    auth, store, headers = cookie_mode()

    exchange = exchanged(
        membership_app(auth, broken_lookup),
        client_backend,
        CALLED,
        headers,
        needles=list(NEEDLES["CookieVerifier"].values()),
        ignore=[store],
    )

    assert (exchange.status, exchange.messages) == (403, ["the membership lookup raised"])
    assert "authz.py:granted" in exchange.only().library_frames
    assert exchange.only().shown.in_library == ()
