"""While a contained accident is being logged, the dispatcher's frames hold no credential, and
once it is logged they keep no refusal.

`core._contained` and `authz._contained` log with `logger.exception` from inside the `except`
that caught the accident, so a handler's `emit` runs while the frame that caught it is still
live: a locals-capturing reporter reads that frame then, before any `finally` has run. Every row
here drives a real application and reads the frames at `emit` (`tests/emit_frames.py`, proved in
`test_emit_frames.py`), or, for what a frame keeps, after the request.

The stand-in verifiers drop their own parameter before they raise: their frames are their own to
scrub, so every frame on the logged traceback can be held to "nothing", the library's included.

The built-in `extract` methods read the operator's CSRF policy last, once a cookie matched, with
the raw Cookie header and its pairs already bound. Those rows ignore the connection by type: it is
the credential's carrier and out of scope by the walker's own rule, while its `scope` and
`headers` bound to locals of their own are still found.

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
from fastapi import Depends, FastAPI, WebSocket
from pydantic import model_validator
from starlette.requests import HTTPConnection
from starlette.testclient import WebSocketDenialResponse
from typing_extensions import Self

from fastapi_better_auth import (
    BetterAuth,
    ConfigurationError,
    CookieVerifier,
    CsrfDisabled,
    CsrfFacts,
    Session,
    User,
    Verifier,
)
from fastapi_better_auth._internal import core
from tests import cookies, remote_fixtures
from tests.emit_frames import Emitted, Looking, library_locals, walked, watching
from tests.fakes import (
    GOOD_CREDENTIAL,
    RaisingExtractVerifier,
    client,
    resolver_of,
    session_app,
    websocket,
)
from tests.log_hygiene import broken_log_filter
from tests.refusal_frames import (
    COOKIE_NAME,
    COOKIE_VALUE,
    KEY_SET,
    SECRET,
    SIGNER,
    TOKEN,
    Store,
    jwt_verifier,
    refused_by,
    request,
    stored_session,
)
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


def bearer(backend: str, *, user_model: type[User] = Refusing) -> Exchange:
    issued = datetime.now(timezone.utc) - timedelta(minutes=1)
    token = SIGNER.sign(claims(issued_at=int(issued.timestamp())))
    auth = BetterAuth(verifiers=[jwt_verifier(json_reply(KEY_SET))])
    return exchanged(
        session_app(auth, user_model=user_model),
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


# ---------------------------------------------------------------- F68: the `extract` frames


class BreaksAtRequestTime:
    """An operator's own CSRF policy whose header reads at construction and breaks afterwards."""

    def __init__(self) -> None:
        self.failure: Exception | None = None

    @property
    def required_header(self) -> str | None:
        if self.failure is not None:
            raise self.failure
        return None

    def check(self, facts: CsrfFacts, session_token: str) -> None:
        return None


@dataclass
class CsrfDeployment:
    owner: str
    app: FastAPI
    held: list[object] = field(repr=False)
    needles: list[str] = field(repr=False)
    headers: dict[str, str] = field(repr=False)


def csrf_deployed(mode: str, failure: Exception | None) -> CsrfDeployment:
    policy = BreaksAtRequestTime()
    if mode == "cookie":
        store = cookies.FakeStore(
            sessions={cookies.CAPTURED_TOKEN: cookies.stored_session(cookies.CAPTURED_TOKEN)}
        )
        verifier: Verifier = cookies.verifier(store=store, csrf=policy)
        held: object = store
        cookie = f"{cookies.COOKIE}={COOKIE_SIGNED}"
        owner = "CookieVerifier"
    else:
        upstream = remote_fixtures.RecordingTransport(json_reply(remote_fixtures.document()))
        verifier = remote_fixtures.verifier(upstream, csrf=policy)
        held = upstream
        cookie = f"{remote_fixtures.COOKIE_NAME}={remote_fixtures.COOKIE_VALUE}"
        owner = "RemoteVerifier"
    policy.failure = failure
    app = session_app(BetterAuth(verifiers=[verifier]))
    needles = list(NEEDLES[owner].values())
    return CsrfDeployment(owner, app, [held], needles, {"cookie": cookie})


@pytest.mark.parametrize("mode", ["cookie", "remote"])
def test_a_policy_that_breaks_in_extract_leaves_no_cookie_on_the_logged_traceback(
    mode: str, client_backend: str
) -> None:
    deployment = csrf_deployed(mode, RuntimeError("the operator's policy broke"))

    with (
        watching(
            deployment.needles, ignore=deployment.held, ignore_types=(HTTPConnection,)
        ) as emitted,
        client(deployment.app, client_backend) as http,
    ):
        status = http.get(REQUIRED, headers=deployment.headers).status_code

    exchange = Exchange(status, emitted)
    assert (exchange.status, exchange.messages) == (401, [f"{deployment.owner}.extract raised"])
    seen = exchange.only()
    later = seen.again()
    assert "core.py:_extracted" in seen.library_frames
    assert {
        "shown at emit": seen.shown.in_library,
        "held at emit": seen.held,
        "shown after": later.shown.in_library,
        "held after": later.held,
        "kept": tuple(seen.kept()),
    } == dict.fromkeys(("shown at emit", "held at emit", "shown after", "held after", "kept"), ())


def raising_policy_verifier(mode: str) -> tuple[Verifier, HTTPConnection, list[object], list[str]]:
    policy = BreaksAtRequestTime()
    if mode == "cookie":
        store = Store(session=stored_session())
        verifier: Verifier = CookieVerifier(
            secret=SECRET, store=store, csrf=policy, secure_cookies=False
        )
        connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
        held: list[object] = [connection, store]
        needles = [TOKEN, COOKIE_VALUE, COOKIE_VALUE.rpartition(".")[2]]
    else:
        upstream = remote_fixtures.RecordingTransport(json_reply(remote_fixtures.document()))
        verifier = remote_fixtures.verifier(upstream, csrf=policy)
        connection = remote_fixtures.with_cookie()
        held = [connection, upstream]
        needles = list(NEEDLES["RemoteVerifier"].values())
    policy.failure = ConfigurationError("the operator's policy lost its configuration")
    return verifier, connection, held, needles


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["cookie", "remote"])
async def test_a_configuration_error_from_the_policy_carries_no_cookie_out_of_extract(
    mode: str,
) -> None:
    """Re-raised as itself, so it propagates: driven through the resolver FastAPI awaits."""
    verifier, connection, held, needles = raising_policy_verifier(mode)

    with watching(needles) as emitted:
        error = await refused_by([verifier], connection)

    seen = walked(error, Looking(tuple(needles), tuple(held)))
    assert (type(error), emitted) == (ConfigurationError, [])
    assert f"{mode}_verifier.py:extract" in seen.library_frames
    assert {"shown": seen.shown.in_library, "held": seen.held_in_library} == {
        "shown": (),
        "held": (),
    }


@pytest.mark.parametrize("mode", ["cookie", "remote"])
def test_the_same_policy_working_serves_the_request_and_logs_nothing(
    mode: str, client_backend: str
) -> None:
    deployment = csrf_deployed(mode, None)

    exchange = exchanged(
        deployment.app, client_backend, REQUIRED, deployment.headers, needles=deployment.needles
    )

    assert (exchange.status, exchange.messages) == (200, [])


# ---------------------------------------------------------------- a WebSocket handshake


def test_a_verify_accident_on_a_handshake_is_neither_shown_nor_held_while_logged(
    client_backend: str,
) -> None:
    """The client is denied the handshake with the uniform 401, as an HTTP request is answered."""
    required = BetterAuth(verifiers=[AsyncRaising()]).current_session(user_model=User)
    app = FastAPI()

    async def socket(socket: WebSocket, session: Session[User] = Depends(required)) -> None:
        await socket.accept()

    app.add_api_websocket_route("/ws", socket)
    with (
        watching([STAND_IN_CREDENTIAL]) as emitted,
        client(app, client_backend) as http,
        pytest.raises(WebSocketDenialResponse) as denied,
        websocket(http, "/ws", headers={STAND_IN_HEADER: STAND_IN_CREDENTIAL}),
    ):
        pass

    exchange = Exchange(denied.value.status_code, emitted)
    assert (exchange.status, exchange.messages) == (401, ["AsyncRaising.verify raised"])
    seen = exchange.only()
    assert "core.py:_verified" in seen.library_frames
    assert {"held": seen.held, "shown": seen.shown.everywhere} == {"held": (), "shown": ()}


# ---------------------------------------------------------------- the JWT library raising


def _jwt_breaks(*args: object, **kwargs: object) -> object:
    raise RuntimeError("the JWT library broke")


@pytest.mark.parametrize(
    ("patched", "helper"),
    [("get_unverified_header", "_unverified_header"), ("decode", "_decoded")],
    ids=["header-read", "decode"],
)
def test_an_uncaught_jwt_library_error_leaves_no_token_in_a_library_frame(
    patched: str, helper: str, client_backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An exception neither helper catches still reaches the log; the token must not ride it."""
    monkeypatch.setattr(f"jwt.{patched}", _jwt_breaks)

    exchange = bearer(client_backend, user_model=User)

    assert (exchange.status, exchange.messages) == (401, ["JwtVerifier.verify raised"])
    seen = exchange.only()
    later = seen.again()
    assert f"jwt_verifier.py:{helper}" in seen.library_frames
    assert {
        "shown at emit": seen.shown.in_library,
        "held at emit": seen.held_in_library,
        "shown after": later.shown.in_library,
        "held after": later.held_in_library,
    } == dict.fromkeys(("shown at emit", "held at emit", "shown after", "held after"), ())


# ---------------------------------------------------------------- a log filter that raises

SESSION_DATA_VALUE = "session-data-cookie-value-0123456789abcdef"


@pytest.mark.anyio
async def test_a_raising_log_filter_on_the_session_data_warning_carries_no_cookie_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The filter's raise escapes `extract` and then the containment's own log call, as today.

    The clean-up of `own_frames.py` is switched off, so the row holds what `extract` itself does:
    `_observe_session_data` is handed the cookies' names and no value."""

    def nothing(error: BaseException | None) -> None:
        del error

    monkeypatch.setattr(core, "empty_own_frames", nothing)
    store = Store(session=stored_session())
    verifier = CookieVerifier(
        secret=SECRET,
        store=store,
        csrf=CsrfDisabled(reason="this row is not about cross-site request forgery"),
        secure_cookies=False,
    )
    connection = request(
        cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}; better-auth.session_data={SESSION_DATA_VALUE}"]
    )
    resolve = resolver_of(BetterAuth(verifiers=[verifier]).current_session())

    with broken_log_filter(), pytest.raises(RuntimeError) as escaped:
        await resolve(connection)

    needles = (TOKEN, COOKIE_VALUE, COOKIE_VALUE.rpartition(".")[2], SESSION_DATA_VALUE)
    seen = walked(escaped.value, Looking(needles, (connection, store)))
    observer = "cookie_verifier.py:_observe_session_data."
    assert any(name.startswith(observer) for name in library_locals(escaped.value))
    assert {"shown": seen.shown.in_library, "held": seen.held_in_library} == {
        "shown": (),
        "held": (),
    }
