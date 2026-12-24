"""The session cookie has one name, and a name with a number behind it is another cookie's.

Better Auth writes the session token with one `Set-Cookie`, under one name, and reads it back by that
exact name. The cookies it does split over `<name>.0`, `<name>.1` and so on are its data cookies,
`session_data` and `account_data`. So `<name>.0` is not the session cookie, whatever it holds: beside
the session cookie it changes nothing, and on its own it is a request without a session cookie.

Every row runs in both cookie modes. The answers are read off a FastAPI app over HTTP, on
`/optional` too, because on `/required` a missing and a refused cookie look the same by design.
The numbered cookies here hold a genuine, correctly signed value, whole or in halves, so none is
ignored for what it holds.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from starlette.requests import Request
from starlette.responses import Response

from fastapi_better_auth import (
    BetterAuth,
    CookieVerifier,
    CsrfDisabled,
    InvalidCredential,
    MissingCredential,
    OriginCheck,
    RemoteVerifier,
    Session,
    SessionError,
    User,
)
from tests import cookies, remote_fixtures
from tests.fakes import (
    GOOD_CREDENTIAL,
    VALID_PAYLOAD,
    FakeVerifier,
    client,
    session_app,
)
from tests.transports import json_reply

BASE = "better-auth.session_token"
POSTURES: dict[str, tuple[dict[str, Any], str]] = {
    "plain": ({"secure_cookies": False}, BASE),
    "secure": ({"secure_cookies": True}, f"__Secure-{BASE}"),
    "host": ({"secure_cookies": True, "secure_prefix": "__Host-"}, f"__Host-{BASE}"),
}
OTHER_TOKEN = "Qb8Xm2vTz6Lp1RkYd9Wn4Hs7Cj3Fg5Ae"
OTHER_USER = "u2"
PATHS = ("/required", "/optional")


@dataclass(frozen=True)
class Lane:
    """One verifier, the name it reads, its user's signed cookie and another user's."""

    verifier: CookieVerifier | RemoteVerifier
    name: str
    own: str
    other: str
    upstream: remote_fixtures.RecordingTransport


def cookie_lane(posture: str, **options: Any) -> Lane:
    settings, name = POSTURES[posture]
    store = cookies.FakeStore(
        sessions={
            cookies.CAPTURED_TOKEN: cookies.stored_session(cookies.CAPTURED_TOKEN),
            OTHER_TOKEN: cookies.stored_session(
                OTHER_TOKEN,
                user_id=OTHER_USER,
                user=cookies.stored_user(id=OTHER_USER, payload={"id": OTHER_USER}),
            ),
        }
    )
    return Lane(
        verifier=cookies.verifier(store=store, **settings, **options),
        name=name,
        own=cookies.sign(cookies.CAPTURED_TOKEN),
        other=cookies.sign(OTHER_TOKEN),
        upstream=remote_fixtures.RecordingTransport(json_reply(None)),
    )


def remote_lane(posture: str, **options: Any) -> Lane:
    settings, name = POSTURES[posture]
    upstream = remote_fixtures.RecordingTransport(json_reply(remote_fixtures.document()))
    return Lane(
        verifier=remote_fixtures.verifier(upstream, **settings, **options),
        name=name,
        own=remote_fixtures.COOKIE_VALUE,
        other=remote_fixtures.sign(OTHER_TOKEN),
        upstream=upstream,
    )


LANES: dict[str, Callable[..., Lane]] = {"cookie": cookie_lane, "remote": remote_lane}


@pytest.fixture(params=list(LANES))
def mode(request: pytest.FixtureRequest) -> str:
    return request.param


@pytest.fixture(params=list(POSTURES))
def lane(mode: str, request: pytest.FixtureRequest) -> Lane:
    return LANES[mode](request.param)


def halves(value: str) -> tuple[str, str]:
    middle = len(value) // 2
    return value[:middle], value[middle:]


def in_parts(name: str, value: str) -> dict[str, str]:
    """Cookie headers that hold `value` under numbered names only, by what is particular."""
    first, last = halves(value)
    return {
        "whole under .0": f"{name}.0={value}",
        "whole under .1": f"{name}.1={value}",
        "whole under .99": f"{name}.99={value}",
        "in two": f"{name}.0={first}; {name}.1={last}",
        "in two, last first": f"{name}.1={last}; {name}.0={first}",
        "with a gap": f"{name}.0={first}; {name}.2={last}",
        "one number twice": f"{name}.0={value}; {name}.0={value}",
        "beside a blank session cookie": f"{name}=; {name}.0={value}",
    }


PARTS = list(in_parts("name", "value"))


# ---------------------------------------------------------------- beside the session cookie


@pytest.mark.parametrize("number", ["0", "1", "99"])
@pytest.mark.parametrize("order", ["behind", "before"])
def test_a_numbered_cookie_beside_the_session_cookie_is_ignored(
    lane: Lane, order: str, number: str, client_backend: str
) -> None:
    own, numbered = f"{lane.name}={lane.own}", f"{lane.name}.{number}={lane.other}"
    header = f"{own}; {numbered}" if order == "behind" else f"{numbered}; {own}"

    with client(session_app(BetterAuth(verifiers=[lane.verifier])), client_backend) as browser:
        answers = [browser.get(path, headers={"cookie": header}) for path in PATHS]

    assert [(each.status_code, each.json().get("id")) for each in answers] == [(200, "u1")] * 2
    if isinstance(lane.verifier, RemoteVerifier):
        assert [sent and sent["cookie"] for sent in lane.upstream.sent] == [own] * 2


# ---------------------------------------------------------------- numbered cookies alone


@pytest.mark.parametrize("shape", PARTS)
def test_numbered_cookies_alone_are_answered_as_no_cookie_at_all(
    lane: Lane, shape: str, client_backend: str
) -> None:
    header = in_parts(lane.name, lane.own)[shape]

    with client(session_app(BetterAuth(verifiers=[lane.verifier])), client_backend) as browser:
        for path, status in (("/required", 401), ("/optional", 200)):
            numbered = browser.get(path, headers={"cookie": header})
            without = browser.get(path)

            assert numbered.status_code == status
            assert numbered.content == without.content
            assert dict(numbered.headers) == dict(without.headers)


def refusals_of(lane: Lane, *headers: dict[str, str], backend: str) -> list[tuple[type, str]]:
    """The class and the reason of the refusal each request meets, as an app's own handler sees it."""
    app = session_app(BetterAuth(verifiers=[lane.verifier]))
    seen: list[tuple[type, str]] = []

    async def refused(request: Request, error: Exception) -> Response:
        assert isinstance(error, SessionError)
        seen.append((type(error), error.reason))
        return Response(status_code=401)

    app.add_exception_handler(SessionError, refused)
    with client(app, backend) as browser:
        for each in headers:
            assert browser.get("/required", headers=each).status_code == 401
    return seen


@pytest.mark.parametrize("shape", PARTS)
def test_the_refusal_behind_that_answer_is_a_missing_credential(
    lane: Lane, shape: str, client_backend: str
) -> None:
    header = in_parts(lane.name, lane.own)[shape]

    numbered, without = refusals_of(lane, {"cookie": header}, {}, backend=client_backend)

    assert numbered == without
    assert numbered[0] is MissingCredential


@pytest.mark.parametrize("shape", PARTS)
def test_numbered_cookies_beside_another_credential_leave_the_choice_to_it(
    lane: Lane, shape: str, client_backend: str
) -> None:
    """Two credentials are refused as ambiguous, so this answer says that only one was present."""
    header = in_parts(lane.name, lane.other)[shape]
    app = session_app(BetterAuth(verifiers=[lane.verifier, FakeVerifier("x-other")]))

    with client(app, client_backend) as browser:
        answer = browser.get("/required", headers={"cookie": header, "x-other": GOOD_CREDENTIAL})

    assert (answer.status_code, answer.json().get("id")) == (200, VALID_PAYLOAD["id"])
    assert lane.upstream.sent == []


@pytest.mark.parametrize("shape", PARTS)
def test_a_cross_site_write_with_numbered_cookies_is_answered_as_one_with_no_cookie(
    mode: str, shape: str, client_backend: str
) -> None:
    """The CSRF policy judges a request that carries the session cookie, and still refuses it."""
    lane = LANES[mode]("secure", csrf=OriginCheck(allowed_origins=[cookies.APP]))
    app = FastAPI()
    optional = BetterAuth(verifiers=[lane.verifier]).optional_session()

    async def write(session: Session[User] | None = Depends(optional)) -> str | None:
        return None if session is None else session.user.id

    app.add_api_route("/write", write, methods=["POST"])
    header = in_parts(lane.name, lane.own)[shape]

    with client(app, client_backend) as browser:
        numbered, without, own = (
            browser.post("/write", headers={"origin": cookies.EVIL, **sent})
            for sent in ({"cookie": header}, {}, {"cookie": f"{lane.name}={lane.own}"})
        )

    assert (numbered.status_code, numbered.content) == (200, without.content)
    assert own.status_code == 403
    assert lane.upstream.sent == []


@pytest.mark.parametrize("shape", PARTS)
def test_nothing_is_sent_upstream_for_numbered_cookies(shape: str, client_backend: str) -> None:
    """The readiness probe has not run here, so a request of any kind would be counted."""
    upstream = remote_fixtures.RecordingTransport(json_reply(None))
    built = RemoteVerifier(
        base_url=remote_fixtures.ORIGIN,
        csrf=CsrfDisabled(reason="no cross-site request is made here"),
        transport=upstream,
    )
    header = in_parts(remote_fixtures.SECURE_NAME, remote_fixtures.COOKIE_VALUE)[shape]

    with client(session_app(BetterAuth(verifiers=[built])), client_backend) as browser:
        answers = [browser.get(path, headers={"cookie": header}).status_code for path in PATHS]

    assert answers == [401, 200]
    assert upstream.calls == 0


# ---------------------------------------------------------------- the one name, twice


@pytest.mark.parametrize("numbered", ["", "; {name}.0={value}"], ids=["alone", "beside a numbered"])
def test_the_session_cookie_twice_is_still_refused(
    lane: Lane, numbered: str, client_backend: str
) -> None:
    header = f"{lane.name}={lane.own}; {lane.name}={lane.other}"
    header += numbered.format(name=lane.name, value=lane.other)

    with client(session_app(BetterAuth(verifiers=[lane.verifier])), client_backend) as browser:
        answers = [browser.get(path, headers={"cookie": header}).status_code for path in PATHS]

    assert answers == [401, 401]
    assert lane.upstream.sent == []


def test_the_refusal_behind_that_answer_is_an_invalid_credential(
    lane: Lane, client_backend: str
) -> None:
    header = f"{lane.name}={lane.own}; {lane.name}={lane.other}"

    ((refused, reason),) = refusals_of(lane, {"cookie": header}, backend=client_backend)

    assert refused is InvalidCredential
    assert "more than once" in reason
