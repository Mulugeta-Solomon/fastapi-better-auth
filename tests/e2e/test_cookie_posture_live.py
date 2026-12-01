"""The production cookie posture, live: a `__Secure-` cookie with its own prefix, from a real server.

Every other harness server runs upstream's default cookie settings over http, so the only cookie
the bridge had read from a real Better Auth was `better-auth.session_token`, with every verifier
at `secure_cookies=False`. `:3104` runs `advanced: { useSecureCookies: true, cookiePrefix:
"harness", crossSubDomainCookies: { enabled: true, domain: "harness.test" } }`, the settings of a
deployment over https, so its session cookie is `__Secure-harness.session_token`. This module
drives both cookie modes against it with the bridge's own default, `secure_cookies=True`, and the
documented way to read a custom prefix, `cookie_name="harness.session_token"`.

Two traps shape every helper. The cookie says `Domain=harness.test`, so an httpx cookie jar on
`localhost` drops it: sign-in is read from the raw `Set-Cookie` headers (`set_cookie.py`). And it
says `Secure`, so no jar would send it back over http: every request carries a raw `Cookie`
header, as a browser on the production origin would. No assertion here prints a cookie value or
an upstream session body, which carries the token.

Asyncio only: asyncpg drives the event loop directly.
"""

from __future__ import annotations

import inspect
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from fastapi_better_auth import BetterAuth, HttpxTransport, InvalidCredential, SharedSecret, User
from tests.fakes import connection, session_app
from tests.skips import build_predates, unimportable

from .conftest import HARNESS_SECRET, PASSWORD, POSTGRES_URL, SESSION_COOKIE, headers, sign_up
from .response_note import response_note
from .set_cookie import SetCookie, parse_set_cookie

try:
    # Every name added after 0.1.0 belongs in here, not above: the canary's published-wheel leg
    # installs the last release, and one unguarded post-release import kills the lane.
    from fastapi_better_auth import CsrfDisabled, RemoteVerifier, SqlAlchemySessionStore
    from fastapi_better_auth._internal.cookie_verifier import CookieVerifier
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no cookie or remote mode",
    )

if not all(
    "secure_cookies" in inspect.signature(verifier.__init__).parameters
    for verifier in (CookieVerifier, RemoteVerifier)
):
    build_predates(
        "this build of fastapi-better-auth-bridge predates secure_cookies (added after 0.2.0)"
    )

pytestmark = pytest.mark.e2e

COOKIE_NAME = "harness.session_token"
"""What the bridge is configured with: upstream's `${cookiePrefix}.session_token`."""
POSTURE_COOKIE = f"__Secure-{COOKIE_NAME}"
"""What the server sets: `useSecureCookies` puts `__Secure-` in front of it."""
POSTURE_DOMAIN = "harness.test"
SESSION_TOKEN_SUFFIX = ".session_token"
WRONG_NAMES = (COOKIE_NAME, SESSION_COOKIE, f"__Secure-{SESSION_COOKIE}")
"""The valid value under each of these must be refused, by the bridge and by upstream alike."""
CSRF_REASON = "a GET carries no CSRF risk; the rung is unit-tested"
NO_SESSION = "upstream reports no session for this cookie"
FRESH_READ = {"disableCookieCache": "true", "disableRefresh": "true"}
"""Upstream's own read, with neither its cookie cache nor a refresh write in the way."""

PostureVerifier = CookieVerifier | RemoteVerifier
BuildVerifier = Callable[..., PostureVerifier]


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    built = create_async_engine(POSTGRES_URL)
    yield built
    await built.dispose()


def cookie_verifier(engine: AsyncEngine, **options: Any) -> CookieVerifier:
    """Mode A on the harness database; `options` are the cookie settings, nothing else."""
    return CookieVerifier(
        secret=SharedSecret(HARNESS_SECRET),
        store=SqlAlchemySessionStore(engine=engine),
        csrf=CsrfDisabled(reason=CSRF_REASON),
        **options,
    )


def remote_verifier(base: str, transport: HttpxTransport, **options: Any) -> RemoteVerifier:
    """Mode C against this server; `options` are the cookie settings, nothing else."""
    return RemoteVerifier(
        base_url=base, csrf=CsrfDisabled(reason=CSRF_REASON), transport=transport, **options
    )


@pytest.fixture(params=["mode-a", "mode-c"])
async def build_verifier(
    request: pytest.FixtureRequest, cookies_harness: str, engine: AsyncEngine
) -> AsyncIterator[BuildVerifier]:
    """Either cookie mode, built with whatever cookie settings a test passes."""
    if request.param == "mode-a":

        def build_a(**options: Any) -> PostureVerifier:
            return cookie_verifier(engine, **options)

        yield build_a
        return
    async with HttpxTransport() as transport:

        def build_c(**options: Any) -> PostureVerifier:
            return remote_verifier(cookies_harness, transport, **options)

        yield build_c


def cookie_header(name: str, value: str) -> dict[str, str]:
    """A raw `Cookie` header: no jar returns a `Secure` cookie over http."""
    return {"Cookie": f"{name}={value}"}


def posture_sign_in(base: str, email: str) -> list[SetCookie]:
    """Sign in, and return every cookie the response sets, read from the raw headers."""
    resp = httpx.post(
        f"{base}/api/auth/sign-in/email",
        json={"email": email, "password": PASSWORD},
        headers=headers(base),
    )
    assert resp.status_code == 200, response_note(resp)
    return [parse_set_cookie(header) for header in resp.headers.get_list("set-cookie")]


def the_posture_cookie(cookies: list[SetCookie]) -> SetCookie:
    found = [cookie for cookie in cookies if cookie.name == POSTURE_COOKIE]
    assert len(found) == 1, f"cookies set on sign-in: {[cookie.name for cookie in cookies]}"
    return found[0]


def fresh_session(base: str, label: str) -> tuple[str, str]:
    """A user nobody else's test shares, signed in here: its id, and the cookie value as set."""
    user_id, email = sign_up(base, label)
    return user_id, the_posture_cookie(posture_sign_in(base, email)).value


def posture_sign_out(base: str, value: str) -> None:
    """conftest's `sign_out` sends the default name, which this server would not read."""
    resp = httpx.post(
        f"{base}/api/auth/sign-out",
        json={},
        headers={**headers(base), **cookie_header(POSTURE_COOKIE, value)},
    )
    assert resp.status_code == 200, response_note(resp)


async def upstream_user_id(base: str, name: str, value: str) -> str | None:
    """Whose session upstream's own get-session finds for this cookie, or `None` for `null`.

    Only the id comes back: the body carries the session token, and an assertion prints it."""
    async with httpx.AsyncClient() as client:
        resp = await client.get(
            f"{base}/api/auth/get-session", params=FRESH_READ, headers=cookie_header(name, value)
        )
    assert resp.status_code == 200, f"get-session answered {resp.status_code}"
    body = resp.json()
    if body is None:
        return None
    identifier: str = body["user"]["id"]
    return identifier


async def drive(app: FastAPI, **request: Any) -> httpx.Response:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://bridge"
    ) as client:
        return await client.get("/required", **request)


async def answered(verifier: PostureVerifier, name: str, value: str) -> httpx.Response:
    """What a FastAPI route guarded by `verifier` answers for the value under `name`."""
    app = session_app(BetterAuth(verifiers=[verifier]))
    return await drive(app, headers=cookie_header(name, value))


def reads(verifier: PostureVerifier, name: str, value: str) -> bool:
    """Whether `verifier` takes the value under `name` as its credential at all."""
    return verifier.extract(connection(cookie=f"{name}={value}")) is not None


class TestThePostureIsReal:
    """The only test here that reads the cookie's attributes, and that sign-in sets no other
    session-token name beside it. Every other test only finds the cookie by its name."""

    def test_sign_in_sets_only_the_production_cookie_with_its_five_attributes(
        self, cookies_harness: str
    ) -> None:
        _, email = sign_up(cookies_harness, "cookie-posture")
        cookies = posture_sign_in(cookies_harness, email)
        names = [cookie.name for cookie in cookies]
        session = the_posture_cookie(cookies)
        # RFC 6265 section 5.2.3: a user agent ignores a leading dot, so `.harness.test` is the
        # same scope; the comparison must not fail on that spelling alone.
        domain = (session.attribute("domain") or "").lower().removeprefix(".")

        assert [name for name in names if name.endswith(SESSION_TOKEN_SUFFIX)] == [POSTURE_COOKIE]
        assert COOKIE_NAME not in names
        assert SESSION_COOKIE not in names
        assert session.value, "the session cookie is empty"
        assert session.flag("secure")
        assert session.flag("httponly")
        assert session.attribute("path") == "/"
        assert (session.attribute("samesite") or "").lower() == "lax"
        assert domain == POSTURE_DOMAIN
        posture_sign_out(cookies_harness, session.value)


class TestModeA:
    @pytest.mark.anyio
    async def test_the_live_cookie_authenticates_until_upstream_signs_it_out(
        self, cookies_harness: str, engine: AsyncEngine
    ) -> None:
        """`secure_cookies` is left at its default: the bridge's default meets a real server."""
        user_id, value = fresh_session(cookies_harness, "posture-mode-a")
        verifier = cookie_verifier(engine, cookie_name=COOKIE_NAME)

        before = await answered(verifier, POSTURE_COOKIE, value)
        posture_sign_out(cookies_harness, value)
        after = await answered(verifier, POSTURE_COOKIE, value)
        upstream_after = await upstream_user_id(cookies_harness, POSTURE_COOKIE, value)

        assert before.status_code == 200, response_note(before)
        assert before.json()["id"] == user_id
        assert upstream_after is None
        assert after.status_code == 401


class TestModeC:
    @pytest.mark.anyio
    async def test_the_live_cookie_is_accepted_until_upstream_signs_it_out(
        self, cookies_harness: str
    ) -> None:
        """Mode C forwards the cookie under the name the browser sent; upstream reads only this
        one, so an acceptance here is upstream's own answer for the production name."""
        user_id, value = fresh_session(cookies_harness, "posture-mode-c")

        async with HttpxTransport() as transport:
            verifier = remote_verifier(cookies_harness, transport, cookie_name=COOKIE_NAME)
            before = await answered(verifier, POSTURE_COOKIE, value)
            posture_sign_out(cookies_harness, value)
            after = await answered(verifier, POSTURE_COOKIE, value)
            credential = verifier.extract(connection(cookie=f"{POSTURE_COOKIE}={value}"))
            assert credential is not None
            with pytest.raises(InvalidCredential) as refused:
                await verifier.verify(credential, User)

        assert before.status_code == 200, response_note(before)
        assert before.json()["id"] == user_id
        assert after.status_code == 401
        assert NO_SESSION in refused.value.reason, "the 401 must be upstream's answer"


class TestExactlyOneName:
    @pytest.mark.anyio
    @pytest.mark.parametrize("wrong_name", WRONG_NAMES)
    async def test_the_value_under_a_wrong_name_is_refused_here_and_upstream(
        self, cookies_harness: str, build_verifier: BuildVerifier, wrong_name: str
    ) -> None:
        """The same live value: accepted under the server's name (the control), and refused under
        each other name by the verifier configured for this server and by upstream itself."""
        user_id, value = fresh_session(cookies_harness, "posture-wrong-name")
        verifier = build_verifier(cookie_name=COOKIE_NAME)

        right = await answered(verifier, POSTURE_COOKIE, value)
        wrong = await answered(verifier, wrong_name, value)
        wrong_is_read = reads(verifier, wrong_name, value)
        upstream_right = await upstream_user_id(cookies_harness, POSTURE_COOKIE, value)
        upstream_wrong = await upstream_user_id(cookies_harness, wrong_name, value)
        posture_sign_out(cookies_harness, value)

        # Bare names only: a failing `assert not reads(..., value)` prints its arguments.
        assert right.status_code == 200, response_note(right)
        assert upstream_right == user_id
        assert not wrong_is_read
        assert wrong.status_code == 401
        assert upstream_wrong is None

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "options",
        [{"cookie_name": COOKIE_NAME, "secure_cookies": False}, {}],
        ids=["plain-name", "default-name"],
    )
    async def test_a_verifier_configured_for_another_name_refuses_the_real_cookie(
        self, cookies_harness: str, build_verifier: BuildVerifier, options: dict[str, Any]
    ) -> None:
        """The reverse: `secure_cookies=False` reads only `harness.session_token`, and the default
        `cookie_name` reads only `__Secure-better-auth.session_token`. Neither is this server's."""
        _, value = fresh_session(cookies_harness, "posture-other-name")
        control = build_verifier(cookie_name=COOKIE_NAME)
        verifier = build_verifier(**options)

        accepted = await answered(control, POSTURE_COOKIE, value)
        refused = await answered(verifier, POSTURE_COOKIE, value)
        real_is_read = reads(verifier, POSTURE_COOKIE, value)
        posture_sign_out(cookies_harness, value)

        assert accepted.status_code == 200, response_note(accepted)
        assert not real_is_read
        assert refused.status_code == 401
