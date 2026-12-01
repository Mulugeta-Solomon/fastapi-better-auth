"""Mode A against the real thing: a cookie this repository did not sign, in both topologies.

The unit lane proves the pipeline against vectors and a fake store. This lane closes the gap that
leaves - a cookie issued by a running Better Auth, carried through a real FastAPI request, and
verified against the session the same server wrote, in Postgres (`:3100`) and in Redis (`:3101`).
The revocation test is the headline: signing out on the Node side must make the very next request
401, in both topologies, because that is the property upstream's own `findSession()` cannot give
Mode B.

Composition is proven too: `BetterAuth(verifiers=[JwtVerifier(...), CookieVerifier(...)])` accepts a
bearer alone, a cookie alone, refuses both at once as `AmbiguousCredentials`, and publishes both
security schemes so `/docs` can Authorize with either.

Asyncio only: asyncpg and redis-py drive the event loop directly, so there is no trio leg.
"""

from __future__ import annotations

import inspect
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from fastapi_better_auth import (
    BetterAuth,
    HttpxTransport,
    Session,
    SharedSecret,
    User,
)
from fastapi_better_auth._internal.jwt_verifier import JwtVerifier
from tests.fakes import session_app
from tests.skips import build_predates, unimportable

from .conftest import (
    HARNESS_SECRET,
    POSTGRES_URL,
    REDIS_URL,
    SEED_EMAIL,
    SEED_PASSWORD,
    SESSION_COOKIE,
    sign_in,
    sign_out,
)
from .cookie_scheme import cookie_scheme
from .response_note import response_note

try:
    # Every name Mode A added after 0.1.0 belongs in here, not above: the canary's
    # published-wheel leg installs the last release, and one unguarded post-release import
    # raises before this guard is reached, killing the lane it exists to keep green.
    from fastapi_better_auth import (
        CsrfDisabled,
        OriginCheck,
        RedisSessionStore,
        SqlAlchemySessionStore,
    )
    from fastapi_better_auth._internal.cookie_verifier import CookieVerifier
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no cookie mode",
    )

if "secure_cookies" not in inspect.signature(CookieVerifier.__init__).parameters:
    # Added after 0.2.0 (the audit's cookie-name hardening). A wheel whose CookieVerifier predates
    # it cannot run this module; the honest answer is the same skip as a missing name, not a TypeError.
    build_predates(
        "this build of fastapi-better-auth-bridge predates secure_cookies (added after 0.2.0)"
    )

pytestmark = pytest.mark.e2e

BEARER_SCHEME = "BetterAuthBearer"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def secret() -> SharedSecret:
    return SharedSecret(HARNESS_SECRET)


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    built = create_async_engine(POSTGRES_URL)
    yield built
    await built.dispose()


def cookie_header(cookie: str) -> dict[str, str]:
    """The raw Cookie header the verifier reads - not httpx's cookie jar, which re-encodes."""
    return {"Cookie": f"{SESSION_COOKIE}={cookie}"}


async def drive(app: Any, **request: Any) -> httpx.Response:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://bridge"
    ) as client:
        return await client.get("/required", **request)


class TestPostgresTopology:
    @pytest.mark.anyio
    async def test_a_live_cookie_authenticates_a_real_route(
        self, harness: str, secret: SharedSecret, engine: AsyncEngine
    ) -> None:
        cookie = sign_in(harness, SEED_EMAIL, SEED_PASSWORD)
        store = SqlAlchemySessionStore(engine=engine)
        await store.connect()
        auth = BetterAuth(
            verifiers=[
                CookieVerifier(
                    secret=secret,
                    store=store,
                    csrf=CsrfDisabled(reason="a GET carries no CSRF risk; the rung is unit-tested"),
                    secure_cookies=False,
                )
            ]
        )
        app = session_app(auth)

        authorized = await drive(app, headers=cookie_header(cookie))
        anonymous = await drive(app)

        assert authorized.status_code == 200, response_note(authorized)
        assert authorized.json()["id"]
        assert anonymous.status_code == 401
        sign_out(harness, cookie)

    @pytest.mark.anyio
    async def test_signing_out_upstream_makes_the_next_request_401(
        self, harness: str, secret: SharedSecret, engine: AsyncEngine
    ) -> None:
        """Revocation, end to end: the same cookie that authenticated a moment ago is refused once
        the Node side has deleted the row - which is exactly what a JWT cannot honour until it
        expires."""
        cookie = sign_in(harness, SEED_EMAIL, SEED_PASSWORD)
        store = SqlAlchemySessionStore(engine=engine)
        auth = BetterAuth(
            verifiers=[
                CookieVerifier(
                    secret=secret,
                    store=store,
                    csrf=CsrfDisabled(reason="GET, unit-tested rung"),
                    secure_cookies=False,
                )
            ]
        )
        app = session_app(auth)
        assert (await drive(app, headers=cookie_header(cookie))).status_code == 200

        sign_out(harness, cookie)

        assert (await drive(app, headers=cookie_header(cookie))).status_code == 401


class TestRedisTopology:
    @pytest.fixture
    async def redis_store(self) -> AsyncIterator[RedisSessionStore]:
        async with RedisSessionStore(url=REDIS_URL) as built:
            yield built

    @pytest.mark.anyio
    async def test_a_live_cookie_authenticates_from_the_raw_token_key(
        self, redis_harness: str, secret: SharedSecret, redis_store: RedisSessionStore
    ) -> None:
        cookie = sign_in(redis_harness, SEED_EMAIL, SEED_PASSWORD)
        auth = BetterAuth(
            verifiers=[
                CookieVerifier(
                    secret=secret,
                    store=redis_store,
                    csrf=CsrfDisabled(reason="GET, unit-tested rung"),
                    secure_cookies=False,
                )
            ]
        )
        app = session_app(auth)

        authorized = await drive(app, headers=cookie_header(cookie))

        assert authorized.status_code == 200, response_note(authorized)
        assert authorized.json()["id"]
        sign_out(redis_harness, cookie)

    @pytest.mark.anyio
    async def test_signing_out_upstream_makes_the_next_request_401(
        self, redis_harness: str, secret: SharedSecret, redis_store: RedisSessionStore
    ) -> None:
        """The Redis leg of revocation: sign-out deletes the key, and there is nowhere else to
        look - the defining property of the secondary-storage topology."""
        cookie = sign_in(redis_harness, SEED_EMAIL, SEED_PASSWORD)
        auth = BetterAuth(
            verifiers=[
                CookieVerifier(
                    secret=secret,
                    store=redis_store,
                    csrf=CsrfDisabled(reason="GET, unit-tested rung"),
                    secure_cookies=False,
                )
            ]
        )
        app = session_app(auth)
        assert (await drive(app, headers=cookie_header(cookie))).status_code == 200

        sign_out(redis_harness, cookie)

        assert (await drive(app, headers=cookie_header(cookie))).status_code == 401


class TestComposition:
    @pytest.fixture
    def live_token(self, harness: str, signed_in: dict[str, str]) -> str:
        response = httpx.get(
            f"{harness}/api/auth/token", cookies={SESSION_COOKIE: signed_in["cookie"]}
        )
        assert response.status_code == 200, response_note(response)
        token: str = response.json()["token"]
        return token

    def build(self, harness: str, secret: SharedSecret, engine: AsyncEngine, transport: Any) -> Any:
        return BetterAuth(
            verifiers=[
                JwtVerifier(base_url=harness, transport=transport),
                CookieVerifier(
                    secret=secret,
                    store=SqlAlchemySessionStore(engine=engine),
                    csrf=OriginCheck(allowed_origins=[harness]),
                    secure_cookies=False,
                ),
            ]
        )

    @pytest.mark.anyio
    async def test_bearer_alone_cookie_alone_and_both_at_once(
        self,
        harness: str,
        secret: SharedSecret,
        engine: AsyncEngine,
        signed_in: dict[str, str],
        live_token: str,
    ) -> None:
        cookie = signed_in["cookie"]
        async with HttpxTransport() as transport:
            app = session_app(self.build(harness, secret, engine, transport))
            bearer_only = await drive(app, headers={"Authorization": f"Bearer {live_token}"})
            cookie_only = await drive(app, headers=cookie_header(cookie))
            both = await drive(
                app,
                headers={"Authorization": f"Bearer {live_token}", **cookie_header(cookie)},
            )

        assert bearer_only.status_code == 200, response_note(bearer_only)
        assert cookie_only.status_code == 200, response_note(cookie_only)
        assert both.status_code == 400, "two credentials at once must be AmbiguousCredentials"
        assert bearer_only.json()["id"] == cookie_only.json()["id"]

    @pytest.mark.anyio
    async def test_the_document_publishes_both_schemes_ord(
        self, harness: str, secret: SharedSecret, engine: AsyncEngine
    ) -> None:
        """`/docs` can only offer an Authorize button when the document defines the scheme; both a
        bearer and an apiKey-in-cookie scheme must be published, and required on the route as an
        either/or."""
        async with HttpxTransport() as transport:
            app = session_app(self.build(harness, secret, engine, transport))
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://bridge"
            ) as client:
                document = (await client.get("/openapi.json")).json()
                docs = await client.get("/docs")

        cookie_key = cookie_scheme()
        schemes = document["components"]["securitySchemes"]
        assert schemes[BEARER_SCHEME]["type"] == "http"
        assert schemes[cookie_key]["type"] == "apiKey"
        assert schemes[cookie_key]["in"] == "cookie"
        assert schemes[cookie_key]["name"] == SESSION_COOKIE
        required = document["paths"]["/required"]["get"]["security"]
        named = {name for requirement in required for name in requirement}
        assert named == {BEARER_SCHEME, cookie_key}
        assert docs.status_code == 200


class TestCsrf:
    """`OriginCheck` against a live cookie: a cross-site write is a 403, decided before the store.

    The unit lane proves the rung in isolation; this proves it on the wire, with a cookie a real
    Better Auth signed, driven through a real FastAPI `POST` route. The same-origin request is the
    anti-vacuum control: it returns 200 only because the cookie, its signature and its stored session
    are all genuinely valid, so the cross-site 403 is the CSRF rung refusing and nothing else - not a
    broken cookie answering 401. CSRF runs before the signature and before the store is touched
    (the pinned pipeline order), so this is store-agnostic and one topology is the whole proof.
    """

    ALLOWED = "https://app.example.com"
    CROSS = "https://evil.example.com"

    def csrf_app(self, auth: BetterAuth) -> FastAPI:
        app = FastAPI()
        required = auth.current_session()

        async def write(session: Session[User] = Depends(required)) -> dict[str, Any]:
            return {"id": session.user.id}

        app.add_api_route("/write", write, methods=["POST"])
        return app

    async def post(self, app: FastAPI, origin: str | None, cookie: str) -> httpx.Response:
        request_headers = dict(cookie_header(cookie))
        if origin is not None:
            request_headers["Origin"] = origin
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://bridge"
        ) as client:
            return await client.post("/write", headers=request_headers)

    @pytest.mark.anyio
    async def test_a_cross_site_write_is_403_a_same_site_write_is_200(
        self, harness: str, secret: SharedSecret, engine: AsyncEngine
    ) -> None:
        cookie = sign_in(harness, SEED_EMAIL, SEED_PASSWORD)
        auth = BetterAuth(
            verifiers=[
                CookieVerifier(
                    secret=secret,
                    store=SqlAlchemySessionStore(engine=engine),
                    csrf=OriginCheck(allowed_origins=[self.ALLOWED]),
                    secure_cookies=False,
                )
            ]
        )
        app = self.csrf_app(auth)

        same_site = await self.post(app, self.ALLOWED, cookie)
        cross_site = await self.post(app, self.CROSS, cookie)
        no_origin = await self.post(app, None, cookie)

        assert same_site.status_code == 200, response_note(same_site)
        assert same_site.json()["id"]
        assert cross_site.status_code == 403, response_note(cross_site)
        assert cross_site.json() == {"detail": "Forbidden"}
        assert "www-authenticate" not in cross_site.headers
        assert no_origin.status_code == 403, response_note(no_origin)
        sign_out(harness, cookie)
