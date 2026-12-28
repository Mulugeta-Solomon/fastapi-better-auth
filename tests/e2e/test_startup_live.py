"""What start-up proves against real servers, with nobody signed in: `prepare()` of Mode A and B.

Mode A makes one lookup with a made-up token. A Postgres role without `SELECT` on `user` passes
`connect()`, since the schema is read from the catalog, and is stopped by that lookup. A Redis user
who may read sessions but not the revocation times is stopped by the second `GET`, which a lookup
makes only once a session was found. Mode B fetches the key set the server really publishes.

Roles and Redis users are made for each test under random names and dropped however it ends.
Asyncio only: asyncpg and redis-py drive the event loop directly.
"""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator, Mapping
from typing import Any

import httpx
import pytest

from fastapi_better_auth import (
    BetterAuth,
    ConfigurationError,
    HttpxTransport,
    SharedSecret,
    TransportResponse,
    User,
)
from tests.skips import build_predates, unimportable

from .conftest import HARNESS_SECRET, POSTGRES_URL, REDIS_URL, SESSION_COOKIE
from .response_note import response_note
from .roles import READ_BOTH, READ_SESSION_ONLY, engine_as, login_granted

try:
    # Post-0.1.0 names belong under the guard: the published-wheel lane must skip, not raise.
    from fastapi_better_auth import (
        CookieVerifier,
        CsrfDisabled,
        JwtVerifier,
        RedisSessionStore,
        SqlAlchemySessionStore,
    )
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no cookie mode",
    )

if not hasattr(CookieVerifier, "prepare"):
    build_predates("this build of fastapi-better-auth-bridge proves no store at start-up")

import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.e2e

A_SESSION = "?" * 32
"""An ACL key pattern: a token is 32 characters, and a revocation time's key is longer."""
A_REVOCATION_TIME = "revoked-sessions-before-*"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def mode_a(store: Any) -> BetterAuth:
    verifier = CookieVerifier(
        secret=SharedSecret(HARNESS_SECRET),
        store=store,
        csrf=CsrfDisabled(reason="these tests start an application and serve no request"),
        secure_cookies=False,
    )
    return BetterAuth(verifiers=[verifier])


async def stopped(auth: BetterAuth) -> str:
    with pytest.raises(ConfigurationError) as caught:
        await auth.startup()
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    return str(caught.value)


@pytest.mark.anyio
async def test_a_role_that_may_read_both_tables_starts(harness: str) -> None:
    async with login_granted(READ_BOTH) as login, engine_as(login) as engine:
        await mode_a(SqlAlchemySessionStore(engine=engine)).startup()


@pytest.mark.anyio
async def test_a_role_without_the_grant_on_user_is_stopped_where_connect_passes(
    harness: str,
) -> None:
    async with login_granted(READ_SESSION_ONLY) as login, engine_as(login) as engine:
        store = SqlAlchemySessionStore(engine=engine)
        await store.connect()
        message = await stopped(mode_a(store))
        named = login.password in message or login.name in message

    assert "in its SqlAlchemySessionStore during startup" in message
    assert "SQLSTATE 42501" in message
    assert not named, "the role's name or password is in the error"


@pytest.mark.anyio
async def test_a_statement_timeout_on_an_engine_in_autocommit_is_stopped(harness: str) -> None:
    """Built so, the engine's options do not say it: only the read of the schema finds it out."""
    engine = create_async_engine(POSTGRES_URL, isolation_level="AUTOCOMMIT")
    try:
        store = SqlAlchemySessionStore(engine=engine, statement_timeout=3)
        message = await stopped(mode_a(store))
    finally:
        await engine.dispose()

    assert (
        "statement_timeout cannot bound this engine's statements: it runs in AUTOCOMMIT" in message
    )


@pytest.fixture
async def redis_user(redis_harness: str) -> AsyncIterator[Any]:
    """Makes a client of a Redis user who may `GET` the keys of the patterns it is given."""
    name, password = f"wp140_{secrets.token_hex(8)}", secrets.token_hex(24)
    owner: Any = aioredis.from_url(REDIS_URL)
    client = aioredis.from_url(REDIS_URL, username=name, password=password)

    async def allowed(*patterns: str) -> aioredis.Redis:
        rules = ("reset", "on", f">{password}", "+@connection", "+get")
        await owner.execute_command("ACL", "SETUSER", name, *rules, *[f"~{p}" for p in patterns])
        return client

    try:
        yield allowed
    finally:
        try:
            await client.aclose()
        finally:
            try:
                await owner.execute_command("ACL", "DELUSER", name)
            finally:
                await owner.aclose()


@pytest.mark.anyio
async def test_a_redis_user_who_may_read_both_keys_starts(redis_user: Any) -> None:
    client = await redis_user(A_SESSION, A_REVOCATION_TIME)

    await mode_a(RedisSessionStore(client=client)).startup()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("allowed", "said"),
    [
        (A_REVOCATION_TIME, "could not look a session up in its RedisSessionStore"),
        (A_SESSION, "could not read a revocation time (revoked-sessions-before-<userId>)"),
    ],
    ids=["no session key", "no revocation time"],
)
async def test_a_redis_user_without_one_of_the_keys_is_stopped(
    redis_user: Any, allowed: str, said: str
) -> None:
    client = await redis_user(allowed)

    message = await stopped(mode_a(RedisSessionStore(client=client)))

    assert said in message
    assert "(NoPermissionError)" in message


class Counted:
    """`HttpxTransport`, its fetches counted, and sent to another path of the server if told to."""

    def __init__(self, inner: HttpxTransport, *, suffix: str = "") -> None:
        self._inner = inner
        self._suffix = suffix
        self.calls = 0

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int
    ) -> TransportResponse:
        self.calls += 1
        return await self._inner.get(f"{url}{self._suffix}", headers=headers, max_bytes=max_bytes)

    async def post(self, url: str, **options: Any) -> TransportResponse:
        raise AssertionError("the key set is fetched with GET")


@pytest.fixture
def live_token(harness: str, signed_in: dict[str, str]) -> str:
    response = httpx.get(f"{harness}/api/auth/token", cookies={SESSION_COOKIE: signed_in["cookie"]})
    assert response.status_code == 200, response_note(response)
    token: str = response.json()["token"]
    return token


@pytest.mark.anyio
async def test_the_first_live_token_finds_the_key_set_that_start_up_fetched(
    harness: str, live_token: str
) -> None:
    async with HttpxTransport() as inner:
        transport = Counted(inner)
        verifier = JwtVerifier(base_url=harness, transport=transport)
        await BetterAuth(verifiers=[verifier]).startup()
        assert transport.calls == 1, "start-up fetched it"
        session = await verifier.verify(live_token, User)

    assert session.user.id
    assert transport.calls == 1


@pytest.mark.anyio
async def test_an_address_that_serves_no_key_set_is_stopped(harness: str) -> None:
    async with HttpxTransport() as inner:
        transport = Counted(inner, suffix="-nowhere")
        verifier = JwtVerifier(base_url=harness, transport=transport)
        message = await stopped(BetterAuth(verifiers=[verifier]))

    assert f"jwks answered 404 from {harness}/api/auth/jwks" in message


@pytest.mark.anyio
async def test_a_server_that_signs_with_another_algorithm_is_stopped(harness: str) -> None:
    async with HttpxTransport() as transport:
        verifier = JwtVerifier(base_url=harness, transport=transport, algorithms=("RS256",))
        message = await stopped(BetterAuth(verifiers=[verifier]))

    assert "it offers EdDSA, and algorithms= accepts RS256" in message
