"""Revocations and bans on secondary storage, live: Mode A and upstream give the same answer.

With `secondaryStorage` (the Redis-profile server) Better Auth keeps each session as a
`{session, user}` document under its token, and Mode A reads it there through `RedisSessionStore`.
`test_redis_watermark_live.py` covers "revoke all sessions". This module covers the other ways a
session ends early on that server. Each case is a differential: build the state on the running
server, then ask Mode A (`CookieVerifier` over `RedisSessionStore`, which also runs the ban check)
and upstream's own `get-session`, and compare. No case names a Better Auth version.

- An admin ban deletes the user's sessions on every version, so both refuse.
- A key that outlived the ban is refused by both where the version writes
  `revoked-sessions-before-<userId>`, and accepted by both where it does not. Upstream refusing
  a session the bridge accepts never passes.
- "Revoke other sessions" and "revoke one session" delete one key at a time and write no
  watermark. The session left standing is accepted by both and the revoked one refused by both.
- A ban written straight to the database does not reach the document in Redis. The bridge judges
  the user that document carries, and the admin route's ban then refuses the session.

Each verdict is bound to a bare name before it is asserted. A failing operand, and the arguments
of a synchronous call inside one, would print a cookie or a session body into the CI log.
Asyncio only: redis-py and asyncpg drive the event loop directly.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import AsyncIterator, Iterator
from typing import NamedTuple

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from fastapi_better_auth import SessionRevoked, SharedSecret, User
from tests.fakes import connection
from tests.skips import build_predates, unimportable

from .conftest import (
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    HARNESS_SECRET,
    PASSWORD,
    POSTGRES_URL,
    REDIS_URL,
    SESSION_COOKIE,
    admin_post,
    harness_sql,
    headers,
    raw_token,
    sign_in,
    sign_out,
)
from .redis_sessions import Signed, gone, put_back, signed_in_session, upstream_accepts

try:
    # Every name added after 0.1.0 belongs in here, not above: the canary's published-wheel leg
    # installs the last release, and one unguarded post-release import kills the lane.
    from fastapi_better_auth import CookieVerifier, CsrfDisabled, RedisSessionStore

    from .stored_ban import document_admits
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

if "secure_cookies" not in inspect.signature(CookieVerifier.__init__).parameters:
    build_predates(
        "this build of fastapi-better-auth-bridge predates secure_cookies (added after 0.2.0)"
    )

import redis.asyncio as aioredis

pytestmark = pytest.mark.e2e

LIBRARY_LOGGER = "fastapi_better_auth"
CSRF_REASON = "a direct verify carries no unsafe method; the rung is unit-tested"
BAN_REASON = "conformance"
BAN_IN_DATABASE = (
    "UPDATE \"user\" SET banned = true, \"banReason\" = '{reason}' WHERE id = '{user_id}'"
)
UNBAN = (
    'UPDATE "user" SET banned = false, "banReason" = NULL, "banExpires" = NULL'
    " WHERE id = '{user_id}'"
)
BANNED_COLUMN = 'SELECT banned FROM "user" WHERE id = :user_id'
REVOKE_ONE = "revoke-session"
REVOKE_OTHERS = "revoke-other-sessions"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def redis_store(redis_harness: str) -> AsyncIterator[RedisSessionStore]:
    async with RedisSessionStore(url=REDIS_URL) as built:
        yield built


@pytest.fixture
async def raw(redis_harness: str) -> AsyncIterator[aioredis.Redis]:
    client = aioredis.from_url(REDIS_URL)
    try:
        yield client
    finally:
        await client.aclose()


@pytest.fixture
def verifier(redis_store: RedisSessionStore) -> CookieVerifier:
    """Mode A on the Redis server: the harness secret, the Redis store, the plain cookie name."""
    return CookieVerifier(
        secret=SharedSecret(HARNESS_SECRET),
        store=redis_store,
        csrf=CsrfDisabled(reason=CSRF_REASON),
        secure_cookies=False,
    )


@pytest.fixture
def admin(redis_harness: str) -> Iterator[str]:
    """The seed admin, signed in for one test and signed out again however it ends."""
    cookie = sign_in(redis_harness, ADMIN_EMAIL, ADMIN_PASSWORD)
    try:
        yield cookie
    finally:
        sign_out(redis_harness, cookie)


async def bridge_accepts(verifier: CookieVerifier, cookie: str) -> bool:
    """Whether Mode A accepts this cookie.

    Only `SessionRevoked` counts as a refusal: a missing or revoked session, or a banned user. Any
    other error propagates, so an outage or a bad signature never passes for a revocation."""
    credential = verifier.extract(connection(cookie=f"{SESSION_COOKIE}={cookie}"))
    assert credential is not None, "the verifier did not read the session cookie"
    try:
        await verifier.verify(credential, User)
    except SessionRevoked:
        return False
    return True


def verdict(accepts: bool) -> str:
    return "accepts" if accepts else "refuses"


def ban(base: str, user_id: str, admin: str) -> None:
    """The admin plugin's own ban: it sets `banned` and deletes the user's sessions."""
    resp = admin_post(base, "ban-user", {"userId": user_id, "banReason": BAN_REASON}, admin)
    assert resp.status_code == 200, f"ban-user answered {resp.status_code}"


def revoke(base: str, route: str, revoked_token: str, cookie: str) -> None:
    """`/revoke-session` names the session it ends; `/revoke-other-sessions` ends all but the
    caller's own. Either is sent from the session that is meant to survive."""
    body = {"token": revoked_token} if route == REVOKE_ONE else {}
    resp = httpx.post(
        f"{base}/api/auth/{route}",
        json=body,
        cookies={SESSION_COOKIE: cookie},
        headers=headers(base),
    )
    assert resp.status_code == 200, f"{route} answered {resp.status_code}"


async def banned_column(user_id: str) -> object:
    """The `banned` column of the user's database row, read beside the server."""
    engine = create_async_engine(POSTGRES_URL)
    try:
        async with engine.connect() as database:
            found = await database.execute(text(BANNED_COLUMN), {"user_id": user_id})
            return found.scalar()
    finally:
        await engine.dispose()


class TestAdminBan:
    @pytest.mark.anyio
    async def test_the_banned_session_is_refused_by_the_bridge_and_upstream(
        self,
        redis_harness: str,
        raw: aioredis.Redis,
        verifier: CookieVerifier,
        admin: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Fixed on every version: the ban deletes the user's keys, and 1.7.16 and later also
        write the watermark. Fails if either reader still answers the cookie after the delete."""
        signed = await signed_in_session(redis_harness, raw, "admin-ban")
        bridge_before = await bridge_accepts(verifier, signed.cookie)
        upstream_before = upstream_accepts(redis_harness, signed.cookie, signed.token)

        ban(redis_harness, signed.user_id, admin)
        await gone(raw, signed.token)
        # The bridge first: upstream's refusal path may clean up after itself.
        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            bridge = await bridge_accepts(verifier, signed.cookie)
        upstream = upstream_accepts(redis_harness, signed.cookie, signed.token)

        assert bridge_before, "the control: the bridge refused the session before any ban"
        assert upstream_before, "the control: upstream refused the session before any ban"
        assert not bridge, "the bridge accepts a session the admin route banned"
        assert not upstream, "upstream answers a session the admin route banned"
        assert caplog.records == [], [entry.getMessage() for entry in caplog.records]

    @pytest.mark.anyio
    async def test_a_key_that_outlived_the_ban_gets_upstreams_answer(
        self,
        redis_harness: str,
        raw: aioredis.Redis,
        verifier: CookieVerifier,
        admin: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Agreement only. Where the version writes the watermark both refuse the document put
        back; where it does not, the document still says `banned: false` and both accept. Fails
        if the two readers disagree, in either direction, or if reading it logged a warning."""
        signed = await signed_in_session(redis_harness, raw, "outlived-ban")
        bridge_before = await bridge_accepts(verifier, signed.cookie)
        upstream_before = upstream_accepts(redis_harness, signed.cookie, signed.token)
        try:
            ban(redis_harness, signed.user_id, admin)
            await gone(raw, signed.token)
            restored = await put_back(raw, signed)
            assert restored, "the surviving key was not put back"

            with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
                bridge = await bridge_accepts(verifier, signed.cookie)
            upstream = upstream_accepts(redis_harness, signed.cookie, signed.token)
        finally:
            await raw.delete(signed.token)

        assert bridge_before, "the control: the bridge refused the session before any ban"
        assert upstream_before, "the control: upstream refused the session before any ban"
        assert bridge == upstream, (
            f"upstream {verdict(upstream)} the surviving session and the"
            f" bridge {verdict(bridge)} it"
        )
        assert caplog.records == [], [entry.getMessage() for entry in caplog.records]


class TestSingleSessionRevocation:
    @pytest.mark.anyio
    @pytest.mark.parametrize("route", [REVOKE_OTHERS, REVOKE_ONE])
    async def test_the_session_left_standing_is_accepted_and_the_revoked_one_refused(
        self,
        redis_harness: str,
        raw: aioredis.Redis,
        verifier: CookieVerifier,
        caplog: pytest.LogCaptureFixture,
        route: str,
    ) -> None:
        """Fixed on every version: both routes delete one key at a time and write no watermark.
        Fails if the revoked session is still answered, or if the one that made the request is
        refused, which is what a watermark or a whole-user revocation would do."""
        kept = await signed_in_session(redis_harness, raw, "single-revocation")
        revoked = sign_in(redis_harness, kept.email, PASSWORD)
        revoked_token = raw_token(revoked)
        bridge_before = await bridge_accepts(verifier, revoked)
        upstream_before = upstream_accepts(redis_harness, revoked, revoked_token)

        revoke(redis_harness, route, revoked_token, kept.cookie)
        await gone(raw, revoked_token)
        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            bridge_kept = await bridge_accepts(verifier, kept.cookie)
            bridge_revoked = await bridge_accepts(verifier, revoked)
        upstream_kept = upstream_accepts(redis_harness, kept.cookie, kept.token)
        upstream_revoked = upstream_accepts(redis_harness, revoked, revoked_token)
        sign_out(redis_harness, kept.cookie)

        assert bridge_before, "the control: the bridge refused the second session at the start"
        assert upstream_before, "the control: upstream refused the second session at the start"
        assert bridge_kept, f"the bridge refuses the session {route} was sent from"
        assert upstream_kept, f"upstream refuses the session {route} was sent from"
        assert not bridge_revoked, f"the bridge accepts the session {route} ended"
        assert not upstream_revoked, f"upstream answers the session {route} ended"
        assert caplog.records == [], [entry.getMessage() for entry in caplog.records]


class DatabaseBan(NamedTuple):
    """What each reader saw once `banned = true` was written straight to the user's row."""

    column: object
    """The row's `banned` after the `UPDATE`: `True`, or the case proves nothing."""
    document_unchanged: bool
    """Whether the session's Redis document is byte-identical across the `UPDATE`."""
    document_admits: bool
    """`check_ban` on the user that document carries."""
    bridge: bool
    upstream: bool


async def ban_in_database(
    base: str, raw: aioredis.Redis, verifier: CookieVerifier, signed: Signed
) -> DatabaseBan:
    """Ban the user in Postgres only, then read the row, the document and both readers."""
    before = await raw.get(signed.token)
    harness_sql(BAN_IN_DATABASE.format(reason=BAN_REASON, user_id=signed.user_id))
    column = await banned_column(signed.user_id)
    after = await raw.get(signed.token)
    assert isinstance(after, bytes), "the session left secondary storage"
    # The bridge first: upstream's refusal path may clean up after itself.
    bridge = await bridge_accepts(verifier, signed.cookie)
    upstream = upstream_accepts(base, signed.cookie, signed.token)
    return DatabaseBan(column, after == before, document_admits(after), bridge, upstream)


class TestDatabaseDirectBan:
    @pytest.mark.anyio
    async def test_the_bridge_judges_the_stored_document_until_the_admin_route_bans(
        self,
        redis_harness: str,
        raw: aioredis.Redis,
        verifier: CookieVerifier,
        admin: str,
    ) -> None:
        """The bridge reads what the stored document says. A direct `UPDATE "user"` does not
        touch Redis, so the document still says `banned: false` (SECURITY.md). Fails if the
        bridge's verdict is not `check_ban` on that document's user, if upstream refuses what
        the bridge accepts, or if the admin route's ban that follows leaves either reader
        answering. The row is restored however the test ends."""
        signed = await signed_in_session(redis_harness, raw, "database-ban")
        bridge_before = await bridge_accepts(verifier, signed.cookie)
        upstream_before = upstream_accepts(redis_harness, signed.cookie, signed.token)
        try:
            seen = await ban_in_database(redis_harness, raw, verifier, signed)
            ban(redis_harness, signed.user_id, admin)
            await gone(raw, signed.token)
            bridge_after = await bridge_accepts(verifier, signed.cookie)
            upstream_after = upstream_accepts(redis_harness, signed.cookie, signed.token)
        finally:
            harness_sql(UNBAN.format(user_id=signed.user_id))

        assert bridge_before, "the control: the bridge refused the session before any ban"
        assert upstream_before, "the control: upstream refused the session before any ban"
        assert seen.column is True, "the database ban did not land, so this case proves nothing"
        assert seen.document_unchanged, "the database ban rewrote the session document in Redis"
        assert seen.bridge == seen.document_admits, "the bridge did not judge the document's user"
        assert seen.upstream or not seen.bridge, "upstream refuses a session the bridge accepts"
        assert not bridge_after, "the bridge accepts a session the admin route banned"
        assert not upstream_after, "upstream answers a session the admin route banned"
