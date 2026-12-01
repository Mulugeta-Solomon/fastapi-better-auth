"""The revocation watermark, live: the bridge and upstream answer the same, on every version.

"Revoke all sessions" deletes each session key and, since better-auth 1.7.16, also writes
`revoked-sessions-before-<userId>`. Upstream's own read refuses a session created before that
watermark even when its key is still in Redis - which is the state the watermark exists for: a
key that outlived the revocation (a failed delete, a replica, a refresh racing it).

Written as a differential, so it is true on every better-auth version without naming one: build
that state against the running Redis-profile server, then ask both readers. On a version with no
watermark both accept the surviving key; on 1.7.16+ both refuse it. What must never happen is
upstream refusing a session the bridge accepts. The plain case - revoke, and put nothing back -
is pinned beside it: both refuse.

Asyncio only: redis-py drives the event loop directly.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator

import httpx
import pytest

from tests.skips import unimportable

from .conftest import (
    PASSWORD,
    REDIS_URL,
    SESSION_COOKIE,
    headers,
    raw_token,
    sign_in,
)
from .redis_sessions import (
    gone,
    put_back,
    signed_in_session,
    upstream_accepts,
    watermark_written,
)
from .response_note import response_note

try:
    from fastapi_better_auth import RedisSessionStore
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

import redis.asyncio as aioredis

pytestmark = pytest.mark.e2e

LIBRARY_LOGGER = "fastapi_better_auth"
LABEL = "watermark"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def redis_store() -> AsyncIterator[RedisSessionStore]:
    async with RedisSessionStore(url=REDIS_URL) as built:
        yield built


@pytest.fixture
async def raw() -> AsyncIterator[aioredis.Redis]:
    client = aioredis.from_url(REDIS_URL)
    try:
        yield client
    finally:
        await client.aclose()


def revoke_all(base: str, cookie: str) -> None:
    resp = httpx.post(
        f"{base}/api/auth/revoke-sessions",
        json={},
        cookies={SESSION_COOKIE: cookie},
        headers=headers(base),
    )
    assert resp.status_code == 200, response_note(resp)


class TestRevokeAllSessions:
    @pytest.mark.anyio
    async def test_a_key_that_outlived_the_revocation_gets_upstreams_answer(
        self,
        redis_harness: str,
        redis_store: RedisSessionStore,
        raw: aioredis.Redis,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        signed = await signed_in_session(redis_harness, raw, LABEL)
        cookie, token = signed.cookie, signed.token
        assert await redis_store.fetch_session_by_token(token) is not None
        accepted_before = upstream_accepts(redis_harness, cookie, token)
        assert accepted_before
        try:
            revoke_all(redis_harness, cookie)
            await gone(raw, token)
            restored = await put_back(raw, signed)
            assert restored, "the surviving key was not put back"

            # The bridge first: upstream's refusal path may clean up after itself.
            with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
                bridge = await redis_store.fetch_session_by_token(token) is not None
            upstream = upstream_accepts(redis_harness, cookie, token)
            written = await watermark_written(raw, signed.user_id)
        finally:
            await raw.delete(token)

        # Pinned to what the server wrote, never to a version: "both accept" passes only where
        # it wrote no revocation time, and "both refuse" only where it wrote one.
        assert upstream != written, (
            f"upstream {'accepts' if upstream else 'refuses'} the surviving session, and Redis"
            f" holds {'a' if written else 'no'} revocation time for its user under the key name"
            " this test reads"
        )
        assert bridge == upstream, (
            f"upstream {'accepts' if upstream else 'refuses'} the surviving session and the"
            f" bridge {'accepts' if bridge else 'refuses'} it"
        )
        # A refusal for the right reason: revoked, not a watermark or createdAt it could not read.
        assert caplog.records == [], [entry.getMessage() for entry in caplog.records]

    @pytest.mark.anyio
    async def test_a_revocation_nothing_survived_is_refused_by_both(
        self, redis_harness: str, redis_store: RedisSessionStore, raw: aioredis.Redis
    ) -> None:
        signed = await signed_in_session(redis_harness, raw, LABEL)
        cookie, token = signed.cookie, signed.token

        revoke_all(redis_harness, cookie)
        await gone(raw, token)

        assert await redis_store.fetch_session_by_token(token) is None
        upstream = upstream_accepts(redis_harness, cookie, token)
        assert not upstream

    @pytest.mark.anyio
    async def test_a_sign_in_after_the_revocation_is_accepted_by_both(
        self,
        redis_harness: str,
        redis_store: RedisSessionStore,
        raw: aioredis.Redis,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The leg that proves the watermark is read rather than merely refused on: a reader that
        could not parse what upstream really writes would refuse this session too - and every
        session of this user, until the watermark's own TTL ran out."""
        signed = await signed_in_session(redis_harness, raw, LABEL)
        revoke_all(redis_harness, signed.cookie)
        await gone(raw, signed.token)

        fresh = sign_in(redis_harness, signed.email, PASSWORD)
        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            bridge = await redis_store.fetch_session_by_token(raw_token(fresh))
        upstream = upstream_accepts(redis_harness, fresh, raw_token(fresh))

        assert bridge is not None
        assert upstream
        assert caplog.records == [], [entry.getMessage() for entry in caplog.records]
