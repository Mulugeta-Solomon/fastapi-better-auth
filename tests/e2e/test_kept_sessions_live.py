"""`preserveSessionInDatabase`, live: what `docs/stores.md` says of the rows Better Auth keeps.

`auth-preserve` runs `secondaryStorage`, `storeSessionInDatabase: true` and
`preserveSessionInDatabase: true`, so it keeps the database row of a session that ended. Each case
signs a fresh user in, ends the session and then holds one sentence of the page to what the running
server left behind. Unlike the Redis differentials, these name versions: the page does, and a
server that changes what it does with a kept row has to turn a case red.

Four ends are driven: `sign-out` and `revoke-session`, which end one session, and
`revoke-sessions`, which ends every session of a user, sent once by the session looked at and once
by another one of its user. A case whose row is gone fails: it would prove nothing about a kept one.

Every verdict is bound to a bare name before it is asserted, and no message carries a cookie, a
token or a document (`redis_sessions.py` says why). Asyncio only: asyncpg and redis-py drive the
event loop directly.
"""

from __future__ import annotations

import datetime as dt
import inspect
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import cast

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from fastapi_better_auth import SharedSecret
from tests.skips import build_predates, unimportable

from .conftest import HARNESS_SECRET, PASSWORD, POSTGRES_URL, REDIS_URL, raw_token, sign_in, sign_up
from .redis_sessions import upstream_accepts

try:
    # Every name added after 0.1.0 belongs in here, not above: the canary's published-wheel leg
    # installs the last release, and one unguarded post-release import kills the lane.
    from fastapi_better_auth import (
        CookieVerifier,
        CsrfDisabled,
        HttpxTransport,
        RedisSessionStore,
        RemoteVerifier,
        SqlAlchemySessionStore,
    )

    from .kept_sessions import (
        ENDS,
        Session,
        Version,
        database_now,
        kept_expiry,
        promised,
        remote_accepts,
        row_fate,
        server_version,
        sql_store_accepts,
    )
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no stores or remote mode",
    )

if not all(
    "secure_cookies" in inspect.signature(verifier.__init__).parameters
    for verifier in (CookieVerifier, RemoteVerifier)
):
    build_predates(
        "this build of fastapi-better-auth-bridge predates secure_cookies (added after 0.2.0)"
    )

pytestmark = pytest.mark.e2e

CSRF_REASON = "a direct verify carries no unsafe method; the rung is unit-tested"
NO_ROW = "the server keeps no row for this session, so this case would prove nothing"
NOT_ENDED = "the control: Redis still holds the session, so it did not end"
FAR_AHEAD = dt.timedelta(hours=1)
"""A new session expires days ahead, far from any moment at which the case can end it."""


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def engine(preserve_harness: str) -> AsyncIterator[AsyncEngine]:
    # The statements here are keyed by the raw token, so an error must not print its parameters.
    built = create_async_engine(POSTGRES_URL, hide_parameters=True)
    try:
        yield built
    finally:
        await built.dispose()


@pytest.fixture
async def redis_store(preserve_harness: str) -> AsyncIterator[RedisSessionStore]:
    async with RedisSessionStore(url=REDIS_URL) as built:
        yield built


def sql_verifier(engine: AsyncEngine) -> CookieVerifier:
    """Mode A over the SQL store, which the page says not to use with this option."""
    return CookieVerifier(
        secret=SharedSecret(HARNESS_SECRET),
        store=SqlAlchemySessionStore(engine=engine),
        csrf=CsrfDisabled(reason=CSRF_REASON),
        secure_cookies=False,
    )


async def remote_verdict(base: str, cookie: str) -> bool:
    async with HttpxTransport() as transport:
        verifier = RemoteVerifier(
            base_url=base,
            csrf=CsrfDisabled(reason=CSRF_REASON),
            transport=transport,
            secure_cookies=False,
        )
        return await remote_accepts(verifier, cookie)


async def redis_holds(store: RedisSessionStore, token: str) -> bool:
    return await store.fetch_session_by_token(token) is not None


@dataclass(frozen=True)
class Kept:
    """One ended session: what each reader said while it lived, and its row on both sides."""

    base: str
    session: Session
    version: Version
    redis_before: bool
    sql_before: bool
    remote_before: bool
    signed_in: dt.datetime
    """The row's `expiresAt` while the session lived."""
    kept: dt.datetime
    """The row's `expiresAt` once it ended."""
    before: dt.datetime
    after: dt.datetime
    """The database's clock on either side of the end."""
    redis_after: bool
    """Whether Redis still held the session once it ended."""


@pytest.fixture(params=tuple(ENDS))
async def kept(
    request: pytest.FixtureRequest,
    preserve_harness: str,
    engine: AsyncEngine,
    redis_store: RedisSessionStore,
) -> Kept:
    """A fresh user's session, read by everything, then ended one way."""
    version = server_version(preserve_harness)
    _, email = sign_up(preserve_harness, "kept")
    cookie = sign_in(preserve_harness, email, PASSWORD)
    session = Session(email=email, cookie=cookie, token=raw_token(cookie))
    signed_in = await kept_expiry(engine, session.token)
    assert signed_in is not None, NO_ROW
    redis_before = await redis_holds(redis_store, session.token)
    sql_before = await sql_store_accepts(sql_verifier(engine), session.cookie)
    remote_before = await remote_verdict(preserve_harness, session.cookie)

    before = await database_now(engine)
    ENDS[cast("str", request.param)](preserve_harness, session)
    after = await database_now(engine)

    redis_after = await redis_holds(redis_store, session.token)
    left = await kept_expiry(engine, session.token)
    assert left is not None, NO_ROW
    return Kept(
        base=preserve_harness,
        session=session,
        version=version,
        redis_before=redis_before,
        sql_before=sql_before,
        remote_before=remote_before,
        signed_in=signed_in,
        kept=left,
        before=before,
        after=after,
        redis_after=redis_after,
    )


def named(version: Version) -> str:
    return "better-auth " + ".".join(str(part) for part in version)


class TestAKeptSession:
    @pytest.mark.anyio
    async def test_the_row_is_kept_and_its_expiry_is_what_the_page_says_for_the_version(
        self, kept: Kept
    ) -> None:
        """Before 1.7.0 the row is left as it was; from 1.7.0 its `expiresAt` is set to the moment
        the session ended."""
        fate = row_fate(kept.signed_in, kept.kept, kept.before, kept.after)

        assert not kept.redis_after, NOT_ENDED
        assert kept.signed_in > kept.after + FAR_AHEAD, "the control: the new session was short"
        assert fate == promised(kept.version).row, (
            f"{named(kept.version)}: the kept row's expiresAt was {fate}"
        )

    @pytest.mark.anyio
    async def test_the_redis_store_misses_it_on_every_version(
        self, kept: Kept, redis_store: RedisSessionStore
    ) -> None:
        held = await redis_holds(redis_store, kept.session.token)

        assert kept.redis_before, "the control: Redis did not hold the session while it lived"
        assert not held, f"{named(kept.version)}: Redis still holds the ended session"

    @pytest.mark.anyio
    async def test_a_sql_store_accepts_it_before_1_7_0_which_is_why_not_to_use_one(
        self, kept: Kept, engine: AsyncEngine
    ) -> None:
        """The page's "do not use a SQL store": before 1.7.0 the ended session's cookie is still
        accepted from the kept row, until that row's `expiresAt`. From 1.7.0 it is refused."""
        accepted = await sql_store_accepts(sql_verifier(engine), kept.session.cookie)

        assert not kept.redis_after, NOT_ENDED
        assert kept.sql_before, "the control: the SQL store refused the session while it lived"
        assert accepted == promised(kept.version).sql_store_accepts, (
            f"{named(kept.version)}: the SQL store {'accepts' if accepted else 'refuses'} the"
            " ended session"
        )

    @pytest.mark.anyio
    async def test_the_remote_verifier_refuses_it_from_1_5_6(self, kept: Kept) -> None:
        """Better Auth decides from its secondary storage, so from 1.5.6 its own answer and
        `RemoteVerifier`'s are a refusal; older versions accept the session themselves. No lane runs
        a version older than 1.6.30, so `tests/test_kept_sessions.py` alone holds that half."""
        remote = await remote_verdict(kept.base, kept.session.cookie)
        upstream = upstream_accepts(kept.base, kept.session.cookie, kept.session.token)
        expected = promised(kept.version).upstream_accepts

        assert not kept.redis_after, NOT_ENDED
        assert kept.remote_before, "the control: the session was refused while it lived"
        assert upstream == expected, (
            f"{named(kept.version)}: get-session {'accepts' if upstream else 'refuses'} the ended"
            " session"
        )
        assert remote == expected, (
            f"{named(kept.version)}: RemoteVerifier {'accepts' if remote else 'refuses'} the ended"
            " session"
        )
