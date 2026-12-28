"""Sessions Better Auth stored in a real MySQL, read back through each SQL store's own driver.

Both servers of the MySQL harness. `auth-mysql` is the setup `docs/stores.md` describes: the process
runs with `TZ=UTC`, and `mysql2`'s `timezone` option is left out. `auth-mysql-serial` runs nine hours
ahead of UTC with that option set to `"Z"`, and its ids are integers the database generates.
"""

from __future__ import annotations

import hmac
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import httpx
import pytest
from sqlalchemy import Engine

from fastapi_better_auth import User, parse_user
from tests.skips import unimportable

from .conftest import (
    PASSWORD,
    SESSION_COOKIE,
    MysqlServer,
    raw_token,
    sign_in,
    sign_out,
    sign_up,
)
from .response_note import response_note

try:
    from .mysql_harness import DRIVERS, ConnectionCount, Store, answer, store_on, sync_engine
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

pytestmark = pytest.mark.mysql

SESSION_LIFETIME = timedelta(days=7)
"""Better Auth's default `session.expiresIn`; the harness does not set it."""
CLOCK_TOLERANCE = timedelta(minutes=1)
"""Between this machine's clock and the containers', and for the calls in between."""


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture(params=DRIVERS)
def driver(request: pytest.FixtureRequest) -> str:
    return cast("str", request.param)


@pytest.fixture
async def store(mysql_server: MysqlServer, driver: str) -> AsyncIterator[Store]:
    """The driver's store on this server's database, over a pool of one connection."""
    async with store_on(driver, mysql_server.database, pool_size=1, max_overflow=0) as built:
        yield built


@pytest.fixture
def observer(mysql_server: MysqlServer) -> Iterator[Engine]:
    with sync_engine(mysql_server.database) as engine:
        yield engine


@pytest.fixture
def signed_in_user(mysql_server: MysqlServer) -> tuple[str, str, str]:
    """A new user with a live session: its id, its email and its session cookie."""
    user_id, email = sign_up(mysql_server.base, "mysql")
    return user_id, email, sign_in(mysql_server.base, email, PASSWORD)


def upstream_session(base: str, cookie: str) -> dict[str, Any]:
    """The `session` Better Auth itself answers for this cookie. It holds the token."""
    response = httpx.get(
        f"{base}/api/auth/get-session?disableRefresh=true", cookies={SESSION_COOKIE: cookie}
    )
    assert response.status_code == 200, response_note(response)
    document: object = response.json()
    assert isinstance(document, dict), "Better Auth answered no session for a live cookie"
    return cast("dict[str, dict[str, Any]]", document)["session"]


def moment(text: str) -> datetime:
    """A date as Better Auth's JSON writes it. Python 3.10 reads no trailing `Z`."""
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


@pytest.mark.anyio
async def test_a_session_better_auth_stored_is_read_back_whole(
    mysql_server: MysqlServer, store: Store, signed_in_user: tuple[str, str, str]
) -> None:
    user_id, email, cookie = signed_in_user
    token = raw_token(cookie)
    upstream_id = upstream_session(mysql_server.base, cookie)["id"]

    record = await store.fetch_session_by_token(token)

    assert record is not None, "the store did not find a live session"
    # A bool: a failing `record.token == token` would print both live tokens.
    same_token = hmac.compare_digest(record.token, token)
    assert same_token, "the record is not the session the token names"
    assert (record.id, record.user_id) == (upstream_id, user_id)
    assert record.impersonated_by is None
    assert record.user is not None
    assert record.user.id == user_id
    assert record.user.banned is False
    assert record.user.ban_expires is None
    assert record.user.payload["emailVerified"] is False
    assert parse_user(User, record.user.payload).email == email
    stamps = [record.expires_at, record.payload["createdAt"], record.user.payload["createdAt"]]
    assert [stamp.utcoffset() for stamp in stamps] == [timedelta(0)] * len(stamps)


@pytest.mark.anyio
async def test_a_sign_out_is_a_miss_on_the_next_lookup_over_the_same_connection(
    mysql_server: MysqlServer,
    store: Store,
    observer: Engine,
    signed_in_user: tuple[str, str, str],
) -> None:
    """At MySQL's default isolation a transaction keeps reading what its first read saw. The store
    ends its transaction with each lookup, so a connection from the pool starts afresh. One
    connection is opened for all of it, or the second lookup would prove nothing."""
    assert answer(observer, "select @@transaction_isolation") == [("REPEATABLE-READ",)]
    connections = ConnectionCount(store)
    _user_id, _email, cookie = signed_in_user
    token = raw_token(cookie)
    found = await store.fetch_session_by_token(token) is not None

    sign_out(mysql_server.base, cookie)
    missed = await store.fetch_session_by_token(token) is None

    assert found, "the store did not find a live session"
    assert missed, "the session was still found after upstream signed it out"
    assert connections.opened == 1


@pytest.mark.anyio
async def test_the_stored_times_are_the_moments_better_auth_meant(
    mysql_server: MysqlServer, store: Store, signed_in_user: tuple[str, str, str]
) -> None:
    """The column has no zone, so a time written in another one would be hours off here, and a
    fraction the column or the driver dropped would differ from Better Auth's own answer."""
    _user_id, _email, cookie = signed_in_user
    upstream = upstream_session(mysql_server.base, cookie)
    now = datetime.now(timezone.utc)

    record = await store.fetch_session_by_token(raw_token(cookie))

    assert record is not None, "the store did not find a live session"
    assert abs(record.expires_at - (now + SESSION_LIFETIME)) < CLOCK_TOLERANCE
    assert abs(record.payload["createdAt"] - now) < CLOCK_TOLERANCE
    assert record.expires_at == moment(upstream["expiresAt"])
    assert record.payload["createdAt"] == moment(upstream["createdAt"])
