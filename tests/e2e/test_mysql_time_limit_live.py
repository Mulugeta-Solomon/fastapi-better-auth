"""MySQL's `max_execution_time` on a store's connections: what it ends, and what it does not.

The variable is set the way an application sets it, on every connection its engine opens. A second
client then holds the `session` table, so a lookup by token waits on the server, and the server's
own process list says so.

The limit ends a lookup that waits. It is a limit on `SELECT` alone. The store's read of the schema
sends none, so that read is not under it.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Iterator
from typing import cast

import anyio
import pytest
from sqlalchemy import Engine

from tests.skips import unimportable

from .conftest import MysqlServer, raw_token

try:
    from fastapi_better_auth import AuthServiceUnavailable, SyncStoreAdapter
    from tests.deadlines import every_slot_returned
    from tests.stores import StatementLog

    from .mysql_harness import (
        DRIVERS,
        ROOT,
        ConnectionCount,
        ask,
        fresh_session,
        refusal,
        store_on,
        sync_engine,
    )
    from .mysql_server_side import (
        BACKSTOP,
        ONE_CONNECTION,
        WAITS_FOR_THE_LOCK,
        Refusals,
        came_true,
        checked_out,
        connection_id,
        left_waiting,
        running,
        session_table_locked,
        settings,
    )
    from .sync_postgres import held, mentions, outages
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

pytestmark = pytest.mark.mysql

LIMIT = 1000
"""Milliseconds, the variable's own unit."""
LONGER_LIMIT = 3000
"""For the case that looks at the adapter between the caller's leaving and the limit."""
LOCK_WAIT = 3
"""Seconds. `lock_wait_timeout` limits every statement's wait for a table, whatever its kind."""
READ_LIMIT = "select @@session.max_execution_time"
QUERY_TIMEOUT = (3024, "HY000")
LOCK_WAIT_TIMEOUT = (1205, "HY000")
OUTAGE = [("OperationalError", "HY000")]
"""The driver's error class and the SQLSTATE that the store's one warning names."""
WRITE = "update `session` set `updatedAt` = `updatedAt` where false"
SLOW_DESCRIBE = "show columns from `session` where `Field` = 'id' and sleep(2) = 0"
"""`DESCRIBE` is this command without a condition. `SLEEP` answers 0 only when it ran its time."""


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture(params=DRIVERS)
def driver(request: pytest.FixtureRequest) -> str:
    return cast("str", request.param)


@pytest.fixture
def root(mysql_server: MysqlServer) -> Iterator[Engine]:
    with sync_engine(mysql_server.database, login=ROOT) as engine:
        yield engine


@pytest.fixture
def logs(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG, logger="fastapi_better_auth")
    return caplog


@pytest.mark.anyio
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_the_limit_ends_a_lookup_that_waits_and_its_connection_serves_the_next(
    mysql_server: MysqlServer, driver: str, root: Engine, logs: pytest.LogCaptureFixture
) -> None:
    """All on one connection, and the table is still locked when the next lookup is answered."""
    user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)
    limited = settings(max_execution_time=LIMIT)

    async with store_on(
        driver, mysql_server.database, connect_args=limited, **ONE_CONNECTION
    ) as store:
        connections, refusals = ConnectionCount(store), Refusals(store)
        limit = await ask(store, READ_LIMIT)
        before = await store.fetch_session_by_token(token) is not None
        connection = await connection_id(store)
        with session_table_locked(mysql_server.database):
            started = time.monotonic()
            with anyio.fail_after(BACKSTOP), pytest.raises(AuthServiceUnavailable):
                await store.fetch_session_by_token(token)
            took = time.monotonic() - started
            idle = await came_true(lambda: running(root, connection) is None)
            out = checked_out(store)
            with anyio.fail_after(BACKSTOP):
                user = await store.fetch_user_by_id(user_id)
        after = await store.fetch_session_by_token(token) is not None

    assert limit == [(LIMIT,)]
    assert (before, after) == (True, True)
    assert refusals.seen == [QUERY_TIMEOUT]
    assert 0.9 * LIMIT <= took * 1000 < 5 * LIMIT
    assert idle, "the server still ran the statement after the refusal"
    assert out == 0
    assert user is not None
    assert connections.opened == 1
    assert outages(logs.records) == OUTAGE
    leaked = bool(mentions(logs.records, token))
    assert not leaked, "the session token reached a log record"


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio", "trio"])
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_the_limit_gives_the_adapter_its_thread_and_its_connection_back(
    mysql_server: MysqlServer, root: Engine, logs: pytest.LogCaptureFixture
) -> None:
    """The caller leaves at once, and the worker thread stays with the statement until it ends."""
    user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)
    limited = settings(max_execution_time=LONGER_LIMIT)

    async with store_on(
        "pymysql", mysql_server.database, connect_args=limited, **ONE_CONNECTION
    ) as store:
        assert isinstance(store, SyncStoreAdapter)
        connections = ConnectionCount(store)
        before = await store.fetch_session_by_token(token) is not None
        connection = await connection_id(store)
        with session_table_locked(mysql_server.database):
            left = await left_waiting(store, token, root, connection)
            taken = held(store, store.engine)
            back = await came_true(lambda: held(store, store.engine) == (0, 0))
            with anyio.fail_after(BACKSTOP):
                user = await store.fetch_user_by_id(user_id)
        await every_slot_returned(store)

    assert before, "the store did not find a live session"
    assert left.ended is None
    assert left.states[-1:] == [WAITS_FOR_THE_LOCK]
    assert taken == (1, 1)
    assert back, "the thread or its connection was still taken after the limit"
    assert user is not None
    assert connections.opened == 1
    assert outages(logs.records) == OUTAGE


@pytest.mark.anyio
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_the_limit_ends_no_other_statement_than_a_select(
    mysql_server: MysqlServer, driver: str
) -> None:
    """A `SELECT` and a write wait for the same lock on one connection. The limit ends the first.
    The second waits past it, until the connection's own limit on waiting for a table."""
    both = settings(max_execution_time=LIMIT, lock_wait_timeout=LOCK_WAIT)

    async with store_on(
        driver, mysql_server.database, connect_args=both, **ONE_CONNECTION
    ) as store:
        with session_table_locked(mysql_server.database):
            read = await refusal(store, "select count(*) from `session`")
            write = await refusal(store, WRITE)
        described = await ask(store, SLOW_DESCRIBE)

    assert (read, write) == (QUERY_TIMEOUT, LOCK_WAIT_TIMEOUT)
    assert [name for name, *_ in described] == ["id"]


@pytest.mark.anyio
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_the_read_of_the_schema_sends_no_select(
    mysql_server: MysqlServer, driver: str
) -> None:
    async with store_on(driver, mysql_server.database) as store:
        # Before the log: SQLAlchemy asks a new engine's first connection for its settings.
        await ask(store, "select 1")
        log = StatementLog()
        log.attach(store.engine)
        await store.connect()

    assert {line.split()[0].upper() for line in log.statements} == {"DESCRIBE", "SHOW"}
