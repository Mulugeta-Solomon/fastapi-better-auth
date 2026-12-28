"""A SQL store's pooled connection on a real MySQL, when a caller leaves and when the server ends it."""

from __future__ import annotations

import logging
import time
from collections.abc import Iterator
from typing import Any, NamedTuple

import anyio
import pytest
from sqlalchemy import Engine

from tests.skips import unimportable

from .conftest import MysqlServer, raw_token

try:
    from fastapi_better_auth import AuthServiceUnavailable, SqlAlchemySessionStore
    from tests.deadlines import every_call_ended

    from .mysql_harness import (
        DRIVERS,
        ROOT,
        ConnectionCount,
        Store,
        fresh_session,
        run,
        store_on,
        sync_engine,
    )
    from .mysql_server_side import (
        BACKSTOP,
        ONE_CONNECTION,
        WAITS_FOR_THE_LOCK,
        came_true,
        checked_out,
        connection_id,
        is_connected,
        session_table_locked,
        states_until_it_waits,
    )
    from .sync_postgres import outages
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

pytestmark = pytest.mark.mysql

DEADLINE = 2.0
"""Seconds the caller waits: long enough to see its lookup wait on the server first."""


class Pool(NamedTuple):
    """An engine's options, and how the two lookups after its connection was ended come out."""

    options: dict[str, Any]
    lookups: list[str]


POOLS = {
    "pre-ping": Pool({"pool_pre_ping": True}, ["found", "found"]),
    "plain": Pool({}, ["unavailable", "found"]),
}


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture
def root(mysql_server: MysqlServer) -> Iterator[Engine]:
    with sync_engine(mysql_server.database, login=ROOT) as engine:
        yield engine


async def outcome(store: Store, token: str) -> str:
    try:
        return "missed" if await store.fetch_session_by_token(token) is None else "found"
    except AuthServiceUnavailable:
        return "unavailable"


@pytest.mark.anyio
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_a_lookup_is_given_up_at_its_deadline_and_its_place_in_the_pool_comes_back(
    mysql_server: MysqlServer, root: Engine
) -> None:
    """The pool has one place, and the table is still locked when the next lookup is answered."""
    user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)
    states: list[str] = []
    expired, took = False, BACKSTOP

    async with store_on("asyncmy", mysql_server.database, **ONE_CONNECTION) as store:
        assert isinstance(store, SqlAlchemySessionStore)
        before = await outcome(store, token)
        connection = await connection_id(store)

        async def watch() -> None:
            states.extend(await states_until_it_waits(root, connection))

        with session_table_locked(mysql_server.database):
            async with anyio.create_task_group() as group:
                group.start_soon(watch)
                started = time.monotonic()
                with anyio.move_on_after(DEADLINE) as deadline:
                    await store.fetch_session_by_token(token)
                expired, took = deadline.cancelled_caught, time.monotonic() - started
            await every_call_ended(store)
            out = checked_out(store)
            with anyio.fail_after(BACKSTOP):
                user = await store.fetch_user_by_id(user_id)
        after = await outcome(store, token)

    assert (before, after) == ("found", "found")
    assert states[-1:] == [WAITS_FOR_THE_LOCK]
    assert expired
    assert took < BACKSTOP
    assert out == 0
    assert user is not None
    assert user.id == user_id


@pytest.mark.anyio
@pytest.mark.parametrize("pool", POOLS.values(), ids=POOLS)
@pytest.mark.parametrize("driver", DRIVERS)
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_a_connection_the_server_ended_costs_at_most_the_lookup_that_finds_it(
    mysql_server: MysqlServer,
    driver: str,
    pool: Pool,
    root: Engine,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """As a restart of MySQL or its `wait_timeout` ends one. `pool_pre_ping` asks first."""
    _user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)

    async with store_on(driver, mysql_server.database, **ONE_CONNECTION, **pool.options) as store:
        connections = ConnectionCount(store)
        before = await outcome(store, token)
        connection = await connection_id(store)
        run(root, f"kill {int(connection)}")
        gone = await came_true(lambda: not is_connected(root, connection))
        with caplog.at_level(logging.WARNING, logger="fastapi_better_auth"):
            lookups = [await outcome(store, token) for _ in range(2)]

    assert before == "found"
    assert gone, "the server still has the connection"
    assert lookups == pool.lookups
    assert connections.opened == 2
    assert len(outages(caplog.records)) == pool.lookups.count("unavailable")
