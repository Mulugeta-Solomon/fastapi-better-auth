"""What MySQL does with a lookup whose caller has left, and what `max_execution_time` does to it."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import Engine

from tests.skips import unimportable

from .conftest import MysqlServer, raw_token

try:
    from fastapi_better_auth import SqlAlchemySessionStore
    from tests.deadlines import every_call_ended

    from .mysql_harness import ROOT, ask, fresh_session, store_on, sync_engine
    from .mysql_server_side import (
        ONE_CONNECTION,
        WAITS_FOR_THE_LOCK,
        came_true,
        connection_id,
        is_connected,
        left_waiting,
        running,
        session_table_locked,
        settings,
    )
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

pytestmark = pytest.mark.mysql

LIMIT = 3000
"""Milliseconds: room to look at the server between the caller's leaving and the limit."""


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture
def root(mysql_server: MysqlServer) -> Iterator[Engine]:
    with sync_engine(mysql_server.database, login=ROOT) as engine:
        yield engine


@pytest.mark.anyio
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_the_statement_of_a_caller_who_left_runs_until_the_limit_ends_it(
    mysql_server: MysqlServer, root: Engine
) -> None:
    """asyncmy closes its connection and sends the server nothing. The table stays locked."""
    _user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)
    limited = settings(max_execution_time=LIMIT)

    async with store_on(
        "asyncmy", mysql_server.database, connect_args=limited, **ONE_CONNECTION
    ) as store:
        assert isinstance(store, SqlAlchemySessionStore)
        limit = await ask(store, "select @@session.max_execution_time")
        before = await store.fetch_session_by_token(token) is not None
        connection = await connection_id(store)
        with session_table_locked(mysql_server.database):
            left = await left_waiting(store, token, root, connection)
            await every_call_ended(store)
            still = running(root, connection)
            gone = await came_true(lambda: not is_connected(root, connection))

    assert limit == [(LIMIT,)]
    assert before, "the store did not find a live session"
    assert left.ended is None
    assert left.states[-1:] == [WAITS_FOR_THE_LOCK]
    assert still == WAITS_FOR_THE_LOCK
    assert gone, "the server still ran the statement after the limit"
