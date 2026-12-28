"""Which tables a SQL store reads on a real MySQL, where a schema is a database."""

from __future__ import annotations

from typing import cast

import pytest

from tests.skips import unimportable

from .conftest import MYSQL_SERVERS, MysqlServer, raw_token

try:
    from .mysql_harness import DRIVERS, ask, fresh_session, store_on
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

pytestmark = pytest.mark.mysql

ID_KINDS = {"text": "text", "serial": "integer"}


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture(params=DRIVERS)
def driver(request: pytest.FixtureRequest) -> str:
    return cast("str", request.param)


@pytest.mark.anyio
async def test_schema_names_the_database_the_tables_are_read_from(
    mysql_server: MysqlServer, driver: str
) -> None:
    """Both databases hold both tables, and their ids are of different types. The connection is to
    the one that does not hold the session, so a store that read its tables there would find none."""
    (elsewhere,) = {database for _, database in MYSQL_SERVERS.values()} - {mysql_server.database}
    user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)

    async with (
        store_on(driver, elsewhere, tables={"schema": mysql_server.database}) as named,
        store_on(driver, elsewhere) as unnamed,
    ):
        connected = await ask(named, "select database()")
        record = await named.fetch_session_by_token(token)
        plan = named._plan  # pyright: ignore[reportPrivateUsage]
        missed = await unnamed.fetch_session_by_token(token) is None

    assert connected == [(elsewhere,)]
    assert record is not None, "the store did not find a live session"
    assert record.user_id == user_id
    assert plan is not None
    assert plan.user_id().kind.value == ID_KINDS[mysql_server.mode]
    assert missed, "the session was found in the connection's own database"
