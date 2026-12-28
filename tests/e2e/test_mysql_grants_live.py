"""The least a SQL store needs on a real MySQL: a login that may only read, a session that may not
write, an engine that opens no transaction.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, NamedTuple, cast

import pytest

from tests.skips import unimportable

from .conftest import MysqlServer, raw_token

try:
    from .mysql_harness import (
        DRIVERS,
        Login,
        Store,
        ask,
        fresh_session,
        reader_of,
        refusal,
        store_on,
    )
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

pytestmark = pytest.mark.mysql

WRITES = {
    "insert-session": "insert into `session` (`id`) select '0' from dual where false",
    "update-session": "update `session` set `updatedAt` = `updatedAt` where false",
    "delete-session": "delete from `session` where false",
    "insert-user": "insert into `user` (`id`) select '0' from dual where false",
    "update-user": "update `user` set `updatedAt` = `updatedAt` where false",
    "delete-user": "delete from `user` where false",
}
"""Every write either table could take, each one a no-op if MySQL ever let it through."""
COMMAND_DENIED = (1142, "42000")
READ_ONLY_TRANSACTION = (1792, "25006")


class Setup(NamedTuple):
    """An engine's options, what its connections then have set, and what a write is answered."""

    options: dict[str, Any]
    settings: tuple[int, int]
    write: tuple[int, str] | None


SETUPS = {
    "read only": Setup(
        {"connect_args": {"init_command": "set session transaction read only"}},
        settings=(1, 0),
        write=READ_ONLY_TRANSACTION,
    ),
    "autocommit": Setup({"isolation_level": "AUTOCOMMIT"}, settings=(0, 1), write=None),
}
SETTINGS = "select @@session.transaction_read_only, @@session.autocommit"


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture(params=DRIVERS)
def driver(request: pytest.FixtureRequest) -> str:
    return cast("str", request.param)


@pytest.fixture
def reader(mysql_server: MysqlServer) -> Iterator[Login]:
    with reader_of(mysql_server.database) as login:
        yield login


async def reads(store: Store, user_id: str, cookie: str) -> bool:
    """Whether the store reads the schema, this session and this user."""
    await store.connect()
    session = await store.fetch_session_by_token(raw_token(cookie))
    user = await store.fetch_user_by_id(user_id)
    return session is not None and session.user == user and user is not None and user.id == user_id


@pytest.mark.anyio
async def test_select_on_the_two_tables_is_all_the_store_needs_and_every_write_is_refused(
    mysql_server: MysqlServer, driver: str, reader: Login
) -> None:
    user_id, _email, cookie = fresh_session(mysql_server.base)

    async with store_on(driver, mysql_server.database, login=reader) as store:
        who = await ask(store, "select current_user()")
        read = await reads(store, user_id, cookie)
        refused = {name: await refusal(store, statement) for name, statement in WRITES.items()}

    assert who == [(f"{reader.name}@%",)]
    assert read, "the store did not read a live session and its user"
    assert refused == dict.fromkeys(WRITES, COMMAND_DENIED)


@pytest.mark.anyio
@pytest.mark.parametrize("setup", SETUPS.values(), ids=SETUPS)
async def test_the_store_reads_in_a_read_only_session_and_on_an_autocommit_engine(
    mysql_server: MysqlServer, driver: str, setup: Setup
) -> None:
    user_id, _email, cookie = fresh_session(mysql_server.base)

    async with store_on(driver, mysql_server.database, **setup.options) as store:
        settings = await ask(store, SETTINGS)
        write = await refusal(store, WRITES["update-user"])
        read = await reads(store, user_id, cookie)

    assert settings == [setup.settings]
    assert write == setup.write
    assert read, "the store did not read a live session and its user"
