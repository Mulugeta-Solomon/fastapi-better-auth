"""Tables with Better Auth's snake-case column names on a real MySQL, as a Drizzle schema has them.

Copies of rows that the text-id server stored, in tables of the test's own, so the answer to each
can be held to the answer the same store gives from Better Auth's own tables. The dates are
`timestamp(3)`, as the originals', or `datetime(3)`, which MySQL never converts between zones.

A build that reads no snake-case names skips the case.
"""

from __future__ import annotations

import secrets
from collections.abc import Generator, Iterator, Mapping
from contextlib import contextmanager
from importlib.util import find_spec
from typing import Any

import pytest
from sqlalchemy import Engine

from tests.skips import build_predates_if, unimportable

from .conftest import MysqlServer, raw_token

try:
    from .mysql_harness import DRIVERS, answer, fresh_session, run, store_on, sync_engine
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

pytestmark = pytest.mark.mysql

# A mark, not a skip of the module, which every lane that collects this folder would report.
READS_SNAKE_CASE = find_spec("fastapi_better_auth._internal.stores.sql_names") is not None

SESSION = {
    "id": "id",
    "token": "token",
    "expiresAt": "expires_at",
    "userId": "user_id",
    "createdAt": "created_at",
    "updatedAt": "updated_at",
    "ipAddress": "ip_address",
    "userAgent": "user_agent",
    "impersonatedBy": "impersonated_by",
}
USER = {
    "id": "id",
    "name": "name",
    "email": "email",
    "emailVerified": "email_verified",
    "image": "image",
    "createdAt": "created_at",
    "updatedAt": "updated_at",
    "role": "role",
    "banned": "banned",
    "banReason": "ban_reason",
    "banExpires": "ban_expires",
}
DATES = frozenset({"expiresAt", "createdAt", "updatedAt", "banExpires"})
BAN = (
    "update `user` set `banned` = 1, `banReason` = 'conformance',"
    " `banExpires` = date_add(`createdAt`, interval 1 day) where `id` = %(user_id)s"
)
TYPES = """
select column_name, column_type from information_schema.columns
where table_schema = database() and table_name = %(name)s and column_name like '%%_at'
"""


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture
def observer(mysql_server: MysqlServer) -> Iterator[Engine]:
    with sync_engine(mysql_server.database) as engine:
        yield engine


def make_copy(
    engine: Engine, source: str, copy: str, names: Mapping[str, str], dates: str, rows: str
) -> None:
    """A table like `source` under these column names and with these dates, holding these rows."""
    changes = ", ".join(
        f"change column `{own}` `{snake}` datetime(3)"
        if own in DATES and dates == "datetime(3)"
        else f"rename column `{own}` to `{snake}`"
        for own, snake in names.items()
        if own != snake
    )
    run(engine, f"create table `{copy}` like `{source}`")
    run(engine, f"alter table `{copy}` {changes}")
    run(engine, f"insert into `{copy}` select * from `{source}` where {rows}")


@contextmanager
def snake_case_copies(
    engine: Engine, user_id: str, dates: str
) -> Generator[dict[str, str], None, None]:
    """The two tables, as the store's own parameters name them; dropped however the test ends."""
    suffix = secrets.token_hex(8)
    tables = {"session_table": f"session_{suffix}", "user_table": f"user_{suffix}"}
    session, user = tables["session_table"], tables["user_table"]
    try:
        make_copy(engine, "session", session, SESSION, dates, f"`userId` = '{user_id}'")
        make_copy(engine, "user", user, USER, dates, f"`id` = '{user_id}'")
        yield tables
    finally:
        run(engine, f"drop table if exists `{session}`, `{user}`")


def differing(one: Mapping[str, Any], other: Mapping[str, Any]) -> list[str]:
    """The names, never the values: one of them is a live token."""
    return sorted(name for name in {*one, *other} if one.get(name, ...) != other.get(name, ...))


@pytest.mark.anyio
@build_predates_if(not READS_SNAKE_CASE, reason="this build reads no snake-case column names")
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
@pytest.mark.parametrize("dates", ["timestamp(3)", "datetime(3)"])
@pytest.mark.parametrize("driver", DRIVERS)
async def test_a_snake_case_copy_answers_as_better_auths_own_tables(
    mysql_server: MysqlServer, observer: Engine, driver: str, dates: str
) -> None:
    user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)
    run(observer, BAN, user_id=user_id)

    with snake_case_copies(observer, user_id, dates) as tables:
        types = {kind for _, kind in answer(observer, TYPES, name=tables["session_table"])}
        async with (
            store_on(driver, mysql_server.database) as own,
            store_on(driver, mysql_server.database, tables=tables) as copied,
        ):
            original = await own.fetch_session_by_token(token)
            copy = await copied.fetch_session_by_token(token)

    assert types == {dates}
    assert original is not None, "the store did not find a live session"
    assert copy is not None, "the store did not find the session in the copy"
    assert original.user is not None
    assert copy.user is not None
    assert (original.user.banned, original.user.ban_expires is None) == (True, False)
    assert differing(copy.payload, original.payload) == []
    assert differing(copy.user.payload, original.user.payload) == []
    assert (copy.user_id, copy.expires_at) == (original.user_id, original.expires_at)
    assert (copy.user.id, copy.user.banned) == (user_id, True)
    assert copy.user.ban_expires == original.user.ban_expires
