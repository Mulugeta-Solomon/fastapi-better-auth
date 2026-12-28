"""The tables Better Auth's migration makes on a real MySQL, and what the stores read from them.

Both servers of the MySQL harness: text ids, Better Auth's default, and serial ones. The first two
tests hold the server and the migrated columns to what the other live tests on MySQL rest on, so a
changed image or a changed migration is named here and not met as a failure somewhere else.
"""

from __future__ import annotations

import logging
import pathlib
import re
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine

from tests.skips import unimportable

from .conftest import MYSQL_COMPOSE, MysqlServer

try:
    from fastapi_better_auth._internal.stores.sqlalchemy_core import SESSION_IDS, USER_IDS

    from .mysql_harness import DRIVERS, answer, store_on, sync_engine
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge reads no integer or uuid ids",
    )

pytestmark = pytest.mark.mysql

ROOT = pathlib.Path(__file__).resolve().parents[2]
IMAGE = re.compile(r"^    image: mysql:(?P<version>\d+\.\d+\.\d+)@sha256:", re.MULTILINE)
COLLATION = "utf8mb4_0900_ai_ci"
"""MySQL's own default since 8.0. It folds case and accents."""

ID_TYPES = {"text": "varchar(36)", "serial": "int"}
MOMENT = "timestamp(3)"
FLAG = "tinyint(1)"


def migrated(mode: str) -> dict[tuple[str, str], str]:
    """Every column of the two tables, and the type the migration gives it in this id mode."""
    identifier = ID_TYPES[mode]
    return {
        ("session", "id"): identifier,
        ("session", "userId"): identifier,
        ("session", "impersonatedBy"): "text",
        ("session", "token"): "varchar(255)",
        ("session", "expiresAt"): MOMENT,
        ("session", "createdAt"): MOMENT,
        ("session", "updatedAt"): MOMENT,
        ("session", "ipAddress"): "text",
        ("session", "userAgent"): "text",
        ("user", "id"): identifier,
        ("user", "name"): "varchar(255)",
        ("user", "email"): "varchar(255)",
        ("user", "emailVerified"): FLAG,
        ("user", "image"): "text",
        ("user", "createdAt"): MOMENT,
        ("user", "updatedAt"): MOMENT,
        ("user", "role"): "text",
        ("user", "banned"): FLAG,
        ("user", "banReason"): "text",
        ("user", "banExpires"): MOMENT,
    }


COLUMNS = """
select table_name as t, column_name as c, column_type as k, collation_name as n
from information_schema.columns
where table_schema = database() and table_name in ('session', 'user')
"""
KINDS = {
    "text": {"id": "text", "userId": "text", "impersonatedBy": "text"},
    "serial": {"id": "integer", "userId": "integer", "impersonatedBy": "text"},
}
"""The kind the store gives each id column of `session`; `user.id` has the kind of `session.id`."""


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture
def observer(mysql_server: MysqlServer) -> Iterator[Engine]:
    with sync_engine(mysql_server.database) as engine:
        yield engine


def test_the_server_is_the_version_the_harness_pins_with_its_own_defaults(
    observer: Engine,
) -> None:
    pinned = IMAGE.search((ROOT / MYSQL_COMPOSE).read_text(encoding="utf-8"))
    assert pinned is not None, "the MySQL image is not pinned as mysql:<x.y.z>@sha256:<digest>"

    found = answer(
        observer, "select @@version, @@collation_database, @@time_zone, @@system_time_zone"
    )

    assert found == [(pinned["version"], COLLATION, "SYSTEM", "UTC")]


def test_the_migration_makes_the_columns_the_other_tests_rest_on(
    mysql_server: MysqlServer, observer: Engine
) -> None:
    rows = answer(observer, COLUMNS)

    assert {(table, name): kind for table, name, kind, _ in rows} == migrated(mysql_server.mode)
    assert {collation for *_, collation in rows if collation is not None} == {COLLATION}


@pytest.mark.anyio
@pytest.mark.parametrize("driver", DRIVERS)
async def test_the_store_reads_the_migrated_schema_without_a_word(
    mysql_server: MysqlServer, driver: str, caplog: pytest.LogCaptureFixture
) -> None:
    async with store_on(driver, mysql_server.database) as store:
        with caplog.at_level(logging.WARNING, logger="fastapi_better_auth"):
            await store.connect()
        plan = store._plan  # pyright: ignore[reportPrivateUsage]

    kinds = KINDS[mysql_server.mode]
    assert [entry.getMessage() for entry in caplog.records] == []
    assert plan is not None
    assert {name: plan.session_ids[name].kind.value for name in SESSION_IDS} == kinds
    assert {name: plan.user_ids[name].kind.value for name in USER_IDS} == {"id": kinds["id"]}
