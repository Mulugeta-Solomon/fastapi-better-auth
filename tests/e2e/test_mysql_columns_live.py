"""What MySQL and its drivers make of two column shapes that Better Auth's migration never makes.

Facts about the server and the drivers, on temporary tables and with no store in between.
`test_mysql_schema_live.py` holds the shapes the migration does make.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import cast

import pytest

from tests.skips import unimportable

from .conftest import MysqlServer

try:
    from .mysql_harness import DRIVERS, Store, ask, refusal, store_on
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

pytestmark = pytest.mark.mysql

TWO_BITS = (
    "create temporary table `two_bits` (`low` bit(1), `high` bit(1))",
    "insert into `two_bits` values (b'0', b'1')",
    "select `low`, `high` from `two_bits`",
)
TWO_COLLATIONS = (
    "create temporary table `newer` (`id` varchar(36) collate utf8mb4_0900_ai_ci)",
    "create temporary table `older` (`id` varchar(36) collate utf8mb4_unicode_ci)",
    "select count(*) from `newer` join `older` on `newer`.`id` = `older`.`id`",
)
ILLEGAL_MIX_OF_COLLATIONS = (1267, "HY000")


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture(params=DRIVERS)
def driver(request: pytest.FixtureRequest) -> str:
    return cast("str", request.param)


@pytest.fixture
async def store(mysql_server: MysqlServer, driver: str) -> AsyncIterator[Store]:
    async with store_on(driver, mysql_server.database) as built:
        yield built


@pytest.mark.anyio
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_a_bit_column_arrives_as_one_byte_and_not_as_a_number(store: Store) -> None:
    assert await ask(store, *TWO_BITS) == [(b"\x00", b"\x01")]


@pytest.mark.anyio
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_the_server_refuses_to_compare_columns_of_these_two_collations(
    store: Store,
) -> None:
    assert await refusal(store, *TWO_COLLATIONS) == ILLEGAL_MIX_OF_COLLATIONS
