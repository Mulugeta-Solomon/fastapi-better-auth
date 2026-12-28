"""A fault only a real MySQL has, stopped at the start: two tables whose ids cannot be compared.

`session.userId` and `user.id` in two collations, neither a binary one, are an "illegal mix" to the
server, so the join every lookup makes is refused, whatever the token. The schema read sees nothing
of it: a collation is no part of what it asks.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from typing import cast

import pytest

from fastapi_better_auth import BetterAuth, ConfigurationError, SharedSecret
from tests.skips import build_predates, unimportable

from .conftest import HARNESS_SECRET, MysqlServer, mysql_server_up

try:
    from fastapi_better_auth import CookieVerifier, CsrfDisabled

    from .mysql_harness import DRIVERS, ROOT, Store, run, store_on, sync_engine
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

if not hasattr(CookieVerifier, "prepare"):
    build_predates("this build of fastapi-better-auth-bridge proves no store at start-up")

pytestmark = pytest.mark.mysql

ANOTHER_COLLATION = "utf8mb4_unicode_ci"
"""Not `utf8mb4_bin`: MySQL compares a binary collation with any other of its character set."""
ILLEGAL_MIX = "SQLSTATE HY000"
"""What the server gives with its error 1267, `ER_CANT_AGGREGATE_2COLLATIONS`."""


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture(params=DRIVERS)
def driver(request: pytest.FixtureRequest) -> str:
    return cast("str", request.param)


@pytest.fixture(scope="module")
def text_ids() -> MysqlServer:
    """Serial ids are integers, which have no collation."""
    return mysql_server_up("text")


@pytest.fixture
def sessions_elsewhere(text_ids: MysqlServer) -> Iterator[str]:
    """An empty copy of `session` whose `userId` has another collation, by name, then dropped."""
    name = f"session_{secrets.token_hex(6)}"
    with sync_engine(text_ids.database, login=ROOT) as engine:
        try:
            run(engine, f"create table `{name}` like `session`")
            run(
                engine,
                f"alter table `{name}` modify `userId` varchar(36) character set utf8mb4"
                f" collate {ANOTHER_COLLATION} not null",
            )
            yield name
        finally:
            run(engine, f"drop table if exists `{name}`")


def mode_a(store: Store) -> BetterAuth:
    verifier = CookieVerifier(
        secret=SharedSecret(HARNESS_SECRET),
        store=store,
        csrf=CsrfDisabled(reason="these tests start an application and serve no request"),
        secure_cookies=False,
    )
    return BetterAuth(verifiers=[verifier])


@pytest.mark.anyio
async def test_the_tables_of_the_migration_start(text_ids: MysqlServer, driver: str) -> None:
    async with store_on(driver, text_ids.database) as store:
        await mode_a(store).startup()


@pytest.mark.anyio
async def test_two_tables_with_different_collations_are_stopped_where_connect_passes(
    text_ids: MysqlServer, driver: str, sessions_elsewhere: str
) -> None:
    tables = {"session_table": sessions_elsewhere}
    async with store_on(driver, text_ids.database, tables=tables) as store:
        await store.connect()
        with pytest.raises(ConfigurationError) as caught:
            await mode_a(store).startup()

    assert f"in its {type(store).__name__} during startup" in str(caught.value)
    assert ILLEGAL_MIX in str(caught.value)
