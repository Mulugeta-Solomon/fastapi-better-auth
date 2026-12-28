"""The line about Better Auth's columns a table does not have: once per store for each finding.

The schema is read again on every lookup until both tables are accepted, so a store that is refused
one table meets the same finding in the other one again and again.
"""

from __future__ import annotations

import logging
import pathlib
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest

from fastapi_better_auth import ConfigurationError
from tests.generated_schemas import run_sql
from tests.log_hygiene import LIBRARY_LOGGER, capturing
from tests.stores import FLAVOURS, TOKEN, USER_ID, StoreFixture

NO_ID = 'ALTER TABLE "user" RENAME COLUMN "id" TO "uid"'
ID_AGAIN = 'ALTER TABLE "user" RENAME COLUMN "uid" TO "id"'


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


@pytest.fixture(params=FLAVOURS)
async def build(tmp_path: pathlib.Path, request: pytest.FixtureRequest) -> AsyncIterator[Any]:
    fixture = StoreFixture(tmp_path, str(request.param))
    yield fixture
    await fixture.aclose()


def line(columns: str, table: str = "session") -> str:
    return (
        f"table {table} is missing better-auth columns this store reads: {columns};"
        " the fields they feed will be absent from every record"
    )


def said(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.name == LIBRARY_LOGGER]


async def refused(store: Any) -> None:
    """Each way in that reads the schema, while the `user` table is refused."""
    for call in (
        store.connect,
        lambda: store.fetch_session_by_token(TOKEN),
        lambda: store.fetch_user_by_id(USER_ID),
    ):
        with pytest.raises(ConfigurationError, match="table user is missing id,"):
            await call()


@pytest.mark.anyio
async def test_a_refused_table_repeats_no_line_about_the_other_one(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    path = build.fresh_path()
    store, _ = build(drop_session_columns=("ipAddress",))
    run_sql(path, NO_ID)

    await refused(store)
    await refused(store)
    assert said(records) == [line("ipAddress")]

    run_sql(path, ID_AGAIN)

    assert await store.fetch_session_by_token(TOKEN) is not None
    assert said(records) == [line("ipAddress")]


@pytest.mark.anyio
async def test_another_finding_is_another_line(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    path = build.fresh_path()
    store, _ = build(drop_session_columns=("ipAddress",))
    run_sql(path, NO_ID)
    await refused(store)

    run_sql(path, 'ALTER TABLE "session" RENAME COLUMN "userAgent" TO "agent"')
    await refused(store)
    run_sql(path, ID_AGAIN, 'ALTER TABLE "user" RENAME COLUMN "image" TO "picture"')
    await store.connect()

    assert said(records) == [
        line("ipAddress"),
        line("ipAddress, userAgent"),
        line("image", "user"),
    ]


@pytest.mark.anyio
async def test_each_store_says_it_for_itself(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    for _ in range(2):
        store, _log = build(drop_session_columns=("ipAddress",))
        await store.connect()

    assert said(records) == [line("ipAddress")] * 2
