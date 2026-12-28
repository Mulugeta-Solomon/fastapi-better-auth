"""A token or a user id with a NUL: PostgreSQL's text cannot hold one, so there it names nobody.

Its drivers do not agree on it: psycopg raises a `DataError`, psycopg2 a plain `ValueError`, and
asyncpg sends it for the server to refuse. The store asks none of them. It takes the path of a blank
one: a miss, and nothing is sent. Any other database is asked as before, because its text may hold a
NUL and the row may be there.
"""

from __future__ import annotations

import logging
import pathlib
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
from sqlalchemy import Engine, event
from sqlalchemy.ext.asyncio import AsyncEngine

from fastapi_better_auth import SqlAlchemySessionStore, SyncStoreAdapter
from tests.log_hygiene import LIBRARY_LOGGER, capturing
from tests.stores import (
    FLAVOURS,
    SESSION_ROW,
    SYNC_DRIVERS,
    TOKEN,
    USER_ID,
    USER_ROW,
    StoreFixture,
    postgres_engine,
    sync_postgres_engine,
)

NUL = chr(0)
WITH_A_NUL = {
    "alone": NUL,
    "before a token": f"{NUL}{TOKEN}",
    "inside an id": f"{USER_ID[:9]}{NUL}{USER_ID[9:]}",
    "after an id": f"{USER_ID}{NUL}",
}
ENTRIES = ("fetch_session_by_token", "fetch_user_by_id")
POSTGRES_URL = "postgresql+asyncpg://user:password@127.0.0.1:1/never_connected"
DRIVERS = ("asyncpg", *SYNC_DRIVERS)
OTHER_DIALECTS = ("cockroachdb", "redshift", "mysql", "mariadb", "mssql", "oracle")


class Asked(Exception):
    """The store went to the database."""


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


def never_connected(driver: str) -> SqlAlchemySessionStore | SyncStoreAdapter:
    """A store on a Postgres engine that raises `Asked` in place of opening a connection."""
    if driver == "asyncpg":
        lent = postgres_engine(POSTGRES_URL)
        _raising_when_asked(lent.sync_engine)
        return SqlAlchemySessionStore(engine=lent)
    engine = sync_postgres_engine(driver, POSTGRES_URL)
    _raising_when_asked(engine)
    return SyncStoreAdapter(engine=engine)


def _raising_when_asked(engine: Engine) -> None:
    def asked(*_: object) -> None:
        raise Asked

    event.listen(engine, "do_connect", asked)


def said(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.name == LIBRARY_LOGGER]


@pytest.mark.anyio
@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("text", WITH_A_NUL.values(), ids=list(WITH_A_NUL))
@pytest.mark.parametrize("driver", DRIVERS)
async def test_on_postgres_it_is_a_miss_and_nothing_is_sent(
    driver: str, entry: str, text: str, records: list[logging.LogRecord]
) -> None:
    store = never_connected(driver)

    assert await getattr(store, entry)(text) is None

    assert said(records) == []


@pytest.mark.anyio
@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("driver", DRIVERS)
async def test_on_postgres_any_other_text_is_asked_for(driver: str, entry: str) -> None:
    store = never_connected(driver)

    with pytest.raises(Asked):
        await getattr(store, entry)("\x01 a control character that is no NUL, and \\x00 in words")


@pytest.mark.anyio
@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("dialect", OTHER_DIALECTS)
@pytest.mark.parametrize("driver", DRIVERS)
async def test_under_any_other_dialect_name_it_is_asked_for(
    driver: str, dialect: str, entry: str
) -> None:
    """Also under one that speaks Postgres's protocol: what its text can hold is not known here."""
    store = never_connected(driver)
    engine: Engine | AsyncEngine = store.engine
    engine.dialect.name = dialect
    renamed = type(store)(engine=engine)  # pyright: ignore[reportArgumentType]

    with pytest.raises(Asked):
        await getattr(renamed, entry)(f"{USER_ID}{NUL}")


@pytest.mark.anyio
async def test_a_database_that_holds_one_still_finds_its_row(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    token, user_id = f"{TOKEN}{NUL}x", f"{USER_ID}{NUL}y"
    store, _ = build(
        sessions=({**SESSION_ROW, "token": token, "userId": user_id},),
        users=({**USER_ROW, "id": user_id},),
    )

    record = await store.fetch_session_by_token(token)
    user = await store.fetch_user_by_id(user_id)

    assert record is not None and user is not None
    assert (record.token, record.user_id, user.id) == (token, user_id, user_id)
    assert await store.fetch_session_by_token(TOKEN) is None
    assert await store.fetch_user_by_id(USER_ID) is None
    assert said(records) == []
