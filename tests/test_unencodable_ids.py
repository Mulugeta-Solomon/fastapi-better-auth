"""A token or a user id that UTF-8 cannot write names nobody: a miss, and nothing is sent.

Such a `str` has an unpaired surrogate, and no store can hold it. It takes the path of a blank one,
at every entry of the three stores that takes a token or an id.
"""

from __future__ import annotations

import inspect
import logging
import pathlib
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest

from fastapi_better_auth import (
    RedisSessionStore,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
)
from tests.log_hygiene import LIBRARY_LOGGER, capturing
from tests.stores import FLAVOURS, TOKEN, USER_ID, RecordingRedis, StoreFixture, stored

HIGH = chr(0xD800)
LOW = chr(0xDC80)
"""Spelled with `chr`, so that this file itself can be written. `LOW` is what Python makes of a byte
it could not decode (`surrogateescape`)."""

UNENCODABLE = {
    "alone": HIGH,
    "before a token": f"{HIGH}{TOKEN}",
    "after an id": f"{USER_ID}{LOW}",
    "two in the wrong order": f"{LOW}{HIGH}",
}
ENTRIES = ("fetch_session_by_token", "fetch_user_by_id")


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


def said(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.name == LIBRARY_LOGGER]


@pytest.mark.anyio
@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("text", UNENCODABLE.values(), ids=list(UNENCODABLE))
@pytest.mark.parametrize("connected", [True, False], ids=["connected", "not yet connected"])
async def test_a_sql_store_answers_a_miss_and_sends_nothing(
    build: StoreFixture,
    entry: str,
    text: str,
    connected: bool,
    records: list[logging.LogRecord],
) -> None:
    store, sent = build()
    if connected:
        await store.connect()
        sent.statements.clear()

    assert await getattr(store, entry)(text) is None

    assert sent.statements == []
    assert said(records) == []


@pytest.mark.anyio
@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("text", UNENCODABLE.values(), ids=list(UNENCODABLE))
async def test_the_redis_store_answers_a_miss_and_sends_nothing(
    entry: str, text: str, records: list[logging.LogRecord]
) -> None:
    client = RecordingRedis({text: stored()})

    assert await getattr(RedisSessionStore(client=client), entry)(text) is None

    assert client.calls == []
    assert said(records) == []


@pytest.mark.parametrize("store", [RedisSessionStore, SqlAlchemySessionStore, SyncStoreAdapter])
def test_these_are_all_the_entries_that_take_a_token_or_an_id(store: type) -> None:
    """A new public method that takes one needs a row above."""
    taking = {
        name
        for name, method in inspect.getmembers(store, inspect.isfunction)
        if not name.startswith("_") and len(inspect.signature(method).parameters) > 1
    }

    assert taking == set(ENTRIES)


@pytest.mark.anyio
async def test_text_beyond_ascii_is_looked_up(build: StoreFixture) -> None:
    store, sent = build()
    await store.connect()
    sent.statements.clear()

    assert await store.fetch_user_by_id("usér-\N{GRINNING FACE}") is None

    assert len(sent.selects) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("entry", ENTRIES)
async def test_what_is_no_text_is_still_an_error_of_the_caller(
    build: StoreFixture, entry: str
) -> None:
    store, _ = build()

    with pytest.raises(AttributeError):
        await getattr(store, entry)(7)
