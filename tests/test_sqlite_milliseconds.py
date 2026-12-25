"""Whole milliseconds since 1970 as a date on SQLite, and every other number as no date.

Better Auth's Drizzle generator declares its SQLite dates `integer(..., { mode: "timestamp_ms" })`,
and Prisma's own SQLite engine writes the same number into a `DATETIME` column, sometimes beside
text. A number of seconds is not guessed at: Better Auth reads one written into such a column as a
day in January 1970, so its session has expired and its ban is over.

SQLite keeps a value by the column's affinity: in an `INTEGER` or `DATETIME` column the text of a
whole number becomes the number, and in a `REAL` one the number becomes a float.
"""

from __future__ import annotations

import logging
import pathlib
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from sqlalchemy import make_url

from fastapi_better_auth._internal.stores.sqlalchemy_core import STORED_MOMENT
from fastapi_better_auth._internal.stores.upstream import NOT_MILLISECONDS
from tests.log_hygiene import LIBRARY_LOGGER, capturing, manifest_site
from tests.stores import FLAVOURS, TOKEN, USER_ID, StoreFixture
from tests.test_sqlite_dates import (
    AHEAD,
    BAN_ENDED,
    CREATED,
    EXPIRES,
    HOUR,
    UPDATED,
    status,
    written,
)

FAILED = manifest_site("session store lookup could not complete")
EXPECTED = "NotMillisecondsSince1970"
"""The error's class name, which is what the log line shows of it."""

COLUMN_TYPES = ("integer", "datetime")
"""What Drizzle's schema declares, and what Prisma's does."""

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
FIRST = 100_000_000_000
LAST = 253_402_300_799_999


def ms(moment: datetime) -> int:
    return (moment - EPOCH) // timedelta(milliseconds=1)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(params=FLAVOURS)
async def build(tmp_path: pathlib.Path, request: pytest.FixtureRequest) -> AsyncIterator[Any]:
    fixture = StoreFixture(tmp_path, str(request.param))
    yield fixture
    await fixture.aclose()


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def numbered(column_type: str = "integer", **changed: Any) -> dict[str, Any]:
    """`written`, with every date of the two rows as milliseconds."""
    dates = {"createdAt": ms(CREATED), "updatedAt": ms(UPDATED)}
    return written(
        column_type,
        session={**dates, "expiresAt": ms(EXPIRES), **changed.get("session", {})},
        user={**dates, "banExpires": ms(BAN_ENDED), **changed.get("user", {})},
    )


def said(records: list[logging.LogRecord]) -> list[logging.LogRecord]:
    """The library's own lines: SQLite's driver has a logger too."""
    return [record for record in records if record.name == LIBRARY_LOGGER]


def failures(records: list[logging.LogRecord]) -> list[object]:
    """The error named on each line about a lookup that could not complete."""
    ours = [record for record in said(records) if record.msg == FAILED.template]
    return [record.args[0] for record in ours if isinstance(record.args, tuple)]


# ---------------------------------------------------------------- the number itself


def read(value: object) -> datetime:
    dialect = make_url("sqlite+pysqlite://").get_dialect()()
    process: Any = STORED_MOMENT.dialect_impl(dialect).result_processor(dialect, None)
    return process(value)


@pytest.mark.parametrize(
    ("value", "instant"),
    [
        (FIRST, datetime(1973, 3, 3, 9, 46, 40, tzinfo=timezone.utc)),
        (1_798_688_450_908, datetime(2026, 12, 31, 3, 40, 50, 908_000, tzinfo=timezone.utc)),
        (LAST, datetime(9999, 12, 31, 23, 59, 59, 999_000, tzinfo=timezone.utc)),
    ],
    ids=["the first", "a day of today's", "the last"],
)
def test_whole_milliseconds_are_the_instant_in_utc(value: int, instant: datetime) -> None:
    found = read(value)

    assert found == instant
    assert found.utcoffset() == timedelta(0)


NO_DATE: dict[str, float] = {
    "seconds": 32_503_636_800,
    "one before the first": FIRST - 1,
    "one past the last": LAST + 1,
    "microseconds": 1_798_688_450_908_000,
    "nought": 0,
    "one": 1,
    "negative": -1_798_688_450_908,
    "a float": 1_798_688_450_908.5,
}


@pytest.mark.parametrize("value", [*NO_DATE.values(), 1_798_688_450_908.0, True])
def test_any_other_number_is_no_date(value: object) -> None:
    with pytest.raises(ValueError, match="milliseconds since 1970") as caught:
        read(value)

    assert type(caught.value).__name__ == EXPECTED
    assert str(caught.value) == NOT_MILLISECONDS


# ---------------------------------------------------------------- through the stores


@pytest.mark.anyio
@pytest.mark.parametrize("column_type", COLUMN_TYPES)
async def test_a_session_is_found_with_the_instants_that_were_written(
    build: StoreFixture, column_type: str, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**numbered(column_type))

    found = await store.fetch_session_by_token(TOKEN)

    assert found is not None
    assert found.user is not None
    assert (found.expires_at, found.user.ban_expires) == (EXPIRES, BAN_ENDED)
    assert (found.payload["createdAt"], found.payload["updatedAt"]) == (CREATED, UPDATED)
    assert found.user.payload["createdAt"] == CREATED
    assert await status(store) == 200
    assert said(records) == []


@pytest.mark.anyio
async def test_a_user_is_found_by_id_with_the_instants_that_were_written(
    build: StoreFixture,
) -> None:
    store, _ = build(**numbered())

    found = await store.fetch_user_by_id(USER_ID)

    assert found is not None
    assert found.ban_expires == BAN_ENDED
    assert (found.payload["createdAt"], found.payload["updatedAt"]) == (CREATED, UPDATED)


@pytest.mark.anyio
@pytest.mark.parametrize("left", [HOUR, -HOUR], ids=["ahead", "past"])
async def test_a_session_counts_until_it_expires_and_a_ban_until_it_ends(
    build: StoreFixture, left: timedelta, records: list[logging.LogRecord]
) -> None:
    """The real clock, and the record first: a session the store did not find is a 401 as well."""
    moment = (datetime.now(timezone.utc) + left).replace(microsecond=0)
    session, _ = build(**numbered(session={"expiresAt": ms(moment)}))
    banned, _ = build(**numbered(user={"banned": 1, "banExpires": ms(moment)}))

    found = await session.fetch_session_by_token(TOKEN)
    assert found is not None
    assert found.expires_at == moment
    held = await banned.fetch_user_by_id(USER_ID)
    assert held is not None
    assert (held.banned, held.ban_expires) == (True, moment)
    ahead = left > timedelta(0)
    assert (await status(session), await status(banned)) == ((200, 401) if ahead else (401, 200))
    assert said(records) == []


@pytest.mark.anyio
async def test_text_and_numbers_in_one_column_both_read(build: StoreFixture) -> None:
    """Prisma's SQLite engine writes numbers and its driver adapters text, into the same column."""
    text = written("datetime")
    number = numbered("datetime")
    other = {"id": "s-2", "token": "tok-2"}
    text["sessions"] = (*text["sessions"], {**number["sessions"][0], **other})
    store, _ = build(**text)

    first = await store.fetch_session_by_token(TOKEN)
    second = await store.fetch_session_by_token("tok-2")

    assert first is not None
    assert second is not None
    assert first.expires_at == second.expires_at == EXPIRES
    assert first.payload["createdAt"] == second.payload["createdAt"] == CREATED


@pytest.mark.anyio
async def test_a_number_names_its_zone_and_is_not_judged_as_the_server_s_local_time(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    created = datetime.now(timezone.utc) + 9 * HOUR
    store, _ = build(**numbered(session={"createdAt": ms(created)}))

    assert await store.fetch_session_by_token(TOKEN) is not None
    assert [record for record in records if record.msg == AHEAD.template] == []


@pytest.mark.anyio
@pytest.mark.parametrize("value", list(NO_DATE.values()), ids=list(NO_DATE))
@pytest.mark.parametrize("column", ["expiresAt", "createdAt", "updatedAt"])
async def test_a_session_with_another_number_is_refused(
    build: StoreFixture, column: str, value: float, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**numbered(session={column: value}))

    with pytest.raises(ValueError, match="milliseconds since 1970"):
        await store.fetch_session_by_token(TOKEN)
    assert await status(store) == 401
    assert failures(records) == [EXPECTED]


@pytest.mark.anyio
@pytest.mark.parametrize("value", list(NO_DATE.values()), ids=list(NO_DATE))
@pytest.mark.parametrize("column", ["banExpires", "createdAt", "updatedAt"])
@pytest.mark.parametrize("banned", [0, 1])
async def test_a_user_with_another_number_is_refused_whatever_banned_says(
    build: StoreFixture,
    column: str,
    value: float,
    banned: int,
    records: list[logging.LogRecord],
) -> None:
    store, _ = build(**numbered(user={"banned": banned, column: value}))

    with pytest.raises(ValueError, match="milliseconds since 1970"):
        await store.fetch_user_by_id(USER_ID)
    assert await status(store) == 401
    assert failures(records) == [EXPECTED]


# ---------------------------------------------------------------- the column decides what is kept


@pytest.mark.anyio
async def test_the_text_of_a_number_is_the_number_in_a_column_that_keeps_numbers(
    build: StoreFixture,
) -> None:
    store, _ = build(**numbered(session={"expiresAt": str(ms(EXPIRES))}))

    found = await store.fetch_session_by_token(TOKEN)

    assert found is not None
    assert found.expires_at == EXPIRES


@pytest.mark.anyio
@pytest.mark.parametrize("value", ["2999123110417", "2999123110417.0", 2_999_123_110_417])
@pytest.mark.parametrize("column_type", ["text", "real"])
async def test_a_number_kept_as_text_or_as_a_float_is_no_date(
    build: StoreFixture, column_type: str, value: object, records: list[logging.LogRecord]
) -> None:
    """These digits also spell a day in 2999 and a time, which a parser may take them for."""
    session, _ = build(**numbered(column_type, session={"expiresAt": value}))
    ended = written(column_type, user={"banned": 1, "banExpires": value})
    banned, _ = build(**ended)

    assert await status(session) == 401
    assert await status(banned) == 401
    assert len(failures(records)) == 2


# ---------------------------------------------------------------- the log


@pytest.mark.anyio
async def test_a_refused_number_is_logged_once_and_names_what_was_expected(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    """Seconds, as a schema generated by an older Better Auth holds them. Two requests to one
    verifier, and the second says nothing: the line comes once until a lookup completes."""
    seconds = ms(EXPIRES) // 1000
    store, _ = build(**numbered(session={"expiresAt": seconds}))

    assert await status(store, times=2) == 401

    (line,) = said(records)
    assert EXPECTED in line.getMessage()
    assert str(seconds) not in line.getMessage()
    assert line.exc_info is None
