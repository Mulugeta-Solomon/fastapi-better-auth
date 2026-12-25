"""Text that names no instant is no date, for every store and on every supported Python.

Better Auth writes `Date.toISOString()`: a day, a time and a `Z`. `datetime.fromisoformat` reads
more than that, and not the same on every Python: it passes over one stray character before an
offset, it takes the `+` after a day alone for the separator, and since 3.11 it reads a run of
digits as a day. `as_moment` (Redis and `get-session` documents) and the SQLite date type of the
SQL stores follow one rule about it, so each row here is asked of both.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from sqlalchemy import make_url

from fastapi_better_auth import RedisSessionStore
from fastapi_better_auth._internal.stores.sqlalchemy_core import STORED_MOMENT
from fastapi_better_auth._internal.stores.upstream import as_moment
from tests.stores import TOKEN, RecordingRedis, stored, wire_session, wire_user

INSTANT = datetime(2999, 12, 31, 10, 4, 17, tzinfo=timezone.utc)


def by_the_sqlite_type(text: str) -> datetime | None:
    """What a SQL store makes of `text` in a date column on SQLite; `None` when it refuses it."""
    dialect = make_url("sqlite+pysqlite://").get_dialect()()
    process: Any = STORED_MOMENT.dialect_impl(dialect).result_processor(dialect, None)
    try:
        return as_moment(process(text))
    except ValueError:
        return None


READERS = pytest.mark.parametrize("read", [as_moment, by_the_sqlite_type], ids=["document", "sql"])
Reader = Callable[[str], datetime | None]

NO_INSTANT: dict[str, str] = {
    "a day and no time": "2999-12-31Z",
    "a day and no time, small": "2999-12-31z",
    "a letter": "2999-12-31T10:04:17xZ",
    "a letter, small": "2999-12-31T10:04:17xz",
    "the separator": "2999-12-31T10:04:17TZ",
    "a space": "2999-12-31T10:04:17 Z",
    "a full stop": "2999-12-31T10:04:17.Z",
    "a colon": "2999-12-31T10:04:17:Z",
    "a NUL": "2999-12-31T10:04:17\x00Z",
    "after six digits": "2999-12-31 10:04:17.415000\x00z",
    "the suffix twice": "2999-12-31T10:04:17ZZ",
    "the suffix twice, small": "2999-12-31T10:04:17zz",
    "one of each": "2999-12-31T10:04:17zZ",
    "an offset and the suffix": "2999-12-31T10:04:17+09:00Z",
    "a digit of another script": "2999-12-31 10:04:17.415000\u0665Z",
    "a small two": "2999-12-31 10:04:17.415000\u00b2Z",
    "milliseconds, as text": "2999123110417",
    "milliseconds, as text, with the suffix": "2999123110417Z",
    "a day, as digits": "29991231",
    "only the suffix": "Z",
    "nothing": "",
}


@READERS
@pytest.mark.parametrize("text", list(NO_INSTANT.values()), ids=list(NO_INSTANT))
def test_text_that_names_no_instant_is_not_read(read: Reader, text: str) -> None:
    assert read(text) is None


READ: dict[str, tuple[str, datetime]] = {
    "as Better Auth writes it": (
        "2999-12-31T10:04:17.415Z",
        INSTANT.replace(microsecond=415_000),
    ),
    "a small suffix": ("2999-12-31T10:04:17.415z", INSTANT.replace(microsecond=415_000)),
    "no fraction": ("2999-12-31T10:04:17Z", INSTANT),
    "a space between": ("2999-12-31 10:04:17Z", INSTANT),
    "a stray digit": ("2999-12-31T10:04:175Z", INSTANT),
    "UTC as an offset": ("2999-12-31T10:04:17+00:00", INSTANT),
    "another offset": ("2999-12-31T19:04:17+09:00", INSTANT),
    "behind UTC": ("2999-12-31T02:04:17-08:00", INSTANT),
    "no zone": ("2999-12-31T10:04:17", INSTANT),
    "no zone, a space between": ("2999-12-31 10:04:17.000000", INSTANT),
}


@READERS
@pytest.mark.parametrize(("text", "instant"), list(READ.values()), ids=list(READ))
def test_text_that_names_an_instant_is_read(read: Reader, text: str, instant: datetime) -> None:
    assert read(text) == instant


@READERS
def test_an_offset_is_kept(read: Reader) -> None:
    found = read("2999-12-31T19:04:17+09:00")

    assert found is not None
    assert found.utcoffset() == timedelta(hours=9)


# ---------------------------------------------------------------- through the Redis store


@pytest.mark.anyio
@pytest.mark.parametrize("text", list(NO_INSTANT.values()), ids=list(NO_INSTANT))
async def test_a_stored_session_whose_expiry_names_no_instant_is_a_miss(text: str) -> None:
    value = stored(session=wire_session(expiresAt=text))
    store = RedisSessionStore(client=RecordingRedis({TOKEN: value}))  # type: ignore[arg-type]

    assert await store.fetch_session_by_token(TOKEN) is None


@pytest.mark.anyio
@pytest.mark.parametrize("text", list(NO_INSTANT.values()), ids=list(NO_INSTANT))
async def test_a_user_whose_ban_end_names_no_instant_is_refused(text: str) -> None:
    value = stored(user=wire_user(banned=True, banExpires=text))
    store = RedisSessionStore(client=RecordingRedis({TOKEN: value}))  # type: ignore[arg-type]

    assert await store.fetch_session_by_token(TOKEN) is None


@pytest.mark.anyio
async def test_a_stored_session_with_the_text_better_auth_writes_is_found() -> None:
    value = stored(session=wire_session(expiresAt="2999-12-31T10:04:17.000Z"))
    store = RedisSessionStore(client=RecordingRedis({TOKEN: value}))  # type: ignore[arg-type]

    found = await store.fetch_session_by_token(TOKEN)

    assert found is not None
    assert found.expires_at == INSTANT
