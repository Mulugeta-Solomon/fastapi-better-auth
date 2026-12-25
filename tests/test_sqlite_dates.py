"""The dates Better Auth writes into SQLite, read the same on every supported Python.

SQLite has no date type. Better Auth's SQL adapter stores what `Date.toISOString()` gives, text that
ends in `Z`, and SQLAlchemy hands that text to `datetime.fromisoformat`, which takes the `Z` only
since Python 3.11. Every other suite seeds the text SQLAlchemy itself writes, which has no zone.

Most rows here are red on Python 3.10 alone when the store leaves the text to the interpreter: a
newer one reads the `Z` by itself. The rows that write a small `z` are red on every version.

Asyncio only: `aiosqlite` drives the event loop directly.
"""

from __future__ import annotations

import logging
import pathlib
from collections.abc import AsyncIterator, Iterator, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest
from sqlalchemy import DateTime, Select, make_url

from fastapi_better_auth import BetterAuth, SqlAlchemySessionStore, SyncStoreAdapter
from fastapi_better_auth._internal.stores.sqlalchemy_core import (
    MOMENTS,
    SESSION_COLUMNS,
    USER_COLUMNS,
    plan_for,
)
from tests.cookies import COOKIE, sign
from tests.deadlines import LONG, verifier
from tests.fakes import session_app
from tests.log_hygiene import LIBRARY_LOGGER, capturing, manifest_site
from tests.stores import FLAVOURS, SESSION_ROW, TOKEN, USER_ID, USER_ROW, StoreFixture, iso

Store = SqlAlchemySessionStore | SyncStoreAdapter

COLUMN_TYPES = ("date", "datetime", "text")
"""`date` is what Better Auth's own migration declares on SQLite. The others are what a deployment
that owns its schema may have; none of them changes what is stored."""

EXPIRES = datetime(2999, 12, 31, 10, 4, 17, 415_000, tzinfo=timezone.utc)
CREATED = datetime(2026, 6, 1, 12, 0, 0, 7_000, tzinfo=timezone.utc)
UPDATED = datetime(2026, 6, 2, 23, 59, 59, 999_000, tzinfo=timezone.utc)
BAN_ENDED = datetime(2026, 6, 3, 0, 0, tzinfo=timezone.utc)
"""Four different instants, so that no column can pass with another one's value."""

HOUR = timedelta(hours=1)
OUTAGE = "session store lookup could not complete"
AHEAD = manifest_site("a stored session's createdAt has no time zone")
CLOCK = "fastapi_better_auth._internal.stores.stored_times.wall_clock"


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


def written(
    column_type: str = "date",
    *,
    session: Mapping[str, Any] | None = None,
    user: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The schema keywords for one session and its user, every date as Better Auth writes it."""
    dates = {"createdAt": iso(CREATED), "updatedAt": iso(UPDATED)}
    types = dict.fromkeys(MOMENTS, column_type)
    return {
        "session_types": types,
        "user_types": types,
        "sessions": ({**SESSION_ROW, **dates, "expiresAt": iso(EXPIRES), **(session or {})},),
        "users": ({**USER_ROW, **dates, "banExpires": iso(BAN_ENDED), **(user or {})},),
    }


async def status(store: Store, *, token: str = TOKEN, times: int = 1) -> int:
    """What a request with this session's cookie is answered: the last of `times`."""
    app = session_app(BetterAuth(verifiers=[verifier(store, lookup_timeout=LONG)]))
    transport = httpx.ASGITransport(app=app)
    answers: list[int] = []
    async with httpx.AsyncClient(transport=transport, base_url="https://api.example.com") as http:
        for _ in range(times):
            answer = await http.get("/required", headers={"cookie": f"{COOKIE}={sign(token)}"})
            answers.append(answer.status_code)
    return answers[-1]


def outages(records: list[logging.LogRecord]) -> list[str]:
    """Which errors were reported as a lookup that could not complete, by class name."""
    ours = [record for record in records if record.name == LIBRARY_LOGGER]
    return [str((r.args or ("",))[0]) for r in ours if str(r.msg).startswith(OUTAGE)]  # type: ignore[index]


# ---------------------------------------------------------------- the text Better Auth writes


@pytest.mark.anyio
@pytest.mark.parametrize("column_type", COLUMN_TYPES)
async def test_a_session_is_found_with_the_instants_that_were_written(
    build: StoreFixture, column_type: str
) -> None:
    store, _ = build(**written(column_type))

    found = await store.fetch_session_by_token(TOKEN)

    assert found is not None
    assert found.user is not None
    assert (found.expires_at, found.user.ban_expires) == (EXPIRES, BAN_ENDED)
    held = {name: found.payload[name] for name in ("expiresAt", "createdAt", "updatedAt")}
    assert held == {"expiresAt": EXPIRES, "createdAt": CREATED, "updatedAt": UPDATED}
    held = {name: found.user.payload[name] for name in ("banExpires", "createdAt", "updatedAt")}
    assert held == {"banExpires": BAN_ENDED, "createdAt": CREATED, "updatedAt": UPDATED}


@pytest.mark.anyio
async def test_a_user_is_found_by_id_with_the_instants_that_were_written(
    build: StoreFixture,
) -> None:
    store, _ = build(**written())

    found = await store.fetch_user_by_id(USER_ID)

    assert found is not None
    assert found.ban_expires == BAN_ENDED
    assert (found.payload["createdAt"], found.payload["updatedAt"]) == (CREATED, UPDATED)


@pytest.mark.anyio
@pytest.mark.parametrize("column", sorted(MOMENTS))
async def test_a_small_z_is_read_as_the_same_instant(build: StoreFixture, column: str) -> None:
    """RFC 3339 allows it, and `RedisSessionStore` reads it. No `fromisoformat` does, so these rows
    say on every Python that each of the four columns is read by the store's own type."""
    small = {column: iso(CREATED).lower()}
    store, _ = build(**written(session=small, user=small))

    if column == "banExpires":
        user = await store.fetch_user_by_id(USER_ID)
        assert user is not None
        assert user.ban_expires == CREATED
    else:
        found = await store.fetch_session_by_token(TOKEN)
        assert found is not None
        assert found.payload[column] == CREATED


@pytest.mark.anyio
@pytest.mark.parametrize("suffix", ["Z", "z"])
async def test_a_stray_digit_before_the_suffix_is_passed_over_on_every_python(
    build: StoreFixture, suffix: str
) -> None:
    """Better Auth writes no such text. The row holds Python 3.10 to what a newer one reads, so that
    a session does not count on one version and fail on another."""
    store, _ = build(**written(session={"expiresAt": f"2999-12-31T10:04:175{suffix}"}))

    found = await store.fetch_session_by_token(TOKEN)

    assert found is not None
    assert found.expires_at == EXPIRES.replace(microsecond=0)


# ---------------------------------------------------------------- what the dates decide


@pytest.mark.anyio
@pytest.mark.parametrize("column_type", COLUMN_TYPES)
@pytest.mark.parametrize(("left", "answer"), [(HOUR, 200), (-HOUR, 401)], ids=["live", "expired"])
async def test_a_session_counts_until_it_expires(
    build: StoreFixture,
    column_type: str,
    left: timedelta,
    answer: int,
    records: list[logging.LogRecord],
) -> None:
    """The real clock. An expired session is refused because it was read, not because it was not:
    a session the store did not find is a 401 as well."""
    expires = (datetime.now(timezone.utc) + left).replace(microsecond=0)
    store, _ = build(**written(column_type, session={"expiresAt": iso(expires)}))

    found = await store.fetch_session_by_token(TOKEN)
    assert found is not None
    assert found.expires_at == expires
    assert await status(store) == answer

    assert outages(records) == []


@pytest.mark.anyio
@pytest.mark.parametrize("column_type", COLUMN_TYPES)
@pytest.mark.parametrize(("left", "answer"), [(HOUR, 401), (-HOUR, 200)], ids=["runs", "ended"])
async def test_a_ban_counts_until_it_ends(
    build: StoreFixture,
    column_type: str,
    left: timedelta,
    answer: int,
    records: list[logging.LogRecord],
) -> None:
    """As above: the ban has to be read, because a user the store did not find is a 401 as well."""
    ends = (datetime.now(timezone.utc) + left).replace(microsecond=0)
    store, _ = build(**written(column_type, user={"banned": True, "banExpires": iso(ends)}))

    found = await store.fetch_session_by_token(TOKEN)
    assert found is not None
    assert found.user is not None
    assert (found.user.banned, found.user.ban_expires) == (True, ends)
    assert await status(store) == answer

    assert outages(records) == []


# ---------------------------------------------------------------- text that ends in no `Z`


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("created", "said"),
    [
        ("2026-06-01T21:00:00.000", 1),
        ("2026-06-01 21:00:00.000000", 1),
        ("2026-06-01T21:00:00.000Z", 0),
    ],
    ids=["no zone", "no zone, as SQLAlchemy writes it", "a zone"],
)
async def test_only_text_with_no_zone_is_judged_as_created_in_the_future(
    build: StoreFixture,
    created: str,
    said: int,
    records: list[logging.LogRecord],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nine hours after the frozen clock. Text with no zone must stay a `datetime` with none: made
    aware here, it would never be judged."""
    clock = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(CLOCK, lambda: clock)
    ahead = clock + 9 * HOUR
    store, _ = build(**written(session={"createdAt": created}))

    found = await store.fetch_session_by_token(TOKEN)

    assert found is not None
    assert found.payload["createdAt"] == ahead
    assert len([record for record in records if record.msg == AHEAD.template]) == said


@pytest.mark.anyio
async def test_text_with_an_offset_keeps_it(build: StoreFixture) -> None:
    store, _ = build(**written(session={"expiresAt": "2999-12-31T19:04:17.415+09:00"}))

    found = await store.fetch_session_by_token(TOKEN)

    assert found is not None
    assert found.expires_at == EXPIRES
    assert found.expires_at.utcoffset() == 9 * HOUR


# ---------------------------------------------------------------- a value that is no date

NO_DATE: dict[str, object] = {
    "words": "tomorrow",
    "nothing": "",
    "only the suffix": "Z",
    "no such month": "2999-13-31T10:04:17.415Z",
    "two zones": "2999-12-31T10:04:17.415+09:00Z",
    "the suffix twice": "2999-12-31T10:04:17ZZ",
    "the small suffix twice": "2999-12-31T10:04:17zz",
    "a letter before the suffix": "2999-12-31T10:04:17xz",
    "a day and no time": "2999-12-31Z",
    "a number of seconds": 32_503_636_800,
    "a letter before the large suffix": "2999-12-31T10:04:17xZ",
}
"""Each would still be ahead of any clock if a part of it were read, so a store that reads one
accepts the session. A plain rewrite of the suffix lets five of them in. In `2999-12-31+00:00` the
parser takes the `+` for the separator and reads a midnight with no zone; and it passes over one
stray character before an offset, on Python 3.10 a `Z` too."""


@pytest.mark.anyio
@pytest.mark.parametrize("value", list(NO_DATE.values()), ids=list(NO_DATE))
@pytest.mark.parametrize("column", ["expiresAt", "createdAt", "updatedAt"])
async def test_a_session_with_a_value_that_is_no_date_is_refused(
    build: StoreFixture, column: str, value: object, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**written(session={column: value}))

    with pytest.raises((ValueError, TypeError)) as caught:
        await store.fetch_session_by_token(TOKEN)
    assert await status(store) == 401

    assert outages(records) == [type(caught.value).__name__]


@pytest.mark.anyio
@pytest.mark.parametrize("value", list(NO_DATE.values()), ids=list(NO_DATE))
@pytest.mark.parametrize("column", ["banExpires", "createdAt", "updatedAt"])
async def test_a_user_with_a_value_that_is_no_date_is_refused(
    build: StoreFixture, column: str, value: object, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**written(user={column: value}))

    with pytest.raises((ValueError, TypeError)) as caught:
        await store.fetch_user_by_id(USER_ID)
    assert await status(store) == 401

    assert outages(records) == [type(caught.value).__name__]


# ---------------------------------------------------------------- every other database

OTHER_DATABASES = (
    "postgresql+asyncpg",
    "postgresql+psycopg",
    "postgresql+psycopg2",
    "mysql+pymysql",
    "mysql+asyncmy",
    "mariadb+pymysql",
    "mssql+pyodbc",
    "oracle+oracledb",
)


def date_types(statement: Select[Any]) -> dict[str, Any]:
    columns = statement.selected_columns
    return {str(c.name): c.type for c in columns if str(c.name).split("_", 1)[1] in MOMENTS}


@pytest.mark.parametrize("database", OTHER_DATABASES)
def test_another_database_reads_its_dates_as_sqlalchemy_does(database: str) -> None:
    """No driver is needed: a dialect that never connects loads none."""
    dialect = make_url(f"{database}://").get_dialect()()
    plan = plan_for("session", "user", None, {"session": SESSION_COLUMNS, "user": USER_COLUMNS})
    stock = DateTime(timezone=True)
    impl = stock.dialect_impl(dialect)
    held = {**date_types(plan.session_statement), **date_types(plan.user_statement)}

    assert len(held) == 6
    for kind in held.values():
        assert type(kind.dialect_impl(dialect)) is type(impl)
        assert kind.dialect_impl(dialect).timezone is True
        assert kind.compile(dialect=dialect) == stock.compile(dialect=dialect)
        assert kind.dialect_impl(dialect).result_processor(dialect, None) == impl.result_processor(
            dialect, None
        )
