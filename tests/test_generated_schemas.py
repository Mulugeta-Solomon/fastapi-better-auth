"""The tables Better Auth's Drizzle and Prisma generators make, read by both SQL stores.

Every schema in `generated_schemas.py` holds the same six people, and each is asked for through the
store and through a request. A session the store did not find is a `401` as well, so the store is
always asked first. Asyncio only: `aiosqlite` drives the event loop directly.
"""

from __future__ import annotations

import logging
import pathlib
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import replace
from datetime import datetime
from typing import Any

import pytest
from sqlalchemy import Uuid

from fastapi_better_auth import (
    AdminUser,
    ConfigurationError,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
    User,
)
from fastapi_better_auth._internal.stores import sqlalchemy_core
from fastapi_better_auth._internal.stores.sqlalchemy_core import Discovered
from fastapi_better_auth._internal.stores.upstream import NOT_MILLISECONDS
from tests.cookies import COOKIE, http, run, sign
from tests.deadlines import LONG, verifier
from tests.generated_schemas import (
    CREATED,
    DAY,
    GENERATED,
    PEOPLE,
    UPDATED,
    Generated,
    ids_of,
    insert,
    make_database,
    make_tables,
    rows_for,
    run_sql,
    seconds,
    this_second,
    token_of,
)
from tests.log_hygiene import capturing
from tests.stores import FLAVOURS, StoreFixture
from tests.test_sqlite_dates import said, status, unusable

Store = SqlAlchemySessionStore | SyncStoreAdapter

SESSION_FIELDS = [
    "id",
    "token",
    "expiresAt",
    "userId",
    "createdAt",
    "updatedAt",
    "ipAddress",
    "userAgent",
    "impersonatedBy",
]
USER_FIELDS = [
    "id",
    "name",
    "email",
    "emailVerified",
    "image",
    "createdAt",
    "updatedAt",
    "role",
    "banned",
    "banReason",
    "banExpires",
]
"""Better Auth's own names, which a payload carries whatever the columns are called."""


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


def open_database(build: StoreFixture, schema: Generated, now: datetime) -> Store:
    path = build.fresh_path()
    make_database(path, schema, now)
    store, _ = build.over(path, **schema.options)
    return store


EVERY_SCHEMA = pytest.mark.parametrize("schema", list(GENERATED.values()), ids=list(GENERATED))


@pytest.mark.anyio
@pytest.mark.parametrize("person", list(PEOPLE))
@EVERY_SCHEMA
async def test_everybody_is_answered_as_their_session_and_ban_say(
    build: StoreFixture, schema: Generated, person: str, records: list[logging.LogRecord]
) -> None:
    now = this_second()
    store = open_database(build, schema, now)
    who = PEOPLE[person]
    session_id, user_id = ids_of(person)
    ends = None if who.ban_left is None else now + who.ban_left

    await store.connect()
    found = await store.fetch_session_by_token(token_of(person))

    assert found is not None
    assert found.user is not None
    assert (found.id, found.user_id, found.user.id) == (session_id, user_id, user_id)
    assert found.expires_at == now + who.expires
    assert found.impersonated_by == who.impersonated_by
    assert (found.user.banned, found.user.ban_expires) == (who.banned, ends)
    assert await status(store, token=token_of(person)) == who.answer
    assert said(records) == []


@pytest.mark.anyio
@EVERY_SCHEMA
async def test_the_payloads_carry_better_auths_names(
    build: StoreFixture, schema: Generated
) -> None:
    store = open_database(build, schema, this_second())

    found = await store.fetch_session_by_token(token_of("impersonated"))

    assert found is not None
    assert found.user is not None
    assert list(found.payload) == SESSION_FIELDS
    assert list(found.user.payload) == [*USER_FIELDS, schema.column("phoneNumber")]
    assert (found.payload["createdAt"], found.payload["updatedAt"]) == (CREATED, UPDATED)
    assert (found.payload["ipAddress"], found.payload["userAgent"]) == ("203.0.113.7", "probe")
    assert found.user.payload["emailVerified"] is True
    assert found.user.payload[schema.column("phoneNumber")] == "+100"


@pytest.mark.anyio
@pytest.mark.parametrize("person", ["banned", "ban over", "live"])
@EVERY_SCHEMA
async def test_a_user_is_found_by_id(build: StoreFixture, schema: Generated, person: str) -> None:
    now = this_second()
    store = open_database(build, schema, now)
    who = PEOPLE[person]
    _, user_id = ids_of(person)

    found = await store.fetch_user_by_id(user_id)

    assert found is not None
    assert (found.id, found.banned) == (user_id, who.banned)
    assert found.ban_expires == (None if who.ban_left is None else now + who.ban_left)
    assert list(found.payload)[: len(USER_FIELDS)] == USER_FIELDS


@pytest.mark.anyio
@EVERY_SCHEMA
async def test_the_session_a_route_gets_is_whole(build: StoreFixture, schema: Generated) -> None:
    now = this_second()
    store = open_database(build, schema, now)
    cookie = f"{COOKIE}={sign(token_of('ban over'))}"

    session = await run(verifier(store, lookup_timeout=LONG), http(cookie=cookie), AdminUser)

    assert session is not None
    assert isinstance(session.user, AdminUser)
    assert (session.user.email_verified, session.user.ban_reason) == (True, "a reason")
    assert (session.user.created_at, session.user.ban_expires) == (CREATED, now - 2 * DAY)
    assert list(session.raw) == SESSION_FIELDS


@pytest.mark.anyio
@EVERY_SCHEMA
async def test_an_additional_field_reaches_a_user_model_under_either_name(
    build: StoreFixture, schema: Generated
) -> None:
    class Phoned(User):
        phone_number: str

    store = open_database(build, schema, this_second())
    cookie = f"{COOKIE}={sign(token_of('live'))}"

    session = await run(verifier(store, lookup_timeout=LONG), http(cookie=cookie), Phoned)

    assert session is not None
    assert isinstance(session.user, Phoned)
    assert session.user.phone_number == "+100"


# ---------------------------------------------------------------- the way out for seconds


def documented_views() -> list[str]:
    """The two statements `docs/stores.md` prints, as it prints them."""
    page = (pathlib.Path(__file__).parent.parent / "docs" / "stores.md").read_text(encoding="utf-8")
    block = page[page.index("CREATE VIEW auth_session") :].split("```", 1)[0]
    return [statement for statement in block.split(";") if statement.strip()]


@pytest.mark.anyio
@pytest.mark.parametrize("person", list(PEOPLE))
async def test_dates_in_seconds_are_refused_and_read_through_the_documented_views(
    build: StoreFixture, person: str, records: list[logging.LogRecord]
) -> None:
    now = this_second()
    path = build.fresh_path()
    make_database(path, replace(GENERATED["drizzle"], written=seconds), now)
    plain, _ = build.over(path)
    assert await status(plain, token=token_of(person)) == 401
    assert said(records) == [unusable("session", f"its expiresAt {NOT_MILLISECONDS}")]
    records.clear()

    views = documented_views()
    assert len(views) == 2
    run_sql(path, *views)
    store, _ = build.over(path, session_table="auth_session", user_table="auth_user")

    found = await store.fetch_session_by_token(token_of(person))
    assert found is not None
    assert found.expires_at == now + PEOPLE[person].expires
    assert await status(store, token=token_of(person)) == PEOPLE[person].answer
    assert said(records) == []


@pytest.mark.anyio
@pytest.mark.parametrize("person", ["banned", "banned for good", "ban over", "live"])
async def test_a_renamed_banned_and_an_own_column_are_read_through_the_documented_view(
    build: StoreFixture, person: str
) -> None:
    """The page says how: `is_banned AS banned` in the same place, and your own columns added."""
    path = build.fresh_path()
    make_database(path, replace(GENERATED["drizzle"], written=seconds), this_second())
    session_view, user_view = documented_views()
    assert " banned," in user_view
    run_sql(
        path,
        'ALTER TABLE "user" RENAME COLUMN banned TO is_banned',
        session_view,
        user_view.replace(" banned,", " is_banned AS banned, phone_number,"),
    )
    plain, _ = build.over(path)
    with pytest.raises(ConfigurationError, match="no column named banned"):
        await plain.connect()
    store, _ = build.over(path, session_table="auth_session", user_table="auth_user")

    found = await store.fetch_session_by_token(token_of(person))

    assert found is not None
    assert found.user is not None
    assert found.user.banned is PEOPLE[person].banned
    assert found.user.payload["phone_number"] == "+100"
    assert await status(store, token=token_of(person)) == PEOPLE[person].answer


# ---------------------------------------------------------------- ids the database makes


def with_ids(schema: Generated, declared: str) -> Generated:
    """The schema with every id column declared anew, as `generateId` has the generator do."""

    def renewed(fields: Any, ids: dict[str, str]) -> Any:
        return tuple((field, name, ids.get(field, kind)) for field, name, kind in fields)

    session = {"id": f"{declared} PRIMARY KEY NOT NULL", "userId": f"{declared} NOT NULL"}
    return Generated(
        renewed(schema.session, session),
        renewed(schema.user, {"id": f"{declared} PRIMARY KEY NOT NULL"}),
        schema.written,
    )


NAMED = pytest.mark.parametrize("name", ["drizzle", "drizzle camelCase"])


@pytest.mark.anyio
@NAMED
async def test_serial_ids_are_read_as_the_text_better_auth_writes(
    build: StoreFixture, name: str
) -> None:
    schema = with_ids(GENERATED[name], "integer")
    session, user = rows_for("impersonated", this_second())
    path = build.fresh_path()
    make_tables(path, schema)
    insert(
        path,
        schema,
        {**session, "id": 11, "userId": 7, "impersonatedBy": "3"},
        {**user, "id": 7},
    )
    store, log = build.over(path)

    found = await store.fetch_session_by_token(token_of("impersonated"))
    held = await store.fetch_user_by_id("7")

    assert found is not None
    assert held is not None
    assert (found.id, found.user_id, found.impersonated_by, held.id) == ("11", "7", "3", "7")
    assert (found.payload["userId"], held.payload["id"]) == ("7", "7")
    assert log.parameters[-1][0] == 7
    assert await store.fetch_user_by_id("07") is None


@pytest.mark.anyio
@NAMED
async def test_uuid_ids_are_read_as_the_text_better_auth_writes(
    build: StoreFixture, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SQLite reflects no uuid type, so the one fact Postgres would answer is put in where the
    schema is read, under the column's own name. The rest runs for real."""
    schema = GENERATED[name]
    ids = {"id", schema.column("userId"), schema.column("impersonatedBy")}
    original = sqlalchemy_core.reflected

    def answering_uuid(*args: Any) -> Discovered:
        read = original(*args)
        types = {
            table: {column: Uuid() if column in ids else kind for column, kind in columns.items()}
            for table, columns in read.types.items()
        }
        return Discovered(columns=read.columns, types=types, dialect=read.dialect)

    monkeypatch.setattr(sqlalchemy_core, "reflected", answering_uuid)
    session_id, user_id, admin_id = (uuid.UUID(int=n) for n in (0xA1, 0xB2, 0xC3))
    session, user = rows_for("impersonated", this_second())
    path = build.fresh_path()
    make_tables(path, schema)
    insert(
        path,
        schema,
        {
            **session,
            "id": session_id.hex,
            "userId": user_id.hex.upper(),
            "impersonatedBy": admin_id.hex,
        },
        {**user, "id": user_id.hex.upper()},
    )
    store, _ = build.over(path)

    found = await store.fetch_session_by_token(token_of("impersonated"))

    assert found is not None
    assert found.user is not None
    assert (found.id, found.user_id) == (str(session_id), str(user_id))
    assert (found.impersonated_by, found.user.id) == (str(admin_id), str(user_id))
