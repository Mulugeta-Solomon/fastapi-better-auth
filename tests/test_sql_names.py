"""Which column a SQL store reads for each of Better Auth's fields, and which tables it refuses.

One table has one way of naming: Better Auth's own names, or the snake-case ones its Drizzle
generator makes. `test_own_name_tables.py` holds the first kind; this holds the second, and what a
table of either kind is refused for: two columns for a field a verdict rests on, and a ban's end
or reason with no `banned` beside it.
"""

from __future__ import annotations

import logging
import pathlib
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, Integer, Text, Uuid, event, make_url
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.types import TypeEngine

from fastapi_better_auth import ConfigurationError, SqlAlchemySessionStore, SyncStoreAdapter
from fastapi_better_auth._internal.stores.sql_ids import IdKind
from fastapi_better_auth._internal.stores.sqlalchemy_core import (
    SESSION_COLUMNS,
    USER_COLUMNS,
    Plan,
    plan_for,
)
from tests.generated_schemas import (
    CREATED,
    DAY,
    GENERATED,
    make_database,
    milliseconds,
    run_sql,
    this_second,
    token_of,
)
from tests.log_hygiene import LIBRARY_LOGGER, capturing, manifest_site
from tests.stores import FLAVOURS, StoreFixture
from tests.test_sqlite_dates import status

Store = SqlAlchemySessionStore | SyncStoreAdapter

SNAKE = {
    "expiresAt": "expires_at",
    "userId": "user_id",
    "createdAt": "created_at",
    "updatedAt": "updated_at",
    "ipAddress": "ip_address",
    "userAgent": "user_agent",
    "impersonatedBy": "impersonated_by",
    "emailVerified": "email_verified",
    "banReason": "ban_reason",
    "banExpires": "ban_expires",
}
SNAKE_SESSION = tuple(SNAKE.get(name, name) for name in SESSION_COLUMNS)
SNAKE_USER = tuple(SNAKE.get(name, name) for name in USER_COLUMNS)
TWICE = manifest_site("two columns of table %s may hold the same thing")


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


def said(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.name == LIBRARY_LOGGER]


def opened(build: StoreFixture, name: str, *changes: str, **options: Any) -> Store:
    """A store over a generated database that somebody then changed."""
    path = build.fresh_path()
    make_database(path, GENERATED[name], this_second())
    run_sql(path, *changes)
    store, _ = build.over(path, **options)
    return store


def planned(
    session: tuple[str, ...] = SESSION_COLUMNS, user: tuple[str, ...] = USER_COLUMNS, **options: Any
) -> Plan:
    return plan_for("session", "user", None, {"session": session, "user": user}, **options)


# ---------------------------------------------------------------- the statements

POSTGRES = "postgresql+asyncpg"
MYSQL = "mysql+asyncmy"
SQLITE = "sqlite+aiosqlite"


def compiled(statement: Any, database: str) -> str:
    """One line. No driver is needed: a dialect that never connects loads none."""
    dialect = make_url(f"{database}://").get_dialect()()
    return " ".join(str(statement.compile(dialect=dialect)).split())


def read_from(statement: Any) -> dict[str, str]:
    """Each label of a statement, and the column behind it."""
    return {str(c.name): str(c.element.name) for c in statement.selected_columns}


def test_a_field_is_read_from_its_own_column_or_its_snake_case_one() -> None:
    own, snake = planned(), planned(SNAKE_SESSION, SNAKE_USER)

    assert read_from(own.session_statement) == {
        **{f"s_{name}": name for name in SESSION_COLUMNS},
        **{f"u_{name}": name for name in USER_COLUMNS},
    }
    assert read_from(snake.session_statement) == {
        **{f"s_{name}": SNAKE.get(name, name) for name in SESSION_COLUMNS},
        **{f"u_{name}": SNAKE.get(name, name) for name in USER_COLUMNS},
    }
    assert read_from(snake.user_statement) == {
        f"u_{name}": SNAKE.get(name, name) for name in USER_COLUMNS
    }
    assert (snake.session_columns, snake.user_columns) == (SESSION_COLUMNS, USER_COLUMNS)


@pytest.mark.parametrize("database", [POSTGRES, MYSQL, SQLITE])
def test_a_snake_case_table_is_joined_and_searched_by_its_own_columns(database: str) -> None:
    plan = planned(SNAKE_SESSION, SNAKE_USER)
    statement = compiled(plan.session_statement, database).replace("`", '"')

    assert "ON session.user_id = " in statement
    assert 'session.expires_at AS "s_expiresAt"' in statement
    for own in SNAKE:
        assert f'."{own}"' not in statement
        assert f'."{own}"' not in compiled(plan.user_statement, database).replace("`", '"')


def test_a_migrated_database_gets_the_statements_it_always_did() -> None:
    """Whole, so a change of any part of them is seen."""
    plan = plan_for(
        "session",
        "user",
        "auth",
        {
            "session": ("id", "token", "expiresAt", "userId", "createdAt", "created_at"),
            "user": ("id", "banned", "banExpires", "tenantId"),
        },
    )

    assert compiled(plan.session_statement, "sqlite") == (
        'SELECT auth.session.id AS s_id, auth.session.token AS s_token, auth.session."expiresAt"'
        ' AS "s_expiresAt", auth.session."userId" AS "s_userId", auth.session."createdAt"'
        ' AS "s_createdAt", auth.session.created_at AS s_created_at, auth.user.id AS u_id,'
        ' auth.user.banned AS u_banned, auth.user."banExpires" AS "u_banExpires",'
        ' auth.user."tenantId" AS "u_tenantId"'
        ' FROM auth.session JOIN auth.user ON auth.session."userId" = auth.user.id'
        " WHERE auth.session.token = ? LIMIT ? OFFSET ?"
    )
    assert compiled(plan.user_statement, "sqlite") == (
        "SELECT auth.user.id AS u_id, auth.user.banned AS u_banned,"
        ' auth.user."banExpires" AS "u_banExpires",'
        ' auth.user."tenantId" AS "u_tenantId" FROM auth.user WHERE auth.user.id = ?'
        " LIMIT ? OFFSET ?"
    )


@pytest.mark.parametrize(
    ("kind", "expected"), [(Uuid(), IdKind.UUID), (Integer(), IdKind.INTEGER)], ids=["uuid", "int"]
)
def test_the_type_of_an_id_column_goes_with_its_name(
    kind: TypeEngine[Any], expected: IdKind
) -> None:
    ids = ("id", "user_id", "impersonated_by")
    types = {
        "session": {name: kind if name in ids else Text() for name in SNAKE_SESSION},
        "user": {name: kind if name == "id" else Text() for name in SNAKE_USER},
    }

    plan = planned(SNAKE_SESSION, SNAKE_USER, types=types, dialect="postgresql")

    assert {name: held.kind for name, held in plan.session_ids.items()} == {
        "id": expected,
        "userId": expected,
        "impersonatedBy": expected,
    }
    assert plan.user_id().kind is expected
    cast = "UUID" if expected is IdKind.UUID else "INTEGER"
    assert f'"user".id = $1::{cast}' in compiled(plan.user_statement, POSTGRES)


@pytest.mark.parametrize(
    ("session", "user"),
    [(SESSION_COLUMNS, SNAKE_USER), (SNAKE_SESSION, USER_COLUMNS)],
    ids=["session as migrated", "user as migrated"],
)
def test_each_table_is_read_by_its_own_names(
    session: tuple[str, ...], user: tuple[str, ...]
) -> None:
    plan = planned(session, user)

    read = read_from(plan.session_statement)
    assert [read[f"s_{name}"] for name in SESSION_COLUMNS] == list(session)
    assert [read[f"u_{name}"] for name in USER_COLUMNS] == list(user)


def test_the_way_of_naming_is_the_tables_and_not_each_columns() -> None:
    """One column in another spelling than the rest. Beside Better Auth's own names a snake-case
    one is the application's; in a snake-case table a field's own name still names the field."""
    own = tuple("ban_expires" if name == "banExpires" else name for name in USER_COLUMNS)
    snake = tuple("banExpires" if name == "ban_expires" else name for name in SNAKE_USER)

    beside_own, beside_snake = (
        read_from(planned(user=columns).user_statement) for columns in (own, snake)
    )

    assert (beside_own["u_ban_expires"], beside_own["u_createdAt"]) == ("ban_expires", "createdAt")
    assert "u_banExpires" not in beside_own
    assert (beside_snake["u_banExpires"], beside_snake["u_createdAt"]) == (
        "banExpires",
        "created_at",
    )


def test_a_name_better_auth_has_on_the_other_table_is_the_applications_own() -> None:
    """`expires_at` on `user` and `ban_expires` on `session` are no fields of theirs."""
    plan = planned((*SNAKE_SESSION, "ban_expires"), (*SNAKE_USER, "expires_at", "user_id"))

    assert plan.session_columns == (*SESSION_COLUMNS, "ban_expires")
    assert plan.user_columns == (*USER_COLUMNS, "expires_at", "user_id")


# ---------------------------------------------------------------- both spellings in one table

REFUSED = (
    ("user", "banExpires", "ban_expires"),
    ("session", "expiresAt", "expires_at"),
    ("session", "userId", "user_id"),
)


@pytest.mark.anyio
@pytest.mark.parametrize(("table", "own", "snake"), REFUSED, ids=[row[1] for row in REFUSED])
@pytest.mark.parametrize("name", ["drizzle", "drizzle camelCase"])
@pytest.mark.parametrize("call", ["connect", "lookup", "request"])
async def test_a_table_with_two_columns_a_verdict_could_rest_on_is_refused(
    build: StoreFixture, name: str, table: str, own: str, snake: str, call: str
) -> None:
    """Whichever of the two the schema had first."""
    added = own if name == "drizzle" else snake
    store = opened(build, name, f'ALTER TABLE "{table}" ADD COLUMN "{added}" integer')

    with pytest.raises(ConfigurationError) as caught:
        await called(store, call)

    assert str(caught.value) == (
        f"table {table} has both {own} and {snake}, and this store cannot tell which one Better"
        " Auth writes: the wrong one could let in what Better Auth refuses. Remove the one that"
        " Better Auth does not write, or give it another name."
    )


async def called(store: Store, call: str) -> object:
    """The three ways in: at start, by route code, and in a request."""
    if call == "connect":
        return await store.connect()
    if call == "lookup":
        return await store.fetch_session_by_token(token_of("live"))
    return await status(store, token=token_of("live"))


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("name", "left"), [("drizzle", "banExpires"), ("drizzle camelCase", "ban_expires")]
)
async def test_a_running_ban_beside_a_lapsed_one_in_the_other_spelling_lets_nobody_in(
    build: StoreFixture, name: str, left: str
) -> None:
    """The table a move from one schema to the other leaves: the old column kept its old end."""
    lapsed = milliseconds(this_second() - 30 * DAY)
    store = opened(
        build,
        name,
        f'ALTER TABLE "user" ADD COLUMN "{left}" integer',
        f'UPDATE "user" SET "{left}" = {lapsed}',
    )

    with pytest.raises(ConfigurationError, match="banExpires and ban_expires"):
        await store.fetch_session_by_token(token_of("banned"))
    with pytest.raises(ConfigurationError, match="banExpires and ban_expires"):
        await status(store, token=token_of("banned"))


@pytest.mark.anyio
async def test_generated_copies_under_better_auths_names_are_two_columns_like_any_other(
    build: StoreFixture,
) -> None:
    """Added so that a store that knew only `expiresAt` could read the table: they always agree
    with the columns they copy, and nothing in the table says so."""
    copies = [
        f'ALTER TABLE session ADD COLUMN "{own}" GENERATED ALWAYS AS ({SNAKE[own]}) VIRTUAL'
        for own in ("expiresAt", "userId")
    ]
    store = opened(build, "drizzle", *copies)

    for call in ("connect", "request"):
        with pytest.raises(
            ConfigurationError, match="both expiresAt and expires_at, userId and user_id,"
        ):
            await called(store, call)


def test_every_pair_a_table_has_is_named_at_once() -> None:
    with pytest.raises(ConfigurationError) as caught:
        planned((*SESSION_COLUMNS, "user_id", "expires_at"))

    assert "expiresAt and expires_at" in str(caught.value)
    assert "userId and user_id" in str(caught.value)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("table", "own", "snake", "values"),
    [
        ("session", "impersonatedBy", "impersonated_by", ("u-own", "u-snake")),
        ("user", "emailVerified", "email_verified", (True, 0)),
    ],
    ids=["impersonatedBy", "emailVerified"],
)
@pytest.mark.parametrize("name", ["drizzle", "drizzle camelCase"])
async def test_two_columns_for_a_field_that_refuses_nobody_are_a_warning_and_the_own_name_is_read(
    build: StoreFixture,
    name: str,
    table: str,
    own: str,
    snake: str,
    values: tuple[Any, Any],
    records: list[logging.LogRecord],
) -> None:
    held = ", ".join(
        f'"{column}" = {value!r}' for column, value in zip((own, snake), values, strict=True)
    )
    store = opened(
        build,
        name,
        f'ALTER TABLE "{table}" ADD COLUMN "{own if name == "drizzle" else snake}"',
        f'UPDATE "{table}" SET {held}',
    )

    await store.connect()
    await store.connect()
    found = await store.fetch_session_by_token(token_of("live"))

    assert found is not None
    assert found.user is not None
    payload = found.payload if table == "session" else found.user.payload
    assert (payload[own], payload[snake]) == values
    assert found.impersonated_by == ("u-own" if table == "session" else None)
    (line,) = [record for record in records if record.name == LIBRARY_LOGGER]
    assert line.msg == TWICE.template
    assert line.args == (table, own, snake)
    assert line.getMessage() == (
        f"two columns of table {table} may hold the same thing, {own} and {snake}. This store reads"
        " the first and takes the second for a column of your own. If Better Auth writes the"
        " second, remove the first."
    )
    assert await status(store, token=token_of("live")) == 200


@pytest.mark.anyio
async def test_a_refused_table_repeats_no_line_about_the_other_one(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    """The schema is read again on every lookup until both tables are accepted."""
    store = opened(
        build,
        "drizzle",
        'ALTER TABLE session ADD COLUMN "impersonatedBy" text',
        'ALTER TABLE "user" RENAME COLUMN banned TO is_banned',
    )

    for call in ("connect", "lookup", "request"):
        with pytest.raises(ConfigurationError, match="no column named banned"):
            await called(store, call)

    assert said(records) == []


# ---------------------------------------------------------------- a ban's columns without `banned`


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("name", "ends"), [("drizzle", "ban_expires"), ("drizzle camelCase", "banExpires")]
)
@pytest.mark.parametrize("call", ["connect", "lookup", "request"])
async def test_a_bans_end_without_banned_is_refused(
    build: StoreFixture, name: str, ends: str, call: str
) -> None:
    store = opened(build, name, 'ALTER TABLE "user" RENAME COLUMN banned TO is_banned')

    with pytest.raises(ConfigurationError) as caught:
        await called(store, call)

    assert str(caught.value) == (
        f"table user has {ends} and no column named banned. Better Auth's admin plugin declares the"
        " two together, so banned may have another name there, and this store would not see a ban."
        ' Give the store a SQL view that names that column banned: see "Which schemas the SQL stores'
        ' read" in docs/stores.md. If Better Auth does not use the admin plugin, remove'
        f" {ends}, or give the store a view without it."
    )


NARROW = ("id", "email", "is_banned")
"""None of the fields that say which way of naming a `user` table has."""
UNSEEN: dict[str, tuple[tuple[str, ...], str]] = {
    "own names, a reason": (("id", "createdAt", "banReason"), "banReason"),
    "snake-case names, a reason": (("id", "created_at", "ban_reason"), "ban_reason"),
    "snake-case names, an own reason": (("id", "created_at", "banReason"), "banReason"),
    "neither, an end": ((*NARROW, "banExpires"), "banExpires"),
    "neither, a snake-case end": ((*NARROW, "ban_expires"), "ban_expires"),
    "neither, a reason": ((*NARROW, "banReason"), "banReason"),
    "neither, a snake-case reason": ((*NARROW, "ban_reason"), "ban_reason"),
    "neither, both": ((*NARROW, "ban_reason", "ban_expires"), "ban_expires"),
    "own names, both": (("id", "createdAt", "banReason", "banExpires"), "banExpires"),
    "own names, a reason and an own ban_expires": (
        ("id", "createdAt", "ban_expires", "banReason"),
        "banReason",
    ),
}


@pytest.mark.parametrize(("columns", "sign"), UNSEEN.values(), ids=list(UNSEEN))
def test_a_column_of_a_ban_without_banned_is_refused_by_its_name(
    columns: tuple[str, ...], sign: str
) -> None:
    with pytest.raises(ConfigurationError) as caught:
        planned(user=columns)

    assert str(caught.value).startswith(f"table user has {sign} and no column named banned. ")
    assert f"remove {sign}, or give the store a view without it." in str(caught.value)


@pytest.mark.parametrize("columns", [columns for columns, _ in UNSEEN.values()], ids=list(UNSEEN))
def test_with_banned_beside_it_each_of_them_is_read(columns: tuple[str, ...]) -> None:
    assert "banned" in planned(user=(*columns, "banned")).user_columns


@pytest.mark.parametrize("sign", ["ban_expires", "ban_reason"])
@pytest.mark.parametrize("own", ["emailVerified", "createdAt", "updatedAt"])
def test_beside_better_auths_own_names_a_snake_case_column_is_the_applications(
    own: str, sign: str
) -> None:
    plan = planned(user=("id", own, sign))

    assert plan.user_columns[-1] == sign


@pytest.mark.parametrize("columns", [("id",), NARROW, ("id", "email", "ban_until")], ids=" ".join)
def test_a_narrow_table_with_no_column_of_a_ban_is_read(columns: tuple[str, ...]) -> None:
    assert planned(user=columns).user_columns[0] == "id"


@pytest.mark.anyio
@pytest.mark.parametrize("call", ["connect", "lookup", "request"])
async def test_a_view_that_shows_neither_way_of_naming_is_refused_at_each_way_in(
    build: StoreFixture, call: str
) -> None:
    path = build.fresh_path()
    opened(build, "drizzle")
    run_sql(
        path,
        'CREATE VIEW narrow AS SELECT id, email, banned AS is_banned, ban_expires FROM "user"',
    )
    store, _ = build.over(path, user_table="narrow")

    with pytest.raises(ConfigurationError, match="table narrow has ban_expires and no column"):
        await called(store, call)


def test_of_several_reasons_the_two_columns_are_said_first_and_the_ban_last() -> None:
    """Of one table: what is named first is what has to be settled before the rest can be read."""
    user = ("name", "email_verified", "ban_expires", "banExpires")
    for table, said_first in (
        (user, "has both banExpires and ban_expires"),
        (user[:-1], "is missing id,"),
        (("id", *user[:-1]), "has ban_expires and no column named banned"),
    ):
        with pytest.raises(ConfigurationError, match=f"table user {said_first}"):
            planned(user=table, user_allowed=("nothing",))


PASSED_ON = (
    ("session", "created_at", "createdAt"),
    ("session", "ip_address", "ipAddress"),
    ("user", "updated_at", "updatedAt"),
    ("user", "ban_reason", "banReason"),
)


@pytest.mark.anyio
@pytest.mark.parametrize(("table", "snake", "own"), PASSED_ON, ids=[row[1] for row in PASSED_ON])
async def test_an_applications_own_column_beside_a_passed_on_one_stays_its_own(
    build: StoreFixture, table: str, snake: str, own: str, records: list[logging.LogRecord]
) -> None:
    store = opened(
        build,
        "drizzle camelCase",
        f'ALTER TABLE "{table}" ADD COLUMN {snake} text',
        f"UPDATE \"{table}\" SET {snake} = 'mine'",
    )

    found = await store.fetch_session_by_token(token_of("live"))

    assert found is not None
    assert found.user is not None
    payload = found.payload if table == "session" else found.user.payload
    assert payload[snake] == "mine"
    assert payload[own] != "mine"
    assert found.payload["createdAt"] == CREATED
    assert said(records) == []


# ---------------------------------------------------------------- allow-lists


def extras(plan: Plan) -> tuple[str, ...]:
    return tuple(name for name in plan.user_columns if name not in USER_COLUMNS)


TABLES = pytest.mark.parametrize("columns", [USER_COLUMNS, SNAKE_USER], ids=["own", "snake"])


@TABLES
@pytest.mark.parametrize("allowed", [("banExpires",), ("email", "emailVerified")], ids=" ".join)
def test_an_allow_list_takes_a_better_auth_column_under_its_own_name(
    columns: tuple[str, ...], allowed: tuple[str, ...]
) -> None:
    plan = planned(user=(*columns, "tenant_id"), user_allowed=allowed)

    assert plan.user_columns == USER_COLUMNS


@pytest.mark.parametrize("allowed", [("ban_expires",), ("banExpires", "ban_expires")], ids=" ".join)
def test_an_allow_list_takes_a_snake_case_name_the_table_has_and_no_other(
    allowed: tuple[str, ...],
) -> None:
    assert planned(user=(*SNAKE_USER, "mine"), user_allowed=allowed).user_columns == USER_COLUMNS
    with pytest.raises(ConfigurationError, match="has no column ban_expires,"):
        planned(user=(*USER_COLUMNS, "mine"), user_allowed=allowed)


def test_an_allow_list_cannot_name_an_extra_of_a_snake_case_table_in_the_other_spelling() -> None:
    """`createdAt` is there beside `created_at`, so the second is the table's name for an extra and
    for nothing else."""
    table = (*SNAKE_USER, "createdAt")

    assert extras(planned(user=table)) == ("created_at",)
    assert extras(planned(user=table, user_allowed=("created_at",))) == ("created_at",)
    assert extras(planned(user=table, user_allowed=("createdAt", "banExpires"))) == ()
    with pytest.raises(ConfigurationError, match="has no column updatedat,"):
        planned(user=table, user_allowed=("updatedat",))


@TABLES
def test_an_allow_list_names_every_other_column_as_the_table_does(
    columns: tuple[str, ...],
) -> None:
    table = (*columns, "tenant_id", "phoneNumber", "internal_ref")

    plan = planned(user=table, user_allowed=("tenant_id", "phoneNumber"))

    assert extras(plan) == ("tenant_id", "phoneNumber")
    for wrong in ("tenantId", "phone_number", "expires_at", "banexpires"):
        with pytest.raises(ConfigurationError, match=f"has no column {wrong}"):
            planned(user=table, user_allowed=(wrong,))


def test_an_allow_list_can_name_an_extra_in_the_other_spelling_of_a_better_auth_column() -> None:
    table = (*USER_COLUMNS, "created_at")

    assert extras(planned(user=table)) == ("created_at",)
    assert extras(planned(user=table, user_allowed=("created_at",))) == ("created_at",)
    assert extras(planned(user=table, user_allowed=("createdAt",))) == ()


def test_an_allow_list_cannot_name_a_better_auth_column_the_table_lacks() -> None:
    table = tuple(name for name in SNAKE_USER if name != "email_verified")

    for name in ("emailVerified", "email_verified"):
        with pytest.raises(ConfigurationError, match=f"has no column {name}"):
            planned(user=table, user_allowed=(name,))


@pytest.mark.anyio
@pytest.mark.parametrize("listed", ["ban_expires", "banExpires"])
async def test_a_store_with_an_allow_list_still_reads_the_ban(
    build: StoreFixture, listed: str
) -> None:
    store = opened(build, "drizzle", user_columns=[listed], session_columns=[])

    found = await store.fetch_session_by_token(token_of("banned"))

    assert found is not None
    assert found.user is not None
    assert found.user.banned is True
    assert found.user.ban_expires is not None
    assert "phone_number" not in found.user.payload
    assert await status(store, token=token_of("banned")) == 401


# ---------------------------------------------------------------- columns that are not there


@pytest.mark.anyio
@pytest.mark.parametrize("call", ["connect", "lookup"])
async def test_a_column_missing_from_a_snake_case_table_is_named_in_both_spellings(
    build: StoreFixture, call: str
) -> None:
    store = opened(build, "drizzle", 'ALTER TABLE session RENAME COLUMN "expires_at" TO valid_to')

    with pytest.raises(ConfigurationError) as caught:
        await (store.connect() if call == "connect" else store.fetch_session_by_token("tok-live"))

    message = str(caught.value)
    assert "table session is missing expiresAt (or expires_at), which" in message
    assert "Run the Better Auth migration" not in message
    assert "Drizzle" in message


def test_a_missing_column_with_one_spelling_is_named_once() -> None:
    with pytest.raises(ConfigurationError, match="is missing token, which"):
        planned(tuple(name for name in SNAKE_SESSION if name != "token"))


def test_a_table_with_neither_spelling_is_told_both() -> None:
    with pytest.raises(ConfigurationError) as caught:
        planned(("id", "token", "sid"))

    assert "expiresAt (or expires_at), userId (or user_id), which" in str(caught.value)
    assert "one way of naming" not in str(caught.value)


@pytest.mark.parametrize(
    ("columns", "missing", "beside"),
    [
        (("id", "token", "expiresAt", "user_id"), "userId", "user_id, but expiresAt"),
        (("id", "token", "expires_at", "userId"), "expiresAt", "expires_at, but userId"),
        (
            ("id", "expires_at", "user_id", "userAgent"),
            "token, expiresAt, userId",
            "expires_at and user_id, but userAgent",
        ),
    ],
    ids=["user_id", "expires_at", "both"],
)
def test_a_table_with_both_ways_of_naming_is_told_that_it_has_them(
    columns: tuple[str, ...], missing: str, beside: str
) -> None:
    with pytest.raises(ConfigurationError) as caught:
        planned(columns)

    message = str(caught.value)
    assert f"table session is missing {missing}, which" in message
    assert message.endswith(
        f" It has {beside} there has Better Auth's own name, and one table has one way of naming:"
        " beside Better Auth's own names, a snake-case column is taken for the application's."
    )


def test_a_table_with_better_auths_own_names_is_told_the_own_name_alone() -> None:
    with pytest.raises(ConfigurationError) as caught:
        planned(tuple(name for name in SESSION_COLUMNS if name != "userId"))

    assert "is missing userId, which" in str(caught.value)
    assert "one way of naming" not in str(caught.value)


# ---------------------------------------------------------------- two schemas


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("schema", "answered"), [(None, "u-live"), ("other", "u-live-other")], ids=["default", "named"]
)
async def test_each_schema_is_read_by_its_own_names(
    build: StoreFixture, schema: str | None, answered: str
) -> None:
    """The tables under the other spelling, in another schema of the same database, count for
    neither: they are no second spelling, and their names are not looked for in these."""
    here, there = build.fresh_path(), build.fresh_path().with_name("other.sqlite")
    make_database(here, GENERATED["drizzle camelCase"], this_second())
    make_database(there, GENERATED["drizzle"], this_second())
    run_sql(
        there,
        "UPDATE session SET user_id = user_id || '-other'",
        "UPDATE \"user\" SET id = id || '-other'",
    )
    store, _ = build.over(here, **({} if schema is None else {"schema": schema}))
    attach_to(build.engines[-1], there)

    await store.connect()
    found = await store.fetch_session_by_token(token_of("live"))

    assert found is not None
    assert found.user_id == answered
    assert found.expires_at - this_second() > timedelta(days=5)
    assert (await store.fetch_user_by_id(answered)) is not None


def attach_to(engine: Engine | AsyncEngine, other: pathlib.Path) -> None:
    """Give every connection a second schema, `other`."""

    def attach(connection: Any, _: object) -> None:
        cursor = connection.cursor()
        cursor.execute("ATTACH DATABASE ? AS other", (str(other),))
        cursor.close()

    event.listen(
        engine.sync_engine if isinstance(engine, AsyncEngine) else engine, "connect", attach
    )
