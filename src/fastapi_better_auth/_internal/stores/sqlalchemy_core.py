"""Everything in this package that touches SQLAlchemy - which is why nothing imports it eagerly.

`sqlalchemy` is an optional extra, so importing `fastapi_better_auth` must work without it. This
module, and the two it alone imports (`sql_widths`, `sqlalchemy_bound`), are the only places the
library names it, and `sqlalchemy_store` reaches it through a guarded import at construction
time - the same shape `httpx_transports` uses for its own extra.

Better Auth's schema as SQLAlchemy Core sees it: two tables, quoted, and two SELECTs.

Declared rather than reflected. Reflection would make the statement depend on a round trip
whose result nobody reviewed, and it cannot tell a column better-auth added from one this
deployment did - which is precisely the difference `plan_for` exists to make. What *is* read
from the live database is the column list, once, so that a query never names a column that is
not there and the admin plugin's fields are surfaced only where they exist.

Identifiers are camelCase and one table is called `user`, which is a reserved word in Postgres.
SQLAlchemy quotes both for us because it quotes anything that is not a plain lowercase
non-reserved name - the statements are asserted against, so the day that changes is a red test
and not a syntax error in production. Where a table has the snake-case names Better Auth's Drizzle
generator gives, only the columns' names in the statement change: `sql_names` decides that.

The one *type* read from the live database is that of the id columns (`session.id`,
`session.userId`, `session.impersonatedBy`, `user.id`), from the same reflection call: a
deployment whose ids the database generates has integer or uuid columns there, and both reading
an id and binding one to look a user up depend on which (`sql_ids` carries both directions).
Every other type stays declared, and an id column of any type but integer or uuid is read as text,
exactly as before.
"""

from __future__ import annotations

import hmac
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, cast

from sqlalchemy import (
    BindParameter,
    Column,
    Connection,
    DateTime,
    Dialect,
    Engine,
    Integer,
    MetaData,
    Select,
    Table,
    Text,
    Uuid,
    bindparam,
    inspect,
    select,
)
from sqlalchemy.dialects import sqlite
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.types import TypeEngine

from ..errors import AuthServiceUnavailable, ConfigurationError
from ..once import Once, OnceByKey
from ..reasons import fingerprint
from .diagnostics import created_ahead, drifted, spelled_twice, unread_impersonator, unusable
from .records import StoredSession, StoredUser
from .sql_ids import INT64_RANGE, IdKind, IntegerRange, bind_id, read_id
from .sql_names import TableNames, names_in, refuse_an_unseen_ban
from .sql_widths import integer_range
from .sqlalchemy_bound import (
    POSTGRES,
    bounded_engine,
    confirmed_bound,
    new_probe,
    probe_params,
    readback_statement,
    refuse_autocommit,
    settings_in_order,
    timeout_params,
    timeout_statement,
)
from .stored_times import AHEAD_MINUTES, is_ahead
from .upstream import (
    NoDate,
    as_db_flag,
    as_moment,
    as_text,
    as_verified,
    millisecond_moment,
    text_moment,
)

# Re-exported so the two store modules can name the exception class in an `except` without
# importing `sqlalchemy` itself - they have to import cleanly when the extra is absent (D-146). The
# `statement_timeout=` bound is reached the same way, through the one module the stores import.
__all__ = [
    "SQLAlchemyError",
    "bounded_engine",
    "confirmed_bound",
    "new_probe",
    "probe_params",
    "readback_statement",
    "refuse_autocommit",
    "settings_in_order",
    "timeout_params",
    "timeout_statement",
]

SESSION_REQUIRED: tuple[str, ...] = ("id", "token", "expiresAt", "userId")
SESSION_OPTIONAL: tuple[str, ...] = ("createdAt", "updatedAt", "ipAddress", "userAgent")
SESSION_ADMIN: tuple[str, ...] = ("impersonatedBy",)
USER_REQUIRED: tuple[str, ...] = ("id",)
USER_OPTIONAL: tuple[str, ...] = (
    "name",
    "email",
    "emailVerified",
    "image",
    "createdAt",
    "updatedAt",
)
USER_ADMIN: tuple[str, ...] = ("role", "banned", "banReason", "banExpires")

SESSION_IDS: tuple[str, ...] = ("id", "userId", "impersonatedBy")
USER_IDS: tuple[str, ...] = ("id",)
"""The columns holding an id - a row's own or a reference to a user's - whose type is read."""

SESSION_COLUMNS = SESSION_REQUIRED + SESSION_OPTIONAL + SESSION_ADMIN
USER_COLUMNS = USER_REQUIRED + USER_OPTIONAL + USER_ADMIN
KNOWN = frozenset(SESSION_COLUMNS + USER_COLUMNS)

MOMENTS = frozenset({"expiresAt", "createdAt", "updatedAt", "banExpires"})
# Read as the driver answers them, and never through SQLAlchemy's `Boolean`: on SQLite, MySQL and SQL
# Server it makes `True` of every value it does not know. A `banned` that `as_db_flag` cannot read is a miss,
# because a decision keys on it (A3). An `emailVerified` that `as_verified` cannot read is handed on
# as it is, for the application's user model to judge.
RAW_FLAGS = frozenset({"banned", "emailVerified"})

SESSION_PREFIX = "s_"
USER_PREFIX = "u_"
TOKEN_PARAM = "token"
USER_ID_PARAM = "user_id"
ROW_LIMIT = 2
"""Two, so that a second row is *seen* rather than silently discarded by a `LIMIT 1`.

`session.token` carries a unique constraint upstream, so a second row means the constraint is
not there - a hand-rolled migration, a copied table - and picking one of two sessions at random
is not something this library will do. Two rows is a miss.
"""

MISSING_TABLE = (
    "table {table} does not exist in the database this store was pointed at. Either the Better"
    " Auth migration has not been run against it, or the table is named something else - pass"
    " session_table= / user_table= (and schema=) to say so."
)
MISSING_REQUIRED = (
    "table {table} is missing {columns}, which this store reads on every lookup. A session"
    " cannot be found without them, so every request would fail at the database instead of"
    " here. Point the store at the table Better Auth writes, or bring that table up to date with"
    " the schema your Better Auth server uses: its own migration's, Drizzle's or Prisma's. A name"
    " changed with Better Auth's `fields` option is not looked for: see \"Which schemas the SQL"
    ' stores read" in docs/stores.md.{names}'
)
UNKNOWN_COLUMN = (
    "table {table} has no column {columns}, which the allow-list passed for it names. Every name"
    " on an allow-list has to exist on the table it belongs to - check the spelling against the"
    " live schema, or take the name off the list."
)
BLANK_NAME = "{parameter} must be a non-empty table name; got {value!r}."
SAME_NAME = "session_table and user_table are both {value!r}; they name two different tables."
NOT_A_SEQUENCE = (
    "{parameter} must be a sequence of column names, or None to read every column; got {actual}."
)
ONE_STRING = (
    "{parameter} must be a sequence of column names, not a single string: {value!r} would be"
    " iterated one character at a time. Pass [{value!r}] to name one column."
)
BYTES_NOT_NAMES = (
    "{parameter} must hold str column names, not bytes; got {value!r}. Iterating bytes yields"
    " integers rather than characters, so a name has to arrive decoded."
)
BLANK_COLUMN = "{parameter} must hold non-empty str column names; got {value!r}."
REPEATED_COLUMN = "{parameter} names {value!r} more than once."
WRONG_ENGINE = "engine must be a SQLAlchemy {expected}; got {actual}. {advice}"
ASYNC_ADVICE = (
    "Build one with create_async_engine(...) and an async driver (postgresql+asyncpg,"
    " postgresql+psycopg, mysql+asyncmy), or use SyncStoreAdapter if your deployment only has a"
    " synchronous engine."
)
SYNC_ADVICE = (
    "Build one with create_engine(...). If you already have an AsyncEngine, use"
    " SqlAlchemySessionStore instead - it needs no worker thread."
)


Columns = Mapping[str, "tuple[str, ...] | None"]
"""Each table's columns once discovered, in the database's own order; `None` = no such table."""

Types = Mapping[str, Mapping[str, "TypeEngine[Any]"]]
"""Each table's reflected column types, by column name; a table or column absent = unknown."""


@dataclass(frozen=True)
class Discovered:
    """What one reflection pass read: the columns, their types, and the dialect that read them.

    The dialect is part of the answer because a type class does not fix a width: SQLite's
    `INTEGER` holds 64 bits and Postgres's 32 (`sql_widths`).
    """

    columns: Columns
    types: Types = field(default_factory=dict[str, Mapping[str, "TypeEngine[Any]"]])
    dialect: str | None = None


@dataclass(frozen=True)
class IdColumn:
    """An id column's kind, and the type a lookup binds against it with.

    The bind type is the *reflected* one, never a family stand-in: Postgres drivers that cast
    their parameters (asyncpg renders `$1::BIGINT`) would otherwise cast a `bigint` id to
    `integer` and fail on every id past 2**31.

    `integer_range` is what an integer column holds on its dialect; a lookup outside it is a miss
    before any statement, because bound it is a driver error rather than an empty result.
    """

    kind: IdKind = IdKind.TEXT
    bind_type: TypeEngine[Any] | None = None
    integer_range: IntegerRange = INT64_RANGE


TEXT_ID = IdColumn()


@dataclass(frozen=True)
class Plan:
    """Which columns this database actually has, and the two statements that read them."""

    session_columns: tuple[str, ...]
    user_columns: tuple[str, ...]
    session_statement: Select[Any]
    user_statement: Select[Any]
    session_ids: Mapping[str, IdColumn] = field(default_factory=dict[str, IdColumn])
    user_ids: Mapping[str, IdColumn] = field(default_factory=dict[str, IdColumn])

    def user_id(self) -> IdColumn:
        return self.user_ids.get("id", TEXT_ID)


def validated_name(parameter: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError(BLANK_NAME.format(parameter=parameter, value=value))
    return value


def validated_names(session_table: object, user_table: object) -> tuple[str, str]:
    """Checked at construction, before anything is built out of them or asked of a database."""
    session_name = validated_name("session_table", session_table)
    user_name = validated_name("user_table", user_table)
    if session_name == user_name:
        raise ConfigurationError(SAME_NAME.format(value=session_name))
    return session_name, user_name


def validated_columns(parameter: str, value: object) -> tuple[str, ...] | None:
    """An allow-list of extra columns, checked at construction; `None` reads every column.

    A bare string is the mistake worth its own message: `Sequence[str]` accepts one, and iterating
    it yields single characters, so the failure would otherwise surface as a discovery error about
    a column called `t`. `bytes` gets a second: iterating it yields integers rather than
    characters, and the one thing the string message says to do - pass `[value]` - is refused
    again by the item check below.

    A `set` is refused because the parameter is declared `Sequence[str]` and a set is not one; a
    type-contract violation is better refused where it is written than silently accepted. It also
    costs two refusals their meaning: `UNKNOWN_COLUMN` joins the names it was given, so one wrong
    list would read differently run to run, and `REPEATED_COLUMN` could never fire at all - a set
    collapses the duplicate it exists to report.
    """
    if value is None:
        return None
    if isinstance(value, bytes):
        raise ConfigurationError(BYTES_NOT_NAMES.format(parameter=parameter, value=value))
    if isinstance(value, str):
        raise ConfigurationError(ONE_STRING.format(parameter=parameter, value=value))
    if not isinstance(value, Sequence):
        raise ConfigurationError(
            NOT_A_SEQUENCE.format(parameter=parameter, actual=type(value).__name__)
        )
    names: list[str] = []
    for name in cast("Sequence[object]", value):
        if not isinstance(name, str) or not name.strip():
            raise ConfigurationError(BLANK_COLUMN.format(parameter=parameter, value=name))
        if name in names:
            raise ConfigurationError(REPEATED_COLUMN.format(parameter=parameter, value=name))
        names.append(name)
    return tuple(names)


def kind_of(column_type: TypeEngine[Any] | None) -> IdKind:
    """An id column's kind from its reflected type: integer and uuid by family, else text.

    Positive classification only. Every type that is neither - `TEXT`, `VARCHAR`, `CHAR`, the
    `NUMERIC` SQLite answers for a column declared `UUID`, a type reflection could not name - is
    read as text, which is what this store did for every id column before it read a type at all.
    """
    if isinstance(column_type, Integer):
        return IdKind.INTEGER
    if isinstance(column_type, Uuid):
        return IdKind.UUID
    return IdKind.TEXT


def _id_columns(
    types: Mapping[str, TypeEngine[Any]],
    ids: tuple[str, ...],
    names: TableNames,
    dialect: str | None,
) -> dict[str, IdColumn]:
    """Each id column's kind, by Better Auth's name. `types` has the table's own names."""
    found: dict[str, IdColumn] = {}
    for name in ids:
        reflected_type = types.get(names.in_table(name))
        kind = kind_of(reflected_type)
        if kind is IdKind.TEXT:
            found[name] = TEXT_ID
        elif kind is IdKind.INTEGER:
            found[name] = IdColumn(kind, reflected_type, integer_range(reflected_type, dialect))
        else:
            found[name] = IdColumn(kind, reflected_type)
    return found


class _SqliteMoment(sqlite.DATETIME):
    """A date as SQLite keeps it, which has no type for one: text, or whole milliseconds.

    Better Auth's own migration and Prisma's driver adapters write text; its Drizzle schema and
    Prisma's own engine write numbers, and one column can hold both. `text_moment` has the rule for
    text, and SQLAlchemy's own reader still parses it. A value that is no date is answered as
    `NoDate`: raised from here, it would leave the store as a database that could not answer.
    """

    def result_processor(self, dialect: Dialect, coltype: object) -> Any:
        stock = super().result_processor(dialect, coltype)
        if stock is None:
            return None
        read = cast("Callable[[Any], datetime]", stock)

        def process(value: Any) -> datetime | NoDate | None:
            if value is None:
                return None
            if isinstance(value, (int, float)):
                return millisecond_moment(value) or NoDate.NUMBER
            if not isinstance(value, str):
                return NoDate.VALUE
            try:
                return text_moment(value, read)
            except ValueError:
                return NoDate.VALUE

        return process


STORED_MOMENT = DateTime(timezone=True).with_variant(_SqliteMoment(), "sqlite")
"""A date column. A dialect other than SQLite never sees the variant, and reads as it always did."""


def _column(name: str, stored: str, id_column: IdColumn = TEXT_ID) -> Column[Any]:
    """The column the table calls `stored`, reached as `name` everywhere else (`Table.c[name]`)."""
    return Column(stored, type_=_type_of(name, id_column), key=name)


def _type_of(name: str, id_column: IdColumn) -> TypeEngine[Any] | None:
    """Typed where this library knows the type, and deliberately untyped where it does not.

    An unrecognized name is an `additionalFields` entry, or a column somebody's own migration
    added. It gets SQLAlchemy's `NullType`, which applies no result processing at all, so
    whatever the driver hands back reaches the payload unchanged - the only honest treatment of
    a column whose type is the deployment's business rather than ours.

    An integer or uuid id column is untyped for the same reason a flag is: `sql_ids.read_id`
    validates the raw driver value, and a typed result processor would run first - SQLAlchemy's
    `Uuid` raises `ValueError` on malformed stored text, outside the error handling every lookup
    has, where `read_id` answers a miss.
    """
    if id_column.kind is not IdKind.TEXT:
        return None
    if name in MOMENTS:
        return STORED_MOMENT
    if name in KNOWN and name not in RAW_FLAGS:
        return Text()
    return None


def plan_for(
    session_table: str,
    user_table: str,
    schema: str | None,
    present: Columns,
    *,
    types: Types | None = None,
    dialect: str | None = None,
    session_allowed: tuple[str, ...] | None = None,
    user_allowed: tuple[str, ...] | None = None,
    drift_once: OnceByKey | None = None,
) -> Plan:
    """Decide what to select, refusing a schema no lookup could work against.

    Three outcomes, and the difference between them is the whole point. An absent *table*, or a
    missing column this store reads on every lookup, is a `ConfigurationError` while the
    application is being built - a store that cannot find a session cannot fail safe at request
    time, it can only fail at the database on every request. A missing *optional* column is a
    warning naming it: the store still works, the field is simply absent from every record. A
    missing *admin* column is neither, because the admin plugin is optional upstream and saying
    so on every boot would train an operator to ignore the line that matters.

    Columns this library has never heard of are selected too, after the ones it knows and in the
    database's own order, so a deployment's `additionalFields` reach the payload the same way
    they reach the Redis store's - which reads the whole stored object and could not drop them
    if it tried. Two adapters behind one Protocol answering different payloads for the same
    session is a difference nobody would see until it mattered.

    An allow-list narrows exactly that tail and nothing else; `_extras` carries that rule.

    `present` and `types` have the tables' own names. `sql_names` finds how each table is named and
    which of its columns are Better Auth's, and refuses a table with two columns for one a verdict
    rests on. The plan then knows them by Better Auth's names alone. What it only reports is written
    once both tables are accepted: a refused table is read again on every lookup. The line about
    missing optional columns is written before that, so `drift_once`, the store's own latch, lets it
    out once for each table and its missing columns.

    `types` is what reflection said about each column's type, read for the id columns alone;
    without it (or for a column it does not name) an id is text, the default Better Auth id.
    `dialect` (the reflecting dialect's name) fixes how wide an integer id column is; without it
    the width is the signed 64-bit bound.
    """
    session_names = _names(session_table, present, SESSION_COLUMNS)
    session_columns = _accepted(
        session_table,
        session_names,
        SESSION_REQUIRED,
        SESSION_OPTIONAL,
        SESSION_ADMIN,
        allowed=session_allowed,
        drift_once=drift_once,
    )
    user_names = _names(user_table, present, USER_COLUMNS)
    user_columns = _accepted(
        user_table,
        user_names,
        USER_REQUIRED,
        USER_OPTIONAL,
        USER_ADMIN,
        allowed=user_allowed,
        drift_once=drift_once,
    )
    for table, names in ((session_table, session_names), (user_table, user_names)):
        for own, snake in names.twice.items():
            spelled_twice(table, own, snake)
    reflected_types = types or {}
    session_types = reflected_types.get(session_table, {})
    session_ids = _id_columns(session_types, SESSION_IDS, session_names, dialect)
    user_ids = _id_columns(reflected_types.get(user_table, {}), USER_IDS, user_names, dialect)
    metadata = MetaData(schema=schema)
    session = Table(
        session_table,
        metadata,
        *(
            _column(name, session_names.in_table(name), session_ids.get(name, TEXT_ID))
            for name in session_columns
        ),
    )
    user = Table(
        user_table,
        metadata,
        *(
            _column(name, user_names.in_table(name), user_ids.get(name, TEXT_ID))
            for name in user_columns
        ),
    )
    return Plan(
        session_columns=session_columns,
        user_columns=user_columns,
        session_statement=_session_statement(session, user, session_columns, user_columns),
        user_statement=_user_statement(user, user_columns, user_ids["id"]),
        session_ids=session_ids,
        user_ids=user_ids,
    )


def _names(table: str, present: Columns, fields: tuple[str, ...]) -> TableNames:
    columns = present.get(table)
    if columns is None:
        raise ConfigurationError(MISSING_TABLE.format(table=table))
    return names_in(table, columns, fields)


def _accepted(
    table: str,
    names: TableNames,
    required: tuple[str, ...],
    optional: tuple[str, ...],
    admin: tuple[str, ...],
    *,
    allowed: tuple[str, ...] | None = None,
    drift_once: OnceByKey | None = None,
) -> tuple[str, ...]:
    columns = names.columns
    missing = names.missing(required)
    if missing is not None:
        absent, about = missing
        raise ConfigurationError(MISSING_REQUIRED.format(table=table, columns=absent, names=about))
    if "banExpires" in admin:
        refuse_an_unseen_ban(table, names)
    if allowed is not None:
        unknown = tuple(name for name in allowed if not names.can_list(name))
        if unknown:
            raise ConfigurationError(UNKNOWN_COLUMN.format(table=table, columns=", ".join(unknown)))
    drift = tuple(name for name in optional if name not in columns)
    if drift and (drift_once is None or drift_once.fire((table, drift))):
        drifted(table, drift)
    known = required + tuple(name for name in optional + admin if name in columns)
    return known + _extras(columns, known, allowed)


def _extras(
    columns: tuple[str, ...], known: tuple[str, ...], allowed: tuple[str, ...] | None
) -> tuple[str, ...]:
    """The tail: every other column in the database's own order, or only the named ones.

    A shared-database deployment does not always own the `user` table, and a column another
    service put there reaches the verified session; naming the extras that may travel is how it
    says so. What an allow-list may never reach is Better Auth's own set - the required columns
    are how a session is found at all, and `banned` / `banExpires` / `impersonatedBy` are this
    library's business, so a list that could switch one off would be a way to configure the ban
    check into silence. A name the table does not have is refused in `_accepted`, beside the
    missing-required refusal, because a typo that quietly narrowed every payload would look
    exactly like a column that was never there.
    """
    return tuple(
        name for name in columns if name not in known and (allowed is None or name in allowed)
    )


def _session_statement(
    session: Table, user: Table, session_columns: tuple[str, ...], user_columns: tuple[str, ...]
) -> Select[Any]:
    """One statement, one round trip: the session and its user, joined.

    Labelled because both tables carry `id`, `createdAt` and `updatedAt`, and a result mapping
    with two `id` keys resolves to whichever the driver happened to put last.
    """
    labelled = [session.c[name].label(f"{SESSION_PREFIX}{name}") for name in session_columns]
    labelled += [user.c[name].label(f"{USER_PREFIX}{name}") for name in user_columns]
    return (
        select(*labelled)
        .select_from(session.join(user, session.c["userId"] == user.c["id"]))
        .where(session.c["token"] == bindparam(TOKEN_PARAM))
        .limit(ROW_LIMIT)
    )


def _user_statement(user: Table, user_columns: tuple[str, ...], id_column: IdColumn) -> Select[Any]:
    """The user by id, the parameter bound with the id column's own reflected type.

    A string compared to an integer column is an error on Postgres and an index-defeating cast
    elsewhere, so an integer or uuid column is compared to a parameter of its type. A text column
    keeps the untyped parameter it always had, which takes the declared `Text` from the column.
    """
    labelled = [user.c[name].label(f"{USER_PREFIX}{name}") for name in user_columns]
    parameter: BindParameter[Any] = (
        bindparam(USER_ID_PARAM)
        if id_column.bind_type is None
        else bindparam(USER_ID_PARAM, type_=id_column.bind_type)
    )
    return select(*labelled).where(user.c["id"] == parameter).limit(ROW_LIMIT)


def cannot_hold_a_nul(engine: Engine | AsyncEngine) -> bool:
    """Whether no text in this engine's database can have a NUL, so that nothing is asked for one.

    True of PostgreSQL, whose drivers and server each refuse one in a way of their own. SQLite and
    MySQL can hold it. Known by the dialect's own name alone: a database behind a dialect of another
    name is asked, also where it speaks Postgres's protocol, because this library does not know what
    its text can hold.
    """
    return engine.dialect.name == POSTGRES


def bound_user_id(plan: Plan, user_id: str) -> str | int | uuid.UUID | None:
    """The value `fetch_user_by_id` binds, or `None` when no row can hold it.

    `None` is a silent miss with no query, the same answer a blank id or an id nobody has gets:
    the text came from the caller, not from a stored row, so there is nothing to tell an
    operator that a lookup by an unknown id would not equally have to tell them.
    """
    id_column = plan.user_id()
    return bind_id(id_column.kind, user_id, id_column.integer_range)


def session_from(
    rows: Sequence[Mapping[str, Any]],
    plan: Plan,
    token: str,
    *,
    ahead_once: Once | None = None,
) -> StoredSession | None:
    """Build a record from the joined row, or answer a miss and say why in the log.

    `ahead_once` is the store's own latch for the one line about a session created in the future.
    """
    failure: BaseException | None = None
    try:
        row = _only(rows, "session", token)
        if row is None:
            return None
        undated = _no_date(row, plan.session_columns, SESSION_PREFIX)
        if undated is not None:
            unusable("session", undated, token)
            return None
        payload = _with_ids(_payload(row, plan.session_columns, SESSION_PREFIX), plan.session_ids)
        user = user_from(rows, plan, token)
        session_id = as_text(payload.get("id"))
        expires_at = as_moment(payload.get("expiresAt"))
        user_id = as_text(payload.get("userId"))
        stored_token = as_text(payload.get("token"))
        if (
            session_id is None
            or expires_at is None
            or user_id is None
            or stored_token is None
            or user is None
        ):
            unusable("session", _why(session_id, expires_at, user_id, stored_token, user), token)
            return None
        # Equality was delegated to `WHERE token = :token`, i.e. to the DB collation. A
        # case/accent/pad-insensitive collation (MySQL's `utf8mb4_0900_ai_ci` default) folds a
        # different token onto this row, so the stored token is checked against the presented
        # one - constant-time, the same guard the Redis store calls the one that matters (A2,
        # D-160).
        if not hmac.compare_digest(stored_token.encode("utf-8"), token.encode("utf-8")):
            unusable(
                "session", "it names a different session than the token it was found under", token
            )
            return None
        # The join's equality is the database's too, for the user's id: the same guard, and the
        # Redis store's words for the same refusal.
        if not hmac.compare_digest(user_id.encode("utf-8"), user.id.encode("utf-8")):
            unusable("session", "its session and its user carry two different user ids", token)
            return None
        # Off the row: `_payload` has already given a value with no zone the one it is read in.
        if (
            ahead_once is not None
            and is_ahead(row.get(f"{SESSION_PREFIX}createdAt"))
            and ahead_once.fire()
        ):
            created_ahead(AHEAD_MINUTES)
        try:
            return StoredSession(
                token=stored_token,
                user_id=user_id,
                expires_at=expires_at,
                payload=payload,
                user=user,
                impersonated_by=as_text(payload.get("impersonatedBy")),
                id=session_id,
            )
        except BaseException as exc:  # noqa: BLE001 - the same object is raised below
            failure = exc
        # as `parse_signed_value`: the traceback cleared and the links cut, from this frame
        BaseException.with_traceback(failure, None)
        BaseException.__dict__["__cause__"].__set__(failure, None)
        BaseException.__dict__["__context__"].__set__(failure, None)
        BaseException.__dict__["__suppress_context__"].__set__(failure, False)
        raise failure
    finally:
        # An interrupt while a line is written propagates through here (`diagnostics.unusable`):
        # the token, the rows and the session read from them all carry it, and `user` and the ids
        # are the user's personal data.
        rows = ()
        row = None
        payload = {}
        token = ""
        stored_token = user = None
        session_id = user_id = expires_at = None
        failure = None


def note_unread_impersonator(
    once: Once, rows: Sequence[Mapping[str, Any]], record: StoredSession
) -> None:
    """Say, once for each store, that the row `record` is from has an `impersonatedBy` nobody could
    read. Asked of the row, because `_with_ids` has already made an unreadable typed id `None`."""
    try:
        stored = rows[0].get(f"{SESSION_PREFIX}impersonatedBy")
        unread_impersonator(once, stored, record.impersonated_by)
    finally:
        rows = ()
        del record
        stored = None


def user_from(
    rows: Sequence[Mapping[str, Any]],
    plan: Plan,
    subject: str,
    *,
    check_identity: bool = False,
) -> StoredUser | None:
    failure: BaseException | None = None
    try:
        row = _only(rows, "user", subject)
        if row is None:
            return None
        payload = _with_ids(_payload(row, plan.user_columns, USER_PREFIX), plan.user_ids)
        identifier = as_text(payload.get("id"))
        if identifier is None:
            unusable(
                "user", "its id is null or blank, or not an id its column's type holds", subject
            )
            return None
        # `check_identity` re-checks the returned id against `subject` (constant-time): a
        # collation-folding `WHERE id = :subject` can return a different row. The session-join
        # path leaves it off - there `subject` is the token, not an id, and `session_from`
        # compares the user's id with the session's (D-191).
        if check_identity and not hmac.compare_digest(
            identifier.encode("utf-8"), subject.encode("utf-8")
        ):
            unusable("user", "it names a different user than the id it was found under", subject)
            return None
        raw_banned = payload.get("banned")
        banned = as_db_flag(raw_banned)
        if raw_banned is not None and banned is None:
            # Present but not a readable boolean - the Redis store refuses this, so the SQL store
            # must too, or the two answer the same session differently (A3, D-160).
            unusable("user", "its banned field is not a boolean", subject)
            return None
        undated = _no_date(row, plan.user_columns, USER_PREFIX)
        if undated is not None:
            unusable("user", undated, subject)
            return None
        # Read off the row: `_payload` has already made an unreadable moment `None`, which on a
        # ban expiry would read as "no expiry recorded". Refused whatever `banned` says, as the
        # document parser refuses it.
        recorded = row.get(f"{USER_PREFIX}banExpires")
        if recorded is not None and as_moment(recorded) is None:
            unusable("user", "its banExpires is not a date", subject)
            return None
        if "banned" in payload:
            # Normalize the raw 0/1 a SQLite/MySQL column answers to a bool, so both stores put
            # the same value on the payload they hand `parse_user`.
            payload["banned"] = banned
        try:
            return StoredUser(
                id=identifier,
                payload=payload,
                banned=banned,
                ban_expires=as_moment(payload.get("banExpires")),
            )
        except BaseException as exc:  # noqa: BLE001 - the same object is raised below
            failure = exc
        # as `parse_signed_value`: the traceback cleared and the links cut, from this frame
        BaseException.with_traceback(failure, None)
        BaseException.__dict__["__cause__"].__set__(failure, None)
        BaseException.__dict__["__context__"].__set__(failure, None)
        BaseException.__dict__["__suppress_context__"].__set__(failure, False)
        raise failure
    finally:
        # As `session_from`: on the session path `subject` is the token, and the joined row
        # carries it in the session's columns. `payload` is the user's own data; rebound, never
        # cleared, because the record built from it is what this returns.
        rows = ()
        row = None
        subject = ""
        payload = {}
        identifier = None
        raw_banned = banned = None
        recorded = None
        failure = None


def _only(rows: Sequence[Mapping[str, Any]], kind: str, subject: str) -> Mapping[str, Any] | None:
    try:
        if not rows:
            return None
        if len(rows) > 1:
            unusable(kind, "more than one row matched a value that is unique upstream", subject)
            return None
        return rows[0]
    finally:
        rows = ()  # as `session_from`
        subject = ""


def _no_date(row: Mapping[str, Any], columns: tuple[str, ...], prefix: str) -> str | None:
    """The first column whose stored value is no date, and why, for the log; `None` if none is.

    Asked of every column before a record is built, so a `NoDate` is neither taken for a NULL nor
    handed on. A date column of the application's own is asked too when it has a date's name.
    """
    for name in columns:
        value = row.get(f"{prefix}{name}")
        if isinstance(value, NoDate):
            return f"its {name} {value.value}"
    return None


def _payload(row: Mapping[str, Any], columns: tuple[str, ...], prefix: str) -> dict[str, Any]:
    """The row under upstream's own key names, with every moment made timezone-aware and an encoded
    `emailVerified` made the boolean it is. `user_from` reads `banned`, which it can refuse."""
    built: dict[str, Any] = {}
    for name in columns:
        value = row[f"{prefix}{name}"]
        if name in MOMENTS and value is not None:
            value = as_moment(value)
        elif name == "emailVerified":
            value = as_verified(value)
        built[name] = value
    return built


def _with_ids(payload: Mapping[str, Any], id_columns: Mapping[str, IdColumn]) -> dict[str, Any]:
    """The payload with each typed id column's value replaced by the text Better Auth would write.

    Done once, where the payload is built, so the record's promoted fields, `Session.raw` and the
    payload `parse_user` reads all carry the same string - never an `int` here and a `"7"` there.
    A text column is left exactly as it arrived (the shared `as_text` reads it below, as before).
    A value its column's type does not promise becomes `None`: the readers below then treat it as
    absent, which for `id` and `userId` is a miss and for `impersonatedBy` is what an unreadable
    one has always been - and the raw value never reaches the payload as if it had been read.
    """
    typed = {
        name: read_id(id_column.kind, payload[name])
        for name, id_column in id_columns.items()
        if id_column.kind is not IdKind.TEXT and name in payload
    }
    return {**payload, **typed}


def _why(
    session_id: str | None,
    expires_at: object,
    user_id: str | None,
    stored_token: str | None,
    user: StoredUser | None,
) -> str:
    absent = [
        name
        for name, value in (
            ("id", session_id),
            ("expiresAt", expires_at),
            ("userId", user_id),
            ("token", stored_token),
            ("its user row", user),
        )
        if value is None
    ]
    return f"{', '.join(absent)} is null, blank or unreadable"


def reflected(connection: Connection, names: Sequence[str], schema: str | None) -> Discovered:
    """The column names each table actually has, in the database's own order, and their types.

    Ordered rather than a set, because the order is what puts a deployment's own columns after
    the ones this library knows about; `None` is how an absent table is told apart from a table
    that happens to be missing everything. The types come from the same `get_columns` call, and
    `plan_for` reads them for the id columns alone.
    """
    inspector = inspect(connection)
    found: dict[str, tuple[str, ...] | None] = {}
    types: dict[str, Mapping[str, TypeEngine[Any]]] = {}
    for name in names:
        if not inspector.has_table(name, schema=schema):
            found[name] = None
            continue
        columns = inspector.get_columns(name, schema=schema)
        found[name] = tuple(str(column["name"]) for column in columns)
        types[name] = {str(column["name"]): column["type"] for column in columns}
    return Discovered(columns=found, types=types, dialect=connection.dialect.name)


def rows(result: Any) -> list[Mapping[str, Any]]:
    """At most `ROW_LIMIT` rows, materialized before the connection closes."""
    try:
        return [dict(row) for row in result.mappings().fetchmany(ROW_LIMIT)]
    finally:
        # The result keeps the statement it ran, the bound token among its parameters, in a slot
        # (`context`): an error while reading the rows propagates through here.
        result = None


def lookup_unavailable(marker: str) -> AuthServiceUnavailable:
    """The failure a query-time database error must be turned into - carrying NO parameter.

    `marker` is `lookup_marker`'s, for the lookup that failed.

    SQLAlchemy's `DBAPIError.__str__` embeds the bound parameters (`[parameters: ('<token>',)]`)
    because an operator-built engine defaults to `hide_parameters=False`, so an untranslated error
    from `connection.execute` puts the raw session token into any `logger.exception` a consumer
    writes (A1, D-160). This is the one thing the whole store is built to prevent - it is why
    `StoredSession.token` is `repr=False`. The escaping error carries a fingerprint of the subject
    and nothing else; the caller raises it `from None` so the original never rides along on
    `__cause__`/`__context__`. `AuthServiceUnavailable` because a lookup that could not complete is
    a refusal, the same family as a JWKS fetch that could not complete - which is what lets the
    bridge answer it like one: the uniform 401, or a 503 for a bridge that opted in.
    """
    return AuthServiceUnavailable(reason=f"session store lookup could not complete [{marker}]")


def lookup_marker(params: Mapping[str, Any]) -> str:
    """The fingerprint of what a lookup was asked about - the token or the user id.

    A user id bound to an integer or uuid column is an `int` or a `uuid.UUID` by now; its `str()`
    is the canonical text it was bound from, so the marker matches the one the caller computed.
    """
    subjects = [_subject(value) for value in params.values()]
    return fingerprint(next(filter(None, subjects), ""))


def _subject(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, uuid.UUID) or (isinstance(value, int) and not isinstance(value, bool)):
        return str(value)
    return ""


def validated_async_engine(engine: object) -> AsyncEngine:
    """Annotated `AsyncEngine`; the object was built by someone else, at startup, from config."""
    if not isinstance(engine, AsyncEngine):
        raise ConfigurationError(
            WRONG_ENGINE.format(
                expected="AsyncEngine", actual=type(engine).__name__, advice=ASYNC_ADVICE
            )
        )
    return engine


def validated_sync_engine(engine: object) -> Engine:
    """An `AsyncEngine` here would leave a coroutine nobody awaited, at the first request."""
    if isinstance(engine, AsyncEngine) or not isinstance(engine, Engine):
        raise ConfigurationError(
            WRONG_ENGINE.format(expected="Engine", actual=type(engine).__name__, advice=SYNC_ADVICE)
        )
    return engine
