"""Fixtures the store suites share: a real SQLite schema, a recording Redis, and the payloads.

The SQLite schema here is written by hand from the *live* Postgres schema the harness migrates
(`session` and `user`, camelCase identifiers, `user` a reserved word) rather than generated from
the store's own table metadata. A schema generated from the code under test would agree with it
by construction and prove nothing; this one disagrees the moment the store's idea of the schema
drifts from better-auth's.

Every database here is file-backed, never `:memory:`. SQLAlchemy gives a memory SQLite a
connection-scoped database, so a second connection - or a worker thread, which is exactly what
`SyncStoreAdapter` uses - sees an empty one.

`StoreFixture` seeds one of those databases and opens a store of the flavour under test over it.
Both SQL suites - `test_sqlalchemy_store.py` and `test_sqlalchemy_store_columns.py` - read this one
copy and keep their own five-line pytest fixture around it, the shape `remote_fixtures.py` uses.
Two copies of it would be two chances for the async and sync legs to stop agreeing, which is the
same reason every case runs through both `FLAVOURS`.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import pathlib
import re
import sqlite3
import threading
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, cast

import aiosqlite
import pytest
from sqlalchemy import URL, Engine, create_engine, event, make_url, text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import AsyncAdaptedQueuePool

from fastapi_better_auth import SqlAlchemySessionStore, SyncStoreAdapter
from tests.deadlines import every_call_ended
from tests.skips import require_module

NOW = datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc)
EXPIRES_AT = datetime(2999, 1, 1, 12, 0, tzinfo=timezone.utc)
"""Far in the future on purpose: a seeded row is a live session, so a test that drives it through
a verifier is refused only for the reason it plants. A week after `NOW` went stale on 2026-09-05."""

TOKEN = "wBNhqX3M2CKkT7bmDTmeEMA1S1qCcWnn"
SESSION_ID = "QOzpVhyGW3v9C3i0m5xB4Xgyby1adidd"
USER_ID = "cIrUeXmXVG5Kg0Pzt4rCozIxLv3oeOMG"
ADMIN_ID = "McPLn0oFODOJXADr6Mu0CxzTpaQB2XU2"

# The default better-auth schema, then the columns only the admin plugin creates. Split
# because "the admin columns are absent" is a supported deployment, not drift.
BASE_SESSION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("id", "TEXT NOT NULL PRIMARY KEY"),
    ("expiresAt", "TIMESTAMP NOT NULL"),
    ("token", "TEXT NOT NULL UNIQUE"),
    ("createdAt", "TIMESTAMP NOT NULL"),
    ("updatedAt", "TIMESTAMP NOT NULL"),
    ("ipAddress", "TEXT"),
    ("userAgent", "TEXT"),
    ("userId", "TEXT NOT NULL"),
)
ADMIN_SESSION_COLUMNS: tuple[tuple[str, str], ...] = (("impersonatedBy", "TEXT"),)
BASE_USER_COLUMNS: tuple[tuple[str, str], ...] = (
    ("id", "TEXT NOT NULL PRIMARY KEY"),
    ("name", "TEXT NOT NULL"),
    ("email", "TEXT NOT NULL UNIQUE"),
    ("emailVerified", "BOOLEAN NOT NULL"),
    ("image", "TEXT"),
    ("createdAt", "TIMESTAMP NOT NULL"),
    ("updatedAt", "TIMESTAMP NOT NULL"),
)
ADMIN_USER_COLUMNS: tuple[tuple[str, str], ...] = (
    ("role", "TEXT"),
    ("banned", "BOOLEAN"),
    ("banReason", "TEXT"),
    ("banExpires", "TIMESTAMP"),
)

SESSION_ROW: Mapping[str, Any] = {
    "id": SESSION_ID,
    "expiresAt": EXPIRES_AT,
    "token": TOKEN,
    "createdAt": NOW,
    "updatedAt": NOW,
    "ipAddress": "",
    "userAgent": "python-httpx/0.28.1",
    "userId": USER_ID,
    "impersonatedBy": None,
}
USER_ROW: Mapping[str, Any] = {
    "id": USER_ID,
    "name": "Seed User",
    "email": "seed@example.com",
    "emailVerified": False,
    "image": None,
    "createdAt": NOW,
    "updatedAt": NOW,
    "role": None,
    "banned": False,
    "banReason": None,
    "banExpires": None,
}


def _ddl(table: str, columns: Sequence[tuple[str, str]]) -> str:
    body = ", ".join(f'"{name}" {kind}' for name, kind in columns)
    return f'CREATE TABLE "{table}" ({body})'


def _insert(table: str, row: Mapping[str, Any], columns: Sequence[tuple[str, str]]) -> str:
    names = [name for name, _ in columns]
    placeholders = ", ".join(f":{name}" for name in names)
    quoted = ", ".join(f'"{name}"' for name in names)
    return f'INSERT INTO "{table}" ({quoted}) VALUES ({placeholders})'


SQLITE_DATETIME = "%Y-%m-%d %H:%M:%S.%f"
"""Exactly what SQLAlchemy's SQLite `DATETIME` writes. Better Auth writes `iso` instead, which
`test_sqlite_dates.py` seeds.

Seeded as a string rather than as a `datetime`, because binding one through the DBAPI would go
through `sqlite3`'s *default datetime adapter* - deprecated since Python 3.12, and this project
turns warnings into errors, so the fixture would be red on every interpreter from 3.12 up. The
value is normalized to UTC first: this text carries no offset, and that is the trap the store is
being tested against.
"""


def _bound(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime(SQLITE_DATETIME)
    return value


def _values(row: Mapping[str, Any], columns: Sequence[tuple[str, str]]) -> dict[str, Any]:
    return {name: _bound(row.get(name)) for name, _ in columns}


def _relaxed(
    columns: Sequence[tuple[str, str]], relax: Sequence[str]
) -> tuple[tuple[str, str], ...]:
    """Drop `NOT NULL` from named columns, so a row carrying a NULL there can be seeded."""
    return tuple(
        (name, kind.replace(" NOT NULL", "") if name in relax else kind) for name, kind in columns
    )


def _retyped(
    columns: Sequence[tuple[str, str]], types: Mapping[str, str]
) -> tuple[tuple[str, str], ...]:
    """Replace the declared type of the named columns, keeping every other column as it was."""
    return tuple((name, types.get(name, kind)) for name, kind in columns)


def build_schema(
    path: pathlib.Path,
    *,
    admin: bool = True,
    session_types: Mapping[str, str] | None = None,
    user_types: Mapping[str, str] | None = None,
    sessions: Sequence[Mapping[str, Any]] = (SESSION_ROW,),
    users: Sequence[Mapping[str, Any]] = (USER_ROW,),
    drop_session_columns: Sequence[str] = (),
    drop_user_columns: Sequence[str] = (),
    relax_session_columns: Sequence[str] = (),
    extra_session_columns: Sequence[tuple[str, str]] = (),
    extra_user_columns: Sequence[tuple[str, str]] = (),
    unique_token: bool = True,
    token_collation: str | None = None,
    session_table: str = "session",
    user_table: str = "user",
) -> None:
    """Create and seed a SQLite database that mirrors better-auth's migrated schema.

    `session_types` / `user_types` replace a column's whole declaration (type and constraints),
    which is how a deployment's id mode is modelled: `generateId: "serial"` migrates every id
    column to an integer, `"uuid"` to the database's uuid type where it has one.
    """
    session_columns = _retyped(
        BASE_SESSION_COLUMNS + (ADMIN_SESSION_COLUMNS if admin else ()), session_types or {}
    )
    user_columns = _retyped(
        BASE_USER_COLUMNS + (ADMIN_USER_COLUMNS if admin else ()), user_types or {}
    )
    session_columns = _relaxed(
        tuple(c for c in session_columns if c[0] not in drop_session_columns),
        relax_session_columns,
    )
    if token_collation is not None:
        # A case/accent/pad-insensitive collation on the token column - MySQL's own default
        # `utf8mb4_0900_ai_ci`, in SQLite's spelling - so a folded token matches the WHERE clause.
        session_columns = tuple(
            (name, f"{kind} COLLATE {token_collation}") if name == "token" else (name, kind)
            for name, kind in session_columns
        )
    if not unique_token:
        # A hand-rolled migration that dropped the constraint upstream relies on: two rows can
        # then answer one token, and the store has to notice rather than pick one.
        session_columns = tuple(
            (name, kind.replace(" UNIQUE", "")) for name, kind in session_columns
        )
    user_columns = tuple(c for c in user_columns if c[0] not in drop_user_columns)
    session_columns += tuple(extra_session_columns)
    user_columns += tuple(extra_user_columns)
    engine = create_engine(f"sqlite+pysqlite:///{path}")
    with engine.begin() as connection:
        connection.execute(text(_ddl(user_table, user_columns)))
        connection.execute(text(_ddl(session_table, session_columns)))
        for user in users:
            connection.execute(
                text(_insert(user_table, user, user_columns)), _values(user, user_columns)
            )
        for session in sessions:
            connection.execute(
                text(_insert(session_table, session, session_columns)),
                _values(session, session_columns),
            )
    engine.dispose()


def async_engine(path: pathlib.Path) -> AsyncEngine:
    # The pool is named rather than left to the dialect: SQLAlchemy 2.0.0 gives a file-backed
    # aiosqlite engine a `NullPool`, later releases an `AsyncAdaptedQueuePool`, and a test that
    # asks the pool what it has handed out needs the same answer on every supported version.
    return create_async_engine(f"sqlite+aiosqlite:///{path}", poolclass=AsyncAdaptedQueuePool)


ASYNCPG_ABSENT = (
    "asyncpg is not installed here, and a Postgres AsyncEngine imports its driver when it is"
    " built, even one never connected"
)


def postgres_engine(url: str) -> AsyncEngine:
    """A Postgres `AsyncEngine` through asyncpg, never connected; skips the case without asyncpg.

    Only a case that needs the engine itself calls this. One that compiles against the dialect
    class (`PGDialect_asyncpg()`) needs no driver and keeps running."""
    require_module("asyncpg", reason=ASYNCPG_ABSENT)
    return create_async_engine(url)


def sync_engine(path: pathlib.Path) -> Engine:
    return create_engine(f"sqlite+pysqlite:///{path}")


SYNC_DRIVERS = ("psycopg", "psycopg2")
"""The synchronous Postgres drivers `SyncStoreAdapter(statement_timeout=...)` is proven on: the
two a deployment of the adapter runs. Each is also the name its module is imported by."""

SYNC_DRIVER_ABSENT = (
    "{driver} is not installed here, and a Postgres Engine imports its driver when it is built,"
    " even one never connected"
)


def sync_postgres_engine(driver: str, url: str | URL, **options: Any) -> Engine:
    """A Postgres `Engine` through `driver`, never connected; skips the case without `driver`.

    `url` keeps everything but its driver, so the harness's asyncpg URL serves too. Only a case
    that needs the engine itself calls this. One that compiles against the dialect class
    (`PGDialect_psycopg()`) needs no driver and keeps running."""
    require_module(driver, reason=SYNC_DRIVER_ABSENT.format(driver=driver))
    return create_engine(make_url(url).set(drivername=f"postgresql+{driver}"), **options)


READ_VERBS = frozenset({"SELECT", "PRAGMA"})
"""What a read starts with: SQLite's reflection is `PRAGMA`, everything else a `SELECT`."""

SETTING = "statement_timeout"
SETTINGS_STATEMENT = "SELECT set_config($1::VARCHAR, $2::VARCHAR, true) AS set_config_1"
"""The one statement a store may send that is not a read, exactly as asyncpg receives it.

`SqlAlchemySessionStore(statement_timeout=...)` sends it first in every transaction it opens. It
starts with `SELECT`, so a filter on the verb alone would wave it through, and with it any other
function call that changes state; the invariant names it instead (`writes_emitted`). The final
`true` makes the setting transaction-local, which is what keeps it out of the pool's other
checkouts. Its two values arrive as a positional tuple: the setting's name, then its value."""
PSYCOPG_SETTINGS_STATEMENT = (
    "SELECT set_config(%(setting)s::VARCHAR, %(value)s::VARCHAR, true) AS set_config_1"
)
"""The same statement as psycopg (3) receives it from `SyncStoreAdapter`: named parameters, each
with the cast SQLAlchemy renders for that driver. psycopg binds them on the server."""
PSYCOPG2_SETTINGS_STATEMENT = "SELECT set_config(%(setting)s, %(value)s, true) AS set_config_1"
"""The same statement as psycopg2 receives it: named parameters and no casts. psycopg2 quotes the
values into the text on the client before it sends it."""
NAMED_SETTINGS_STATEMENTS = frozenset({PSYCOPG_SETTINGS_STATEMENT, PSYCOPG2_SETTINGS_STATEMENT})
"""The two whose values arrive as a mapping, under exactly these keys (`NAMED_SETTING_KEYS`)."""
NAMED_SETTING_KEYS = ("setting", "value")
PROBE_SETTING = "fastapi_better_auth.discovery_probe"
"""The only other setting that statement may carry: discovery's probe, under the library's own
prefix. Named here, not imported, so a change of name in the library fails the invariant."""
PROBE_VALUE = re.compile(r"[0-9a-f]{32}")
"""What the probe may be set to: 128 random bits as lowercase hex, and nothing else."""


class StatementLog:
    """Every SQL statement an engine actually sent to its driver, in order, with its parameters.

    The read-only invariant is asserted against this and not against the store's source: an
    intention to read is not evidence, and a write emitted through a path nobody read is
    exactly the shape that would survive a code review.
    """

    def __init__(self) -> None:
        self.statements: list[str] = []
        self.parameters: list[Any] = []
        self.threads: list[int] = []

    def attach(self, engine: Engine | AsyncEngine) -> None:
        event.listen(_sync(engine), "before_cursor_execute", self._record)

    def detach(self, engine: Engine | AsyncEngine) -> None:
        event.remove(_sync(engine), "before_cursor_execute", self._record)

    def _record(
        self,
        conn: Any,
        cursor: Any,
        statement: str,
        parameters: Any,
        context: Any,
        executemany: bool,
    ) -> None:
        self.statements.append(statement)
        self.parameters.append(parameters)
        self.threads.append(threading.get_ident())

    @property
    def verbs(self) -> frozenset[str]:
        return frozenset(_verb(line) for line in self.statements if line.split())

    @property
    def settings(self) -> list[str]:
        """Every statement that calls `set_config`, whatever else it says."""
        return [line for line in self.statements if _sets_config(line)]

    @property
    def selects(self) -> list[str]:
        """The SELECTs that read: schema discovery emits PRAGMA/reflection traffic around them,
        and the settings statement is a `SELECT` that reads nothing."""
        return [
            line
            for line in self.statements
            if line.lstrip().upper().startswith("SELECT") and not _sets_config(line)
        ]


def _sync(engine: Engine | AsyncEngine) -> Engine:
    return engine.sync_engine if isinstance(engine, AsyncEngine) else engine


def writes_emitted(log: StatementLog, milliseconds: int | None = None) -> list[str]:
    """Every statement in `log` the read-only invariant refuses; empty when the store only read.

    A statement is allowed when it starts with a read verb and calls no `set_config`, or when it
    is exactly one driver's settings statement (`SETTINGS_STATEMENT` for asyncpg, or one of
    `NAMED_SETTINGS_STATEMENTS`), its values in that driver's shape, carrying one of the two store
    settings: `statement_timeout` at `milliseconds`, the value the store was given, or
    `PROBE_SETTING` at a `PROBE_VALUE`. With `milliseconds=None` (the option unset) no settings
    statement is allowed at all.
    """
    refused: list[str] = []
    for statement, parameters in zip(log.statements, log.parameters, strict=True):
        if _sets_config(statement):
            if not _a_store_setting(setting_values(statement, parameters), milliseconds):
                refused.append(statement)
        elif _verb(statement) not in READ_VERBS:
            refused.append(statement)
    return refused


def setting_values(statement: str, parameters: Any) -> tuple[object, ...] | None:
    """The values a settings statement carries, in order, or `None` when it is not exactly one
    driver's settings statement with its values in that driver's shape.

    asyncpg hands them over as a positional tuple. psycopg and psycopg2 hand them over as a
    mapping, and only one with exactly `NAMED_SETTING_KEYS` is read: the keys of a mapping are not
    its values, and another key would be a value nobody named."""
    if statement == SETTINGS_STATEMENT:
        return None if isinstance(parameters, Mapping) else tuple(parameters)
    if statement in NAMED_SETTINGS_STATEMENTS and isinstance(parameters, Mapping):
        named = cast("Mapping[str, object]", parameters)
        if sorted(named) == sorted(NAMED_SETTING_KEYS):
            return tuple(named[key] for key in NAMED_SETTING_KEYS)
    return None


def _a_store_setting(values: tuple[object, ...] | None, milliseconds: int | None) -> bool:
    if milliseconds is None or values is None:
        return False
    match values:
        case (str(name), str(value)) if name == SETTING:
            return value == str(milliseconds)
        case (str(name), str(value)) if name == PROBE_SETTING:
            return PROBE_VALUE.fullmatch(value) is not None
        case _:
            return False


def _verb(statement: str) -> str:
    words = statement.split(maxsplit=1)
    return words[0].upper() if words else ""


def _sets_config(statement: str) -> bool:
    return "set_config" in statement.lower()


FLAVOURS = ("async", "sync")
"""The two SQL adapters. Every case they share runs through both, or the half that drifts is
exactly the one nobody looked at."""


class StoreFixture:
    """Seed a database, then open a store of the flavour under test over the same file.

    One suite would keep this as a local fixture; two read one copy rather than two that could
    drift - the same reason `remote_fixtures.py` exists. Each call seeds its own file, so a test
    may build several, and `aclose()` disposes every engine it opened.

    `store_options` is how a case configures the store rather than the schema: the two table
    names are read from the schema keywords so a renamed table is seeded and pointed at in one
    call, and anything else (`user_columns=`, `session_columns=`) is passed straight through.

    An async store a test abandoned a lookup on may still be winding that call down, on the
    engine's connection; `aclose()` waits for every such call to end before it disposes anything.
    """

    def __init__(self, tmp_path: pathlib.Path, flavour: str) -> None:
        self._tmp_path = tmp_path
        self._flavour = flavour
        self.engines: list[Engine | AsyncEngine] = []
        self._async_stores: list[SqlAlchemySessionStore] = []

    def __call__(
        self, store_options: Mapping[str, Any] | None = None, **schema: Any
    ) -> tuple[SqlAlchemySessionStore | SyncStoreAdapter, StatementLog]:
        options = {key: schema[key] for key in ("session_table", "user_table") if key in schema}
        options.update(store_options or {})
        path = self.fresh_path()
        build_schema(path, **schema)
        return self.over(path, **options)

    def fresh_path(self) -> pathlib.Path:
        """Where the next database goes; `over` opens a store on it once it is made."""
        return self._tmp_path / f"harness{len(self.engines)}.sqlite"

    def over(
        self, path: pathlib.Path, **options: Any
    ) -> tuple[SqlAlchemySessionStore | SyncStoreAdapter, StatementLog]:
        """A store of the flavour under test over a database a case made by other means."""
        log = StatementLog()
        engine: Engine | AsyncEngine
        store: SqlAlchemySessionStore | SyncStoreAdapter
        if self._flavour == "async":
            engine = async_engine(path)
            store = SqlAlchemySessionStore(engine=engine, **options)
            self._async_stores.append(store)
        else:
            engine = sync_engine(path)
            store = SyncStoreAdapter(engine=engine, **options)
        log.attach(engine)
        self.engines.append(engine)
        return store, log

    async def aclose(self) -> None:
        for store in self._async_stores:
            await every_call_ended(store)
        for engine in self.engines:
            if isinstance(engine, AsyncEngine):
                await engine.dispose()
            else:
                engine.dispose()


class DeniedError(sqlite3.OperationalError):
    """A driver error carrying a SQLSTATE, where psycopg's own and asyncpg's (as SQLAlchemy
    adapts it) carry theirs."""

    sqlstate = "42501"


class StalledError(sqlite3.OperationalError):
    """A driver error carrying no SQLSTATE at all, as SQLite's own errors do."""


class ForgedStateError(sqlite3.OperationalError):
    """A `sqlstate` that is not one: five characters and then a forged second log line."""

    sqlstate = "42501\n2026-09-25 CRITICAL forged"


class ShiftingStateError(sqlite3.OperationalError):
    """A driver error whose SQLSTATE is different every time it is read - a new failure kind on
    every lookup, the shape that would defeat a per-kind latch with no cap on kinds."""

    _states = itertools.count()

    @property
    def sqlstate(self) -> str:
        return f"{next(self._states) % 100_000:05d}"


class AiosqliteStops:
    """Every future `aiosqlite.Connection.stop()` hands out while installed, to await on its loop.

    aiosqlite's failed connect calls `stop()` and drops the future it returns (0.22.1,
    `core.py:169-171`), so the worker thread's last act - `call_soon_threadsafe` on that future's
    loop (`core.py:66`) - can land after the loop has closed: `RuntimeError: Event loop is closed`,
    twice, and a dead thread that pytest pins on whichever test is running when it notices.
    `drained()`, awaited on the same loop before it closes, is what makes closing it safe.

    A release with no `stop()` (0.20, the declared floor) stops its worker with a bare sentinel
    that posts to no loop, so there is nothing to record and `installed` is `False`.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.futures: list[asyncio.Future[object]] = []
        original = cast(
            "Callable[[aiosqlite.Connection], asyncio.Future[object] | None] | None",
            vars(aiosqlite.Connection).get("stop"),
        )
        self.installed = original is not None
        if original is None:
            return

        def stop(connection: aiosqlite.Connection) -> asyncio.Future[object] | None:
            future = original(connection)
            if future is not None:
                self.futures.append(future)
            return future

        monkeypatch.setattr(aiosqlite.Connection, "stop", stop)

    async def drained(self) -> None:
        """Wait for every worker thread to post its last result, on the loop that is still open."""
        for future in self.futures:
            await future


class DriverFault:
    """Makes an engine's driver raise `error` on every statement while one is set.

    Patched at `dialect.do_execute`, inside the `try` SQLAlchemy wraps in a `DBAPIError`, so the
    store meets exactly what a real refusal gives it: `orig` set, and the bound parameters - the
    raw token - in `str(exc)`. The driver's own message echoes them too, as some drivers do.
    """

    def __init__(self, engine: Engine | AsyncEngine, monkeypatch: pytest.MonkeyPatch) -> None:
        self.error: type[sqlite3.Error] | None = None
        dialect = (engine.sync_engine if isinstance(engine, AsyncEngine) else engine).dialect
        original = dialect.do_execute

        def do_execute(cursor: Any, statement: str, parameters: Any, context: Any = None) -> None:
            if self.error is not None:
                raise self.error(f"permission denied while matching {parameters!r} ({TOKEN})")
            original(cursor, statement, parameters, context)

        monkeypatch.setattr(dialect, "do_execute", do_execute)


class RecordingRedis:
    """The slice of redis-py the store may touch, plus the ones it must never touch.

    The write commands exist on purpose. A fake without them would refuse a write with an
    `AttributeError` - which proves the fake, not the store. These record instead, so
    "no write was issued" is an assertion over what was actually called.
    """

    def __init__(self, values: Mapping[str, str | bytes] | None = None) -> None:
        self.values: dict[str, str | bytes] = dict(values or {})
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.closed = False

    async def get(self, name: str) -> bytes | None:
        self.calls.append(("get", (name,)))
        found = self.values.get(name)
        if found is None:
            return None
        return found.encode() if isinstance(found, str) else found

    async def set(self, name: str, value: Any, **kwargs: Any) -> None:
        self.calls.append(("set", (name, value)))

    async def delete(self, *names: str) -> None:
        self.calls.append(("delete", names))

    async def expire(self, name: str, seconds: int) -> None:
        self.calls.append(("expire", (name, seconds)))

    async def getdel(self, name: str) -> None:
        self.calls.append(("getdel", (name,)))

    async def aclose(self) -> None:
        self.calls.append(("aclose", ()))
        self.closed = True

    @property
    def commands(self) -> frozenset[str]:
        return frozenset(name for name, _ in self.calls)


class RecordingPool:
    """The one attribute of redis-py's `ConnectionPool` a store reads: what it will connect with."""

    def __init__(self, connection_kwargs: Mapping[str, Any]) -> None:
        self.connection_kwargs: dict[str, Any] = dict(connection_kwargs)


class BuiltRedis(RecordingRedis):
    """A `RecordingRedis` as `from_url` would build it: with the pool it was configured for.

    redis-py's `from_url` hands its keyword arguments, overridden by the URL's query string, to
    the pool; a fake standing in for it keeps them on `connection_pool.connection_kwargs` too.
    """

    def __init__(self, connection_kwargs: Mapping[str, Any]) -> None:
        super().__init__()
        self.connection_pool = RecordingPool(connection_kwargs)


class DecodingRedis(RecordingRedis):
    """A client built with `decode_responses=True`, which answers `str` rather than `bytes`."""

    async def get(self, name: str) -> str | None:  # type: ignore[override]
        self.calls.append(("get", (name,)))
        found = self.values.get(name)
        if found is None:
            return None
        return found.decode() if isinstance(found, bytes) else found


def stored(
    *,
    session: Mapping[str, Any] | None = None,
    user: Mapping[str, Any] | None = None,
    envelope: Mapping[str, Any] | None = None,
) -> str:
    """The JSON better-auth's secondary storage actually holds, or a variation on it."""
    if envelope is not None:
        return json.dumps(envelope)
    return json.dumps({"session": session or wire_session(), "user": user or wire_user()})


def wire_session(**overrides: Any) -> dict[str, Any]:
    """The session object as `JSON.stringify` wrote it: camelCase, ISO-8601 with a `Z`."""
    payload: dict[str, Any] = {
        "id": SESSION_ID,
        "ipAddress": "",
        "userAgent": "python-httpx/0.28.1",
        "expiresAt": iso(EXPIRES_AT),
        "userId": USER_ID,
        "token": TOKEN,
        "createdAt": iso(NOW),
        "updatedAt": iso(NOW),
    }
    payload.update(overrides)
    return payload


def wire_user(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": "Seed User",
        "email": "seed@example.com",
        "emailVerified": False,
        "image": None,
        "createdAt": iso(NOW),
        "updatedAt": iso(NOW),
        "role": None,
        "banned": False,
        "banReason": None,
        "banExpires": None,
        "id": USER_ID,
    }
    payload.update(overrides)
    return payload


def iso(moment: datetime) -> str:
    """`Date.prototype.toISOString()`: always UTC, always a `Z`, always three fractional digits."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + (
        f"{moment.microsecond // 1000:03d}Z"
    )
