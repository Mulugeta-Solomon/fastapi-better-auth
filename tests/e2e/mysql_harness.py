"""What the live modules on the MySQL harness share: an engine and a store per driver, an observer.

Two drivers, one for each SQL store: asyncmy under `SqlAlchemySessionStore`, PyMySQL under
`SyncStoreAdapter`. They read the wire separately, so a case that runs on `DRIVERS` runs on both
readers. Another driver joins by its name here and in the `mysql` group of `pyproject.toml`.

A driver is imported when an engine is built, never at import: every lane collects this folder, and
only the MySQL one installs the drivers. Imports names newer than 0.1.0: a live module imports this
inside its published-wheel guard.
"""

from __future__ import annotations

import secrets
from collections.abc import AsyncGenerator, Generator, Mapping
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import URL, Connection, Engine, create_engine, event
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from fastapi_better_auth import SqlAlchemySessionStore, SyncStoreAdapter
from tests.skips import require_module

from .conftest import MYSQL_PORT, PASSWORD, sign_in, sign_up

ASYNC_DRIVERS = ("asyncmy",)
SYNC_DRIVERS = ("pymysql",)
DRIVERS = (*ASYNC_DRIVERS, *SYNC_DRIVERS)
"""Each driver, by the name its module is imported by and SQLAlchemy's URL takes."""
CONNECT_ARGS: dict[str, dict[str, Any]] = {"asyncmy": {"allow_public_key_retrieval": True}}
"""The harness's MySQL is reached without TLS, where asyncmy asks for the server's key only when told
to. PyMySQL asks by itself."""
DRIVER_ABSENT = "{driver} is not installed here: uv sync --locked --group mysql"

Store = SqlAlchemySessionStore | SyncStoreAdapter


@dataclass(frozen=True)
class Login:
    """A MySQL user. The password is in no repr, so in no failure message either."""

    name: str
    password: str = field(default="harness", repr=False)


OWNER = Login("harness")
"""The user both Better Auth servers connect as. It may do anything in their two databases."""
ROOT = Login("root")


def mysql_url(driver: str, database: str, login: Login = OWNER) -> URL:
    """The harness's MySQL at its published port. The address, not `localhost`: a driver may try
    IPv6 first, and the port is published on IPv4 only."""
    require_module(driver, reason=DRIVER_ABSENT.format(driver=driver))
    return URL.create(
        f"mysql+{driver}",
        username=login.name,
        password=login.password,
        host="127.0.0.1",
        port=int(MYSQL_PORT),
        database=database,
    )


def _options(driver: str, options: dict[str, Any]) -> dict[str, Any]:
    """`hide_parameters`: a statement here binds a session token, and a failing one would carry its
    parameters in the error's text."""
    connect_args = {**CONNECT_ARGS.get(driver, {}), **options.get("connect_args", {})}
    return {"hide_parameters": True, **options, "connect_args": connect_args}


@contextmanager
def sync_engine(
    database: str, *, driver: str = SYNC_DRIVERS[0], login: Login = OWNER, **options: Any
) -> Generator[Engine, None, None]:
    engine = create_engine(mysql_url(driver, database, login), **_options(driver, options))
    try:
        yield engine
    finally:
        engine.dispose()


@asynccontextmanager
async def async_engine(
    database: str, *, driver: str = ASYNC_DRIVERS[0], login: Login = OWNER, **options: Any
) -> AsyncGenerator[AsyncEngine, None]:
    engine = create_async_engine(mysql_url(driver, database, login), **_options(driver, options))
    try:
        yield engine
    finally:
        await engine.dispose()


@asynccontextmanager
async def store_on(
    driver: str, database: str, *, tables: Mapping[str, Any] | None = None, **options: Any
) -> AsyncGenerator[Store, None]:
    """The store a deployment on `driver` uses, over an engine of its own. `tables` are the store's
    own `schema`, `session_table` and `user_table`; every other option is the engine's."""
    named = dict(tables or {})
    if driver in ASYNC_DRIVERS:
        async with async_engine(database, driver=driver, **options) as engine:
            yield SqlAlchemySessionStore(engine=engine, **named)
        return
    with sync_engine(database, driver=driver, **options) as engine:
        yield SyncStoreAdapter(engine=engine, **named)


@contextmanager
def reader_of(database: str) -> Generator[Login, None, None]:
    """A MySQL user that may read `session` and `user` in this database and do nothing else. It is
    dropped again however the test ends."""
    login = Login(f"reader_{secrets.token_hex(8)}", secrets.token_hex(24))
    with sync_engine(database, login=ROOT) as engine:
        try:
            with engine.connect() as connection:
                connection.exec_driver_sql(
                    f"create user {login.name} identified by %(password)s",
                    {"password": login.password},
                )
                for table in ("session", "user"):
                    connection.exec_driver_sql(f"grant select on `{table}` to {login.name}")
            yield login
        finally:
            with engine.connect() as connection:
                connection.exec_driver_sql(f"drop user if exists {login.name}")


class ConnectionCount:
    """How many connections a store's engine opened since this was attached."""

    def __init__(self, store: Store) -> None:
        engine = store.engine
        self.opened = 0
        event.listen(
            engine.sync_engine if isinstance(engine, AsyncEngine) else engine,
            "connect",
            self._opened,
        )

    def _opened(self, connection: Any, record: Any) -> None:
        self.opened += 1


def answer(observer: Engine, sql: str, **params: str) -> list[tuple[Any, ...]]:
    """Every row the server answers `sql` with, on a connection of its own."""
    with observer.connect() as connection:
        return [tuple(row) for row in connection.exec_driver_sql(sql, params or None)]


def run(engine: Engine, sql: str, **params: str) -> None:
    """Run one statement that changes something, and keep the change."""
    with engine.begin() as connection:
        connection.exec_driver_sql(sql, params or None)


async def ask(store: Store, *statements: str) -> list[tuple[Any, ...]]:
    """What the server answers the last of these with, all sent on one connection of the store's
    own engine: what a store's connection really has set is asked there and nowhere else."""
    engine = store.engine
    if isinstance(engine, AsyncEngine):
        async with engine.connect() as connection:
            return await connection.run_sync(_last_answer, statements)
    with engine.connect() as connection:
        return _last_answer(connection, statements)


def _last_answer(connection: Connection, statements: tuple[str, ...]) -> list[tuple[Any, ...]]:
    rows: list[tuple[Any, ...]] = []
    for statement in statements:
        result = connection.exec_driver_sql(statement)
        rows = [tuple(row) for row in result] if result.returns_rows else []
    return rows


async def refusal(store: Store, *statements: str) -> tuple[object, object] | None:
    """The error number and SQLSTATE the server refuses one of these with, or `None`."""
    try:
        await ask(store, *statements)
    except DBAPIError as error:
        driver_error = error.orig
        number = driver_error.args[0] if driver_error is not None else None
        return number, getattr(driver_error, "sqlstate", None)
    return None


def fresh_session(base: str) -> tuple[str, str, str]:
    """A new user with a live session: its id, its email and its session cookie."""
    user_id, email = sign_up(base, "mysql")
    return user_id, email, sign_in(base, email, PASSWORD)
