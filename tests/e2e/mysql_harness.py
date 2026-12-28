"""What the live modules on the MySQL harness share: an engine and a store per driver, an observer.

Two drivers, one for each SQL store: asyncmy under `SqlAlchemySessionStore`, PyMySQL under
`SyncStoreAdapter`. They read the wire separately, so a case that runs on `DRIVERS` runs on both
readers. Another driver joins by its name here and in the `mysql` group of `pyproject.toml`.

A driver is imported when an engine is built, never at import: every lane collects this folder, and
only the MySQL one installs the drivers. Imports names newer than 0.1.0: a live module imports this
inside its published-wheel guard.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator, Generator
from contextlib import asynccontextmanager, contextmanager
from typing import Any

from sqlalchemy import URL, Engine, create_engine, event
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from fastapi_better_auth import SqlAlchemySessionStore, SyncStoreAdapter
from tests.skips import require_module

from .conftest import MYSQL_PORT

ASYNC_DRIVERS = ("asyncmy",)
SYNC_DRIVERS = ("pymysql",)
DRIVERS = (*ASYNC_DRIVERS, *SYNC_DRIVERS)
"""Each driver, by the name its module is imported by and SQLAlchemy's URL takes."""
CONNECT_ARGS: dict[str, dict[str, Any]] = {"asyncmy": {"allow_public_key_retrieval": True}}
"""The harness's MySQL is reached without TLS, where asyncmy asks for the server's key only when told
to. PyMySQL asks by itself."""
DRIVER_ABSENT = "{driver} is not installed here: uv sync --locked --group mysql"

Store = SqlAlchemySessionStore | SyncStoreAdapter


def mysql_url(driver: str, database: str, user: str = "harness") -> URL:
    """The harness's MySQL at its published port. `root` has the same fixed password. The address,
    not `localhost`: a driver may try IPv6 first, and the port is published on IPv4 only."""
    require_module(driver, reason=DRIVER_ABSENT.format(driver=driver))
    return URL.create(
        f"mysql+{driver}",
        username=user,
        password="harness",
        host="127.0.0.1",
        port=int(MYSQL_PORT),
        database=database,
    )


def _options(driver: str, options: dict[str, Any]) -> dict[str, Any]:
    """`hide_parameters`: a statement here binds a session token, and a failing one would carry its
    parameters in the error's text."""
    return {"connect_args": CONNECT_ARGS.get(driver, {}), "hide_parameters": True, **options}


@contextmanager
def sync_engine(
    database: str, *, driver: str = SYNC_DRIVERS[0], user: str = "harness", **options: Any
) -> Generator[Engine, None, None]:
    engine = create_engine(mysql_url(driver, database, user), **_options(driver, options))
    try:
        yield engine
    finally:
        engine.dispose()


@asynccontextmanager
async def async_engine(
    database: str, *, driver: str = ASYNC_DRIVERS[0], user: str = "harness", **options: Any
) -> AsyncGenerator[AsyncEngine, None]:
    engine = create_async_engine(mysql_url(driver, database, user), **_options(driver, options))
    try:
        yield engine
    finally:
        await engine.dispose()


@asynccontextmanager
async def store_on(driver: str, database: str, **options: Any) -> AsyncGenerator[Store, None]:
    """The store a deployment on `driver` uses, over an engine of its own."""
    if driver in ASYNC_DRIVERS:
        async with async_engine(database, driver=driver, **options) as engine:
            yield SqlAlchemySessionStore(engine=engine)
        return
    with sync_engine(database, driver=driver, **options) as engine:
        yield SyncStoreAdapter(engine=engine)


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
