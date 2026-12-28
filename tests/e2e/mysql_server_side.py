"""What the server knows of a store's connection on MySQL, and how a test makes it wait.

A lock on `session` stops every lookup by token and no lookup by a user's id. What a connection is
doing is read from the server's own process list, as root and by the connection's id, so no case
takes it from the client or from a clock.

Imports `mysql_harness`, so a live module imports this inside its published-wheel guard.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import anyio
from sqlalchemy import Engine, QueuePool, event
from sqlalchemy.engine import ExceptionContext
from sqlalchemy.ext.asyncio import AsyncEngine

from .mysql_harness import Store, answer, ask, sync_engine

WAITS_FOR_THE_LOCK = "Waiting for table metadata lock"
ONE_CONNECTION: dict[str, Any] = {"pool_size": 1, "max_overflow": 0}
"""A place in the pool that did not come back is then a lookup that cannot run."""
BACKSTOP = 10.0
"""Seconds a case waits for something the server or the driver does. It only ever ends a case that
fails."""
POLL = 0.02


def settings(**values: int) -> dict[str, Any]:
    """The driver argument that sets these session variables on every connection it opens."""
    assigned = ", ".join(f"session {name} = {value}" for name, value in values.items())
    return {"init_command": f"set {assigned}"}


@contextmanager
def session_table_locked(database: str) -> Generator[None, None, None]:
    """A second client holds `session` until the block ends."""
    with sync_engine(database) as engine, engine.connect() as connection:
        connection.exec_driver_sql(f"set session lock_wait_timeout = {int(BACKSTOP)}")
        connection.exec_driver_sql("lock tables `session` write")
        try:
            yield
        finally:
            # Returned to the pool alone, the connection would keep its lock.
            connection.exec_driver_sql("unlock tables")


async def connection_id(store: Store) -> str:
    """The server's id for the connection in this store's pool of one."""
    ((found,),) = await ask(store, "select connection_id()")
    return str(found)


def is_connected(root: Engine, connection: str) -> bool:
    return bool(_process(root, connection))


def running(root: Engine, connection: str) -> str | None:
    """The state of the statement this connection runs, or `None` while it runs none."""
    busy = [str(state) for command, state in _process(root, connection) if command != "Sleep"]
    return busy[0] if busy else None


def _process(root: Engine, connection: str) -> list[tuple[Any, ...]]:
    # Never the statement itself, which holds the token.
    return answer(
        root,
        "select `command`, `state` from `performance_schema`.`processlist` where `id` = %(id)s",
        id=connection,
    )


async def came_true(condition: Callable[[], bool], within: float = BACKSTOP) -> bool:
    """Ask until the condition holds, or answer `False`."""
    give_up = time.monotonic() + within
    while not condition():
        if time.monotonic() > give_up:
            return False
        await anyio.sleep(POLL)
    return True


async def states_until_it_waits(
    root: Engine, connection: str, ended: Callable[[], bool] = lambda: False
) -> list[str]:
    """Each state the server showed this connection's statement in, in order. The last is the wait
    for the lock, unless the statement `ended` or the time ran out first."""
    states: list[str] = []

    def waits() -> bool:
        state = running(root, connection)
        if state is not None and states[-1:] != [state]:
            states.append(state)
        return ended() or state == WAITS_FOR_THE_LOCK

    await came_true(waits)
    return states


@dataclass
class Left:
    """A lookup whose caller left: the states the server showed it in until then, and how it had
    ended, or `None` if it had not."""

    states: list[str] = field(default_factory=list[str])
    ended: str | None = None


async def left_waiting(store: Store, token: str, root: Engine, connection: str) -> Left:
    """Start a lookup, and have its caller leave once the server shows it waiting for the lock."""
    left = Left()

    async def lookup() -> None:
        try:
            left.ended = "missed" if await store.fetch_session_by_token(token) is None else "found"
        except Exception as error:  # noqa: BLE001 - the case asserts on its class
            left.ended = type(error).__name__

    async with anyio.create_task_group() as group:
        group.start_soon(lookup)
        left.states = await states_until_it_waits(root, connection, lambda: left.ended is not None)
        group.cancel_scope.cancel()
    return left


def checked_out(store: Store) -> int:
    """How many of the pool's connections are out."""
    pool = store.engine.pool
    assert isinstance(pool, QueuePool)
    return pool.checkedout()


class Refusals:
    """The error number and SQLSTATE of every statement of a store's own that failed."""

    def __init__(self, store: Store) -> None:
        engine = store.engine
        self.seen: list[tuple[object, object]] = []
        event.listen(
            engine.sync_engine if isinstance(engine, AsyncEngine) else engine,
            "handle_error",
            self._failed,
        )

    def _failed(self, context: ExceptionContext) -> None:
        error = context.original_exception
        self.seen.append((next(iter(error.args), None), getattr(error, "sqlstate", None)))
