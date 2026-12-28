"""Both SQL stores over the tables Better Auth's Drizzle schema makes, on the live Postgres.

The unit lane reads such tables on SQLite, where a schema is a file. Here they are on the database
most deployments run, each set in a schema of the case's own (`drizzle_schemas.py`), read by a role
that may read those tables and nothing else:

- **Everybody is answered as their session and their ban say,** with and without
  `statement_timeout=`. The dates are `timestamp` columns with no time zone, read as UTC.
- **`search_path` decides which tables are read, and their own names with them.** Two schemas hold
  the same tokens, one in snake case and one in Better Auth's own names. Discovery reads the
  columns of the tables the lookup will read, whichever of the two comes first.

The auth server's own tables, in `public`, are in no case's `search_path`, and no role here may
read them. Nothing signs in: each case signs a cookie for a token it wrote itself.

The canary's published-wheel leg installs a release that may not read snake-case names; the module
skips itself there. Asyncio only: asyncpg drives the event loop directly.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from importlib.util import find_spec
from typing import Any

import pytest

from fastapi_better_auth import SessionError
from tests.skips import build_predates, unimportable

from .roles import Login, engine_as, sync_engine_as

try:
    # Post-0.1.0 names belong under the guard: the published-wheel lane must skip, not raise.
    from fastapi_better_auth import SqlAlchemySessionStore, StoredSession, SyncStoreAdapter
    from tests.cookies import COOKIE, http, run, sign
    from tests.deadlines import every_call_ended, every_slot_returned, verifier
    from tests.generated_schemas import CREATED, PEOPLE, ids_of, this_second, token_of
    from tests.log_hygiene import LIBRARY_LOGGER, capturing
    from tests.stores import SYNC_DRIVERS, StatementLog, writes_emitted

    from .drizzle_schemas import CAMEL_CASE, SNAKE_CASE, drizzle_schema, reader_of
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

if find_spec("fastapi_better_auth._internal.stores.sql_names") is None:
    build_predates("this build of fastapi-better-auth-bridge reads no snake-case column names")

pytestmark = pytest.mark.e2e

Store = SqlAlchemySessionStore | SyncStoreAdapter

ASYNC_DRIVER = "asyncpg"
DRIVERS = (ASYNC_DRIVER, *SYNC_DRIVERS)
BOUND = 5.0
"""The store's `statement_timeout`, in seconds: far above what any statement here takes."""
LOOKUP_TIMEOUT = 20.0
SOME = ("live", "banned", "ban over", "expired")
"""A live session, a running ban, one that is over, and a session that has ended."""


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@asynccontextmanager
async def store_as(
    driver: str, login: Login, **options: Any
) -> AsyncGenerator[tuple[Store, StatementLog]]:
    """The store that runs on `driver`, over an engine of the role's own, and what it sent."""
    log = StatementLog()
    if driver == ASYNC_DRIVER:
        async with engine_as(login) as engine:
            log.attach(engine)
            store = SqlAlchemySessionStore(engine=engine, **options)
            yield store, log
            await every_call_ended(store)
    else:
        with sync_engine_as(driver, login) as sync_engine:
            log.attach(sync_engine)
            adapter = SyncStoreAdapter(engine=sync_engine, **options)
            yield adapter, log
            await every_slot_returned(adapter)


async def answer(store: Store, person: str) -> int:
    """What a request with this person's session is answered."""
    cookie = f"{COOKIE}={sign(token_of(person))}"
    try:
        await run(verifier(store, lookup_timeout=LOOKUP_TIMEOUT), http(cookie=cookie))
    except SessionError as refusal:
        return refusal.status_code
    return 200


async def found(store: Store, person: str) -> StoredSession:
    session = await store.fetch_session_by_token(token_of(person))
    assert session is not None, f"{person}: no session was found"
    return session


@pytest.mark.anyio
@pytest.mark.parametrize("bound", [None, BOUND], ids=["no bound", "statement_timeout"])
@pytest.mark.parametrize("driver", DRIVERS)
async def test_everybody_in_a_drizzle_schema_is_answered_as_their_session_and_ban_say(
    harness: str, driver: str, bound: float | None
) -> None:
    now = this_second()
    async with (
        drizzle_schema(SNAKE_CASE, SOME, now) as schema,
        reader_of(schema) as login,
        store_as(driver, login, schema=schema, statement_timeout=bound) as (store, log),
    ):
        with capturing() as records:
            await store.connect()
            for person in SOME:
                who = PEOPLE[person]
                _, user_id = ids_of(person)
                ends = None if who.ban_left is None else now + who.ban_left

                session = await found(store, person)
                user = await store.fetch_user_by_id(user_id)

                assert (session.user_id, session.expires_at) == (user_id, now + who.expires)
                assert session.payload["createdAt"] == CREATED
                assert user is not None
                assert session.user == user
                assert (user.id, user.banned, user.ban_expires) == (user_id, who.banned, ends)
                assert user.payload["emailVerified"] is True
                assert user.payload["phone_number"] == "+100"
                assert await answer(store, person) == who.answer, person

    assert [r.getMessage() for r in records if r.name == LIBRARY_LOGGER] == []
    assert (log.settings == []) == (bound is None)
    assert writes_emitted(log, None if bound is None else int(bound * 1000)) == []


@pytest.mark.anyio
@pytest.mark.parametrize("first", ["snake", "camel"])
@pytest.mark.parametrize("driver", DRIVERS)
async def test_the_search_path_decides_which_tables_and_which_names_are_read(
    harness: str, driver: str, first: str
) -> None:
    """The same tokens in both schemas, and the ids of the users say which one answered. Whose ban is
    over is let in only by a store that reads that schema's own name for its end."""
    now = this_second()
    async with (
        drizzle_schema(SNAKE_CASE, SOME, now, suffix="-snake") as snake,
        drizzle_schema(CAMEL_CASE, SOME, now, suffix="-camel") as camel,
    ):
        path = ", ".join((snake, camel) if first == "snake" else (camel, snake))
        async with (
            reader_of(snake, camel, search_path=path) as login,
            store_as(driver, login) as (store, _),
        ):
            await store.connect()
            for person in SOME:
                user_id = f"{ids_of(person)[1]}-{first}"

                session = await found(store, person)
                user = await store.fetch_user_by_id(user_id)

                assert session.user_id == user_id
                assert session.expires_at == now + PEOPLE[person].expires
                assert user is not None
                assert user.banned is PEOPLE[person].banned
                assert await answer(store, person) == PEOPLE[person].answer, person
