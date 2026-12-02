"""`SyncStoreAdapter` on serial and uuid ids, live, through psycopg and psycopg2, on asyncio and trio.

The three Postgres drivers the SQL stores run on bind integers and uuids differently: asyncpg
encodes a parameter as the type the server says it is, psycopg (3) sends it with a type of its own
choosing, and psycopg2 quotes it into the statement's text on the client. So a read proven on
asyncpg (`test_id_modes_live.py`) is not proven here. Each case runs once per id mode and driver,
with the expected ids read from Postgres itself (`id::text`) through the same engine.

Every database call runs on a worker thread (`sync_postgres.in_thread`), so neither backend's loop
waits on one.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, text

from tests.skips import require_module, unimportable

from .conftest import PASSWORD, IdModeServer, raw_token, sign_in, sign_out, sign_up
from .id_modes import NOT_CANONICAL, UNUSED_IDS, counted_lookup, is_canonical, other_spellings

try:
    # Post-0.1.0 names belong under the guard: the published-wheel lane must skip, not raise.
    from fastapi_better_auth import SyncStoreAdapter
    from fastapi_better_auth._internal.stores.sql_ids import IdKind
    from tests.stores import (
        SYNC_DRIVER_ABSENT,
        SYNC_DRIVERS,
        StatementLog,
        sync_postgres_engine,
    )

    from .sync_postgres import in_thread
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge reads no integer or uuid ids",
    )

pytestmark = pytest.mark.e2e

SESSION_ROW = 'select "id"::text, "userId"::text from "session" where "token" = :token'
USER_ID = 'select "id"::text from "user" where "email" = :email'
EXPECTED_KINDS = {"serial": IdKind.INTEGER.value, "uuid": IdKind.UUID.value}
"""The kind this driver's reflection must give `user.id` under each mode."""


@pytest.fixture(params=SYNC_DRIVERS)
def driver(request: pytest.FixtureRequest) -> str:
    name = str(request.param)
    require_module(name, reason=SYNC_DRIVER_ABSENT.format(driver=name))
    return name


@pytest.fixture
def engine(id_mode_server: IdModeServer, driver: str) -> Iterator[Engine]:
    """The id-mode server's database through `driver`; its harness fixture has answered first.
    `hide_parameters`: a statement here binds a session token, and a failing one would carry its
    parameters in the error's text."""
    built = sync_postgres_engine(driver, id_mode_server.store_url, hide_parameters=True)
    yield built
    built.dispose()


def session_row_ids(engine: Engine, token: str) -> tuple[str, str] | None:
    """The session's `id` and `userId` as Postgres writes them as text; `None` with no row."""
    with engine.connect() as conn:
        row = conn.execute(text(SESSION_ROW), {"token": token}).one_or_none()
    return None if row is None else (str(row[0]), str(row[1]))


def user_id_text(engine: Engine, email: str) -> str | None:
    """A user's `id` as Postgres writes it as text; `None` with no row."""
    with engine.connect() as conn:
        found = conn.execute(text(USER_ID), {"email": email}).scalar()
    return None if found is None else str(found)


class TestSyncDrivers:
    @pytest.mark.anyio
    async def test_a_session_is_read_with_the_databases_ids(
        self, id_mode_server: IdModeServer, engine: Engine
    ) -> None:
        base = id_mode_server.base
        user_id, email = sign_up(base, "id-mode-sync")
        shaped = is_canonical(id_mode_server.mode, user_id)
        assert shaped, NOT_CANONICAL
        cookie = sign_in(base, email, PASSWORD)
        token = raw_token(cookie)
        store = SyncStoreAdapter(engine=engine)

        record = await store.fetch_session_by_token(token)
        stored = await in_thread(session_row_ids, engine, token)
        sign_out(base, cookie)
        after = await store.fetch_session_by_token(token)

        assert stored is not None, "the session is not in this server's database"
        assert record is not None, "the store did not find a live session"
        assert (record.id, record.user_id) == stored
        assert record.user is not None
        assert record.user.id == user_id
        assert after is None, "the session was still found after upstream signed it out"

    @pytest.mark.anyio
    async def test_fetch_user_by_id_finds_the_canonical_id_and_no_other_spelling(
        self, id_mode_server: IdModeServer, engine: Engine
    ) -> None:
        """Each other spelling names the same row to a lenient parser, so a miss alone would not
        say the store refused it: the store's identity re-check would turn a found row into a miss.
        The engine's own statement count does: no statement is sent for another spelling or an
        out-of-range integer, and one is sent for the canonical id and for a well-formed id nobody
        has. The statements run on worker threads; the log is read after the await."""
        mode = id_mode_server.mode
        user_id, email = sign_up(id_mode_server.base, "id-mode-sync-lookup")
        shaped = is_canonical(mode, user_id)
        assert shaped, NOT_CANONICAL
        stored = await in_thread(user_id_text, engine, email)
        assert stored is not None, "the user is not in this server's database"
        store = SyncStoreAdapter(engine=engine)

        # First and unlogged: it runs the store's discovery, which sends statements of its own.
        record = await store.fetch_user_by_id(stored)
        plan = store._plan  # pyright: ignore[reportPrivateUsage]
        log = StatementLog()
        log.attach(engine)
        try:
            control = await counted_lookup(store.fetch_user_by_id, log, stored)
            unused = await counted_lookup(store.fetch_user_by_id, log, UNUSED_IDS[mode])
            others = {
                spelling: await counted_lookup(store.fetch_user_by_id, log, spelling)
                for spelling in other_spellings(mode, stored)
            }
        finally:
            log.detach(engine)

        found = record is not None and record.id == stored and record.payload["email"] == email
        kind = None if plan is None else plan.user_id().kind.value
        control_counted = control.found and control.sent > 0
        unused_counted = not unused.found and unused.sent > 0
        missed = {spelling: not result.found for spelling, result in others.items()}
        sent = {spelling: result.sent for spelling, result in others.items()}
        assert stored == user_id
        assert kind == EXPECTED_KINDS[mode], "user.id was reflected as another kind"
        assert found, "the canonical id did not find its own user"
        assert control_counted, "the canonical id, looked up again, was not found by a statement"
        assert unused_counted, "a well-formed id nobody has was not a miss that sent a statement"
        assert missed == dict.fromkeys(missed, True)
        assert sent == dict.fromkeys(sent, 0)
