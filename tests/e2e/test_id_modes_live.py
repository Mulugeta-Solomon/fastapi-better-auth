"""Database-generated ids against a live Postgres: Better Auth's `serial` and `uuid` modes.

`auth-serial` (:3105) and `auth-uuid` (:3106) run `advanced.database.generateId: "serial"` and
`"uuid"`, each on a database of its own, so the migrator gives every id column an `integer` or a
`uuid` type. The unit lane proves the SQL store's reading and binding of those ids on SQLite, and
compiles the Postgres statements without running them. This module runs them: every case once per
mode, through asyncpg, with the expected ids taken from Postgres itself (`id::text`), which is the
canonical text Better Auth writes (decimal digits, or lowercase hyphenated).

`test_id_modes_sync_live.py` runs the store's reads on the two synchronous drivers. Secondary
storage with serial or uuid ids is not covered: no harness server combines them.

Asyncio only: asyncpg drives the event loop directly.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from fastapi_better_auth import BetterAuth, HttpxTransport, Session, SharedSecret, User
from tests.skips import unimportable

from .conftest import (
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    HARNESS_SECRET,
    ID_MODE_DATABASES,
    PASSWORD,
    SESSION_COOKIE,
    IdModeServer,
    admin_post,
    harness_sql,
    raw_token,
    sign_in,
    sign_out,
    sign_up,
)
from .id_modes import (
    BRIDGE_ID_COLUMNS,
    DATA_TYPES,
    NOT_CANONICAL,
    UNUSED_IDS,
    counted_lookup,
    is_canonical,
    kind_for,
    other_spellings,
)
from .response_note import response_note

try:
    # Every name here is post-0.1.0, and the id columns' kinds are post-0.6.0: the canary's
    # published-wheel leg installs the last release, so all of them belong under the guard.
    from fastapi_better_auth import (
        CookieVerifier,
        CsrfDisabled,
        RemoteVerifier,
        SqlAlchemySessionStore,
    )
    from fastapi_better_auth._internal.stores.sqlalchemy_core import SESSION_IDS, USER_IDS
    from tests.fakes import connection
    from tests.stores import StatementLog

    from .mode_a import bridge_accepts
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge reads no integer or uuid ids",
    )

pytestmark = pytest.mark.e2e

CSRF_REASON = "a GET carries no CSRF risk; the rung is unit-tested"
FRESH_READ = {"disableCookieCache": "true", "disableRefresh": "true"}
"""Upstream's own read, with neither its cookie cache nor a refresh write in the way."""
BAN_REASON = "conformance"
BAN_ROW = """UPDATE "user" SET banned = true, "banReason" = '{reason}' WHERE email = '{email}'"""
LIFT_BAN_ROW = """UPDATE "user" SET banned = false, "banReason" = NULL WHERE email = '{email}'"""
"""Written to a user's row by `harness_sql`; the email is the test's own, hex from `sign_up`."""

Column = tuple[str, str]
MIGRATED_IDS: tuple[Column, ...] = (
    ("user", "id"),
    ("session", "id"),
    ("session", "userId"),
    ("account", "userId"),
)
"""Id columns the migrator types under each mode: two row keys and two references to a user."""
IMPERSONATED_BY: Column = ("session", "impersonatedBy")
IMPERSONATED_BY_TYPE = "text"
"""Derived, not run: the admin plugin declares `impersonatedBy` a `string` with no reference."""

STORED_TYPES = """
select table_name, column_name, data_type from information_schema.columns
where table_schema = current_schema() and table_name in ('user', 'session', 'account')
"""
SESSION_ROW = 'select "id"::text, "userId"::text from "session" where "token" = :token'
USER_ID = 'select "id"::text from "user" where "email" = :email'
USER_BANNED = 'select "banned" from "user" where "email" = :email'


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def engine(id_mode_server: IdModeServer) -> AsyncIterator[AsyncEngine]:
    """`hide_parameters`: a statement here binds a session token, and a failing one would carry
    its parameters in the error's text."""
    built = create_async_engine(id_mode_server.store_url, hide_parameters=True)
    yield built
    await built.dispose()


@pytest.fixture
def store(engine: AsyncEngine) -> SqlAlchemySessionStore:
    return SqlAlchemySessionStore(engine=engine)


async def stored_types(engine: AsyncEngine) -> dict[Column, str]:
    """`data_type` of every column of `user`, `session` and `account`, as Postgres reports it."""
    async with engine.connect() as conn:
        rows = (await conn.execute(text(STORED_TYPES))).all()
    return {(str(table), str(column)): str(data_type) for table, column, data_type in rows}


async def session_row_ids(engine: AsyncEngine, cookie: str) -> tuple[str, str] | None:
    """The session's `id` and `userId` as Postgres writes them as text; `None` with no row."""
    async with engine.connect() as conn:
        row = (await conn.execute(text(SESSION_ROW), {"token": raw_token(cookie)})).one_or_none()
    return None if row is None else (str(row[0]), str(row[1]))


async def user_id_text(engine: AsyncEngine, email: str) -> str | None:
    """A user's `id` as Postgres writes it as text; `None` with no row."""
    async with engine.connect() as conn:
        found = (await conn.execute(text(USER_ID), {"email": email})).scalar()
    return None if found is None else str(found)


async def row_says_banned(engine: AsyncEngine, email: str) -> bool:
    """Whether this user's row holds `banned = true`; `False` for no row, null or false."""
    async with engine.connect() as conn:
        found = (await conn.execute(text(USER_BANNED), {"email": email})).scalar()
    return found is True


async def reflected_kinds(store: SqlAlchemySessionStore) -> dict[Column, str]:
    """The kind the store gave each id column it types, read from its plan after `connect()`."""
    await store.connect()
    plan = store._plan  # pyright: ignore[reportPrivateUsage]
    assert plan is not None, "connect() left no plan"
    kinds = {("session", name): plan.session_ids[name].kind.value for name in SESSION_IDS}
    return kinds | {("user", name): plan.user_ids[name].kind.value for name in USER_IDS}


def mode_a(store: SqlAlchemySessionStore) -> CookieVerifier:
    return CookieVerifier(
        secret=SharedSecret(HARNESS_SECRET),
        store=store,
        csrf=CsrfDisabled(reason=CSRF_REASON),
        secure_cookies=False,
    )


async def read(verifier: CookieVerifier | RemoteVerifier, cookie: str) -> Session[User]:
    """The session a verifier builds from this cookie; any refusal raises."""
    credential = verifier.extract(connection(cookie=f"{SESSION_COOKIE}={cookie}"))
    assert credential is not None, "the verifier did not read the session cookie"
    return await verifier.verify(credential, User)


async def read_mode_c(base: str, cookie: str) -> Session[User]:
    async with HttpxTransport() as transport:
        verifier = RemoteVerifier(
            base_url=base,
            csrf=CsrfDisabled(reason=CSRF_REASON),
            transport=transport,
            secure_cookies=False,
        )
        return await read(verifier, cookie)


def ids_app(auth: BetterAuth) -> tuple[FastAPI, list[Session[User]]]:
    """One route behind `current_session`, keeping every session it is handed."""
    seen: list[Session[User]] = []
    app = FastAPI()
    required = auth.current_session()

    async def ids(session: Session[User] = Depends(required)) -> dict[str, str | None]:
        seen.append(session)
        return {"id": session.id}

    app.add_api_route("/ids", ids, methods=["GET"])
    return app, seen


async def call(app: FastAPI, cookie: str) -> httpx.Response:
    """The browser's request to this service, with the raw cookie header."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://bridge"
    ) as client:
        return await client.get("/ids", headers={"Cookie": f"{SESSION_COOKIE}={cookie}"})


def upstream_ids_are_text(base: str, cookie: str) -> bool:
    """Whether upstream's own `get-session` sends `session.id`, `session.userId` and `user.id` as
    JSON strings. A bool: the body carries the session token."""
    resp = httpx.get(
        f"{base}/api/auth/get-session", params=FRESH_READ, cookies={SESSION_COOKIE: cookie}
    )
    assert resp.status_code == 200, response_note(resp)
    body: Any = resp.json()
    answered = body is not None
    assert answered, "upstream reports no session for this cookie"
    values = (body["session"]["id"], body["session"]["userId"], body["user"]["id"])
    return all(isinstance(value, str) for value in values)


def fresh_session(server: IdModeServer, label: str) -> tuple[str, str, str]:
    """A user nobody else's test shares, signed in: its id from upstream, its email, its cookie."""
    user_id, email = sign_up(server.base, label)
    shaped = is_canonical(server.mode, user_id)
    assert shaped, NOT_CANONICAL
    return user_id, email, sign_in(server.base, email, PASSWORD)


class TestThePostureIsReal:
    @pytest.mark.anyio
    async def test_every_migrated_id_column_has_the_modes_type(
        self, id_mode_server: IdModeServer, engine: AsyncEngine
    ) -> None:
        """Without this, a server that ignored `GENERATE_ID` would pass every other case here on
        text ids, the posture the rest of the live lane already covers."""
        types = await stored_types(engine)

        found = {column: types.get(column) for column in MIGRATED_IDS}

        assert found == dict.fromkeys(MIGRATED_IDS, DATA_TYPES[id_mode_server.mode])

    @pytest.mark.anyio
    async def test_impersonated_by_stays_text(
        self, id_mode_server: IdModeServer, engine: AsyncEngine
    ) -> None:
        """Recorded and pinned: the one id column whose type does not follow the mode, so one
        session row holds two kinds. If upstream ever gives it a reference this fails here, and
        the next test still says whether the bridge reads it as the database types it."""
        types = await stored_types(engine)

        impersonated_by_type = types.get(IMPERSONATED_BY)
        assert impersonated_by_type == IMPERSONATED_BY_TYPE, (
            f"{IMPERSONATED_BY[0]}.{IMPERSONATED_BY[1]} is not text on the {id_mode_server.mode}"
            " server: upstream's admin plugin has typed the column, an upstream change"
        )

    @pytest.mark.anyio
    async def test_the_bridge_reflects_each_id_column_as_the_database_types_it(
        self, id_mode_server: IdModeServer, engine: AsyncEngine, store: SqlAlchemySessionStore
    ) -> None:
        types = await stored_types(engine)

        bridge = await reflected_kinds(store)
        database = {column: kind_for(types.get(column)) for column in bridge}

        assert set(bridge) == BRIDGE_ID_COLUMNS
        assert bridge == database


class TestModeA:
    @pytest.mark.anyio
    async def test_a_route_answers_with_the_databases_ids_until_sign_out(
        self, id_mode_server: IdModeServer, engine: AsyncEngine, store: SqlAlchemySessionStore
    ) -> None:
        base = id_mode_server.base
        user_id, _email, cookie = fresh_session(id_mode_server, "id-mode-a")
        app, seen = ids_app(BetterAuth(verifiers=[mode_a(store)]))

        before = await call(app, cookie)
        stored = await session_row_ids(engine, cookie)
        sign_out(base, cookie)
        after = await call(app, cookie)

        sessions_seen = len(seen)
        assert before.status_code == 200, response_note(before)
        assert stored is not None, "the session is not in this server's database"
        assert after.status_code == 401, response_note(after)
        assert sessions_seen == 1, "the route was handed a session after sign-out, or none before"
        (session,) = seen
        assert (session.id, session.user.id) == stored
        assert session.user.id == user_id

    @pytest.mark.anyio
    async def test_fetch_user_by_id_finds_the_canonical_id_and_no_other_spelling(
        self, id_mode_server: IdModeServer, engine: AsyncEngine, store: SqlAlchemySessionStore
    ) -> None:
        """Each other spelling names the same row to a lenient parser, so a miss alone would not
        say the store refused it: a lookup that parsed it would find the row and the store's
        identity re-check would turn that into a miss too. The engine's own statement count does:
        no statement is sent for another spelling or an out-of-range integer, and one is sent for
        the canonical id and for a well-formed id nobody has."""
        mode = id_mode_server.mode
        user_id, email = sign_up(id_mode_server.base, "id-mode-lookup")
        shaped = is_canonical(mode, user_id)
        assert shaped, NOT_CANONICAL
        stored = await user_id_text(engine, email)
        assert stored is not None, "the user is not in this server's database"

        # First and unlogged: it runs the store's discovery, which sends statements of its own.
        record = await store.fetch_user_by_id(stored)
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
        control_counted = control.found and control.sent > 0
        unused_counted = not unused.found and unused.sent > 0
        missed = {spelling: not result.found for spelling, result in others.items()}
        sent = {spelling: result.sent for spelling, result in others.items()}
        assert stored == user_id
        assert found, "the canonical id did not find its own user"
        assert control_counted, "the canonical id, looked up again, was not found by a statement"
        assert unused_counted, "a well-formed id nobody has was not a miss that sent a statement"
        assert missed == dict.fromkeys(missed, True)
        assert sent == dict.fromkeys(sent, 0)


class TestModeC:
    @pytest.mark.anyio
    async def test_the_ids_are_strings_and_equal_mode_as(
        self, id_mode_server: IdModeServer, store: SqlAlchemySessionStore
    ) -> None:
        base = id_mode_server.base
        user_id, _email, cookie = fresh_session(id_mode_server, "id-mode-c")

        upstream_text = upstream_ids_are_text(base, cookie)
        remote = await read_mode_c(base, cookie)
        local = await read(mode_a(store), cookie)
        sign_out(base, cookie)

        assert upstream_text, "upstream's get-session sends an id that is not a JSON string"
        assert isinstance(remote.id, str)
        assert (remote.id, remote.user.id) == (local.id, local.user.id)
        assert remote.user.id == user_id


def impersonated(server: IdModeServer) -> tuple[str, str]:
    """Ask the plugin to impersonate a fresh user. Returns the new session's cookie and the target."""
    base = server.base
    target, _email = sign_up(base, "id-mode-impersonated")
    shaped = is_canonical(server.mode, target)
    assert shaped, NOT_CANONICAL
    admin_cookie = sign_in(base, ADMIN_EMAIL, ADMIN_PASSWORD)
    assumed = admin_post(base, "impersonate-user", {"userId": target}, admin_cookie)
    assert assumed.status_code == 200, response_note(assumed)
    cookie = assumed.cookies.get(SESSION_COOKIE)
    assert cookie is not None, "no session cookie on impersonate-user"
    sign_out(base, admin_cookie)
    return cookie, target


class TestImpersonation:
    """`impersonatedBy` is text while `session.userId` is the mode's type: one row, two kinds."""

    @pytest.mark.anyio
    async def test_mode_a_names_the_admin_by_its_canonical_id(
        self, id_mode_server: IdModeServer, engine: AsyncEngine, store: SqlAlchemySessionStore
    ) -> None:
        cookie, target = impersonated(id_mode_server)
        admin_id = await user_id_text(engine, ADMIN_EMAIL)

        session = await read(mode_a(store), cookie)
        sign_out(id_mode_server.base, cookie)

        assert admin_id is not None, "the seeded admin is not in this server's database"
        assert session.user.id == target
        assert session.impersonated_by == admin_id

    @pytest.mark.anyio
    async def test_mode_c_names_the_admin_by_its_canonical_id(
        self, id_mode_server: IdModeServer, engine: AsyncEngine
    ) -> None:
        cookie, target = impersonated(id_mode_server)
        admin_id = await user_id_text(engine, ADMIN_EMAIL)

        session = await read_mode_c(id_mode_server.base, cookie)
        sign_out(id_mode_server.base, cookie)

        assert admin_id is not None, "the seeded admin is not in this server's database"
        assert session.user.id == target
        assert session.impersonated_by == admin_id


class TestBan:
    @pytest.mark.anyio
    async def test_a_ban_through_the_admin_route_is_read_by_the_users_id(
        self, id_mode_server: IdModeServer, store: SqlAlchemySessionStore
    ) -> None:
        """Driven through the plugin's own endpoint, which takes the user's id as upstream wrote
        it, and the user is then read by that id. The route also deletes the user's sessions, so
        the last assertion cannot tell a deleted session from a banned user: it passes if the
        bridge ignored `banned`. `test_a_ban_written_to_the_row_is_refused_while_the_session_exists`
        is the one that can."""
        base = id_mode_server.base
        victim, _email, cookie = fresh_session(id_mode_server, "id-mode-banned")
        verifier = mode_a(store)
        accepted_before = await bridge_accepts(verifier, cookie)
        admin = sign_in(base, ADMIN_EMAIL, ADMIN_PASSWORD)

        banned = admin_post(base, "ban-user", {"userId": victim, "banReason": BAN_REASON}, admin)
        record = await store.fetch_user_by_id(victim)
        accepted_after = await bridge_accepts(verifier, cookie)
        sign_out(base, admin)

        assert accepted_before, "Mode A refused the cookie before the ban"
        assert banned.status_code == 200, response_note(banned)
        assert record is not None, "the banned user is not found by its id"
        # Bare names: a failing `record.payload.get(...)` would print the whole stored row.
        is_banned = record.banned
        reason = record.payload.get("banReason")
        assert is_banned is True
        assert reason == BAN_REASON
        assert not accepted_after, "Mode A accepted a banned user's cookie"

    @pytest.mark.anyio
    async def test_a_ban_written_to_the_row_is_refused_while_the_session_exists(
        self, id_mode_server: IdModeServer, engine: AsyncEngine, store: SqlAlchemySessionStore
    ) -> None:
        """The ban leg that proves the bridge and not upstream: `banned` is written straight to
        the user's row, so the session row stays and the only thing that can make Mode A refuse
        the cookie is its read of `banned` on the session path, joined to a user keyed by an
        integer or a uuid. Selected by the test's own email, so no id is quoted per mode. The row
        is read back first: psql exits 0 on an UPDATE that matched no row, and the bridge would
        then be blamed for accepting a user nobody banned."""
        database = ID_MODE_DATABASES[id_mode_server.mode]
        _user_id, email, cookie = fresh_session(id_mode_server, "id-mode-row-ban")
        verifier = mode_a(store)
        accepted_before = await bridge_accepts(verifier, cookie)
        try:
            harness_sql(BAN_ROW.format(reason=BAN_REASON, email=email), database=database)
            ban_written = await row_says_banned(engine, email)
            session_kept = await session_row_ids(engine, cookie) is not None
            accepted_after = await bridge_accepts(verifier, cookie)
        finally:
            try:
                harness_sql(LIFT_BAN_ROW.format(email=email), database=database)
            finally:
                sign_out(id_mode_server.base, cookie)

        assert accepted_before, "Mode A refused the cookie before the ban"
        assert ban_written, "the UPDATE left the user's row not banned: the ban was never written"
        assert session_kept, (
            "the ban removed the session row, so this proves nothing about `banned`"
        )
        assert not accepted_after, "Mode A accepted the cookie of a user whose row says banned"
