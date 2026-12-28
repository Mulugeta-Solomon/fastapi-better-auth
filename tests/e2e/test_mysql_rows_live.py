"""What a row means on a real MySQL: its zone, its letters, a ban, an impersonation, a serial id.

Each case first asks the server for the fact it rests on, then the store. Both servers of the MySQL
harness, except where the case is about one kind of id.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timedelta, timezone
from typing import cast

import pytest
from sqlalchemy import Engine

from tests.skips import unimportable

from .conftest import (
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    SESSION_COOKIE,
    MysqlServer,
    admin_post,
    raw_token,
    sign_in,
    sign_out,
    sign_up,
)
from .id_modes import NOT_CANONICAL, UNUSED_IDS, counted_lookup, is_canonical, other_spellings
from .response_note import response_note

try:
    from tests.stores import StatementLog

    from .mysql_harness import DRIVERS, Store, answer, ask, fresh_session, store_on, sync_engine
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

pytestmark = pytest.mark.mysql

LIBRARY_LOGGER = "fastapi_better_auth"
READER_ZONE = "+09:00"
"""Nine hours ahead of the connections Better Auth writes on, which are in UTC."""
READER_AHEAD = timedelta(hours=9)
BAN_REASON = "conformance"
BAN = timedelta(hours=1)
CLOCK_TOLERANCE = timedelta(minutes=1)
"""Between this machine's clock and the containers', and for the calls in between."""


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture(params=DRIVERS)
def driver(request: pytest.FixtureRequest) -> str:
    return cast("str", request.param)


@pytest.fixture
async def store(mysql_server: MysqlServer, driver: str) -> AsyncIterator[Store]:
    async with store_on(driver, mysql_server.database) as built:
        yield built


@pytest.fixture
def observer(mysql_server: MysqlServer) -> Iterator[Engine]:
    with sync_engine(mysql_server.database) as engine:
        yield engine


def told(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [entry.getMessage() for entry in caplog.records if entry.name == LIBRARY_LOGGER]


@pytest.mark.anyio
async def test_a_reader_in_another_time_zone_is_warned_once_about_a_session_made_in_the_future(
    mysql_server: MysqlServer, driver: str, store: Store, caplog: pytest.LogCaptureFixture
) -> None:
    """The server converts a `timestamp` to the zone of the connection that reads it. The same
    session read on a connection in Better Auth's own zone is right, and says nothing."""
    _user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)
    ahead = {"init_command": f"set time_zone = '{READER_ZONE}'"}

    async with store_on(driver, mysql_server.database, connect_args=ahead) as moved:
        zones = [await ask(each, "select @@session.time_zone") for each in (store, moved)]
        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            right = await store.fetch_session_by_token(token)
            before = told(caplog)
            wrong = [await moved.fetch_session_by_token(token) for _ in range(2)]

    assert zones == [[("SYSTEM",)], [(READER_ZONE,)]]
    assert right is not None, "the store did not find a live session"
    shifts = [None if each is None else each.expires_at - right.expires_at for each in wrong]
    assert shifts == [READER_AHEAD, READER_AHEAD]
    assert before == []
    assert ["createdAt has no time zone" in line for line in told(caplog)] == [True]


@pytest.mark.anyio
async def test_a_token_in_other_letter_case_is_a_miss_though_the_server_finds_its_row(
    mysql_server: MysqlServer, store: Store, observer: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    _user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)
    folded = token.swapcase()
    differs = folded != token
    # Bound first: an assertion on the call would print the token it was given.
    rows = answer(
        observer, "select count(*) from `session` where `token` = %(token)s", token=folded
    )

    with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
        missed = await store.fetch_session_by_token(folded) is None
        lines = told(caplog)
        found = await store.fetch_session_by_token(token) is not None

    assert differs, "the token has no letter to change"
    assert rows == [(1,)]
    assert missed, "the store answered a token that is not the row's"
    assert ["it names a different session" in line for line in lines] == [True]
    assert found, "the store did not find a live session"


@pytest.mark.anyio
@pytest.mark.parametrize("mysql_server", ["text"], indirect=True)
async def test_a_user_id_in_other_letter_case_is_a_miss_though_the_server_finds_its_row(
    mysql_server: MysqlServer, store: Store, observer: Engine
) -> None:
    user_id, _email = sign_up(mysql_server.base, "mysql")
    folded = user_id.swapcase()

    rows = answer(observer, "select `id` from `user` where `id` = %(id)s", id=folded)
    other = await store.fetch_user_by_id(folded)
    own = await store.fetch_user_by_id(user_id)

    assert folded != user_id
    assert rows == [(user_id,)]
    assert other is None
    assert own is not None
    assert own.id == user_id


@pytest.mark.anyio
async def test_a_ban_through_the_admin_route_is_read_with_its_end_and_its_reason(
    mysql_server: MysqlServer, store: Store
) -> None:
    """By the user's id: the route also deletes the user's sessions."""
    base = mysql_server.base
    user_id, _email = sign_up(base, "mysql")
    before = await store.fetch_user_by_id(user_id)
    admin = sign_in(base, ADMIN_EMAIL, ADMIN_PASSWORD)
    order = {
        "userId": user_id,
        "banReason": BAN_REASON,
        "banExpiresIn": int(BAN.total_seconds()),
    }

    now = datetime.now(timezone.utc)
    banned = admin_post(base, "ban-user", order, admin)
    sign_out(base, admin)
    after = await store.fetch_user_by_id(user_id)

    assert banned.status_code == 200, response_note(banned)
    assert before is not None
    assert (before.banned, before.ban_expires) == (False, None)
    assert after is not None
    assert (after.banned, after.payload["banReason"]) == (True, BAN_REASON)
    assert after.ban_expires is not None
    assert abs(after.ban_expires - (now + BAN)) < CLOCK_TOLERANCE


@pytest.mark.anyio
async def test_an_impersonated_session_names_the_admin(
    mysql_server: MysqlServer, store: Store, observer: Engine
) -> None:
    base = mysql_server.base
    target, _email = sign_up(base, "mysql")
    admins = answer(
        observer, "select `id` from `user` where `email` = %(email)s", email=ADMIN_EMAIL
    )
    admin = sign_in(base, ADMIN_EMAIL, ADMIN_PASSWORD)

    assumed = admin_post(base, "impersonate-user", {"userId": target}, admin)
    sign_out(base, admin)
    assert assumed.status_code == 200, response_note(assumed)
    cookie = assumed.cookies.get(SESSION_COOKIE)
    assert cookie is not None, "no session cookie on impersonate-user"
    record = await store.fetch_session_by_token(raw_token(cookie))

    assert record is not None, "the store did not find a live session"
    assert record.user_id == target
    assert [record.impersonated_by] == [str(admin_id) for (admin_id,) in admins]


@pytest.mark.anyio
@pytest.mark.parametrize("mysql_server", ["serial"], indirect=True)
async def test_a_serial_id_is_read_as_its_decimal_text_and_found_by_no_other_spelling(
    mysql_server: MysqlServer, store: Store, observer: Engine
) -> None:
    """The server reads `'07'` as 7, so a miss alone would not say that the store refused it. The
    engine's own statement count does: another spelling, and a number no `int` holds, send none."""
    user_id, _email, cookie = fresh_session(mysql_server.base)
    token = raw_token(cookie)
    shaped = is_canonical(mysql_server.mode, user_id)
    assert shaped, NOT_CANONICAL
    stored = answer(
        observer,
        "select `id`, `userId` from `session` where `token` = %(token)s",
        token=token,
    )
    folded = answer(observer, "select `id` from `user` where `id` = %(id)s", id=f"0{user_id}")

    # First and unlogged: it runs the store's discovery, which sends statements of its own.
    record = await store.fetch_session_by_token(token)
    log = StatementLog()
    log.attach(store.engine)
    try:
        own = await counted_lookup(store.fetch_user_by_id, log, user_id)
        unused = await counted_lookup(store.fetch_user_by_id, log, UNUSED_IDS["serial"])
        others = {
            spelling: await counted_lookup(store.fetch_user_by_id, log, spelling)
            for spelling in other_spellings("serial", user_id)
        }
    finally:
        log.detach(store.engine)

    assert folded == [(int(user_id),)]
    assert record is not None, "the store did not find a live session"
    assert stored == [(int(record.id or 0), int(record.user_id))]
    assert is_canonical("serial", record.id)
    assert record.user_id == user_id
    assert (own.found, unused.found) == (True, False)
    assert min(own.sent, unused.sent) > 0
    assert others == dict.fromkeys(others, (False, 0))
