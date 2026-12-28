"""The library's own stores put one id in the three places `CookieVerifier` compares.

They are `StoredSession.user_id`, `StoredUser.id` and the `id` in the user's payload. A store that
read one of them another way would have every session refused by the verifier. So each kind of id is
taken from the store through the verifier, with the user embedded and with the user found by id.
"""

from __future__ import annotations

import dataclasses
import logging
import pathlib
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
from sqlalchemy import Text, Uuid

from fastapi_better_auth import RedisSessionStore, SessionRevoked, StoredSession, StoredUser, User
from fastapi_better_auth._internal.stores.sqlalchemy_core import (
    SESSION_COLUMNS,
    USER_COLUMNS,
    plan_for,
    session_from,
)
from tests.cookies import COOKIE, http, run, sign
from tests.deadlines import LONG, verifier
from tests.log_hygiene import LIBRARY_LOGGER, capturing
from tests.stores import (
    EXPIRES_AT,
    FLAVOURS,
    SESSION_ID,
    SESSION_ROW,
    TOKEN,
    USER_ROW,
    RecordingRedis,
    StoreFixture,
    stored,
    wire_session,
    wire_user,
)

ONE = uuid.UUID("0b6f2f0e-6f0a-4f9e-9a55-3d1f0b7c9a11")
SERIAL = "INTEGER NOT NULL PRIMARY KEY"
OF_THE_VERIFIER = "the store answered a user whose id is not the session's user id"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


@pytest.fixture(params=FLAVOURS)
async def build(tmp_path: pathlib.Path, request: pytest.FixtureRequest) -> AsyncIterator[Any]:
    fixture = StoreFixture(tmp_path, str(request.param))
    yield fixture
    await fixture.aclose()


class Kept:
    """What a store answered, noted, and the user left out of the session when it is not `embed`."""

    def __init__(self, store: Any, *, embed: bool = True) -> None:
        self._store = store
        self._embed = embed
        self.session: StoredSession | None = None
        self.user: StoredUser | None = None

    async def fetch_session_by_token(self, token: str) -> StoredSession | None:
        self.session = await self._store.fetch_session_by_token(token)
        if self.session is None:
            return None
        self.user = self.session.user
        return self.session if self._embed else dataclasses.replace(self.session, user=None)

    async def fetch_user_by_id(self, user_id: str) -> StoredUser | None:
        self.user = await self._store.fetch_user_by_id(user_id)
        return self.user

    def ids(self) -> tuple[object, object, object]:
        assert self.session is not None and self.user is not None
        return self.session.user_id, self.user.id, self.user.payload["id"]


async def signed_in(store: Kept) -> Any:
    return await run(
        verifier(store, lookup_timeout=LONG), http(cookie=f"{COOKIE}={sign(TOKEN)}"), User
    )


def said(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.name == LIBRARY_LOGGER]


SQL_IDS: dict[str, tuple[object, str, object, str, str]] = {
    "serial": (7, "INTEGER NOT NULL", 7, SERIAL, "7"),
    "serial, named as text": ("7", "TEXT NOT NULL", 7, SERIAL, "7"),
    "text": ("Ann", "TEXT NOT NULL", "Ann", "TEXT NOT NULL PRIMARY KEY", "Ann"),
    "a uuid as text": (ONE.hex, "CHAR(32) NOT NULL", ONE.hex, "CHAR(32) PRIMARY KEY", ONE.hex),
}
"""The session's `userId` and its column, the user's `id` and its column, and the text for both."""


@pytest.mark.anyio
@pytest.mark.parametrize("embed", [True, False], ids=["embedded", "by id"])
@pytest.mark.parametrize("ids", SQL_IDS.values(), ids=list(SQL_IDS))
async def test_a_sql_store_answers_one_id(
    build: StoreFixture,
    ids: tuple[object, str, object, str, str],
    embed: bool,
    records: list[logging.LogRecord],
) -> None:
    named, session_column, own, user_column, text = ids
    store, _ = build(
        session_types={"userId": session_column},
        user_types={"id": user_column},
        sessions=({**SESSION_ROW, "userId": named},),
        users=({**USER_ROW, "id": own},),
    )
    kept = Kept(store, embed=embed)

    assert (await signed_in(kept)).user.id == text
    assert kept.ids() == (text, text, text)
    assert said(records) == []


class OneRow:
    """The store's own reading of a joined row, given as a Postgres driver would hand it over:
    SQLite reflects no uuid column."""

    def __init__(self, named: object, own: object) -> None:
        self._plan = plan_for(
            "session",
            "user",
            None,
            {"session": SESSION_COLUMNS, "user": USER_COLUMNS},
            types={"session": {"id": Text(), "userId": Uuid()}, "user": {"id": Uuid()}},
        )
        self._row: dict[str, Any] = {f"s_{name}": None for name in self._plan.session_columns}
        self._row.update({f"u_{name}": None for name in self._plan.user_columns})
        self._row.update(
            s_id=SESSION_ID, s_expiresAt=EXPIRES_AT, s_token=TOKEN, s_userId=named, u_id=own
        )

    async def fetch_session_by_token(self, token: str) -> StoredSession | None:
        return session_from([self._row], self._plan, token)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("named", "own"),
    [(ONE, ONE), (ONE, str(ONE).upper()), (ONE.hex, ONE)],
    ids=["two uuids", "a uuid and its text in upper case", "its hex and a uuid"],
)
async def test_a_uuid_column_answers_one_id(
    named: object, own: object, records: list[logging.LogRecord]
) -> None:
    kept = Kept(OneRow(named, own))

    assert (await signed_in(kept)).user.id == str(ONE)
    assert kept.ids() == (str(ONE), str(ONE), str(ONE))
    assert said(records) == []


def redis_store(session_user: object, user: object) -> RedisSessionStore:
    document = stored(session=wire_session(userId=session_user), user=wire_user(id=user))
    return RedisSessionStore(client=RecordingRedis({TOKEN: document}))


@pytest.mark.anyio
@pytest.mark.parametrize("identifier", ["7", "Ann", str(ONE), str(ONE).upper()])
async def test_the_redis_store_answers_one_id(
    identifier: str, records: list[logging.LogRecord]
) -> None:
    kept = Kept(redis_store(identifier, identifier))

    assert (await signed_in(kept)).user.id == identifier
    assert kept.ids() == (identifier, identifier, identifier)
    assert said(records) == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("session_user", "user"),
    [(7, 7), (7, "7"), ("7", 7)],
    ids=["both", "the session's", "the user's"],
)
async def test_a_redis_document_with_a_number_for_an_id_never_reaches_the_verifier_s_check(
    session_user: object, user: object, records: list[logging.LogRecord]
) -> None:
    """The store refuses it, as it did: a number is no id there. So the line is the store's own."""
    kept = Kept(redis_store(session_user, user))

    with pytest.raises(SessionRevoked) as caught:
        await signed_in(kept)

    assert "no stored session" in str(caught.value.reason)
    assert kept.session is None
    assert said(records) != []
    assert all(OF_THE_VERIFIER not in line for line in said(records))
