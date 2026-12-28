"""A SQL store answers a session with the user whose id the session has, compared after the read.

The join is the database's: by its collation or its rules for two types, `=` can match two ids that
are not the same text. The ids are compared as the text a record carries, so a serial or a uuid id
that arrives in two forms is still one id.
"""

from __future__ import annotations

import logging
import pathlib
import uuid
from collections.abc import AsyncIterator, Iterator, Mapping
from typing import Any

import pytest
from sqlalchemy import Integer, Text, Uuid
from sqlalchemy.types import TypeEngine

from fastapi_better_auth import SessionRevoked, User
from fastapi_better_auth._internal.reasons import fingerprint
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
    StoreFixture,
)

TWO_USERS = "its session and its user carry two different user ids"
UNUSABLE = f"stored session is unusable ({TWO_USERS}); answering a miss [{fingerprint(TOKEN)}]"
SERIAL = "INTEGER NOT NULL PRIMARY KEY"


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


def joined(named: object, user_id: object, declared: str, own: str | None = None) -> dict[str, Any]:
    """A session naming `named` in a column of the type `declared`, and a user whose id is
    `user_id`."""
    return {
        "session_types": {"userId": declared},
        "user_types": {} if own is None else {"id": own},
        "sessions": ({**SESSION_ROW, "userId": named},),
        "users": ({**USER_ROW, "id": user_id},),
    }


def said(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.name == LIBRARY_LOGGER]


ANOTHER_USER = {
    "another case": joined("Ann", "ann", "TEXT NOT NULL COLLATE NOCASE"),
    "a trailing space": joined("ann ", "ann", "TEXT NOT NULL COLLATE RTRIM"),
    "another spelling of a number": joined("07", 7, "TEXT NOT NULL", SERIAL),
}


@pytest.mark.anyio
@pytest.mark.parametrize("schema", ANOTHER_USER.values(), ids=list(ANOTHER_USER))
async def test_a_session_that_names_another_id_than_its_user_has_is_a_miss(
    build: StoreFixture, schema: Mapping[str, Any], records: list[logging.LogRecord]
) -> None:
    store, statements = build(**schema)

    assert await store.fetch_session_by_token(TOKEN) is None

    assert statements.selects, "the session was never asked for"
    assert said(records) == [UNUSABLE]


@pytest.mark.anyio
async def test_a_request_with_such_a_session_is_refused(build: StoreFixture) -> None:
    store, _ = build(**ANOTHER_USER["another case"])

    with pytest.raises(SessionRevoked):
        await run(
            verifier(store, lookup_timeout=LONG), http(cookie=f"{COOKIE}={sign(TOKEN)}"), User
        )


ONE_USER = {
    "text": (joined("Ann", "Ann", "TEXT NOT NULL"), "Ann"),
    "text, where the database folds case": (
        joined("Ann", "Ann", "TEXT NOT NULL COLLATE NOCASE"),
        "Ann",
    ),
    "two numbers": (joined(7, 7, "INTEGER NOT NULL", SERIAL), "7"),
    "a number kept as text, and the number": (joined("7", 7, "TEXT NOT NULL", SERIAL), "7"),
}


@pytest.mark.anyio
@pytest.mark.parametrize(("schema", "text"), ONE_USER.values(), ids=list(ONE_USER))
async def test_a_session_that_names_its_user_is_answered_with_that_user(
    build: StoreFixture, schema: Mapping[str, Any], text: str, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**schema)

    record = await store.fetch_session_by_token(TOKEN)

    assert record is not None
    assert record.user is not None
    assert (record.user_id, record.user.id) == (text, text)
    assert said(records) == []


ONE = uuid.UUID("0b6f2f0e-6f0a-4f9e-9a55-3d1f0b7c9a11")
OTHER = uuid.UUID("0b6f2f0e-6f0a-4f9e-9a55-3d1f0b7c9a12")


def mapped(named: object, user_id: object, kind: type[TypeEngine[Any]]) -> Any:
    """What the store makes of a joined row, given as a driver would hand it over: SQLite reflects
    no uuid column."""
    plan = plan_for(
        "session",
        "user",
        None,
        {"session": SESSION_COLUMNS, "user": USER_COLUMNS},
        types={"session": {"id": Text(), "userId": kind()}, "user": {"id": kind()}},
    )
    row: dict[str, Any] = {f"s_{name}": None for name in plan.session_columns}
    row.update({f"u_{name}": None for name in plan.user_columns})
    row.update(s_id=SESSION_ID, s_expiresAt=EXPIRES_AT, s_token=TOKEN, s_userId=named, u_id=user_id)
    return session_from([row], plan, TOKEN)


@pytest.mark.parametrize(
    ("named", "user_id"),
    [(ONE, ONE), (ONE, str(ONE)), (ONE.hex, ONE), (str(ONE).upper(), ONE.hex)],
    ids=["two uuids", "a uuid and its text", "its hex and a uuid", "two forms of its text"],
)
def test_two_forms_of_one_uuid_are_one_user(named: object, user_id: object) -> None:
    record = mapped(named, user_id, Uuid)

    assert record is not None
    assert record.user_id == record.user.id == str(ONE)


@pytest.mark.parametrize(
    ("named", "user_id", "kind"),
    [(ONE, OTHER, Uuid), (7, 8, Integer), ("Ann", "ann", Text), ("é", "e\u0301", Text)],
    ids=["uuids", "numbers", "text", "text beyond ascii"],
)
def test_two_ids_are_two_users(
    named: object,
    user_id: object,
    kind: type[TypeEngine[Any]],
    records: list[logging.LogRecord],
) -> None:
    assert mapped(named, user_id, kind) is None

    assert said(records) == [UNUSABLE]
