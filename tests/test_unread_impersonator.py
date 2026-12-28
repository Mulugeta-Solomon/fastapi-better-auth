"""An `impersonatedBy` that is there and cannot be read: the session is accepted, and a store says so.

`Session.impersonated_by` is then `None`, which also says that nobody is impersonating. Each store
object writes one `WARNING` with the type of the value it met, and nothing for a value that is not
there: a NULL, no column, no key, or blank text, which names nobody.
"""

from __future__ import annotations

import logging
import pathlib
from collections.abc import AsyncIterator, Iterator, Mapping
from typing import Any

import pytest

from fastapi_better_auth import RedisSessionStore, StoredSession
from fastapi_better_auth._internal.stores import sqlalchemy_core
from tests.emit_frames import library_frames, library_locals
from tests.log_hygiene import LIBRARY_LOGGER, capturing, interrupted_log
from tests.refusal_frames import RAISED, holding
from tests.stores import (
    ADMIN_ID,
    EXPIRES_AT,
    FLAVOURS,
    SESSION_ROW,
    TOKEN,
    USER_ID,
    USER_ROW,
    RecordingRedis,
    StoreFixture,
    stored,
    wire_session,
)

SECOND = "Zt5Lm9Qx2Tk7Vb3NcHs7Cj3Fg5AeWd1R"
HIGH = chr(0xD800)


def line(kind: str) -> str:
    return (
        "a stored session has an impersonatedBy that this store cannot read as a user id: a value of"
        f" the type {kind}. No session is refused for it, and its impersonated_by is None, as if"
        " nobody were impersonating. This line is written once for each store."
    )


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


def said(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.name == LIBRARY_LOGGER]


def redis_store(**session: Any) -> RedisSessionStore:
    return RedisSessionStore(
        client=RecordingRedis({TOKEN: stored(session=wire_session(**session))})
    )


def sql_schema(value: object, declared: str = "TEXT") -> Mapping[str, Any]:
    return {
        "session_types": {"impersonatedBy": declared},
        "sessions": ({**SESSION_ROW, "impersonatedBy": value},),
    }


async def the_session(store: Any) -> StoredSession:
    record: StoredSession | None = await store.fetch_session_by_token(TOKEN)
    assert record is not None, "the session was refused"
    return record


# ---------------------------------------------------------------- what is said


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (True, "bool"),
        (False, "bool"),
        (7.5, "float"),
        ([ADMIN_ID], "list"),
        ({"id": ADMIN_ID}, "dict"),
        (f"{ADMIN_ID}{HIGH}", "str"),
    ],
    ids=["true", "false", "fraction", "list", "object", "text that utf-8 cannot write"],
)
async def test_the_redis_store_says_it_once(
    value: object, kind: str, records: list[logging.LogRecord]
) -> None:
    store = redis_store(impersonatedBy=value)

    for _ in range(3):
        record = await the_session(store)
        assert record.impersonated_by is None
        assert record.payload["impersonatedBy"] == value

    assert said(records) == [line(kind)]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("value", "declared", "kind"),
    [
        (ADMIN_ID.encode(), "TEXT", "bytes"),
        (7, "BLOB", "int"),
        (7.5, "BLOB", "float"),
        (ADMIN_ID, "INTEGER", "str"),
        (7.5, "INTEGER", "float"),
    ],
    ids=[
        "bytes",
        "a number in a column that is not one of numbers",
        "a fraction",
        "text in a column of numbers",
        "a fraction in a column of numbers",
    ],
)
async def test_a_sql_store_says_it_once(
    build: StoreFixture,
    value: object,
    declared: str,
    kind: str,
    records: list[logging.LogRecord],
) -> None:
    store, _ = build(**sql_schema(value, declared))

    for _ in range(3):
        assert (await the_session(store)).impersonated_by is None

    assert said(records) == [line(kind)]


@pytest.mark.anyio
async def test_every_store_object_says_it_for_itself(records: list[logging.LogRecord]) -> None:
    for _ in range(2):
        await the_session(redis_store(impersonatedBy=7.5))

    assert said(records) == [line("float")] * 2


@pytest.mark.anyio
async def test_it_is_not_said_again_for_another_type(records: list[logging.LogRecord]) -> None:
    client = RecordingRedis(
        {
            TOKEN: stored(session=wire_session(impersonatedBy=7.5)),
            SECOND: stored(session=wire_session(token=SECOND, impersonatedBy=True)),
        }
    )
    store = RedisSessionStore(client=client)

    assert await store.fetch_session_by_token(TOKEN) is not None
    assert await store.fetch_session_by_token(SECOND) is not None

    assert said(records) == [line("float")]


READ_FIRST = pytest.mark.parametrize(
    "first", [ADMIN_ID, None, ""], ids=["one that is read", "a null", "empty text"]
)


@pytest.mark.anyio
@READ_FIRST
async def test_the_redis_store_says_it_after_sessions_with_nothing_to_say(
    first: str | None, records: list[logging.LogRecord]
) -> None:
    client = RecordingRedis(
        {
            SECOND: stored(session=wire_session(token=SECOND, impersonatedBy=first)),
            TOKEN: stored(session=wire_session(impersonatedBy=7.5)),
        }
    )
    store = RedisSessionStore(client=client)

    assert await store.fetch_session_by_token(SECOND) is not None
    assert said(records) == []

    await the_session(store)
    assert said(records) == [line("float")]


@pytest.mark.anyio
@READ_FIRST
async def test_a_sql_store_says_it_after_sessions_with_nothing_to_say(
    build: StoreFixture, first: str | None, records: list[logging.LogRecord]
) -> None:
    store, _ = build(
        sessions=(
            {**SESSION_ROW, "token": SECOND, "id": "second", "impersonatedBy": first},
            {**SESSION_ROW, "impersonatedBy": b"admin"},
        )
    )

    assert await store.fetch_session_by_token(SECOND) is not None
    assert said(records) == []

    await the_session(store)
    assert said(records) == [line("bytes")]


# ---------------------------------------------------------------- what is not


@pytest.mark.anyio
async def test_a_redis_document_of_two_users_leaves_the_line_for_the_next(
    records: list[logging.LogRecord],
) -> None:
    two_users = wire_session(token=SECOND, userId="another-user", impersonatedBy=True)
    client = RecordingRedis(
        {
            SECOND: stored(session=two_users),
            TOKEN: stored(session=wire_session(impersonatedBy=7.5)),
        }
    )
    store = RedisSessionStore(client=client)

    assert await store.fetch_session_by_token(SECOND) is None
    (refused,) = said(records)
    assert "two different user ids" in refused

    await the_session(store)
    assert said(records) == [refused, line("float")]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("session", "expected"),
    [
        ({}, None),
        ({"impersonatedBy": None}, None),
        ({"impersonatedBy": ""}, None),
        ({"impersonatedBy": "   "}, None),
        ({"impersonatedBy": ADMIN_ID}, ADMIN_ID),
        ({"impersonatedBy": 7}, "7"),
        ({"impersonatedBy": 0}, "0"),
    ],
    ids=["absent", "null", "empty text", "blank text", "text", "number", "zero"],
)
async def test_the_redis_store_says_nothing(
    session: Mapping[str, Any], expected: str | None, records: list[logging.LogRecord]
) -> None:
    assert (await the_session(redis_store(**session))).impersonated_by == expected

    assert said(records) == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("schema", "expected"),
    [
        ({"admin": False}, None),
        (sql_schema(None), None),
        (sql_schema(""), None),
        (sql_schema("   "), None),
        (sql_schema(ADMIN_ID), ADMIN_ID),
        (sql_schema(None, "INTEGER"), None),
        (sql_schema(7, "INTEGER"), "7"),
    ],
    ids=[
        "no column",
        "null",
        "empty text",
        "blank text",
        "text",
        "null in a column of numbers",
        "number",
    ],
)
async def test_a_sql_store_says_nothing(
    build: StoreFixture,
    schema: Mapping[str, Any],
    expected: str | None,
    records: list[logging.LogRecord],
) -> None:
    store, _ = build(**schema)

    assert (await the_session(store)).impersonated_by == expected

    assert said(records) == []


@pytest.mark.anyio
async def test_a_row_that_is_no_session_leaves_the_line_for_the_next(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    unread = {**SESSION_ROW, "impersonatedBy": b"admin"}
    other = {**unread, "token": SECOND, "id": "second", "userId": "ann"}
    store, _ = build(
        session_types={"userId": "TEXT NOT NULL COLLATE NOCASE"},
        sessions=(unread, other),
        users=(USER_ROW, {**USER_ROW, "id": "ANN", "email": "ann@example.com"}),
    )

    assert await store.fetch_session_by_token(SECOND) is None
    assert all("impersonatedBy" not in each for each in said(records))

    await the_session(store)
    assert said(records)[-1] == line("bytes")


# ---------------------------------------------------------------- an interrupt in the line


def held_by_the_library(error: BaseException, ignore: list[object]) -> list[str]:
    owned = library_locals(error)
    return [
        site
        for needle in (TOKEN, USER_ID, ADMIN_ID)
        for site in holding(error, needle, ignore=ignore)
        if site in owned or site.startswith(RAISED)
    ]


@pytest.mark.anyio
async def test_an_interrupted_line_of_the_redis_store_leaves_nothing_in_a_library_frame() -> None:
    client = RecordingRedis({TOKEN: stored(session=wire_session(impersonatedBy=[ADMIN_ID]))})
    store = RedisSessionStore(client=client)

    with interrupted_log(), pytest.raises(KeyboardInterrupt) as caught:
        await store.fetch_session_by_token(TOKEN)

    assert "redis_store.py:_record" in library_frames(caught.value)
    assert held_by_the_library(caught.value, [client]) == []


@pytest.mark.anyio
async def test_an_interrupted_line_of_a_sql_store_leaves_nothing_in_a_library_frame(
    build: StoreFixture,
) -> None:
    store, _ = build(**sql_schema(ADMIN_ID.encode()))
    await store.connect()

    with interrupted_log(), pytest.raises(KeyboardInterrupt) as caught:
        await store.fetch_session_by_token(TOKEN)

    assert "sqlalchemy_core.py:note_unread_impersonator" in library_frames(caught.value)
    assert held_by_the_library(caught.value, []) == []


@pytest.mark.anyio
async def test_a_record_that_cannot_be_built_leaves_the_administrator_in_no_library_frame(
    build: StoreFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The id that was read is in a local of its own by then."""

    def broken(**_: object) -> None:
        raise RuntimeError("a record that cannot be built")

    store, _ = build(**sql_schema(ADMIN_ID))
    await store.connect()
    monkeypatch.setattr(sqlalchemy_core, "StoredSession", broken)

    with pytest.raises(RuntimeError, match="cannot be built") as caught:
        await store.fetch_session_by_token(TOKEN)

    assert "sqlalchemy_core.py:session_from" in library_frames(caught.value)
    assert held_by_the_library(caught.value, []) == []


class Interrupting(str):
    """Text that is interrupted while it is read."""

    def strip(self, chars: str | None = None, /) -> str:
        raise KeyboardInterrupt


def test_an_interrupt_while_the_administrator_s_id_is_read_leaves_it_in_no_library_frame() -> None:
    plan = sqlalchemy_core.plan_for(
        "session",
        "user",
        None,
        {"session": sqlalchemy_core.SESSION_COLUMNS, "user": sqlalchemy_core.USER_COLUMNS},
    )
    row: dict[str, Any] = {f"s_{name}": None for name in plan.session_columns}
    row.update({f"u_{name}": None for name in plan.user_columns})
    row.update(
        s_id="a-session",
        s_expiresAt=EXPIRES_AT,
        s_token=TOKEN,
        s_userId=USER_ID,
        u_id=USER_ID,
        s_impersonatedBy=Interrupting(ADMIN_ID),
    )

    with pytest.raises(KeyboardInterrupt) as caught:
        sqlalchemy_core.session_from([row], plan, TOKEN)

    assert "sqlalchemy_core.py:session_from" in library_frames(caught.value)
    assert held_by_the_library(caught.value, [row]) == []
