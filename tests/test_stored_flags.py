"""The two flags of a `user` row, `emailVerified` and `banned`, as a SQL store reads them.

Both are read as the driver answers them. A boolean is a real one, or the `0` and `1` SQLite and MySQL
keep for one, and for `emailVerified` also the single byte of a `BIT(1)`. A `banned` that is none of
these refuses the row. An `emailVerified` that is none is handed on as it is stored, for the
application's user model to judge.
"""

from __future__ import annotations

import pathlib
from collections.abc import AsyncIterator
from typing import Any

import pytest
from sqlalchemy.dialects import mssql, mysql, oracle, postgresql, sqlite

from fastapi_better_auth import InvalidCredential, User
from fastapi_better_auth._internal.stores.sqlalchemy_core import (
    SESSION_COLUMNS,
    USER_COLUMNS,
    plan_for,
)
from fastapi_better_auth._internal.stores.upstream import as_db_flag, as_flag, as_verified
from tests.cookies import COOKIE, http, run, sign
from tests.deadlines import LONG, verifier
from tests.log_hygiene import LIBRARY_LOGGER, capturing
from tests.stores import FLAVOURS, SESSION_ROW, TOKEN, USER_ID, USER_ROW, StoreFixture

OFF = b"\x00"
ON = b"\x01"
NO_BOOLEAN: tuple[object, ...] = (2, -1, "false", "true", "", "maybe", b"", b"\x02", b"\x00\x00")
"""Values a column can hold that are none of the encodings of a boolean."""


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(params=FLAVOURS)
async def build(tmp_path: pathlib.Path, request: pytest.FixtureRequest) -> AsyncIterator[Any]:
    fixture = StoreFixture(tmp_path, str(request.param))
    yield fixture
    await fixture.aclose()


def holding(**user: object) -> dict[str, Any]:
    return {"users": ({**USER_ROW, **user},)}


async def signed_in(store: Any) -> User:
    cookie = f"{COOKIE}={sign(TOKEN)}"
    session = await run(verifier(store, lookup_timeout=LONG), http(cookie=cookie), User)
    assert session is not None
    return session.user


# ---------------------------------------------------------------- emailVerified


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("stored", "expected"),
    [(OFF, False), (ON, True), (0, False), (1, True), (False, False), (True, True)],
    ids=repr,
)
async def test_an_encoded_boolean_is_that_boolean_for_the_application(
    build: StoreFixture, stored: object, expected: bool
) -> None:
    store, _ = build(**holding(emailVerified=stored))

    record = await store.fetch_session_by_token(TOKEN)
    alone = await store.fetch_user_by_id(USER_ID)

    assert record is not None
    assert record.user is not None
    assert alone is not None
    assert record.user.payload["emailVerified"] is expected
    assert alone.payload["emailVerified"] is expected
    assert (await signed_in(store)).email_verified is expected


@pytest.mark.anyio
@pytest.mark.parametrize("stored", NO_BOOLEAN, ids=repr)
async def test_any_other_value_is_handed_on_as_it_is_stored(
    build: StoreFixture, stored: object
) -> None:
    store, _ = build(**holding(emailVerified=stored))

    record = await store.fetch_session_by_token(TOKEN)

    assert record is not None
    assert record.user is not None
    held = record.user.payload["emailVerified"]
    assert (type(held), held) == (type(stored), stored)


@pytest.mark.anyio
@pytest.mark.parametrize(("stored", "judged"), [("false", False), ("true", True)])
async def test_the_user_model_reads_a_word_as_that_word(
    build: StoreFixture, stored: str, judged: bool
) -> None:
    store, _ = build(**holding(emailVerified=stored))

    assert (await signed_in(store)).email_verified is judged


@pytest.mark.anyio
async def test_the_user_model_refuses_what_it_cannot_read(build: StoreFixture) -> None:
    """Nothing is logged: the `reason` of the refusal is what names the field."""
    store, _ = build(**holding(emailVerified="maybe"))

    with capturing() as records, pytest.raises(InvalidCredential) as caught:
        await signed_in(store)

    assert "emailVerified: [bool_parsing]" in caught.value.reason
    assert [record for record in records if record.name == LIBRARY_LOGGER] == []


@pytest.mark.anyio
async def test_no_value_stays_none(build: StoreFixture) -> None:
    store, _ = build(user_types={"emailVerified": "BOOLEAN"}, **holding(emailVerified=None))

    record = await store.fetch_session_by_token(TOKEN)

    assert record is not None
    assert record.user is not None
    assert record.user.payload["emailVerified"] is None


@pytest.mark.parametrize(
    "dialect", [mssql, mysql, oracle, postgresql, sqlite], ids=lambda each: each.__name__
)
def test_no_dialect_converts_a_flag_before_the_store_reads_it(dialect: Any) -> None:
    plan = plan_for("session", "user", None, {"session": SESSION_COLUMNS, "user": USER_COLUMNS})
    spoken = dialect.dialect()

    for statement in (plan.session_statement, plan.user_statement):
        types = {str(column.name): column.type for column in statement.selected_columns}
        for name in ("u_emailVerified", "u_banned"):
            assert types[name].dialect_impl(spoken).result_processor(spoken, None) is None, name


@pytest.mark.anyio
async def test_a_session_column_of_that_name_is_read_the_same_way(build: StoreFixture) -> None:
    store, _ = build(
        extra_session_columns=(("emailVerified", "BOOLEAN"),),
        sessions=({**SESSION_ROW, "emailVerified": OFF},),
    )

    record = await store.fetch_session_by_token(TOKEN)

    assert record is not None
    assert record.payload["emailVerified"] is False


# ---------------------------------------------------------------- banned


@pytest.mark.anyio
@pytest.mark.parametrize("stored", [*NO_BOOLEAN, OFF, ON], ids=repr)
async def test_a_ban_flag_that_is_no_boolean_refuses_the_row(
    build: StoreFixture, stored: object
) -> None:
    store, _ = build(**holding(banned=stored))

    assert await store.fetch_session_by_token(TOKEN) is None
    assert await store.fetch_user_by_id(USER_ID) is None


# ---------------------------------------------------------------- the two readers


@pytest.mark.parametrize("value", [None, *NO_BOOLEAN, 1.0, OFF, ON], ids=repr)
def test_the_reader_of_a_ban_makes_no_boolean_of_anything_else(value: object) -> None:
    assert as_db_flag(value) is None


@pytest.mark.parametrize("value", [None, *NO_BOOLEAN, 1.0, bytearray(ON)], ids=repr)
def test_the_reader_of_email_verified_leaves_anything_else_alone(value: object) -> None:
    assert as_verified(value) is value


@pytest.mark.parametrize("value", [OFF, ON, 0, 1])
def test_the_json_reader_takes_a_real_boolean_only(value: object) -> None:
    """`JSON.stringify` writes `true` and `false`, so no encoding of one is read from a document."""
    assert as_flag(value) is None
