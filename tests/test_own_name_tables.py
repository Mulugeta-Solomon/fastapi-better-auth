"""A table with Better Auth's own names keeps its answers, and a table has one way of naming.

Which of the two a table has is decided once, from the two-word fields that every table of its kind
has: the admin plugin's do not count. With Better Auth's own names, every column is read under the
name it has, and a snake-case one is the application's. `own_name_tables.py` holds many such tables
and the answers recorded for them.
"""

from __future__ import annotations

import itertools
import logging
import pathlib
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from typing import Any

import pytest

from fastapi_better_auth import (
    ConfigurationError,
    Session,
    SessionRevoked,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
    User,
)
from fastapi_better_auth._internal.stores.sqlalchemy_core import Plan, plan_for
from tests import own_name_tables as tables
from tests.cookies import COOKIE, http, run, sign
from tests.deadlines import LONG, verifier
from tests.generated_schemas import token_of
from tests.log_hygiene import capturing
from tests.own_name_tables import DATABASES, PLANS, SNAKE, Changed
from tests.stores import FLAVOURS, StoreFixture
from tests.test_sqlite_dates import said

Store = SqlAlchemySessionStore | SyncStoreAdapter
RECORDED = tables.recorded()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(params=FLAVOURS)
async def build(tmp_path: pathlib.Path, request: pytest.FixtureRequest) -> AsyncIterator[Any]:
    fixture = StoreFixture(tmp_path, str(request.param))
    yield fixture
    await fixture.aclose()


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def opened(build: StoreFixture, database: Changed) -> Store:
    path = build.fresh_path()
    tables.make(path, database)
    store, _ = build.over(path, **database.options)
    return store


# ---------------------------------------------------------------- the recorded answers


@pytest.mark.parametrize("name", list(PLANS))
def test_a_table_with_better_auths_own_names_has_the_plan_it_had(name: str) -> None:
    assert tables.planned(PLANS[name]) == RECORDED["plans"][name]


@pytest.mark.anyio
@pytest.mark.parametrize("name", list(DATABASES))
async def test_a_table_with_better_auths_own_names_gives_the_answers_it_gave(
    build: StoreFixture, name: str, records: list[logging.LogRecord]
) -> None:
    store = opened(build, DATABASES[name])

    for person in DATABASES[name].people:
        assert await tables.answered(store, person) == RECORDED["answers"][name][person], person
    assert said(records) == []


def test_every_recorded_answer_is_asked_for() -> None:
    assert list(RECORDED["plans"]) == list(PLANS)
    assert list(RECORDED["answers"]) == list(DATABASES)


# ---------------------------------------------------------------- an application's own columns


async def asked(store: Store, person: str) -> Session[User] | None:
    cookie = f"{COOKIE}={sign(token_of(person))}"
    return await run(verifier(store, lookup_timeout=LONG), http(cookie=cookie), User)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("value", "held"),
    [("0", 0), ("1798688450", 1798688450), ("''", ""), ("'2020-01-01T00:00:00.000Z'", None)],
    ids=["zero", "seconds", "no text", "a date"],
)
async def test_an_own_ban_expires_is_no_ban_and_reaches_the_user_as_it_is_stored(
    build: StoreFixture, value: str, held: object
) -> None:
    store = opened(build, DATABASES[f"no admin plugin, own ban_expires = {value}"])

    session = await asked(store, "live")
    found = await store.fetch_user_by_id("u-live")

    assert session is not None
    assert found is not None
    assert found.ban_expires is None
    assert found.payload["ban_expires"] == (value.strip("'") if held is None else held)
    assert "banExpires" not in found.payload


@pytest.mark.anyio
async def test_an_allow_list_keeps_an_own_ban_reason_out(build: StoreFixture) -> None:
    store = opened(build, DATABASES["no admin plugin, own ban_reason, an allow-list without it"])

    assert await asked(store, "live") is not None
    found = await store.fetch_user_by_id("u-live")

    assert found is not None
    assert {"ban_reason", "banReason"} & set(found.payload) == set()


@pytest.mark.anyio
@pytest.mark.parametrize("listed", [True, False], ids=["listed", "left out"])
async def test_an_own_impersonated_by_says_nothing_of_who_acts(
    build: StoreFixture, listed: bool
) -> None:
    name = "own impersonated_by" + ("" if listed else ", session_columns=[]")

    session = await asked(opened(build, DATABASES[name]), "live")

    assert session is not None
    assert session.impersonated_by is None
    assert session.raw.get("impersonated_by") == ("u-boss" if listed else None)
    assert "impersonatedBy" not in session.raw


@pytest.mark.anyio
@pytest.mark.parametrize("held", ["BanExpires", "ban_until"])
async def test_an_own_ban_expires_does_not_end_a_ban(build: StoreFixture, held: str) -> None:
    """The ban's end is in a column of another name, and the application's own is over."""
    store = opened(build, DATABASES[f"{held}, own ban_expires that is over"])

    with pytest.raises(SessionRevoked) as caught:
        await asked(store, "banned")

    assert "is banned" in caught.value.reason


@pytest.mark.anyio
async def test_an_own_expires_at_is_not_a_sessions_end(build: StoreFixture) -> None:
    store = opened(build, DATABASES["expires_on, own expires_at far ahead"])

    for call in (store.connect, lambda: asked(store, "live")):
        with pytest.raises(ConfigurationError) as caught:
            await call()
        message = str(caught.value)
        assert "table session is missing expiresAt, which" in message
        assert "It has expires_at" in message
        assert "one way of naming" in message


# ---------------------------------------------------------------- one table, one way of naming

SESSION_FIELDS: tuple[str, ...] = (
    "expiresAt",
    "userId",
    "createdAt",
    "updatedAt",
    "ipAddress",
    "userAgent",
)
USER_FIELDS: tuple[str, ...] = ("emailVerified", "createdAt", "updatedAt")
STATES: tuple[str, ...] = ("own", "snake", "both", "absent")
BOTH = "has both"
MISSING = "is missing"


def by_the_rule(states: Mapping[str, str], admin: Mapping[str, str]) -> dict[str, str] | str:
    """The rule as the page states it: what each name in a payload is read from, or a refusal."""
    own_names = "own" in states.values() or not {"snake", "both"} & set(states.values())
    every = {**states, **admin}
    if any(every.get(name) == "both" for name in ("expiresAt", "userId", "banExpires")):
        return BOTH
    read: dict[str, str] = {}
    for name, state in every.items():
        if state in ("own", "both"):
            read[name] = name
        if state == "both" or (state == "snake" and own_names):
            read[SNAKE[name]] = SNAKE[name]
        elif state == "snake":
            read[name] = SNAKE[name]
    if "expiresAt" in states and not {"expiresAt", "userId"} <= set(read):
        return MISSING
    return read


def columns_of(states: Mapping[str, str]) -> list[str]:
    held = {"own": (True, False), "snake": (False, True), "both": (True, True)}
    return [
        column
        for name, state in states.items()
        for column, there in zip((name, SNAKE[name]), held.get(state, (False, False)), strict=True)
        if there
    ]


def outcome(session: Sequence[str], user: Sequence[str], prefix: str) -> dict[str, str] | str:
    try:
        plan: Plan = plan_for(
            "session", "user", None, {"session": tuple(session), "user": tuple(user)}
        )
    except ConfigurationError as refusal:
        (why,) = [each for each in (BOTH, MISSING) if f" {each} " in str(refusal)]
        return why
    columns: list[Any] = list(plan.session_statement.selected_columns)
    return {
        str(c.name).removeprefix(prefix): str(c.element.name)
        for c in columns
        if str(c.name).startswith(prefix)
    }


def test_every_mix_of_a_session_tables_names_is_read_by_the_rule() -> None:
    answers: set[str] = set()
    for held in itertools.product(STATES, repeat=len(SESSION_FIELDS)):
        states = dict(zip(SESSION_FIELDS, held, strict=True))
        admin = {"impersonatedBy": "snake"}
        columns = ["id", "token", *columns_of(states), *columns_of(admin)]

        expected = by_the_rule(states, admin)
        got = outcome(columns, tables.USER, "s_")

        if not isinstance(expected, str):
            expected = {"id": "id", "token": "token", **expected}
        assert got == expected, states
        answers.add(got if isinstance(got, str) else got.get("impersonatedBy", "own"))
    assert answers == {BOTH, MISSING, "impersonated_by", "own"}


@pytest.mark.parametrize("end", ["own", "snake", "both", "absent"])
def test_every_mix_of_a_user_tables_names_is_read_by_the_rule(end: str) -> None:
    for held in itertools.product(STATES, repeat=len(USER_FIELDS)):
        states = dict(zip(USER_FIELDS, held, strict=True))
        for reason in STATES:
            admin = {"banReason": reason, "banExpires": end}
            columns = ["id", "banned", *columns_of(states), *columns_of(admin)]

            expected = by_the_rule(states, admin)

            if not isinstance(expected, str):
                expected = {"id": "id", "banned": "banned", **expected}
            assert outcome(tables.SESSION, columns, "u_") == expected, (states, admin)
