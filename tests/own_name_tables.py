"""Tables with Better Auth's own column names, and what a SQL store makes of each.

`vectors/own_name_tables.json` holds the plan and the answers for every table here, recorded once
from the code as it was before a store read snake-case names: which column each name is read from
and with which type, what kind each id is, which names an allow-list may give, what a request is
answered and what its payloads hold. One type in it is newer: `emailVerified` is read with none, as
the driver answers it. `test_own_name_tables.py` holds the store to all of it. Such a table
can have snake-case columns of the application's own beside Better Auth's, whatever they are called
and hold.

The columns are written out, and not taken from the store: a table made from the store's own idea
of the names would agree with it by construction.
"""

from __future__ import annotations

import json
import logging
import pathlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, cast

from sqlalchemy import Uuid

from fastapi_better_auth import ConfigurationError, SqlAlchemySessionStore, SyncStoreAdapter
from fastapi_better_auth._internal.stores.sqlalchemy_core import Plan, plan_for
from tests.cookies import COOKIE, sign
from tests.deadlines import LONG, verifier
from tests.generated_schemas import (
    PEOPLE,
    PRISMA_SESSION,
    PRISMA_USER,
    Fields,
    Generated,
    ids_of,
    insert,
    make_tables,
    rows_for,
    run_sql,
    token_of,
)
from tests.log_hygiene import LIBRARY_LOGGER, capturing
from tests.log_rows import ask, required
from tests.stores import iso

Columns = Sequence[str]
RECORDED = pathlib.Path(__file__).parent / "vectors" / "own_name_tables.json"

SESSION: Columns = (
    "id",
    "token",
    "expiresAt",
    "userId",
    "createdAt",
    "updatedAt",
    "ipAddress",
    "userAgent",
    "impersonatedBy",
)
USER: Columns = (
    "id",
    "name",
    "email",
    "emailVerified",
    "image",
    "createdAt",
    "updatedAt",
    "role",
    "banned",
    "banReason",
    "banExpires",
)
SNAKE = {
    "expiresAt": "expires_at",
    "userId": "user_id",
    "createdAt": "created_at",
    "updatedAt": "updated_at",
    "ipAddress": "ip_address",
    "userAgent": "user_agent",
    "impersonatedBy": "impersonated_by",
    "emailVerified": "email_verified",
    "banReason": "ban_reason",
    "banExpires": "ban_expires",
}
ADMIN = ("role", "banned", "banReason", "banExpires")
IDS = frozenset({"id", "userId", "user_id", "impersonatedBy", "impersonated_by"})


def in_snake(columns: Columns, *fields: str) -> list[str]:
    return [SNAKE[name] if name in fields else name for name in columns]


def without(columns: Columns, *names: str) -> list[str]:
    return [name for name in columns if name not in names]


PLAIN_USER = without(USER, *ADMIN)
PLAIN_SESSION = without(SESSION, "impersonatedBy")
MIXED_SESSION = [*PLAIN_SESSION, "impersonated_by", "tenant_id", "created_at"]
MIXED_USER = [*PLAIN_USER, "ban_expires", "tenant_id", "created_at"]

SESSIONS: dict[str, Columns] = {
    "as migrated": SESSION,
    "no admin plugin": PLAIN_SESSION,
    "no admin plugin, own impersonated_by": [*PLAIN_SESSION, "impersonated_by"],
    **{f"{name} in snake case": in_snake(SESSION, name) for name in SESSION if name in SNAKE},
    **{
        f"{name} and an own {SNAKE[name]}": [SNAKE[name], *SESSION]
        for name in ("createdAt", "updatedAt", "ipAddress", "userAgent")
    },
    "all but the two of every lookup in snake case": in_snake(SESSION, *SESSION[4:]),
    "expiresat, own expires_at": [*without(SESSION, "expiresAt"), "expiresat", "expires_at"],
    "expires_on, own expires_at": [*without(SESSION, "expiresAt"), "expires_on", "expires_at"],
    "sessionToken for token": [*without(SESSION, "token"), "sessionToken"],
    "the least a lookup needs": SESSION[:4],
    "the least, with an own impersonated_by": [*SESSION[:4], "impersonated_by"],
    "the least, with own snake-case dates": [*SESSION[:4], "created_at", "updated_at"],
    "the other table's names": [*SESSION, "ban_expires", "banExpires", "email_verified"],
    "additional fields": ["tenant_id", *SESSION, "activeOrganizationId"],
    "neither spelling of any field": ["id", "token"],
}
USERS: dict[str, Columns] = {
    "as migrated": USER,
    "no admin plugin": PLAIN_USER,
    **{
        f"no admin plugin, own {' '.join(own)}": [*PLAIN_USER, *own]
        for own in (
            ["ban_expires"],
            ["ban_reason"],
            ["banned", "ban_expires"],
            ["role", "banned", "ban_reason", "ban_expires"],
        )
    },
    **{f"{name} in snake case": in_snake(USER, name) for name in USER if name in SNAKE},
    **{
        f"{name} and an own {SNAKE[name]}": [SNAKE[name], *USER]
        for name in ("createdAt", "updatedAt", "banReason")
    },
    "only emailVerified in its own name": in_snake(USER, "createdAt", "updatedAt", *ADMIN[2:]),
    "only createdAt in its own name": in_snake(USER, "emailVerified", "updatedAt", *ADMIN[2:]),
    "only updatedAt in its own name": in_snake(USER, "emailVerified", "createdAt", *ADMIN[2:]),
    "BanExpires, own ban_expires": [*without(USER, "banExpires"), "BanExpires", "ban_expires"],
    "ban_until, own ban_expires": [*without(USER, "banExpires"), "ban_until", "ban_expires"],
    "is_banned and ban_until": [*PLAIN_USER, "is_banned", "ban_until"],
    "no banExpires": without(USER, "banExpires"),
    "an id alone": ["id"],
    "an id, banned and an own ban_expires": ["id", "banned", "ban_expires"],
    "the other table's names": [*USER, "expires_at", "expiresAt", "user_id"],
    "additional fields": ["phoneNumber", *USER, "two_factor_enabled"],
    "no id": without(USER, "id"),
}


@dataclass(frozen=True)
class Asked:
    """The columns of the two tables, and the two allow-lists."""

    session: Columns
    user: Columns
    session_allowed: tuple[str, ...] | None = None
    user_allowed: tuple[str, ...] | None = None


PLANS: dict[str, Asked] = {
    **{f"session, {name}": Asked(columns, USER) for name, columns in SESSIONS.items()},
    **{f"user, {name}": Asked(SESSION, columns) for name, columns in USERS.items()},
    **{
        f"session_columns={list(allowed)}": Asked(MIXED_SESSION, USER, session_allowed=allowed)
        for allowed in (
            (),
            ("impersonated_by",),
            ("impersonatedBy",),
            ("created_at", "tenant_id"),
            ("createdAt",),
            ("updated_at",),
            ("expires_at",),
            ("tenantId",),
        )
    },
    **{
        f"user_columns={list(allowed)}": Asked(SESSION, MIXED_USER, user_allowed=allowed)
        for allowed in (
            (),
            ("ban_expires",),
            ("banExpires",),
            ("created_at", "tenant_id"),
            ("emailVerified",),
            ("email_verified",),
            ("ban_reason",),
        )
    },
}


def planned(asked: Asked) -> dict[str, Any]:
    """The plan for one pair of tables, or which refusal it got, and the lines it wrote. Of a pair,
    only the table that is not as migrated is described.

    Every id column is reflected as a uuid, so that the type goes with the name."""
    types = {
        table: {name: Uuid() for name in columns if name in IDS}
        for table, columns in (("session", asked.session), ("user", asked.user))
    }
    with capturing() as records:
        try:
            plan = plan_for(
                "session",
                "user",
                None,
                {"session": tuple(asked.session), "user": tuple(asked.user)},
                types=types,
                dialect="postgresql",
                session_allowed=asked.session_allowed,
                user_allowed=asked.user_allowed,
            )
        except ConfigurationError as refusal:
            what = "is missing" if " is missing " in str(refusal) else "has no column"
            assert f" {what} " in str(refusal)
            return {"refused": what}
    kept = "u_" if asked.session == SESSION else "s_"
    return {**_described(plan, kept), "log": _said(records)}


def _described(plan: Plan, kept: str) -> dict[str, Any]:
    """`name:type`, or `name=column:type` where the column has another name, in their order."""
    columns: list[Any] = list(plan.session_statement.selected_columns)
    labels = [f"s_{name}" for name in plan.session_columns]
    labels += [f"u_{name}" for name in plan.user_columns]
    assert [str(c.name) for c in columns] == labels
    by_id: list[Any] = list(plan.user_statement.selected_columns)
    assert [str(c.name) for c in by_id] == labels[len(plan.session_columns) :]
    read = [
        f"{name}:{kind}" if name == stored else f"{name}={stored}:{kind}"
        for name, stored, kind in (
            (str(c.name)[2:], str(c.element.name), type(c.type).__name__)
            for c in columns
            if str(c.name).startswith(kept)
        )
    ]
    ids = plan.session_ids if kept == "s_" else plan.user_ids
    return {
        "read": " ".join(read),
        "ids": " ".join(f"{name}:{column.kind.name}" for name, column in ids.items()),
    }


def _said(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.name == LIBRARY_LOGGER]


# ---------------------------------------------------------------- what a request is answered

FAR = datetime(2999, 1, 1, tzinfo=timezone.utc)
OVER = datetime(2020, 1, 1, tzinfo=timezone.utc)


def _but(fields: Fields, *names: str) -> Fields:
    return tuple(each for each in fields if each[0] not in names)


MIGRATED = Generated(PRISMA_SESSION, PRISMA_USER, iso)
NO_PLUGIN = Generated(_but(PRISMA_SESSION, "impersonatedBy"), _but(PRISMA_USER, *ADMIN), iso)


@dataclass(frozen=True)
class Changed:
    """A database Better Auth migrated, that somebody then changed, and the store's options."""

    schema: Generated
    changes: tuple[str, ...]
    options: Mapping[str, Any]

    @property
    def people(self) -> tuple[str, ...]:
        """Who is asked for: without the admin plugin nobody is banned."""
        return ("live", "expired") if self.schema is NO_PLUGIN else ("live", "banned", "ban over")


def _own(table: str, column: str, declared: str, value: str) -> tuple[str, str]:
    """A column of the application's own, and what it holds in every row."""
    return (
        f'ALTER TABLE "{table}" ADD COLUMN {column} {declared}',
        f'UPDATE "{table}" SET {column} = {value}',
    )


def _renamed(table: str, old: str, new: str) -> str:
    return f'ALTER TABLE "{table}" RENAME COLUMN "{old}" TO "{new}"'


DATABASES: dict[str, Changed] = {
    "as migrated": Changed(MIGRATED, (), {}),
    "no admin plugin": Changed(NO_PLUGIN, (), {}),
    **{
        f"no admin plugin, own ban_expires = {value}": Changed(
            NO_PLUGIN, _own("user", "ban_expires", declared, value), {}
        )
        for declared, value in (
            ("integer", "0"),
            ("integer", "1798688450"),
            ("text", "''"),
            ("text", "'2020-01-01T00:00:00.000Z'"),
        )
    },
    "no admin plugin, own ban_reason, an allow-list without it": Changed(
        NO_PLUGIN, _own("user", "ban_reason", "text", "'a note'"), {"user_columns": ["phoneNumber"]}
    ),
    "no admin plugin, own banned and a past ban_expires": Changed(
        NO_PLUGIN,
        (
            *_own("user", "banned", "integer", "1"),
            *_own("user", "ban_expires", "text", "'2020-01-01T00:00:00.000Z'"),
        ),
        {},
    ),
    "own impersonated_by": Changed(
        NO_PLUGIN, _own("session", "impersonated_by", "text", "'u-boss'"), {}
    ),
    "own impersonated_by, session_columns=[]": Changed(
        NO_PLUGIN,
        _own("session", "impersonated_by", "text", "'u-boss'"),
        {"session_columns": []},
    ),
    "BanExpires, own ban_expires that is over": Changed(
        MIGRATED,
        (
            _renamed("user", "banExpires", "BanExpires"),
            *_own("user", "ban_expires", "text", "'2020-01-01T00:00:00.000Z'"),
        ),
        {},
    ),
    "ban_until, own ban_expires that is over": Changed(
        MIGRATED,
        (
            _renamed("user", "banExpires", "ban_until"),
            *_own("user", "ban_expires", "text", "'2020-01-01T00:00:00.000Z'"),
        ),
        {},
    ),
    "expiresat, own expires_at far ahead": Changed(
        MIGRATED,
        (
            _renamed("session", "expiresAt", "expiresat"),
            *_own("session", "expires_at", "text", "'2999-01-01T00:00:00.000Z'"),
        ),
        {},
    ),
    "expires_on, own expires_at far ahead": Changed(
        MIGRATED,
        (
            _renamed("session", "expiresAt", "expires_on"),
            *_own("session", "expires_at", "text", "'2999-01-01T00:00:00.000Z'"),
        ),
        {},
    ),
    "own snake-case dates that are none": Changed(
        MIGRATED,
        (
            *_own("session", "created_at", "text", "'soon'"),
            *_own("user", "updated_at", "integer", "7"),
        ),
        {},
    ),
}


def make(path: pathlib.Path, database: Changed) -> None:
    """The tables with everybody in `database.people`, then the changes. No date is the clock's."""
    make_tables(path, database.schema)
    for person in database.people:
        who = PEOPLE[person]
        session, user = rows_for(person, FAR)
        if who.expires < timedelta(0):
            session["expiresAt"] = OVER
        if who.ban_left is not None and who.ban_left < timedelta(0):
            user["banExpires"] = OVER
        insert(path, database.schema, session, user)
    run_sql(path, *database.changes)


async def answered(store: SqlAlchemySessionStore | SyncStoreAdapter, person: str) -> dict[str, Any]:
    """What a request, a lookup by token and one by id give for a person."""
    answer: dict[str, Any] = {}
    cookie = {"cookie": f"{COOKIE}={sign(token_of(person))}"}
    try:
        answer["status"] = (
            await ask(required(verifier(store, lookup_timeout=LONG)), cookie)
        ).status
        found = await store.fetch_session_by_token(token_of(person))
        user = await store.fetch_user_by_id(ids_of(person)[1])
    except ConfigurationError:
        return {"refused": "ConfigurationError"}
    if found is None or user is None:
        return {**answer, "found": found is not None, "user found": user is not None}
    assert found.user == user
    return {
        **answer,
        "impersonated by": found.impersonated_by,
        "banned": [user.banned, _plain(user.ban_expires)],
        "session": {name: _plain(value) for name, value in found.payload.items()},
        "user": {name: _plain(value) for name, value in user.payload.items()},
    }


def _plain(value: object) -> object:
    return iso(value) if isinstance(value, datetime) else value


def recorded() -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(RECORDED.read_text(encoding="utf-8")))
