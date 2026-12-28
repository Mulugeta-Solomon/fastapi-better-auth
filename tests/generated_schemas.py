"""The `session` and `user` tables Better Auth's own generators make, on SQLite, with rows in them.

Written by hand from what `@better-auth/cli generate` answers at 1.7.32, as `stores.py` is written
from the live schema: a schema built from the store's own idea of the names would agree with it by
construction. The two generators:

* **Drizzle** (`packages/cli/src/generators/drizzle.ts`) names columns in snake case, unless the
  adapter is given `camelCase: true`, and declares dates `integer(..., { mode: "timestamp_ms" })`.
  `usePlural` names the tables `sessions` and `users`.
* **Prisma** (`.../prisma.ts`) keeps Better Auth's names and declares dates `DateTime`. On SQLite
  Prisma's own engine writes those as milliseconds, and its driver adapters as text.

The generators' snapshots hold no admin plugin, so `ban_expires`, `ban_reason` and
`impersonated_by` follow the rule every other field there follows.
"""

from __future__ import annotations

import pathlib
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from tests.stores import iso

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
DAY = timedelta(days=1)
CREATED = datetime(2026, 6, 1, 12, 0, 0, 7_000, tzinfo=timezone.utc)
UPDATED = datetime(2026, 6, 2, 23, 59, 59, 999_000, tzinfo=timezone.utc)

Row = Mapping[str, Any]
Written = Callable[[datetime], object]
Fields = tuple[tuple[str, str, str], ...]
"""Each column: Better Auth's name for the field, the column's name, and its declaration."""


def milliseconds(moment: datetime) -> int:
    """`Date.getTime()`."""
    return (moment - EPOCH) // timedelta(milliseconds=1)


def seconds(moment: datetime) -> int:
    """What a schema generated before Better Auth 1.3.24 holds: `{ mode: "timestamp" }`."""
    return milliseconds(moment) // 1000


def adapter_text(moment: datetime) -> str:
    """What Prisma's SQLite driver adapters write: UTC, as an offset and not a `Z`."""
    return iso(moment).removesuffix("Z") + "+00:00"


DRIZZLE_SESSION: Fields = (
    ("id", "id", "text PRIMARY KEY NOT NULL"),
    ("expiresAt", "expires_at", "integer NOT NULL"),
    ("token", "token", "text NOT NULL UNIQUE"),
    ("createdAt", "created_at", "integer NOT NULL"),
    ("updatedAt", "updated_at", "integer NOT NULL"),
    ("ipAddress", "ip_address", "text"),
    ("userAgent", "user_agent", "text"),
    ("userId", "user_id", "text NOT NULL"),
    ("impersonatedBy", "impersonated_by", "text"),
)
DRIZZLE_USER: Fields = (
    ("id", "id", "text PRIMARY KEY NOT NULL"),
    ("name", "name", "text NOT NULL"),
    ("email", "email", "text NOT NULL UNIQUE"),
    ("emailVerified", "email_verified", "integer DEFAULT false NOT NULL"),
    ("image", "image", "text"),
    ("createdAt", "created_at", "integer NOT NULL"),
    ("updatedAt", "updated_at", "integer NOT NULL"),
    ("role", "role", "text"),
    ("banned", "banned", "integer DEFAULT false"),
    ("banReason", "ban_reason", "text"),
    ("banExpires", "ban_expires", "integer"),
    ("phoneNumber", "phone_number", "text"),
)
PRISMA_SESSION: Fields = (
    ("id", "id", "TEXT NOT NULL PRIMARY KEY"),
    ("expiresAt", "expiresAt", "DATETIME NOT NULL"),
    ("token", "token", "TEXT NOT NULL UNIQUE"),
    ("createdAt", "createdAt", "DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"),
    ("updatedAt", "updatedAt", "DATETIME NOT NULL"),
    ("ipAddress", "ipAddress", "TEXT"),
    ("userAgent", "userAgent", "TEXT"),
    ("userId", "userId", "TEXT NOT NULL"),
    ("impersonatedBy", "impersonatedBy", "TEXT"),
)
PRISMA_USER: Fields = (
    ("id", "id", "TEXT NOT NULL PRIMARY KEY"),
    ("name", "name", "TEXT NOT NULL"),
    ("email", "email", "TEXT NOT NULL UNIQUE"),
    ("emailVerified", "emailVerified", "BOOLEAN NOT NULL DEFAULT false"),
    ("image", "image", "TEXT"),
    ("createdAt", "createdAt", "DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"),
    ("updatedAt", "updatedAt", "DATETIME NOT NULL"),
    ("role", "role", "TEXT"),
    ("banned", "banned", "BOOLEAN DEFAULT false"),
    ("banReason", "banReason", "TEXT"),
    ("banExpires", "banExpires", "DATETIME"),
    ("phoneNumber", "phoneNumber", "TEXT"),
)


def in_camel_case(fields: Fields) -> Fields:
    """Drizzle's `camelCase: true`: the same declarations, each column under its field's name."""
    return tuple((field, field, declared) for field, _, declared in fields)


@dataclass(frozen=True)
class Generated:
    """One generated schema: its tables, their columns, and how a date is written into them."""

    session: Fields
    user: Fields
    written: Written
    session_table: str = "session"
    user_table: str = "user"

    @property
    def options(self) -> dict[str, str]:
        """What the store is told: nothing for the default names."""
        if (self.session_table, self.user_table) == ("session", "user"):
            return {}
        return {"session_table": self.session_table, "user_table": self.user_table}

    def column(self, field: str) -> str:
        return next(name for known, name, _ in (*self.session, *self.user) if known == field)


GENERATED: dict[str, Generated] = {
    "drizzle": Generated(DRIZZLE_SESSION, DRIZZLE_USER, milliseconds),
    "drizzle camelCase": Generated(
        in_camel_case(DRIZZLE_SESSION), in_camel_case(DRIZZLE_USER), milliseconds
    ),
    "drizzle usePlural": Generated(
        DRIZZLE_SESSION, DRIZZLE_USER, milliseconds, "sessions", "users"
    ),
    "prisma": Generated(PRISMA_SESSION, PRISMA_USER, milliseconds),
    "prisma, a driver adapter": Generated(PRISMA_SESSION, PRISMA_USER, adapter_text),
    "prisma usePlural": Generated(PRISMA_SESSION, PRISMA_USER, milliseconds, "sessions", "users"),
}


@dataclass(frozen=True)
class Person:
    """A user with one session, and what a request with that session is answered."""

    answer: int
    expires: timedelta = 6 * DAY
    banned: bool = False
    ban_left: timedelta | None = None
    impersonated_by: str | None = None


PEOPLE: dict[str, Person] = {
    "live": Person(200),
    "expired": Person(401, expires=-DAY),
    "banned": Person(401, banned=True, ban_left=2 * DAY),
    "banned for good": Person(401, banned=True),
    "ban over": Person(200, banned=True, ban_left=-2 * DAY),
    "impersonated": Person(200, impersonated_by="u-admin"),
}


def token_of(person: str) -> str:
    return f"tok-{person.replace(' ', '-')}"


def ids_of(person: str) -> tuple[str, str]:
    """The session's id and the user's."""
    name = person.replace(" ", "-")
    return f"s-{name}", f"u-{name}"


def rows_for(person: str, now: datetime) -> tuple[dict[str, Any], dict[str, Any]]:
    """A person's session and user, by Better Auth's field names, every date a `datetime`."""
    who = PEOPLE[person]
    session_id, user_id = ids_of(person)
    session = {
        "id": session_id,
        "expiresAt": now + who.expires,
        "token": token_of(person),
        "createdAt": CREATED,
        "updatedAt": UPDATED,
        "ipAddress": "203.0.113.7",
        "userAgent": "probe",
        "userId": user_id,
        "impersonatedBy": who.impersonated_by,
    }
    user = {
        "id": user_id,
        "name": person,
        "email": f"{user_id}@example.com",
        "emailVerified": True,
        "image": None,
        "createdAt": CREATED,
        "updatedAt": UPDATED,
        "role": "user",
        "banned": who.banned,
        "banReason": "a reason" if who.banned else None,
        "banExpires": None if who.ban_left is None else now + who.ban_left,
        "phoneNumber": "+100",
    }
    return session, user


def this_second() -> datetime:
    """The real clock, on a whole second: the verifier judges these rows by it."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def make_tables(path: pathlib.Path, schema: Generated) -> None:
    with _Open(path) as connection:
        for table, fields in _tables(schema):
            body = ", ".join(f'"{name}" {declared}' for _, name, declared in fields)
            connection.execute(f'CREATE TABLE "{table}" ({body})')


def insert(path: pathlib.Path, schema: Generated, session: Row, user: Row) -> None:
    with _Open(path) as connection:
        for (table, fields), row in zip(_tables(schema), (session, user), strict=True):
            values = [
                schema.written(value) if isinstance(value, datetime) else value
                for value in (row[field] for field, _, _ in fields)
            ]
            names = ", ".join(f'"{name}"' for _, name, _ in fields)
            marks = ", ".join("?" for _ in fields)
            connection.execute(f'INSERT INTO "{table}" ({names}) VALUES ({marks})', values)


def run_sql(path: pathlib.Path, *statements: str) -> None:
    """Change a database after it was made, as a later migration would."""
    with _Open(path) as connection:
        for statement in statements:
            connection.execute(statement)


def make_database(path: pathlib.Path, schema: Generated, now: datetime) -> None:
    """The two tables, with everybody in `PEOPLE`."""
    make_tables(path, schema)
    for person in PEOPLE:
        insert(path, schema, *rows_for(person, now))


def _tables(schema: Generated) -> tuple[tuple[str, Fields], tuple[str, Fields]]:
    return (schema.session_table, schema.session), (schema.user_table, schema.user)


class _Open:
    """A connection that commits and closes; `sqlite3`'s own `with` leaves it open."""

    def __init__(self, path: pathlib.Path) -> None:
        self._connection = sqlite3.connect(path)

    def __enter__(self) -> sqlite3.Connection:
        return self._connection

    def __exit__(self, kind: object, *_: object) -> None:
        if kind is None:
            self._connection.commit()
        self._connection.close()
