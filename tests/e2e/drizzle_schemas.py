"""The `session` and `user` tables Better Auth's Drizzle schema makes on Postgres, in a schema of a
case's own, with rows in them.

The declarations are what `@better-auth/cli generate` answers at 1.7.32 for `pg`: every date is a
`timestamp` with no time zone, and Drizzle writes a UTC date's digits into it. `camelCase: true`
gives each column its field's own name and changes nothing else. Better Auth's own tables, in
`public`, are neither read nor changed here.

Imports `tests.generated_schemas`, which names post-0.1.0 exports: a live module imports this only
inside its published-wheel guard.
"""

from __future__ import annotations

import secrets
from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

from tests.generated_schemas import Fields, Generated, in_camel_case, rows_for

from .roles import Login, as_superuser, login_granted

SESSION: Fields = (
    ("id", "id", "text PRIMARY KEY"),
    ("expiresAt", "expires_at", "timestamp NOT NULL"),
    ("token", "token", "text NOT NULL UNIQUE"),
    ("createdAt", "created_at", "timestamp DEFAULT now() NOT NULL"),
    ("updatedAt", "updated_at", "timestamp NOT NULL"),
    ("ipAddress", "ip_address", "text"),
    ("userAgent", "user_agent", "text"),
    ("userId", "user_id", 'text NOT NULL REFERENCES {schema}."user" (id) ON DELETE CASCADE'),
    ("impersonatedBy", "impersonated_by", "text"),
)
USER: Fields = (
    ("id", "id", "text PRIMARY KEY"),
    ("name", "name", "text NOT NULL"),
    ("email", "email", "text NOT NULL UNIQUE"),
    ("emailVerified", "email_verified", "boolean DEFAULT false NOT NULL"),
    ("image", "image", "text"),
    ("createdAt", "created_at", "timestamp DEFAULT now() NOT NULL"),
    ("updatedAt", "updated_at", "timestamp DEFAULT now() NOT NULL"),
    ("role", "role", "text"),
    ("banned", "banned", "boolean DEFAULT false"),
    ("banReason", "ban_reason", "text"),
    ("banExpires", "ban_expires", "timestamp"),
    ("phoneNumber", "phone_number", "text"),
)


def literal(value: object) -> str:
    """A value of `rows_for` as Postgres reads it, a date as the UTC digits Drizzle writes."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "true" if value else "false"
    text = f"{value:%Y-%m-%d %H:%M:%S.%f}" if isinstance(value, datetime) else str(value)
    return "'" + text.replace("'", "''") + "'"


SNAKE_CASE = Generated(SESSION, USER, literal)
CAMEL_CASE = Generated(in_camel_case(SESSION), in_camel_case(USER), literal)


def statements(
    schema: str, tables: Generated, people: Sequence[str], now: datetime, suffix: str
) -> list[str]:
    """One statement each, as asyncpg takes them: the schema, its tables, everybody's rows."""
    made = [f"CREATE SCHEMA {schema}"]
    for table, fields in (("user", tables.user), ("session", tables.session)):
        body = ", ".join(
            f'"{name}" {declared.replace("{schema}", schema)}' for _, name, declared in fields
        )
        made.append(f'CREATE TABLE {schema}."{table}" ({body})')
    for person in people:
        session, user = rows_for(person, now)
        session, user = (
            {**session, "userId": session["userId"] + suffix},
            {**user, "id": user["id"] + suffix},
        )
        made.append(_inserted(schema, "user", tables.user, user))
        made.append(_inserted(schema, "session", tables.session, session))
    return made


def _inserted(schema: str, table: str, fields: Fields, row: dict[str, Any]) -> str:
    names = ", ".join(f'"{name}"' for _, name, _ in fields)
    values = ", ".join(literal(row[field]) for field, _, _ in fields)
    return f'INSERT INTO {schema}."{table}" ({names}) VALUES ({values})'


@asynccontextmanager
async def drizzle_schema(
    tables: Generated, people: Sequence[str], now: datetime, *, suffix: str = ""
) -> AsyncGenerator[str]:
    """The tables in a new schema, yielded by name, then dropped. `suffix` ends each user's id, so
    that two schemas with the same tokens can be told apart."""
    name = f"drizzle_{secrets.token_hex(6)}"
    await as_superuser(
        *statements(name, tables, people, now, suffix), step="making a Drizzle schema"
    )
    try:
        yield name
    finally:
        await as_superuser(f"DROP SCHEMA {name} CASCADE", step="dropping a Drizzle schema")


@asynccontextmanager
async def reader_of(*schemas: str, search_path: str | None = None) -> AsyncGenerator[Login]:
    """A role that may read the two tables in each of `schemas` and nothing else. `search_path` is
    the role's own, so every driver's connection has it."""
    tables = ", ".join(f'{schema}.session, {schema}."user"' for schema in schemas)
    async with login_granted(f'GRANT SELECT ON {tables} TO "{{role}}"') as login:
        await as_superuser(
            f'GRANT USAGE ON SCHEMA {", ".join(schemas)} TO "{login.name}"',
            step="letting the role use the schemas",
        )
        if search_path is not None:
            await as_superuser(
                f'ALTER ROLE "{login.name}" SET search_path = {search_path}',
                step="setting the role's search_path",
            )
        yield login
