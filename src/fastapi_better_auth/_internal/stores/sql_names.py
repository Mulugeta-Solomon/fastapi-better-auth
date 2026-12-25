"""The column a SQL store reads for each of Better Auth's fields.

Better Auth's own migration and its Prisma schema name a column as the field, `expiresAt`. Its
Drizzle generator names it `expires_at`, unless it is told `camelCase`. A field is read from the
column of its own name or, where the table has none, from the snake-case one; everything past the
statement knows it by its own name. Every other column keeps the name it has in the table.

The choice is made for each table on its own: `created_at` can be Better Auth's on one of the two
tables and the application's own on the other.

No SQLAlchemy import, as in `sql_ids`: a table is the tuple of its column names here.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from ..errors import ConfigurationError
from .diagnostics import spelled_twice

SNAKE_CASE: Mapping[str, str] = {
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
"""The fields with a second spelling. `id`, `token` and `banned` are one word, and have none."""

DECISIVE = frozenset({"expiresAt", "userId", "banExpires"})
"""The fields a verdict rests on. Of two columns for one of them, one is no longer written, and
nothing in the table says which. Read from the wrong one, a session Better Auth ended early still
runs, a session belongs to another user, or a ban has lapsed that Better Auth still enforces."""

REPORTED = frozenset({"impersonatedBy"})
"""Better Auth refuses nobody by this one, so two columns for it are a warning. The application
reads it from the session, though, and the wrong one can hide who is acting."""

TWO_SPELLINGS = (
    "table {table} has both {pairs}. One of the two is left from another schema and no longer"
    " written, and this store cannot tell which: the wrong one could let in what Better Auth"
    " refuses. Drop the one Better Auth no longer writes."
)


@dataclass(frozen=True)
class TableNames:
    """One table's columns, with Better Auth's under its own names.

    `columns` keeps the table's order. `stored` has the table's name for each field that is read
    from its snake-case column, and `aliases` the field for each snake-case name that means one
    here: not where the table has that name for a column of its own.
    """

    columns: tuple[str, ...]
    stored: Mapping[str, str]
    aliases: Mapping[str, str]

    def in_table(self, name: str) -> str:
        return self.stored.get(name, name)

    def known_as(self, name: str) -> str:
        """The name in `columns` for one an allow-list gave, which is unchanged if it is unknown."""
        return self.aliases.get(name, name)


def names_in(table: str, columns: tuple[str, ...], fields: tuple[str, ...]) -> TableNames:
    """Which of `columns` holds each of `fields`, or a `ConfigurationError` for one held twice."""
    spelled = {name: SNAKE_CASE[name] for name in fields if name in SNAKE_CASE}
    twice = {own: snake for own, snake in spelled.items() if own in columns and snake in columns}
    undecided = [f"{own} and {snake}" for own, snake in twice.items() if own in DECISIVE]
    if undecided:
        raise ConfigurationError(TWO_SPELLINGS.format(table=table, pairs=", ".join(undecided)))
    for own, snake in twice.items():
        if own in REPORTED:
            spelled_twice(table, own, snake)
    stored = {
        own: snake for own, snake in spelled.items() if own not in columns and snake in columns
    }
    fields_by_column = {snake: own for own, snake in stored.items()}
    return TableNames(
        columns=tuple([fields_by_column.get(name, name) for name in columns]),
        stored=stored,
        aliases={
            snake: own
            for own, snake in spelled.items()
            if own in stored or (own in columns and snake not in columns)
        },
    )


def both_spellings(name: str) -> str:
    """A field for a message: `expiresAt (or expires_at)`, or its one name."""
    return f"{name} (or {SNAKE_CASE[name]})" if name in SNAKE_CASE else name
