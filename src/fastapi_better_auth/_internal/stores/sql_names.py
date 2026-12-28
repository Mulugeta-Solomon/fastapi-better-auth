"""The column a SQL store reads for each of Better Auth's fields.

Better Auth's own migration and its Prisma schema name a column as the field, `expiresAt`. Its
Drizzle generator names it `expires_at`, unless it is told `camelCase`. One table has one way of
naming, and `names_in` finds which:

- **Better Auth's own names.** Every column is read under the name it has, and a snake-case one is
  the application's own.
- **Snake-case names.** A field is read from the column of its own name or, where the table has
  none, from the snake-case one; everything past the statement knows it by its own name.

Every other column keeps the name it has in the table. No SQLAlchemy import, as in `sql_ids`: a
table is the tuple of its column names here.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from ..errors import ConfigurationError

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

FROM_THE_PLUGIN = frozenset({"impersonatedBy", "banReason", "banExpires"})
"""The admin plugin's fields. They do not say how a table is named: without the plugin a
`ban_expires` is the application's own, whatever it holds."""

BESIDE_BANNED = ("banExpires", "banReason")
"""The fields the admin plugin declares together with `banned`."""

DECISIVE = frozenset({"expiresAt", "userId", "banExpires"})
"""The fields a verdict rests on. Nothing in a table says which of two columns for one of them
Better Auth writes. Read from the wrong one, a session Better Auth ended early still runs, a session
belongs to another user, or a ban has lapsed that Better Auth still enforces."""

REPORTED = frozenset({"impersonatedBy", "emailVerified"})
"""Better Auth refuses nobody by these, so two columns for one are a warning. The application reads
them, though: the wrong one can hide who is acting, or call an address verified."""

TWO_COLUMNS = (
    "table {table} has both {pairs}, and this store cannot tell which one Better Auth writes: the"
    " wrong one could let in what Better Auth refuses. Remove the one that Better Auth does not"
    " write, or give it another name."
)
UNSEEN_BAN = (
    "table {table} has {sign} and no column named banned. Better Auth's admin plugin declares the"
    " two together, so banned may have another name there, and this store would not see a ban. Give"
    ' the store a SQL view that names that column banned: see "Which schemas the SQL stores read" in'
    " docs/stores.md. If Better Auth does not use the admin plugin, remove {sign}, or give the store a"
    " view without it."
)
MIXED = (
    " It has {snake}, but {own} there has Better Auth's own name, and one table has one way of"
    " naming: beside Better Auth's own names, a snake-case column is taken for the application's."
)


@dataclass(frozen=True)
class TableNames:
    """One table's columns, with Better Auth's under its own names.

    `columns` keeps the table's order, and `in_the_table` is the same under the table's names.
    `stored` has the table's name for each field that is read from its snake-case column, and
    `twice` the other column of each field that is only reported (`REPORTED`). `own` is a field that
    shows the table to have Better Auth's own names, or `None`.
    """

    columns: tuple[str, ...]
    in_the_table: frozenset[str]
    stored: Mapping[str, str] = field(default_factory=dict[str, str])
    twice: Mapping[str, str] = field(default_factory=dict[str, str])
    own: str | None = None

    def in_table(self, name: str) -> str:
        return self.stored.get(name, name)

    def can_list(self, name: str) -> bool:
        """Whether an allow-list may give this name: one the table has, or Better Auth's own name
        for a column that is read from its snake-case one."""
        return name in self.in_the_table or name in self.stored

    def missing(self, fields: tuple[str, ...]) -> tuple[str, str] | None:
        """The fields the table has no column for, and what to add about its names, for a message."""
        absent = [name for name in fields if name not in self.columns]
        if not absent:
            return None
        if self.own is None:
            named = [
                f"{name} (or {SNAKE_CASE[name]})" if name in SNAKE_CASE else name for name in absent
            ]
            return ", ".join(named), ""
        beside = [SNAKE_CASE[name] for name in absent if SNAKE_CASE.get(name) in self.in_the_table]
        about = MIXED.format(snake=" and ".join(beside), own=self.own) if beside else ""
        return ", ".join(absent), about


def names_in(table: str, columns: tuple[str, ...], fields: tuple[str, ...]) -> TableNames:
    """How this table is named, or a `ConfigurationError` for two columns a verdict could rest on.

    `fields` are Better Auth's for a table of this kind.
    """
    spelled = {name: SNAKE_CASE[name] for name in fields if name in SNAKE_CASE}
    both = {own: snake for own, snake in spelled.items() if own in columns and snake in columns}
    undecided = [f"{own} and {snake}" for own, snake in both.items() if own in DECISIVE]
    if undecided:
        raise ConfigurationError(TWO_COLUMNS.format(table=table, pairs=", ".join(undecided)))
    twice = {own: snake for own, snake in both.items() if own in REPORTED}
    there = frozenset(columns)
    telling = [own for own in spelled if own not in FROM_THE_PLUGIN]
    alone = [own for own in telling if own in there and own not in both]
    if alone or there.isdisjoint([spelled[own] for own in telling]):
        return TableNames(columns, there, twice=twice, own=alone[0] if alone else None)
    stored = {
        own: snake for own, snake in spelled.items() if own not in columns and snake in columns
    }
    fields_by_column = {snake: own for own, snake in stored.items()}
    renamed = tuple([fields_by_column.get(name, name) for name in columns])
    return TableNames(renamed, there, stored, twice)


def refuse_an_unseen_ban(table: str, names: TableNames) -> None:
    """A `user` table with the end of a ban or its reason and no `banned`: a `ConfigurationError`.

    Beside Better Auth's own names a snake-case one is the application's. Without them both spellings
    are such a sign, also in a table that shows neither way of naming, such as a narrow view.
    """
    if "banned" in names.columns:
        return
    for name in BESIDE_BANNED:
        for spelled in (name, SNAKE_CASE[name]) if names.own is None else (name,):
            if spelled in names.columns:
                sign = names.in_table(spelled)
                raise ConfigurationError(UNSEEN_BAN.format(table=table, sign=sign))
