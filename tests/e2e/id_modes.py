"""The two id modes the harness runs, and the other spellings of one id, for the id-mode live tests.

Under `advanced.database.generateId: "serial"` the migrator makes every id column `integer` (an
int4 identity column), and under `"uuid"` Postgres's own `uuid`. `fetch_user_by_id` must find a
user only by the id's canonical text - what Postgres's `id::text` answers - and read every other
spelling as a miss for which no statement is sent. `other_spellings` builds those from a real id,
and `counted_lookup` measures the statements a lookup sent.

Standard library only, so a live module may import it above its published-wheel guard.
`tests/test_id_modes.py` tests it offline.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Sequence
from typing import NamedTuple, Protocol

ID_MODES = ("serial", "uuid")
DATA_TYPES = {"serial": "integer", "uuid": "uuid"}
"""What `information_schema.columns.data_type` reports for an id column under each mode."""

INT4_MAX = 2**31 - 1
INT64_MAX = 2**63 - 1
OUT_OF_RANGE = (str(INT4_MAX + 1), str(INT64_MAX + 1))
"""Integer text no serial id column holds: one past int4, the column's type, and one past int64.
No statement is sent for either."""

UNUSED_IDS = {"serial": str(INT4_MAX), "uuid": "0f8a3c6e-5b2d-4e19-8a7c-6d1b9e4f2a35"}
"""A well-formed id no row holds, per mode: a lookup of it is a miss that does send a statement.
Serial: the largest int4, which a serial column never reaches in a test run. Uuid: a fixed,
lowercase, valid uuid; Postgres generates version 4 uuids at random, so any fixed one will do."""

BRIDGE_ID_COLUMNS = frozenset(
    {
        ("session", "id"),
        ("session", "userId"),
        ("session", "impersonatedBy"),
        ("user", "id"),
    }
)
"""The id columns the store reads a kind for: written out here, so a column added to or dropped from
the library's lists is a failure, not a quiet change in what the live test compares."""

INTEGER_TYPES = frozenset({"smallint", "integer", "bigint"})
UUID_TYPE = "uuid"
TEXT_KIND = "text"


def other_spellings(mode: str, canonical: str) -> tuple[str, ...]:
    """Every other way of writing `canonical` that a lenient parser reads as the same id, then the
    out-of-range integers. A spelling equal to `canonical` (an upper-cased uuid with no hex letter
    in it) is left out: it is the id itself."""
    if mode == "serial":
        lenient = (f"0{canonical}", f" {canonical}", f"+{canonical}", f"{canonical} ")
    elif mode == "uuid":
        lenient = (
            canonical.upper(),
            f"{{{canonical}}}",
            canonical.replace("-", ""),
            f"urn:uuid:{canonical}",
        )
    else:
        raise ValueError(f"{mode!r} is not an id mode: {ID_MODES}")
    return tuple(spelling for spelling in (*lenient, *OUT_OF_RANGE) if spelling != canonical)


def kind_for(data_type: str | None) -> str | None:
    """The kind the bridge gives a column Postgres reports as `data_type` (`IdKind`'s values):
    integer and uuid by family, any other type text. `None` for a column not reported at all."""
    if data_type is None:
        return None
    if data_type in INTEGER_TYPES:
        return "integer"
    if data_type == UUID_TYPE:
        return UUID_TYPE
    return TEXT_KIND


def is_canonical(mode: str, value: object) -> bool:
    """Whether `value` is the text Better Auth writes for an id in this mode: a `str` of ASCII
    decimal digits no longer than an int4 allows, with no leading zero (serial), or lowercase
    hyphenated (uuid). Anything that is not a `str`, and any malformed string, is `False`."""
    if mode not in ID_MODES:
        raise ValueError(f"{mode!r} is not an id mode: {ID_MODES}")
    if not isinstance(value, str):
        return False
    if mode == "serial":
        return _is_int4_text(value)
    try:
        return value == str(uuid.UUID(value))
    except ValueError:
        return False


def _is_int4_text(value: str) -> bool:
    # The length cap runs first: `int()` of a very long digit string raises instead of answering.
    if len(value) > len(str(INT4_MAX)) or not (value.isascii() and value.isdigit()):
        return False
    return (value == "0" or not value.startswith("0")) and int(value) <= INT4_MAX


NOT_CANONICAL = "upstream's sign-up answered an id that is not this mode's canonical text"
"""The message of the assertion that every sign-up's id is in the mode's canonical form."""


class StatementCount(Protocol):
    """A log of the statements an engine sent. Only its length is read, never a statement."""

    @property
    def statements(self) -> Sequence[str]: ...


class Lookup(NamedTuple):
    """A lookup's verdict and the number of statements it sent: plain values, no row, no bind."""

    found: bool
    sent: int


async def counted_lookup(
    fetch: Callable[[str], Awaitable[object | None]], log: StatementCount, spelling: str
) -> Lookup:
    """Look `spelling` up and count the statements `log` gained while it ran."""
    before = len(log.statements)
    record = await fetch(spelling)
    return Lookup(found=record is not None, sent=len(log.statements) - before)
