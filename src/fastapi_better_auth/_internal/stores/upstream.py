"""Reading Better Auth's own values: what a driver hands back, and what `JSON.stringify` wrote."""

from __future__ import annotations

import enum
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from .records import has_usable_offset

UTC_SUFFIXES = ("Z", "z")
NO_INSTANT = "a stored date is text that names no instant"

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
FIRST_MILLISECOND = 100_000_000_000
LAST_MILLISECOND = 253_402_300_799_999
"""March 1973 and the end of the year 9999. Seconds up to the year 5138 lie below the first."""
BIT = (b"\x00", b"\x01")
"""A MySQL `BIT(1)` that holds 0, and one that holds 1, as `asyncmy` and `PyMySQL` answer it."""
NOT_MILLISECONDS = "is a number, but not whole milliseconds since 1970"


class NoDate(enum.Enum):
    """What SQLite's date type answers for a stored value that is no date: that, and not `None`.

    A column that is NULL says something, and a `banExpires` that is says that a ban has no end.
    One that cannot be read says nothing, so its row is refused. These are constants that hold
    nothing of the row, and `as_moment` makes no moment of them. Their text is for the log.
    """

    VALUE = "is not a date"
    NUMBER = NOT_MILLISECONDS


def as_moment(value: Any) -> datetime | None:
    """A timezone-aware `datetime`, or `None` when the value is not one at all.

    Two shapes arrive here and neither is negotiable. A database driver answers a `datetime` -
    aware from a Postgres `timestamptz` and from the text with a `Z` Better Auth writes into
    SQLite, **naive** from SQLite text with no zone, from MySQL and from a Postgres `timestamp`,
    because those carry no offset. A naive value is read as UTC; the
    alternative is refusing every such deployment outright. Read the assumption for what it is.
    It is right for SQLite. Into the other two Better Auth can write its server's local time,
    misread here by exactly that server's offset unless it runs with `TZ=UTC` ("Stored times" in
    `docs/stores.md`; `stored_times` warns where a row shows it). `timestamptz` is the tested path.

    Redis answers a string, because `JSON.stringify(new Date())` produces one - always UTC,
    always a trailing `Z`, always three fractional digits. `fromisoformat` did not accept that
    `Z` before Python 3.11, so `text_moment` reads it the same across the supported matrix.

    A value with a `tzinfo` that answers no offset is neither: it is unreadable, and `None`.
    Reading it as UTC, as a naive one is read, would let a refused session through.
    """
    if isinstance(value, datetime):
        return _instant(value)
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = text_moment(value, datetime.fromisoformat)
    except ValueError:
        return None
    return _instant(parsed)


def text_moment(stored: str, parse: Callable[[str], datetime]) -> datetime:
    """The moment `stored` text names, or a `ValueError`: one rule for both kinds of store.

    `parse` is `datetime.fromisoformat`, or SQLAlchemy's own reader in front of it. That parser
    takes the `Z` Better Auth ends a date with only since Python 3.11, so the suffix is rewritten
    as an offset. It also reads text that is no date, and not the same text on every version:

    - it passes over one stray character before an offset. An ASCII digit there is left to it, so
      `10:04:175Z` is 10:04:17 on every Python; anything else is refused;
    - after a day alone it takes the `+` for its separator and drops the zone;
    - since 3.11 it takes eight digits for a day, and a number of milliseconds kept as text can
      then be a day long past. Text that is a number is refused.
    """
    marked = stored.endswith(UTC_SUFFIXES)
    body = stored[:-1] if marked else stored
    if body.replace(".", "", 1).isdigit():
        raise ValueError(NO_INSTANT)
    if not marked:
        return parse(stored)
    last = body[-1:]
    if not (last.isascii() and last.isdigit()):
        raise ValueError(NO_INSTANT)
    moment = parse(f"{body}+00:00")
    if moment.tzinfo is None:
        raise ValueError(NO_INSTANT)
    return moment


def millisecond_moment(value: float) -> datetime | None:
    """The instant a whole number of milliseconds names, or `None` for any other number.

    Seconds are never guessed from the size of a number: Better Auth reads a number of seconds in
    such a column as January 1970, and a store that read it as today would honour a session Better
    Auth has expired.
    """
    # `type`, not `isinstance`: a `bool` is an `int` too, and is no date.
    if type(value) is not int or not FIRST_MILLISECOND <= value <= LAST_MILLISECOND:
        return None
    return EPOCH + timedelta(milliseconds=value)


def _instant(value: datetime) -> datetime | None:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value if has_usable_offset(value) else None


def as_text(value: Any) -> str | None:
    """A non-blank, UTF-8-encodable string, or `None`.

    An id that is blank is an id nothing should be found by, and a `str` carrying an unpaired
    surrogate is not text this library will vouch for: Python holds one happily, and every use
    a store has for the value - the constant-time compare against the presented token, a log
    line, anything sent anywhere - encodes it and raises `UnicodeEncodeError`. Refusing it here
    closes both stores' compare sites at the boundary they already trust, and puts it on the
    path a blank value already takes: "does not carry one", which is a miss (D-183).
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value


def as_integer_text(value: Any) -> str | None:
    """The decimal text of an integer id, or `None` when the value is not an integer."""
    # `bool` is an `int` subclass; a `True` where an id belongs is not the id 1.
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return str(value)


def as_flag(value: Any) -> bool | None:
    """A real boolean, or `None`. Anything else is a value this library will not guess at.

    This is the JSON reading, for the Redis store: `JSON.stringify` writes `true`/`false`, so a
    boolean arrives as a Python `bool` and nothing else is a boolean. A stored `0`/`1` is *not*
    accepted here on purpose - Better Auth does not write one, so it is a malformed value.
    """
    return value if isinstance(value, bool) else None


def as_db_flag(value: Any) -> bool | None:
    """A boolean from a database column, or `None` when the value is not a readable one.

    The database reading, for the SQLAlchemy store, and deliberately not the same as `as_flag`.
    A `boolean` column answers a real `bool` on Postgres, but SQLite and MySQL have no boolean
    type and store it as the integer `0`/`1` - so a native `0`/`1` is a boolean here and every
    other value (a `2`, a string, a float) is unreadable. Returning `None` for unreadable is
    what lets `user_from` refuse a malformed `banned` the way the Redis store does, instead of
    letting SQLAlchemy's lenient `Boolean` coerce a stray `'false'` into `True` unseen.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return None


def as_verified(value: Any) -> Any:
    """An `emailVerified` from a database column: the boolean it encodes, or the value as it is.

    The encodings are `as_db_flag`'s and the one byte of a `BIT(1)`. Nothing is decided on this
    field here, so a value that is none of them is the application's user model to judge.
    """
    if isinstance(value, bytes) and value in BIT:
        return value == BIT[1]
    flag = as_db_flag(value)
    return value if flag is None else flag
