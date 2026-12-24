"""A raw stored value a parser kept in a local is gone from its frame when its warning raises.

`parse_session_document`, `parse_stored_user` and the SQL store's `user_from` each read a stored
`expiresAt` or `banExpires` into a local named `recorded` before they ask whether it is a date. A
stored document is whatever the store holds, so the raw value is not known to be a date, and when
the warning for a value that is not one raises (a deployment's log filter that raises, which
`Logger.handle` does not contain) the parser's frame leaves on the error with that local.

Each row stores a sentinel string under the field, which `as_moment` cannot read, makes the
warning raise, and asks `holding` whether any local of that parser's frame on the error still
holds the sentinel.

The SQL reader reads `banned` as well, raw and as a flag, and neither stays on its frame.
"""

from __future__ import annotations

from typing import Any

import pytest

from fastapi_better_auth._internal.stores import session_document, sqlalchemy_core
from tests.emit_frames import function_of, is_library, library_frames, traceback_frames
from tests.log_hygiene import broken_log_filter
from tests.refusal_frames import holding
from tests.stores import wire_session, wire_user

SENTINEL = "raw-stored-value-that-is-no-date-7d1e4c9b"
BROKEN = "a deployment's log filter is broken"
SUBJECT = "subject"
"""What a store passes a warning to fingerprint; the sentinel is never it."""


def held_in(error: BaseException, function: str) -> list[str]:
    """The locals of `function`'s frames on `error` (and its chain) that hold the sentinel."""
    return [where for where in holding(error, SENTINEL) if where.startswith(f"{function}.")]


def raised_by(call: Any, function: str) -> BaseException:
    """The error a raising log filter makes `call` leave, once it is known to come through
    `function`: a row that did not reach the warning would pass for what it did not measure."""
    with broken_log_filter(), pytest.raises(RuntimeError) as caught:
        call()
    assert str(caught.value) == BROKEN
    assert function in library_frames(caught.value)
    return caught.value


def test_the_document_parser_drops_the_raw_expiry() -> None:
    function = "session_document.py:parse_session_document"
    document = {"session": wire_session(expiresAt=SENTINEL), "user": wire_user()}

    error = raised_by(lambda: session_document.parse_session_document(document, SUBJECT), function)

    assert held_in(error, function) == []


def test_the_document_parser_drops_the_raw_ban_expiry_of_a_user() -> None:
    function = "session_document.py:parse_stored_user"
    user = wire_user(banExpires=SENTINEL)

    error = raised_by(lambda: session_document.parse_stored_user(user, SUBJECT), function)

    assert held_in(error, function) == []


def user_row_refused(**values: Any) -> BaseException:
    """What a raising log filter makes `user_from` leave for a user row holding `values`."""
    columns = {"session": sqlalchemy_core.SESSION_COLUMNS, "user": sqlalchemy_core.USER_COLUMNS}
    plan = sqlalchemy_core.plan_for("session", "user", None, columns)
    row: dict[str, Any] = {f"s_{name}": None for name in plan.session_columns}
    row.update({f"u_{name}": None for name in plan.user_columns})
    row.update({"u_id": "u1", **values})
    function = "sqlalchemy_core.py:user_from"
    return raised_by(lambda: sqlalchemy_core.user_from([row], plan, SUBJECT), function)


def test_the_sql_stores_user_reader_drops_the_raw_ban_expiry() -> None:
    error = user_row_refused(u_banned=False, u_banExpires=SENTINEL)

    assert held_in(error, "sqlalchemy_core.py:user_from") == []


def test_the_sql_stores_user_reader_drops_the_raw_banned() -> None:
    error = user_row_refused(u_banned=SENTINEL)

    assert held_in(error, "sqlalchemy_core.py:user_from") == []


def test_the_sql_stores_user_reader_drops_the_ban_flag_it_read() -> None:
    """A banned user, as SQLite answers it, refused for the ban's expiry: the column's `1` and
    the `True` read from it are equal, and no local of the reader is either."""
    error = user_row_refused(u_banned=1, u_banExpires=SENTINEL)

    held = [
        name
        for frame in filter(is_library, traceback_frames(error))
        if function_of(frame) == "sqlalchemy_core.py:user_from"
        for name, value in frame.f_locals.items()
        if value == 1
    ]
    assert held == []
