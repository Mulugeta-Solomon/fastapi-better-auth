"""The user half of an answer, as needles: what the frame tables plant, and how they look for it.

A credential is not the only thing an answer carries. The user it describes (an email, a name,
every other field of the user record) is personal data, and an error reporter that captures frame
locals receives it from any library frame that still holds it when a refusal leaves. So every
stored user, upstream answer, row and set of claims in the frame tables carries both needles here,
and each table asserts that no library frame holds either.

Both needles are plain ASCII that `json.dumps` writes unescaped, so a raw body carries them as they
are, and neither looks like a token. They are module constants: a row is parametrized by label and
never by a needle, so no test id and no assertion message carries one.

`library_holders` is the check: `holding`, the one walk, for each needle, kept to the frames of
this library (decided by module name, as `tests/emit_frames.py` decides it) and to every exception
the walk entered, whatever raised it. `outside_holders` is the rest, so a row whose third-party
frames hold the user (pydantic validating the application's model) pins them by name.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping, Sequence
from typing import Any

from fastapi_better_auth import StoredSession, StoredUser
from tests.emit_frames import library_locals
from tests.refusal_frames import RAISED, USER_ID, holding

USER_EMAIL = "user-half-needle-7q2v@example.invalid"
USER_NAME = "UserHalfNeedle Display Qx81"
USER_NEEDLES: Mapping[str, str] = {"email": USER_EMAIL, "name": USER_NAME}
"""What must never be held, by name."""

USER_FIELDS: Mapping[str, str] = {"email": USER_EMAIL, "name": USER_NAME}
"""The two wire keys Better Auth gives them, as an override for any fixture that builds a user."""


def user_payload(**overrides: Any) -> dict[str, Any]:
    """A stored user's payload carrying both needles: the upstream row or JSON object."""
    return {"id": USER_ID, **USER_FIELDS, **overrides}


def needled_user(**overrides: Any) -> StoredUser:
    fields: dict[str, Any] = {"id": USER_ID, "payload": user_payload()}
    fields.update(overrides)
    return StoredUser(**fields)


def with_needled_user(session: StoredSession, **user_overrides: Any) -> StoredSession:
    """`session`, its user replaced by one whose payload carries both needles (ban state kept)."""
    if session.user is None:
        return session
    user = dataclasses.replace(session.user, payload=user_payload(), **user_overrides)
    return dataclasses.replace(session, user=user)


def carries_the_user(value: str | bytes | Mapping[str, Any] | StoredUser | None) -> bool:
    """Whether a fixture's user half carries both needles: a body, a payload or a record."""
    if value is None:
        return False
    if isinstance(value, StoredUser):
        return carries_the_user(value.payload)
    if isinstance(value, Mapping):
        return all(value.get(key) == needle for key, needle in USER_FIELDS.items())
    raw = value if isinstance(value, bytes) else value.encode()
    return all(needle.encode() in raw for needle in USER_NEEDLES.values())


def _all_holders(exc: BaseException, ignore: Sequence[object]) -> set[str]:
    return {
        where for needle in USER_NEEDLES.values() for where in holding(exc, needle, ignore=ignore)
    }


def library_holders(exc: BaseException, ignore: Sequence[object] = ()) -> list[str]:
    """Every library `file:function.local`, and every exception entered, holding a user needle."""
    owned = library_locals(exc)
    found = _all_holders(exc, ignore)
    return sorted(where for where in found if where in owned or where.startswith(RAISED))


def outside_holders(exc: BaseException, ignore: Sequence[object] = ()) -> list[str]:
    """The holders `library_holders` leaves out: frames that are not this library's."""
    inside = set(library_holders(exc, ignore))
    return sorted(_all_holders(exc, ignore) - inside)
