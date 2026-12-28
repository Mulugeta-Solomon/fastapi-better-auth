"""What a store answers with: the upstream row or value, promoted just far enough to be safe."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..frozen import FrozenRow

NAIVE = (
    "{name} must be timezone-aware. Expiry is enforced against the current moment in UTC, and a"
    " value with no offset is read against whichever clock happens to be nearest - which is how"
    " an expired session becomes a live one."
)
NOT_A_FLAG = (
    "banned must be True, False or None; got {kind}. It decides whether a user is let in, so"
    " there is no reading of a 1, a 'true' or anything else that is not a guess - and a guess on"
    " a ban check is a guess in the direction of letting a banned user through."
)
NOT_AN_ID = (
    "StoredSession.id must be a str or None; got {kind}. It is the session row's own id, which"
    " Session.id hands to the application as text - leave it out when the store does not know it."
)
BLANK_ID = (
    "StoredSession.id must not be blank: a blank id names no session row. Pass None when the"
    " store does not know it."
)


def freeze(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    """One level deep, the same contract `Session.raw` publishes, printed as keys and no value."""
    return FrozenRow(payload)


def has_usable_offset(value: datetime) -> bool:
    """Whether `value` names an instant: a `tzinfo`, and an offset that zone actually answers.

    A `tzinfo` is not an offset. Its `utcoffset()` may answer `None`, raise (the base class
    raises `NotImplementedError`), or answer something that is no offset at all, which
    `datetime.utcoffset()` refuses with an error of its own. Every one of those is no offset,
    and the one predicate the stores' reader and the records' check share. Running out of
    memory is a fault, not an answer, and propagates.
    """
    if value.tzinfo is None:
        return False
    try:
        return value.utcoffset() is not None
    except MemoryError:
        raise
    except Exception:  # noqa: BLE001 - a zone that cannot answer has no offset; the caller refuses
        return False


def require_aware(name: str, value: datetime) -> datetime:
    # Raised outside `has_usable_offset`'s handler, so a `utcoffset()` that raised is not chained.
    if not has_usable_offset(value):
        raise ValueError(NAIVE.format(name=name))
    return value


def require_flag(value: object) -> bool | None:
    """`True`, `False` or `None`. Anything else is a record no ban check can read (D-182)."""
    if value is None or isinstance(value, bool):
        return value
    raise TypeError(NOT_A_FLAG.format(kind=type(value).__name__))


def require_optional_id(value: object) -> str | None:
    """`None`, or non-blank text: what `Session.id` can carry without a verifier re-checking it."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(NOT_AN_ID.format(kind=type(value).__name__))
    if not value.strip():
        raise ValueError(BLANK_ID)
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class StoredUser:
    """A user as the session store holds it, before any of it has been believed.

    This is not a `User`. It is the upstream row or JSON object with three things promoted out
    of it - the id, and the admin plugin's two ban fields - and everything else left exactly as
    it arrived. Turning it into the application's user model is `parse_user`'s job, and
    `payload` is what you hand it.

    Attributes:
        id: The user id, as a string. Never empty: a store that read a blank one answers a miss
            instead of a record. It is the `user_id` of the session it is answered for, and so is
            the `id` in `payload`: `CookieVerifier` refuses the request when either differs as text.
        payload: The row or JSON object as it arrived - camelCase keys, upstream's spelling,
            including every field this library does not know about. Read-only and copied one
            level deep. Kept out of `repr()`, because a record reaches tracebacks and error
            reporters and this carries the user's own data; printed on its own, it shows its
            keys and no value. Every value stays readable by key.
        banned: `True` or `False` when the admin plugin's `banned` column exists, and `None`
            when it does not. `None` means *unknown*, never *safe* - a deployment without the
            admin plugin has no ban state at all, and reading its absence as "not banned" is
            the difference between an unbanned user and one nobody asked about. Those three are
            the only values: a `1`, a `"true"` or anything else is a `TypeError`, because the
            verifier's ban check must not have to guess, and the two shipped stores already
            answer a miss for a `banned` they cannot read.
        ban_expires: When a ban lifts, timezone-aware, or `None` for "no expiry recorded" -
            which for a banned user means the ban is permanent, not that it has lapsed.

    Instances are immutable.

    Raises:
        ValueError: If `ban_expires` is naive.
        TypeError: If `banned` is not `True`, `False` or `None`.
    """

    id: str
    payload: Mapping[str, Any] = field(repr=False)
    banned: bool | None = None
    ban_expires: datetime | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "payload", freeze(self.payload))
        require_flag(self.banned)
        if self.ban_expires is not None:
            require_aware("ban_expires", self.ban_expires)


@dataclass(frozen=True, slots=True, kw_only=True)
class StoredSession:
    """A session row or stored value, and the user it belongs to when the store had one.

    A store answers with this; a verifier decides what it means. Nothing here has been checked
    against a clock or a ban list - `expires_at` being in the past is a perfectly valid record,
    and refusing it is the verifier's job, because only the verifier knows what leeway this
    deployment allows and what a refusal should look like on the wire.

    Attributes:
        token: The raw session token this record was found by. Kept out of `repr()`: it is a
            live credential, and a record reaches tracebacks and error reporters like anything
            else. A store checks it against the token it was asked for before answering, so a
            stored value that names a *different* session is a miss rather than a login.
        user_id: The owning user's id, from the session itself. Never empty.
        expires_at: When the session expires, timezone-aware and required. Required because
            every session upstream has one, and a record that could omit it would let a
            verifier forget to enforce it; aware because a naive value reads the wrong clock.
            A store that found no usable expiry answers a miss instead of building this.
        payload: The session row or JSON object as it arrived - camelCase keys, upstream's
            spelling, `ipAddress`, `userAgent` and anything a plugin added. Read-only, copied
            one level deep, and out of `repr()`; printed on its own, it shows its keys and no
            value.
        user: The user, when the store could answer both in one lookup. The Redis store always
            can, because the value it reads *is* `{session, user}`; the SQLAlchemy store always
            can, because it joins. `None` means "ask `fetch_user_by_id`", not "no user".
        impersonated_by: The admin's user id when this session was created by the admin
            plugin's impersonation endpoint, and `None` both when the column does not exist and
            when nobody is impersonating. The shipped stores also give `None` for a value they
            cannot read, and log one `WARNING` for it. Treat it as *provenance*, not permission.
        id: The session's own id - better-auth's `session.id` - which a verifier hands on as
            `Session.id`. Not a credential, so it renders in `repr()`. The SQL store always sets
            it (a row without a usable one is a miss); the Redis store sets it when the stored
            document carries one. A store of your own may leave it out, and it is then `None`.

    Instances are immutable.

    Raises:
        ValueError: If `expires_at` is naive, or `id` is blank.
        TypeError: If `id` is neither a `str` nor `None`.
    """

    token: str = field(repr=False)
    user_id: str
    expires_at: datetime
    payload: Mapping[str, Any] = field(repr=False)
    user: StoredUser | None = None
    impersonated_by: str | None = None
    id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "payload", freeze(self.payload))
        require_aware("expires_at", self.expires_at)
        require_optional_id(self.id)
