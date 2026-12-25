"""The `{session, user}` document, promoted to records - the shape two readers now share.

Better Auth writes one JSON object for a live session: `{session, user}`, the session carrying
`expiresAt`, `userId` and the raw `token`, the user carrying its id and the admin plugin's two
ban fields. `RedisSessionStore` reads that object out of its secondary storage; `RemoteVerifier`
reads the byte-identical object back from `GET /api/auth/get-session`. The promotion from that
object to a `StoredSession`/`StoredUser` is therefore one seam, kept here so both readers refuse
the same malformed shapes with the same warning.

What does **not** live here is the Redis-only question "does the value name the key it was found
under": that compares the stored token against the token the store was asked for, and only a
key-addressed store has a key to compare. `RemoteVerifier` compares the stored token against the
cookie it forwarded instead, in its own frame. Both comparisons stay out of this module so the
one thing a document parser must never do - decide a credential matches - is never its job.

Nor does the check that `session.userId` and `user.id` name one user. It is the Redis store's:
remote mode reads this shape too, and there an application may reshape either id on purpose.

Every refusal answers `None` and warns through `unusable()`, naming the subject by fingerprint
and never by value (D-018). The subject is whatever the caller is keyed by - a Redis key, a
forwarded token's fingerprint - so an operator can correlate the miss.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast

from .diagnostics import unusable
from .records import StoredSession, StoredUser
from .upstream import as_flag, as_integer_text, as_moment, as_text

SESSION_KEY = "session"
USER_KEY = "user"


def parse_session_document(document: Mapping[str, Any], subject: str) -> StoredSession | None:
    """The `{session, user}` object as a `StoredSession`, or `None` with a warning.

    Refuses - and warns once through `unusable()` - a document that does not carry both a session
    and a user object, or a session missing any of `expiresAt`, `userId`, `token`, or whose user
    half does not parse. The `token` is promoted onto the record but **not** checked against
    anything here: whether it names the credential the caller presented is the caller's decision,
    made in the caller's own frame. The session's own `id` is optional: better-auth writes one,
    but nothing guarantees a stored document carries it, so a missing or unreadable one is
    `None` on the record and refuses nothing.

    Args:
        document: The parsed JSON object, already known to be a mapping.
        subject: The value to fingerprint in any warning - a store key, or a forwarded token.

    Returns:
        The record, or `None` for any shape this reader cannot promote.
    """
    failure: BaseException | None = None
    try:
        session = document.get(SESSION_KEY)
        stored_user = document.get(USER_KEY)
        if not isinstance(session, dict) or not isinstance(stored_user, dict):
            unusable(SESSION_KEY, "it does not carry both a session and a user", subject)
            return None
        payload = cast("Mapping[str, Any]", session)
        user = parse_stored_user(cast("Mapping[str, Any]", stored_user), subject)
        recorded = payload.get("expiresAt")
        expires_at = as_moment(recorded)
        if recorded is not None and expires_at is None and user is not None:
            unusable(SESSION_KEY, "its expiresAt is not a date", subject)
            return None
        user_id = as_text(payload.get("userId"))
        stored_token = as_text(payload.get("token"))
        if expires_at is None or user_id is None or stored_token is None or user is None:
            unusable(SESSION_KEY, "a value it must carry is missing or unreadable", subject)
            return None
        try:
            return StoredSession(
                token=stored_token,
                user_id=user_id,
                expires_at=expires_at,
                payload=payload,
                user=user,
                # Better Auth writes text; an application's own writer may store a number.
                impersonated_by=as_text(payload.get("impersonatedBy"))
                or as_integer_text(payload.get("impersonatedBy")),
                id=as_text(payload.get("id")),
            )
        except BaseException as exc:  # noqa: BLE001 - the same object is raised below
            failure = exc
        # as `parse_signed_value`: the traceback cleared and the links cut, from this frame
        BaseException.with_traceback(failure, None)
        BaseException.__dict__["__cause__"].__set__(failure, None)
        BaseException.__dict__["__context__"].__set__(failure, None)
        BaseException.__dict__["__suppress_context__"].__set__(failure, False)
        raise failure
    finally:
        # An interrupt while the line is written propagates through here (`unusable`): the
        # document and the session in it carry the token, and a store key `subject` is built
        # from it. The user half, raw and promoted, and the ids are the user's personal data.
        document = payload = {}
        session = stored_token = stored_user = user = recorded = None
        user_id = expires_at = None
        subject = ""
        failure = None


def parse_stored_user(payload: Mapping[str, Any], subject: str) -> StoredUser | None:
    """The user half of the document as a `StoredUser`, or `None` with a warning.

    Refuses a user with no readable id, a `banned` that is neither absent nor a real boolean
    (a guess on a ban check is a guess toward letting a banned user through, D-182), or a
    `banExpires` present but unparseable. The `id` is `as_text` and the ban fields are read
    with the JSON-shaped `as_flag`/`as_moment`, so `0`/`1` is a malformed `banned` here on
    purpose - `JSON.stringify` writes `true`/`false`.

    Args:
        payload: The user object, already known to be a mapping.
        subject: The value to fingerprint in any warning.

    Returns:
        The stored user, or `None`.
    """
    failure: BaseException | None = None
    try:
        identifier = as_text(payload.get("id"))
        if identifier is None:
            unusable(USER_KEY, "its id is missing or blank", subject)
            return None
        banned = payload.get("banned")
        if banned is not None and as_flag(banned) is None:
            unusable(USER_KEY, "its banned field is not a boolean", subject)
            return None
        recorded = payload.get("banExpires")
        ban_expires = None if recorded is None else as_moment(recorded)
        if recorded is not None and ban_expires is None:
            unusable(USER_KEY, "its banExpires is not a date", subject)
            return None
        try:
            return StoredUser(
                id=identifier, payload=payload, banned=as_flag(banned), ban_expires=ban_expires
            )
        except BaseException as exc:  # noqa: BLE001 - the same object is raised below
            failure = exc
        # as `parse_signed_value`: the traceback cleared and the links cut, from this frame
        BaseException.with_traceback(failure, None)
        BaseException.__dict__["__cause__"].__set__(failure, None)
        BaseException.__dict__["__context__"].__set__(failure, None)
        BaseException.__dict__["__suppress_context__"].__set__(failure, False)
        raise failure
    finally:
        # As `parse_session_document`; `payload` and the id are the user's personal data.
        # Rebound, never cleared: the record built from it keeps its own copy.
        subject = ""
        payload = {}
        identifier = banned = ban_expires = None
        recorded = None
        failure = None
