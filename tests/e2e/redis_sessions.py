"""A session on the Redis-profile server, and upstream's own verdict on it, for the differentials.

`test_redis_watermark_live.py` and `test_redis_revoke_ban_live.py` build a state on the running
server, then ask upstream's `get-session` and the bridge about the same session. These are the
pieces both use. Each verdict and check comes back as a bool, never as a body, a document or a
token: pytest prints a failing operand, and the arguments of a call inside one, into a public CI
log, so callers bind these to a bare name before they assert. Under `CI` the hook in `conftest.py`
keeps the arguments of a failing test's own frames (`cookie`, `token`) out of the log too, but it
does not reach an operand, an assertion message or exception text; a message describes a response
with `response_note`.

No library name is imported here, so a module that imports this above its own guard still
imports on the published wheel.
"""

from __future__ import annotations

import hmac
import json
from typing import TYPE_CHECKING, NamedTuple

import anyio
import httpx

from .conftest import PASSWORD, SESSION_COOKIE, raw_token, sign_in, sign_up

if TYPE_CHECKING:
    import redis.asyncio as aioredis

DELETE_DEADLINE_SECONDS = 5.0
"""How long upstream gets to delete a revoked key. It deletes in an after-transaction hook, so
putting the document back before that delete lands would test nothing at all."""
POLL_SECONDS = 0.05
FRESH_READ = {"disableCookieCache": "true", "disableRefresh": "true"}
"""Upstream's own read, with neither its cookie cache nor a refresh write in the way."""
WATERMARK_KEY = "revoked-sessions-before-{user_id}"
"""Where a server that writes a user's revocation time puts it. Spelled out here and not taken
from the library: the name is part of what the differentials check."""
ONE_USER = (
    "upstream changed: the session document's session.userId and user.id differ, and the bridge"
    " refuses such a document"
)


def one_user(document: bytes) -> bool:
    """Whether the stored document's session and its user name one user, as the bridge requires.

    A document without either half, or with an id that is missing, blank or no text, answers `False`
    rather than raising, so that the caller's message is what a changed upstream reads as."""
    try:
        stored = json.loads(document)
        session_user, user = stored["session"]["userId"], stored["user"]["id"]
    except (KeyError, TypeError, ValueError):
        return False
    return isinstance(session_user, str) and session_user == user and bool(user.strip())


def upstream_accepts(base: str, cookie: str, token: str) -> bool:
    """Whether upstream's own get-session answers this cookie with the session `token` names."""
    resp = httpx.get(
        f"{base}/api/auth/get-session",
        params=FRESH_READ,
        cookies={SESSION_COOKIE: cookie},
    )
    assert resp.status_code == 200, f"get-session answered {resp.status_code}"
    body = resp.json()
    if body is None:
        return False
    same_session = hmac.compare_digest(body["session"]["token"], token)
    assert same_session, "upstream answered for a different session"
    return True


async def gone(raw: aioredis.Redis, key: str) -> None:
    """Wait for upstream's delete of `key` to land; fail after `DELETE_DEADLINE_SECONDS`."""
    with anyio.fail_after(DELETE_DEADLINE_SECONDS):
        while await raw.exists(key):
            await anyio.sleep(POLL_SECONDS)


class Signed(NamedTuple):
    """A fresh user's session, and what Redis held for it."""

    user_id: str
    email: str
    cookie: str
    token: str
    document: bytes
    lifetime: int


async def signed_in_session(base: str, raw: aioredis.Redis, label: str) -> Signed:
    """Sign up a user nobody else's test shares, sign it in, and read its key back."""
    user_id, email = sign_up(base, label)
    cookie = sign_in(base, email, PASSWORD)
    token = raw_token(cookie)
    document = await raw.get(token)
    lifetime = await raw.pttl(token)
    assert isinstance(document, bytes), "the session is not in secondary storage"
    same_user = one_user(document)
    assert same_user, ONE_USER
    assert lifetime > 0, "the session key carries no TTL"
    return Signed(user_id, email, cookie, token, document, lifetime)


async def put_back(raw: aioredis.Redis, signed: Signed) -> bool:
    """Write the session's saved document back under its key; whether Redis now holds it."""
    await raw.set(signed.token, signed.document, px=signed.lifetime)
    return await raw.get(signed.token) == signed.document


async def watermark_written(raw: aioredis.Redis, user_id: str) -> bool:
    """Whether the running server wrote a revocation time for this user.

    It pins a "both accept" verdict to a server that wrote none, with no version named: where
    the key is there, upstream must refuse a session created before it, and the bridge with it."""
    return bool(await raw.exists(WATERMARK_KEY.format(user_id=user_id)))
