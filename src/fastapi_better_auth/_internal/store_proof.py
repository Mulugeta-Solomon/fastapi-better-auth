"""The lookup a start-up makes to see that a session store can answer at all.

One session lookup with a made-up token. On a SQL store it reads the schema on the way and proves
the grants on both tables, since the statement joins them; the Redis store reads its second key only
once a session was found, so it is asked for that key as well. A store of the application's own gets
the plain lookup.

What comes back is not judged: a record, a miss, or a `SessionError` by which a store of one's own
refuses a token it does not know. Only a store that cannot answer is a fault, and one that does not
answer within `START_UP_LIMIT` cannot: what it ends with after that is no answer (`past`).
"""

from __future__ import annotations

import secrets
import string
from typing import TYPE_CHECKING

import anyio

from .errors import AuthServiceUnavailable, BetterAuthError, ConfigurationError, SessionError
from .lookup_deadline import LookupDeadlineExceeded, past
from .reasons import class_name, fingerprint, safe_label
from .start_up import START_UP_LIMIT
from .stores.outage import MADE_UP_LOOKUP, FailureKind, MadeUpLookup, failure_kind
from .stores.redis_store import read_a_watermark
from .stores.revocation import WATERMARK_PREFIX

if TYPE_CHECKING:
    from .stores.protocol import SessionStore

ALPHABET = string.ascii_letters + string.digits
"""What Better Auth makes a session token and a user id of."""
LENGTH = 32

LOOKING_UP = "look a session up"
READING_A_WATERMARK = f"read a revocation time ({WATERMARK_PREFIX}<userId>)"


def made_up() -> str:
    """A token, or a user id, that nobody has."""
    return "".join([secrets.choice(ALPHABET) for _ in range(LENGTH)])


async def prove(store: SessionStore, lookup_timeout: float | None) -> None:
    """Return if `store` answers a lookup; raise what stops the application if it cannot.

    Not bounded by `lookup_timeout`, which is a request's: see `START_UP_LIMIT`. A longer one of the
    application's own is kept, and `None` does not lift the limit.

    Raises:
        ConfigurationError: What the store raised itself, as it is, or one that names the store's
            class and the failure as the outage line would. Nothing else of the failure is kept.
        MemoryError: As it is. It says nothing about the store.
    """
    limit = START_UP_LIMIT if lookup_timeout is None else max(START_UP_LIMIT, lookup_timeout)
    token = made_up()
    asked = MadeUpLookup(fingerprint(token))
    noting = MADE_UP_LOOKUP.set(asked)
    doing = LOOKING_UP
    kind: FailureKind | None = None
    deadline = anyio.current_time() + limit
    try:
        with anyio.CancelScope(deadline=deadline):
            try:
                await store.fetch_session_by_token(token)
                if not past(deadline):
                    doing = READING_A_WATERMARK
                    await read_a_watermark(store, made_up())
            except AuthServiceUnavailable as exc:
                kind = asked.kind or failure_kind(exc)
            except SessionError:
                pass  # how a store of one's own may answer a token it does not know
            except (BetterAuthError, MemoryError):
                raise
            except Exception as exc:  # noqa: BLE001 - its class and SQLSTATE are all that is kept
                kind = failure_kind(exc)
            if kind is None and not past(deadline):
                return
        if kind is None or past(deadline):
            failure = f"{LookupDeadlineExceeded.__name__}: no answer within {limit:g} seconds"
        else:
            failure = _named(kind)
        # Outside the handler, and from None: the driver's error can carry the DSN and the token.
        raise ConfigurationError(
            f"CookieVerifier could not {doing} in its {safe_label(class_name(type(store)))} during"
            f" startup ({failure}). Every request with a session cookie would be refused. A store"
            " that cannot answer at boot is a deployment that should not take traffic. Fix"
            " reachability, or what the store's login may read, or omit startup()/lifespan to"
            " leave it to the first request."
        ) from None
    finally:
        MADE_UP_LOOKUP.reset(noting)
        token = ""


def _named(kind: FailureKind) -> str:
    state = "" if kind.sqlstate is None else f", SQLSTATE {kind.sqlstate}"
    return f"{safe_label(kind.driver_error)}{state}"
