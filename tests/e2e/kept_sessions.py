"""What `docs/stores.md` says becomes of a session Better Auth keeps, and how it is read.

With `secondaryStorage`, `storeSessionInDatabase` and `preserveSessionInDatabase` on, the database
row of a session that was signed out or revoked is kept. `promised` is the page's sentences by
version, and the rest are what `test_kept_sessions_live.py` reads them with: the server's version,
the row's `expiresAt`, the two verdicts and the ways a session is ended. Each verdict is a bool and
`Session` leaves the cookie and the token out of its repr, so that neither reaches a CI log.

It imports the library's errors, so a live module imports this inside its own guard.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, NamedTuple, cast

import httpx
from sqlalchemy import text

from fastapi_better_auth import InvalidCredential, SessionExpired, User
from tests.fakes import connection

from .conftest import PASSWORD, SESSION_COOKIE, headers, sign_in, sign_out
from .response_note import response_note

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncEngine

    from fastapi_better_auth import CookieVerifier, RemoteVerifier

Version = tuple[int, int, int]

EXPIRY_SET_FROM: Final[Version] = (1, 7, 0)
"""From here Better Auth sets a kept row's `expiresAt` to the moment the session ended."""
UPSTREAM_REFUSES_FROM: Final[Version] = (1, 5, 6)
"""From here Better Auth's own `get-session` refuses a session whose row it kept."""

UNCHANGED: Final = "left as it was"
ENDED: Final = "set to the moment the session ended"
CLOCK_SLACK: Final = dt.timedelta(seconds=1)
"""Between Node's clock and Postgres's, and JavaScript's whole milliseconds. A kept row's expiry
is days ahead when nothing wrote it, so this cannot turn one reading into the other."""

EXPIRY: Final = 'SELECT "expiresAt" FROM "session" WHERE token = :token'
NOW: Final = "SELECT clock_timestamp()"
NULL_VERDICT: Final = "upstream reports no session for this cookie"
"""The reason of the one refusal that is upstream's `null`, with no secret configured."""
VERSION = re.compile(r"([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:-[0-9A-Za-z.]{1,32})?")


class Promised(NamedTuple):
    """What the page says of one Better Auth version, of a row that was kept."""

    row: str
    """`UNCHANGED` or `ENDED`."""
    sql_store_accepts: bool
    """Whether a SQL store still accepts the ended session's cookie."""
    upstream_accepts: bool
    """Whether Better Auth itself does, and `RemoteVerifier` with it."""


def promised(version: Version) -> Promised:
    """The page's sentences for `version`. A `RedisSessionStore` misses on every version, so it
    has no field here."""
    left = version < EXPIRY_SET_FROM
    return Promised(
        row=UNCHANGED if left else ENDED,
        sql_store_accepts=left,
        upstream_accepts=version < UPSTREAM_REFUSES_FROM,
    )


def parsed_version(value: object) -> Version:
    """The three numbers of a version. A pre-release reads as the release it leads to."""
    found = VERSION.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        raise ValueError(f"not a better-auth version: {str(value)[:64]!r}")
    major, minor, patch = found.groups()
    return int(major), int(minor), int(patch)


def server_version(base: str) -> Version:
    """The version of the Better Auth the harness server at `base` imports, asked of it."""
    resp = httpx.get(f"{base}/version")
    assert resp.status_code == 200, response_note(resp)
    body: object = resp.json()
    named = cast("dict[str, object]", body).get("betterAuth") if isinstance(body, dict) else None
    return parsed_version(named)


def row_fate(
    signed_in: dt.datetime, kept: dt.datetime, before: dt.datetime, after: dt.datetime
) -> str:
    """What became of a kept row's `expiresAt`, which was `signed_in` while the session lived and is
    `kept` now that it ended somewhere between `before` and `after`."""
    if kept == signed_in:
        return UNCHANGED
    if before - CLOCK_SLACK <= kept <= after + CLOCK_SLACK:
        return ENDED
    return f"moved to another moment, {kept - signed_in} from where sign-in put it"


async def kept_expiry(engine: AsyncEngine, token: str) -> dt.datetime | None:
    """The `expiresAt` of the row `token` names, or `None` where there is no row."""
    async with engine.connect() as database:
        found = (await database.execute(text(EXPIRY), {"token": token})).scalars().all()
    if not found:
        return None
    rows = len(found)
    assert rows == 1, f"{rows} rows for one token"
    expiry: object = found[0]
    zoned = isinstance(expiry, dt.datetime) and expiry.tzinfo is not None
    assert zoned, "the row's expiresAt is not a time with a zone"
    return cast("dt.datetime", expiry)


async def database_now(engine: AsyncEngine) -> dt.datetime:
    """Postgres's clock, which the server's shares: a test runner's own need not."""
    async with engine.connect() as database:
        return cast("dt.datetime", (await database.execute(text(NOW))).scalars().all()[0])


async def sql_store_accepts(verifier: CookieVerifier, cookie: str) -> bool:
    """Mode A's verdict over a SQL store. Only an expired row is a refusal here: a missing row or
    a banned user raises, since neither is what a kept row is refused for."""
    credential = verifier.extract(connection(cookie=f"{SESSION_COOKIE}={cookie}"))
    assert credential is not None, "the verifier did not read the session cookie"
    try:
        await verifier.verify(credential, User)
    except SessionExpired:
        return False
    return True


async def remote_accepts(verifier: RemoteVerifier, cookie: str) -> bool:
    """`RemoteVerifier`'s verdict. Only upstream's `null` is a refusal here: an outage, or an
    answer for another session, raises."""
    credential = verifier.extract(connection(cookie=f"{SESSION_COOKIE}={cookie}"))
    assert credential is not None, "the verifier did not read the session cookie"
    try:
        await verifier.verify(credential, User)
    except InvalidCredential as refused:
        if not refused.reason.startswith(NULL_VERDICT):
            raise
        return False
    return True


@dataclass(frozen=True)
class Session:
    """A signed-in session of a user nobody else's test shares."""

    email: str
    cookie: str = field(repr=False)
    token: str = field(repr=False)


def _post(base: str, path: str, body: dict[str, str], cookie: str) -> None:
    resp = httpx.post(
        f"{base}/api/auth/{path}",
        json=body,
        cookies={SESSION_COOKIE: cookie},
        headers=headers(base),
    )
    assert resp.status_code == 200, f"{path}: {response_note(resp)}"


def _sign_out(base: str, session: Session) -> None:
    sign_out(base, session.cookie)


def _revoke_session(base: str, session: Session) -> None:
    """Named from a second session of the same user, which then signs out."""
    other = sign_in(base, session.email, PASSWORD)
    _post(base, "revoke-session", {"token": session.token}, other)
    sign_out(base, other)


def _revoke_sessions(base: str, session: Session) -> None:
    _post(base, "revoke-sessions", {}, session.cookie)


def _revoke_sessions_by_a_sibling(base: str, session: Session) -> None:
    """Sent from a second session of the same user, so that the one looked at is among the others."""
    _post(base, "revoke-sessions", {}, sign_in(base, session.email, PASSWORD))


End = Callable[[str, Session], None]
ENDS: Final = MappingProxyType[str, End](
    {
        "sign-out": _sign_out,
        "revoke-session": _revoke_session,
        "revoke-sessions": _revoke_sessions,
        "revoke-sessions, by a sibling": _revoke_sessions_by_a_sibling,
    }
)
"""Each way the live cases end a session."""
