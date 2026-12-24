"""Whether a session's own `createdAt` says that its stored times are not the UTC they are read as.

A column with no time zone holds digits, and `upstream.as_moment` reads them as UTC. Better Auth
can write its server's local time there, and a time is then wrong by that server's offset. Nothing
in a row says which was meant, so nobody is refused; but a session created in the future was not
written in UTC, and that much a store can say, once. It sees only a server ahead of UTC, and only
until the offset has passed since the sign-in: silence proves nothing.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .diagnostics import created_ahead

AHEAD_MINUTES = 30
"""No clock is wrong by this much, and the smallest real offset ahead of UTC is an hour."""


def wall_clock() -> datetime:
    """This machine's clock, apart from the one the verifiers judge expiry by."""
    return datetime.now(timezone.utc)


def is_ahead(created_at: object) -> bool:
    """Whether the driver's own `createdAt` has no zone and, read as UTC, lies in the future.

    Only a `datetime` is judged. `as_moment` reads text with no zone as UTC as well, but both
    stores declare the column a date, so text means a driver or a column this library does not
    know, and this would be a guess about it. A value with a zone is not judged, whether or not
    the zone answers an offset.
    """
    if not isinstance(created_at, datetime) or created_at.tzinfo is not None:
        return False
    ahead = created_at.replace(tzinfo=timezone.utc) - wall_clock()
    return ahead > timedelta(minutes=AHEAD_MINUTES)


class AheadNotice:
    """One store's turn to say it, taken once and never given back.

    No lock: a store reads its rows on the event loop, with no `await` in here, and `list.pop`
    hands the one item to one caller even when loops in several threads share a store.
    """

    __slots__ = ("_turn",)

    def __init__(self) -> None:
        self._turn = [True]

    def claim(self) -> bool:
        try:
            return self._turn.pop()
        except IndexError:
            return False

    def report(self, created_at: object) -> None:
        """Say it if `created_at` is ahead and nothing has been said by this store.

        The turn is taken before the line is logged, so a deployment's log filter that raises
        costs one lookup and not every one. `created_at` is dropped before that can happen.
        """
        ahead = is_ahead(created_at)
        created_at = None
        if ahead and self.claim():
            created_ahead(AHEAD_MINUTES)
