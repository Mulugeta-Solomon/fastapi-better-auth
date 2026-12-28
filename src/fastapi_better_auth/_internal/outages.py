"""What `BetterAuth.outages()` answers from: one small state for each verifier of a bridge.

The dispatcher tells this module two things about a request: that a verifier refused it as
`AuthServiceUnavailable`, or that it verified a session. It hands over a number and a flag, and
never the credential, the connection, the answer or the refusal. Nothing here logs, waits or calls
code of an application or of a verifier.

A refusal counts only if nothing has been counted since its request began. That one rule does two
things. Refusals that overlap count once, so a burst that fails together is one refusal and not
fifty. And a lookup that began before the last verified session, and fails after it, says nothing.

A change is made under a `threading.Lock`, with no `await` inside, whichever thread makes it. The
state is one tuple and is replaced whole, so reading it takes no lock. That is said of this state
alone: a bridge belongs to one event loop, and a request that waits for a verifier's lock in a second
loop is not woken by the first.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import NamedTuple

from .frameless import frameless
from .refusal_clock import wall_clock

LEAST_REFUSALS = 3
"""The refusals an entry needs. One slow lookup, or two far apart, is not an outage."""

LEAST_SECONDS = 30.0
"""The seconds an entry needs between its first refusal and its latest."""

STALE_SECONDS = 2 * 60 * 60.0
"""The longest gap between two refusals of a stretch that is not listed yet. After a longer one the
next refusal starts a new stretch: a few refusals today and one tomorrow are not a day's outage."""


def monotonic_clock() -> float:
    """The seconds a stretch is measured in. The wall clock can be set; this one only moves on."""
    return time.monotonic()


@dataclass(frozen=True, slots=True, kw_only=True)
class Outage:
    """One verifier that has been refusing with `AuthServiceUnavailable`, as `BetterAuth.outages()`
    lists it.

    An entry means that this verifier refused at least three times, one after another, over at
    least 30 seconds, and has verified no session since the first of them.

    Attributes:
        credential_source: Which verifier: the label it declares as its `credential_source`, such
            as `"cookie:__Secure-better-auth.session_token"`.
        since: When the first refusal was made, timezone-aware, in UTC.
        last: When the latest counted refusal was made, timezone-aware, in UTC. It says how fresh
            the entry is: an entry stays until a session is verified, also when nobody asks.
        refusals: How many were counted. Refusals that overlap count once, so this says that there
            were enough. It is not the number of requests refused, and is not to be compared
            between two causes.

    Instances are immutable. Nothing in one comes from a request. Show it on private pages only:
    it says that a uniform `401` was really "unavailable", which a client is not told.
    """

    credential_source: str
    since: datetime
    last: datetime
    refusals: int


class _Stretch(NamedTuple):
    """Refusals one after another: the count, and the first and the latest on both clocks."""

    refusals: int
    began: float
    ended: float
    since: datetime
    last: datetime

    def is_listed(self) -> bool:
        return self.refusals >= LEAST_REFUSALS and self.ended - self.began >= LEAST_SECONDS

    def is_stale(self, now: float) -> bool:
        """Whether a refusal at `now` starts a new stretch. A listed one is ended by a session
        only: an entry that went because nobody asked would read as "over"."""
        return not self.is_listed() and now - self.ended > STALE_SECONDS


class OutageState:
    """The refusals of one verifier since it last verified a session.

    Args:
        source: The verifier's `credential_source`. Copied as plain text, here and only here.
    """

    __slots__ = ("_lock", "_source", "_state")

    def __init__(self, source: str) -> None:
        self._source = f"{source}"
        self._lock = threading.Lock()
        self._state: tuple[int, _Stretch | None] = (0, None)

    def __reduce__(self) -> tuple[type[OutageState], tuple[str]]:
        """A lock cannot be deep-copied or pickled, and a bridge can be: the copy counts from
        nothing, as a new process does."""
        return OutageState, (self._source,)

    @property
    def version(self) -> int:
        """A number that goes up with each counted refusal and each verified session."""
        return self._state[0]

    def answered(self, noted: int, *, refused: bool) -> None:
        """Count one answer of the verifier; never raise an `Exception`.

        Called with nothing in flight, by a dispatcher that already holds its answer: an accident
        here is dropped, without its traceback, and that answer stands.

        Args:
            noted: `version` as it was before the verifier was asked.
            refused: `True` for an `AuthServiceUnavailable`, `False` for a verified session.
        """
        try:
            if refused:
                self._refused(noted)
            else:
                self._verified()
        except Exception as unmade:  # noqa: BLE001 - counting may not change the answer
            frameless(unmade)

    def outage(self) -> Outage | None:
        """The entry for this verifier, or `None` while it has none."""
        stretch = self._state[1]
        if stretch is None or not stretch.is_listed():
            return None
        return Outage(
            credential_source=self._source,
            since=stretch.since,
            last=stretch.last,
            refusals=stretch.refusals,
        )

    def _refused(self, noted: int) -> None:
        # Both clocks are read before anything changes: one that raises leaves the state as it was.
        now, at = monotonic_clock(), wall_clock()
        with self._lock:
            version, stretch = self._state
            if version != noted:
                return
            if stretch is None or stretch.is_stale(now):
                following = _Stretch(1, now, now, at, at)
            else:
                following = _Stretch(stretch.refusals + 1, stretch.began, now, stretch.since, at)
            self._state = (version + 1, following)

    def _verified(self) -> None:
        with self._lock:
            self._state = (self._state[0] + 1, None)
