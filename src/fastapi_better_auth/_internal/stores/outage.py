"""What a store lookup that could not complete tells an operator: once per kind, until one completes.

An under-granted role or a database gone away turns every request into a refusal (the uniform
401, or a 503 for a bridge that opted in), and the refusal's `reason` reaches only a handler the
deployment wrote - so the store warns itself (R47), and so does `CookieVerifier` for a failure
a store did not translate (R47a). Not once per request:
an outage fails every request, and a line per request would bury the log in exactly the event it
reports. The latch holds one entry per distinct failure kind and is emptied by the next lookup
that completes, so a second kind is still news and a recovered outage that comes back is announced
again. No time passing re-arms it: an outage that never ends is still one line. The kinds
one latch will report are capped too (`MAX_REPORTED_KINDS`), because a store can make every
failure a new kind, and "never floods" has to hold for any store.

`RemoteVerifier` uses the same latch for its calls to the auth server (`remote_outage.py`), with
one rule more, `repeat_after`: there a client can choose a cookie the auth server chokes on, and
send it between calls that complete, so a completed call alone would let a line out per request.

A kind is the driver error's class name and its SQLSTATE - never its text. SQLAlchemy's
`DBAPIError.__str__` embeds the bound parameters, which for a session lookup is the raw token
(A1, D-160), and a driver's own message can repeat them; so neither `str(error)`, its `args`, nor
anything of `error.orig` beyond its class and one validated code ever leaves this module.
Reporting is best effort and never changes the answer: `report_once` raises nothing, whatever the
error, the store or a deployment's own logging configuration does.
"""

from __future__ import annotations

import enum
import re
import threading
from collections.abc import Callable, Hashable
from contextvars import ContextVar
from dataclasses import dataclass

from ..frameless import frameless
from ..reasons import class_name
from .diagnostics import lookup_failed, lookup_kinds_suppressed

MAX_REPORTED_KINDS = 8
"""The most distinct failure kinds one latch reports between two completed lookups."""

SQLSTATE = re.compile(r"[0-9A-Z]{5}")
SQLSTATE_ATTRIBUTES = ("sqlstate", "pgcode")
"""Where drivers put it: psycopg 3 and SQLAlchemy's asyncpg adapter set `sqlstate` on the error
`DBAPIError.orig` holds; psycopg2 and the same asyncpg adapter set `pgcode`. SQLite has none."""


@dataclass(frozen=True)
class FailureKind:
    """A lookup failure as an operator can act on it: which driver error, and which SQLSTATE."""

    driver_error: str
    sqlstate: str | None


class MadeUpLookup:
    """The lookup a start-up makes with a token nobody has (`store_proof.py`), and how it failed.

    It is no request's, so its failure is noted here for the error that stops the application, and
    neither writes the line nor uses up the latch: the first request that fails is still news.
    """

    __slots__ = ("kind", "marker")

    def __init__(self, marker: str) -> None:
        self.marker = marker
        self.kind: FailureKind | None = None


MADE_UP_LOOKUP: ContextVar[MadeUpLookup | None] = ContextVar(
    "fastapi_better_auth_made_up_lookup", default=None
)
"""Set while that lookup runs. A context, because a store translates its driver's error where the
caller cannot see it: beneath a store of the application's own, or in a worker thread, to which
anyio hands the caller's context on. Whatever a store starts meanwhile inherits it too and may
outlive the start, so only a failure with the made-up token's own marker is that lookup's."""


class Admission(enum.Enum):
    """What one latch makes of a failure: a new kind to report, the one suppression notice, or
    nothing - a kind already reported, or anything after the cap was reached."""

    REPORT = "report"
    OVERFLOW = "overflow"
    SILENT = "silent"


def report_once(latch: OutageLatch, error: BaseException, marker: str) -> None:
    """Tell the operator about `error` if `latch` has not already; never raise.

    Both callers hand over the exception they are about to turn into the uniform refusal, and call
    this once they have left the `except` that caught it, so that a log handler finds no error in
    flight that can carry the token. Anything raised here would replace that refusal. Nothing is:
    reporting may not change the answer.
    """
    try:
        kind = failure_kind(error)
        made_up = MADE_UP_LOOKUP.get()
        if made_up is not None and made_up.marker == marker:
            made_up.kind = kind
            return
        admission = latch.admit(kind)
        if admission is Admission.REPORT:
            lookup_failed(kind.driver_error, kind.sqlstate, marker)
        elif admission is Admission.OVERFLOW:
            lookup_kinds_suppressed(MAX_REPORTED_KINDS)
    except Exception as unsaid:  # noqa: BLE001 - best effort by ruling (R47a); the refusal must not change
        frameless(unsaid)
    finally:
        # An interrupt while the line is written leaves through this frame, and the driver's error
        # quotes what was looked up.
        del error


def failure_kind(error: BaseException) -> FailureKind:
    """The kind of `error`, read off the driver's own exception where SQLAlchemy wrapped one.

    Everything read here is third-party code - a deployment's store, a driver - so every read is
    guarded, and what is kept is plain `str`, never a subclass whose methods could run later.
    """
    driver = _attribute(error, "orig")
    source = error if driver is None else driver
    return FailureKind(driver_error=class_name(type(source)), sqlstate=_sqlstate(source))


def _sqlstate(driver: object) -> str | None:
    """A five-character SQLSTATE, or `None`: a driver attribute is still text from outside."""
    for name in SQLSTATE_ATTRIBUTES:
        value = _attribute(driver, name)
        if isinstance(value, str) and SQLSTATE.fullmatch(value):
            return str.__str__(value)
    return None


def _attribute(value: object, name: str) -> object:
    try:
        return getattr(value, name, None)
    except Exception:  # noqa: BLE001 - third-party code; an attribute that raises carries nothing
        return None


_FURTHER_KINDS = object()
"""The overflow notice's own entry in the latch, so that it follows the rules of a kind."""


class OutageLatch:
    """The failure kinds one store (or one verifier lookup) has reported since its last success.

    Locked because `SyncStoreAdapter` reports from worker threads while its lookups complete on
    the event loop.

    Args:
        repeat_after: Seconds from a kind's line before that kind can be news again, however many
            lookups completed meanwhile. A kind that is still waiting keeps its place under the
            cap, so new kinds are held to the same rate. 0 leaves the decision to `rearm` alone.
        clock: Monotonic seconds, read by `admit` only and never by `rearm`: a lookup that
            completed cannot fail here. `None` is for a latch without `repeat_after`.
    """

    __slots__ = ("_clock", "_lock", "_repeat_after", "_standing", "_waiting")

    def __init__(
        self, *, repeat_after: float = 0.0, clock: Callable[[], float] | None = None
    ) -> None:
        self._repeat_after = repeat_after
        self._clock = clock
        self._standing: dict[Hashable, float] = {}  # said, and nothing has completed since
        self._waiting: dict[Hashable, float] = {}  # said, and a lookup has completed since
        self._lock = threading.Lock()

    def admit(self, kind: Hashable) -> Admission:
        """Whether `kind` is news: new and within the cap, the first kind past it, or neither."""
        now = 0.0 if self._clock is None else self._clock()
        with self._lock:
            self._waiting = {
                said: at for said, at in self._waiting.items() if now - at < self._repeat_after
            }
            said = self._standing.keys() | self._waiting.keys()
            if kind in said:
                return Admission.SILENT
            if len(said - {_FURTHER_KINDS}) < MAX_REPORTED_KINDS:
                self._standing[kind] = now
                return Admission.REPORT
            if _FURTHER_KINDS in said:
                return Admission.SILENT
            self._standing[_FURTHER_KINDS] = now
            return Admission.OVERFLOW

    def rearm(self) -> None:
        """A lookup completed: every kind is news again, once its `repeat_after` has passed."""
        if not self._standing:
            return
        with self._lock:
            self._waiting = {**self._waiting, **self._standing}
            self._standing = {}
