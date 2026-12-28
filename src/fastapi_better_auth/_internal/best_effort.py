"""Drops an error that a line in the log raised: a line may never change an answer.

`logging` contains neither a filter that raises nor a handler whose `handleError` raises, so the
error of a deployment's own logging comes out of the log call. A log call that a request or a
start-up can reach stands inside `with best_effort:`, and what it raises is dropped there. The
lines listed in `UNGUARDED` (`tests/test_log_calls.py`) have guards of their own instead, in
`report_once`, in `UpstreamOutage.failed` and, at construction, in `CookieVerifier`.

    with best_effort:
        logger.warning("...", ...)

A context manager, and not a function that logs: the call stays where its line is said, so the
record names that function and that line, and `logger.exception` finds the error being handled.
Put the log call inside and nothing else, because the error of anything else would be dropped too.
The same goes for what its arguments call, so compute such a value before the `with`
(`tests/test_log_calls.py` holds all of it).

A line about an application's own error stands inside `with best_effort.beside(error):`. A handler
can raise the very error it was given to write, and that one is not the log's to cut.
"""

from __future__ import annotations

from types import TracebackType
from typing import NamedTuple

from .containment import caught_as
from .frameless import frameless

_TRACEBACK = BaseException.__dict__["__traceback__"]
_CAUSE = BaseException.__dict__["__cause__"]
_CONTEXT = BaseException.__dict__["__context__"]
_SUPPRESS_CONTEXT = BaseException.__dict__["__suppress_context__"]


class _Had(NamedTuple):
    """What an error had: its traceback and its links, read past whatever its class defines."""

    traceback: TracebackType | None
    cause: BaseException | None
    context: BaseException | None
    suppressed: bool

    @classmethod
    def of(cls, error: BaseException) -> _Had:
        return cls(
            _TRACEBACK.__get__(error),
            _CAUSE.__get__(error),
            _CONTEXT.__get__(error),
            _SUPPRESS_CONTEXT.__get__(error),
        )

    def given_back(self, error: BaseException) -> None:
        """Never raises an `Exception`: an error that cannot be put back is cut loose."""
        try:
            _TRACEBACK.__set__(error, self.traceback)
            _CAUSE.__set__(error, self.cause)
            _CONTEXT.__set__(error, self.context)
            _SUPPRESS_CONTEXT.__set__(error, self.suppressed)  # setting the cause sets it too
        except Exception as unmade:  # noqa: BLE001 - the line may not change the answer
            frameless(unmade)
            frameless(error)


class _BestEffort:
    """Holds nothing, so the one instance serves every thread and builds nothing when entered."""

    __slots__ = ()

    def __enter__(self) -> None:
        return None

    def __exit__(self, kind: object, error: BaseException | None, traceback: object) -> bool:
        """Drop an `Exception`. An interrupt or a cancellation is none, and leaves.

        The dropped error loses its traceback and its links first: a filter can raise the same
        object each time, and it would keep the frames of every request it was raised in.
        """
        if error is None or not caught_as(error, Exception):
            return False
        frameless(error)
        return True

    def beside(self, error: BaseException | None) -> _Beside:
        """The guard for a line about `error`. Raised by a handler, `error` is dropped as any other
        and gets back the traceback and the links it has now: those the line was written with, and
        none of the frames the raise added. That includes a link that another handler cut on purpose
        before the one that raised: what a handler does to `error` stays only if none raises it."""
        return _Beside(error)


class _Beside:
    """Made for one line, and gone with it."""

    __slots__ = ("_about", "_had")

    def __init__(self, about: BaseException | None) -> None:
        self._about = about
        self._had = None if about is None else _Had.of(about)

    def __enter__(self) -> None:
        return None

    def __exit__(self, kind: object, error: BaseException | None, traceback: object) -> bool:
        if error is None or error is not self._about or self._had is None:
            return best_effort.__exit__(kind, error, traceback)
        if not caught_as(error, Exception):
            return False
        self._had.given_back(error)
        return True


best_effort = _BestEffort()
