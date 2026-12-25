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
"""

from __future__ import annotations

from .containment import caught_as
from .frameless import frameless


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


best_effort = _BestEffort()
