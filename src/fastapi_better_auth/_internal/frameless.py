"""Make a `MemoryError` leave an entry point as if the entry point itself had raised it.

The public entry points call `frameless` on a `MemoryError` after leaving the handler that caught
it, then raise or log that same object. The helper sets its `__traceback__`, `__cause__` and
`__context__` to `None` and its `__suppress_context__` to `False`: no frame and no error from
beneath the entry point stays linked to it.

What happens at the `raise` afterwards is Python's: the traceback starts again at the entry point,
and if the caller of the entry point is itself handling an error, that error becomes the
`__context__`, untouched.

It runs where an allocation has just failed, so it builds nothing: four attribute writes.
"""

from __future__ import annotations


def frameless(failure: BaseException) -> None:
    """Cut `failure` loose from what is beneath: its traceback, its cause and its context.

    If `failure`'s class refuses one of the writes, the helper returns and the entry point raises
    or logs the error as it is.
    """
    try:
        failure.__traceback__ = None
        failure.__cause__ = None
        failure.__context__ = None
        failure.__suppress_context__ = False
    except Exception:  # noqa: BLE001 - a class that refuses a write is handed back as it is
        return


# On 3.10 a function's first call allocates its frame, and later calls reuse it: made here, not
# at the first failure.
frameless(MemoryError())
