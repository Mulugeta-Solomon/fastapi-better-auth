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

    Each write is tried on its own: one that `failure`'s class refuses is skipped and the others
    are still made. `__suppress_context__` is reset with the context, after that write.
    """
    try:
        failure.__traceback__ = None
    except Exception:  # noqa: BLE001, S110 - a refused write is skipped; the others are still made
        pass
    try:
        failure.__cause__ = None
    except Exception:  # noqa: BLE001, S110 - as above
        pass
    try:
        failure.__context__ = None
        failure.__suppress_context__ = False
    except Exception:  # noqa: BLE001, S110 - as above
        pass


# On 3.10 a function's first call allocates its frame, and later calls reuse it: made here, not
# at the first failure.
frameless(MemoryError())
