"""Make a `MemoryError` leave an entry point as if the entry point itself had raised it.

The public entry points call `frameless` on a `MemoryError` after leaving the handler that caught
it, then raise or log that same object. The helper sets its `__traceback__`, `__cause__` and
`__context__` to `None` and its `__suppress_context__` to `False`: no frame and no error from
beneath the entry point stays linked to it.

What happens at the `raise` afterwards is Python's: the traceback starts again at the entry point,
and if the caller of the entry point is itself handling an error, that error becomes the
`__context__`, untouched.

It runs where an allocation has just failed, so for an error whose class takes the writes it
builds nothing: one call that needs no argument tuple, and three attribute writes. A link write
the class refuses is made through `BaseException` instead; that call builds one small tuple, on
a path where the refusal has already built an error.
"""

from __future__ import annotations

# `BaseException`'s own setters: each writes the slot whatever the error's class defines. Bound at
# import, so nothing is looked up where the helper falls back to them.
_SET_CAUSE = BaseException.__dict__["__cause__"].__set__
_SET_CONTEXT = BaseException.__dict__["__context__"].__set__
_SET_SUPPRESS_CONTEXT = BaseException.__dict__["__suppress_context__"].__set__


def frameless(failure: BaseException) -> None:
    """Cut `failure` loose from what is beneath: its traceback, its cause and its context.

    The traceback is cleared through `BaseException` itself, which no class can refuse. Each link
    is written as an attribute; a write `failure`'s class refuses is made through `BaseException`
    instead. `__suppress_context__` is reset with the context, after that write.
    """
    BaseException.with_traceback(failure, None)
    try:
        failure.__cause__ = None
    except Exception:  # noqa: BLE001 - the class refused the write
        try:
            _SET_CAUSE(failure, None)
        except Exception:  # noqa: BLE001, S110 - the call could not be built: that link stays
            pass
    try:
        failure.__context__ = None
        failure.__suppress_context__ = False
    except Exception:  # noqa: BLE001 - as above
        try:
            _SET_CONTEXT(failure, None)
            _SET_SUPPRESS_CONTEXT(failure, False)
        except Exception:  # noqa: BLE001, S110 - as above
            pass


# On 3.10 a function's first call allocates its frame, and later calls reuse it: made here, not
# at the first failure.
frameless(MemoryError())
