"""Make a `MemoryError` leave an entry point as if the entry point itself had raised it.

The public entry points call `frameless` on a `MemoryError` after leaving the handler that caught
it, then raise or log that same object. The helper sets its `__traceback__`, `__cause__` and
`__context__` to `None` and its `__suppress_context__` to `False`: no frame and no error from
beneath the entry point stays linked to it.

What happens at the `raise` afterwards is Python's: the traceback starts again at the entry point,
and if the caller of the entry point is itself handling an error, that error becomes the
`__context__`, untouched.

It runs where an allocation has just failed, so for an error whose class writes the three link
names as `BaseException` does it builds nothing: one call that needs no argument tuple, a test of
the class by identity, and three assignments. No other class is assigned to. One that defines
`__setattr__` or one of the three names would run its own code, which can refuse the write or
take it without making it; one that defines only `__delattr__` makes Python build more for the
assignment than a setter call costs. Their links are written through `BaseException`'s own
setters instead; each of those calls builds one small tuple.
"""

from __future__ import annotations

# What `BaseException` itself writes the links with, bound at import so the helper looks up
# nothing but the error's class: the three descriptors and the `__setattr__` and `__delattr__` a
# class is plain by inheriting, and the three setters, which write the slot whatever the error's
# class defines.
_CAUSE = BaseException.__dict__["__cause__"]
_CONTEXT = BaseException.__dict__["__context__"]
_SUPPRESS_CONTEXT = BaseException.__dict__["__suppress_context__"]
_SETATTR = BaseException.__setattr__
_DELATTR = BaseException.__delattr__
_SET_CAUSE = _CAUSE.__set__
_SET_CONTEXT = _CONTEXT.__set__
_SET_SUPPRESS_CONTEXT = _SUPPRESS_CONTEXT.__set__


def frameless(failure: BaseException) -> None:
    """Cut `failure` loose from what is beneath: its traceback, its cause and its context.

    The traceback is cleared through `BaseException` itself, which no class can refuse. The links
    are assigned only where the assignment is `BaseException`'s own: the class inherits its
    `__setattr__`, its `__delattr__` and its three descriptors, each read by identity. For any
    other class, and if that reading or an assignment raises, they are written through
    `BaseException`'s setters: the cause on its own, and `__suppress_context__` after the context.
    """
    BaseException.with_traceback(failure, None)
    try:
        kind = type(failure)
        if (
            kind.__setattr__ is _SETATTR
            and kind.__delattr__ is _DELATTR
            and kind.__cause__ is _CAUSE
            and kind.__context__ is _CONTEXT
            and kind.__suppress_context__ is _SUPPRESS_CONTEXT
        ):
            failure.__cause__ = None
            failure.__context__ = None
            failure.__suppress_context__ = False
            return
    except Exception:  # noqa: BLE001, S110 - the class could not be read: written below instead
        pass
    try:
        _SET_CAUSE(failure, None)
    except Exception:  # noqa: BLE001, S110 - the call could not be built: that link stays
        pass
    try:
        _SET_CONTEXT(failure, None)
        _SET_SUPPRESS_CONTEXT(failure, False)
    except Exception:  # noqa: BLE001, S110 - as above
        pass


# On 3.10 a function's first call allocates its frame, and later calls reuse it: made here, not
# at the first failure.
frameless(MemoryError())
