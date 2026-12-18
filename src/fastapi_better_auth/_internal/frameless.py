"""Cut an error loose from what is beneath it before it leaves: its traceback and its links.

The public entry points call `frameless` on a `MemoryError` after leaving the handler that caught
it, then raise or log that same object. The places that build an object from a credential call it
on whatever error left the constructor, then raise that same object. The helper sets the error's
`__traceback__`, `__cause__` and `__context__` to `None` and its `__suppress_context__` to
`False`: by those three, no frame and no error from beneath the caller stays linked to it.

What happens at the `raise` afterwards is Python's: the traceback starts again at the entry point
or the building site, and if the caller of either is itself handling an error, that error becomes
the `__context__`, untouched.

It can run where an allocation has just failed, so for a `MemoryError` itself it builds nothing: one
call that needs no argument tuple, a test of the class by identity, and three assignments, which
the built-in class makes as `BaseException` does. An instance of any other class is not assigned
to first: an assignment goes through whatever its class defines, and asking the class how it
writes would run the class too. Its links are written through `BaseException`'s own setters, and
each of those calls builds one small tuple. Only when such a call cannot be built is that link
assigned instead: for a class that leaves the writing to `BaseException` the assignment builds
nothing, and it is the one place where the error's own class can run.
"""

from __future__ import annotations

# The one class whose instances are assigned to, and `BaseException`'s own setters, which write
# the slot whatever the error's class defines. All bound at import.
_MEMORY_ERROR = MemoryError
_SET_CAUSE = BaseException.__dict__["__cause__"].__set__
_SET_CONTEXT = BaseException.__dict__["__context__"].__set__
_SET_SUPPRESS_CONTEXT = BaseException.__dict__["__suppress_context__"].__set__


def frameless(failure: BaseException) -> None:
    """Cut `failure` loose from what is beneath: its traceback, its cause and its context.

    The traceback is cleared through `BaseException` itself, which no class can refuse. The links
    of a `MemoryError` itself are assigned: the built-in class writes them as `BaseException`
    does, and nothing can redefine it. The links of an instance of any other class are written
    through `BaseException`'s setters, which run none of its code: the cause on its own, and
    `__suppress_context__` after the context. If a setter's call cannot be built, and only then,
    the writes of its group are made by assignment instead, through the error's class; what the
    class refuses or ignores there stays. An error swallowed on the way is left without its
    traceback.
    """
    BaseException.with_traceback(failure, None)
    if type(failure) is _MEMORY_ERROR:
        failure.__cause__ = None
        failure.__context__ = None
        failure.__suppress_context__ = False
        return
    # An error swallowed here must not keep this frame: the interpreter's last-resort
    # `MemoryError` is never freed, and its traceback would hold this frame and every caller's.
    try:
        _SET_CAUSE(failure, None)
    except Exception as unmade:  # noqa: BLE001 - the call could not be built: assign instead
        BaseException.with_traceback(unmade, None)
        try:
            failure.__cause__ = None
        except Exception as refusal:  # noqa: BLE001 - the error's own class refused: it stays
            BaseException.with_traceback(refusal, None)
    try:
        _SET_CONTEXT(failure, None)
        _SET_SUPPRESS_CONTEXT(failure, False)
    except Exception as unmade:  # noqa: BLE001 - as above
        BaseException.with_traceback(unmade, None)
        try:
            failure.__context__ = None
            failure.__suppress_context__ = False
        except Exception as refusal:  # noqa: BLE001 - as above
            BaseException.with_traceback(refusal, None)


# On 3.10 a function's first call allocates its frame, and later calls reuse it: made here, not
# at the first failure.
frameless(MemoryError())
