"""Take the frames off an error that is raised because memory ran out, and off what it links.

The public entry points call `frameless` on a `MemoryError` after leaving the handler that caught
it, then raise or log that same object. The error and each error it reaches through `__cause__`
and `__context__` lose their traceback; their messages stay, and so do the links between them,
except two kinds that are cut:

* A linked exception group is cut from the chain. Its members carry chains and nested groups of
  their own, and on 3.10 the backport's `exceptions` is a property that builds a tuple, so walking
  a group would build where an allocation has just failed. Cutting it is what the walk already
  does at `LINK_DEPTH`.
* When the walk cannot clear a linked error (its class refuses the write to `__traceback__`, or a
  link cannot be read), both links of the failure are cut and the helper returns.

It runs where an allocation has just failed, so it builds nothing. The links form a tree (an error
can have both a cause and a context), and a tree is walked here without a stack: each pass follows
one path from the error, taking the cause where the path's next binary digit is 1 and the context
where it is 0. A new path is added only below an error that has a cause, so an error with no
chain costs one pass. At most `LINK_DEPTH` links are followed: 2 ** 8 paths keep every int the
walk makes within the small ints CPython keeps ready, so counting allocates nothing. An error
reached at that depth has both its links cut rather than left with frames; that also ends a cycle.
"""

from __future__ import annotations

from fastapi_better_auth._internal.containment import GROUP_TYPES

LINK_DEPTH = 8
"""How many links from the error the walk follows. Longer chains are cut there."""

PATHS = 256
"""2 ** LINK_DEPTH: the number of paths, and the largest int the walk makes."""


def frameless(failure: BaseException) -> None:
    """Set `__traceback__` to `None` on `failure` and on every error within `LINK_DEPTH` links.

    A linked exception group is cut from the chain where it is met. If the walk raises any
    `Exception`, both links of `failure` are cut and the helper returns; if cutting them raises
    too, that error propagates.

    Only `+`, `//`, `%` and comparisons on ints up to `PATHS`: on 3.10, `<<` and `>>` allocate
    before they answer a cached int. The one call is `isinstance`, which answers a bool.

    Every linked error is cleared, whoever raised it. When an application calls an entry point
    from inside its own `except`, the error it is handling is linked beneath this one, so its
    traceback goes too, and raising this one again makes that error its `__context__`.
    """
    try:
        path = 0
        paths = 1
        while path < paths:
            current: BaseException | None = failure
            rest = path
            bit = 1
            while current is not None:
                current.__traceback__ = None
                if bit == PATHS:
                    current.__context__ = None
                    current.__cause__ = None
                    break
                if isinstance(current.__context__, GROUP_TYPES):
                    current.__context__ = None
                if isinstance(current.__cause__, GROUP_TYPES):
                    current.__cause__ = None
                if current.__cause__ is not None and paths < bit + bit:
                    paths = bit + bit
                current = current.__cause__ if rest % 2 else current.__context__
                rest = rest // 2
                bit = bit + bit
            path = path + 1
    except Exception:  # noqa: BLE001 - whatever the walk met, what it could not clear is cut
        failure.__context__ = None
        failure.__cause__ = None


# On 3.10 a function's first call allocates its frame, and later calls reuse it: made here, not
# at the first failure.
frameless(MemoryError())
