"""Take the frames off an error that is raised because memory ran out, and off what it links.

The public entry points call `frameless` on a `MemoryError` after leaving the handler that caught
it, then raise or log that same object. The walk sets `__traceback__` to `None` on the error and
on each error it meets through `__cause__` and `__context__`. Messages stay, and so do the links
between them, except where the walk cuts:

* A linked exception group loses its own traceback and is then cut from the chain. Its members
  carry chains and nested groups of their own, and on 3.10 the backport's `exceptions` is a
  property that builds a tuple, so walking a group would build where an allocation has just
  failed.
* An error met `LINK_DEPTH` links down loses its traceback and both its links; that also ends a
  cycle.
* When the walk cannot go on (a class refuses the write to `__traceback__`, or a link cannot be
  read), both links of the failure are cut and the helper returns.

What happens at the `raise` afterwards is Python's: if the caller of the entry point is itself
handling an error, that error becomes the `__context__` again, as the walk left it.

The walk runs where an allocation has just failed, so it builds nothing of its own. The links form
a tree (an error can have both a cause and a context), and a tree is walked here without a stack:
each pass follows one path from the error, taking the cause where the path's next binary digit is
1 and the context where it is 0. A new path is added only below an error that has a cause, so an
error with no chain costs one pass. At most `LINK_DEPTH` links are followed: 2 ** 8 paths keep
every int the walk makes within the small ints CPython keeps ready, so counting allocates nothing.
"""

from __future__ import annotations

from fastapi_better_auth._internal.containment import GROUP_TYPES

LINK_DEPTH = 8
"""How many links from the error the walk follows. Longer chains are cut there."""

PATHS = 256
"""2 ** LINK_DEPTH: the number of paths, and the largest int the walk makes."""


def frameless(failure: BaseException) -> None:
    """Set `__traceback__` to `None` on `failure` and on each error the walk meets within
    `LINK_DEPTH` links.

    A linked exception group loses its own traceback and is cut from the chain where it is met.
    If the walk raises any `Exception`, both links of `failure` are cut and the helper returns; if
    cutting them raises too, that error propagates.

    Only `+`, `//`, `%` and comparisons on ints up to `PATHS`: on 3.10, `<<` and `>>` allocate
    before they answer a cached int. The one call is `isinstance`, which answers a bool.

    The walk does not tell who raised a linked error. When an application calls an entry point
    from inside its own `except`, the error it is handling is linked beneath this one, so the walk
    treats it like any other, and raising this one again makes that error its `__context__`.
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
                link = current.__context__
                if isinstance(link, GROUP_TYPES):
                    link.__traceback__ = None
                    current.__context__ = None
                link = current.__cause__
                if isinstance(link, GROUP_TYPES):
                    link.__traceback__ = None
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
