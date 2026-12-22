"""What an escaping exception is: a refusal, a memory failure, or a task group around either."""

from __future__ import annotations

import sys
from typing import TypeGuard, TypeVar

if sys.version_info >= (3, 11):  # pragma: no cover - one branch per interpreter
    from builtins import BaseExceptionGroup
else:  # pragma: no cover - one branch per interpreter
    from exceptiongroup import BaseExceptionGroup

GROUP_TYPES: tuple[type[BaseException], ...] = (BaseExceptionGroup,)

ErrorT = TypeVar("ErrorT", bound=BaseException)


def caught_as(
    error: BaseException, classes: type[ErrorT] | tuple[type[ErrorT], ...]
) -> TypeGuard[ErrorT]:
    """Whether `except classes:` would catch `error`: its type decides.

    Not `isinstance`, which also believes the error's own `__class__`, and that can say anything.
    """
    return issubclass(type(error), classes)


def unwrapped(exc: BaseException) -> BaseException:
    """A task group with one failing child delivers a group whose single leaf is the answer.

    `anyio` task groups are the concurrency tool this library mandates, and a group whose leaves
    are all `Exception` is itself an `Exception` - so a deliberate refusal raised inside one
    arrives at every caller as something that is not the class it was raised as. A single-leaf
    group is that leaf; a group with more than one leaf is nobody's single answer and is handed
    back untouched, to be contained rather than guessed at.
    """
    leaf = exc
    while caught_as(leaf, GROUP_TYPES):
        nested: tuple[BaseException, ...] = getattr(leaf, "exceptions", ())
        if len(nested) != 1:
            break
        leaf = nested[0]
    return leaf


def starved_leaf(
    leaf: BaseException, honoured: tuple[type[BaseException], ...]
) -> MemoryError | None:
    """`leaf` if it is a `MemoryError` a place must contain without its frames, or `None`.

    `leaf` is what `unwrapped` gave: a group is read once, since one can answer differently the
    second time. A refusal whose class also derives from `MemoryError` is an answer, not an
    accident, so a leaf whose type is an `honoured` one is not contained here.
    """
    if caught_as(leaf, MemoryError) and not caught_as(leaf, honoured):
        return leaf
    return None
