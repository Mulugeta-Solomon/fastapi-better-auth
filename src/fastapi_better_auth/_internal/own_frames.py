"""Empty this package's own finished frames before a contained accident is logged.

A traceback holds the frames an error passed through, and a frame holds its locals. The functions
of this package drop what a request carried in a `finally`; an error can also come from a line
outside one. So the two places that log a contained accident call `empty_own_frames` first, for the
error reporter or the log handler that reads the locals of that traceback. The traceback itself
stays as it is, with all its entries.

Only frames of this package are touched. An application's frames and a third party's are the
operator's to read. The error's own class is not asked for its traceback, its links or what it is:
those are read through the built-in descriptors and `type`. So are a group's members from Python
3.11; on 3.10 the `exceptiongroup` package reads them through the group's class.
"""

from __future__ import annotations

import inspect
import sys
from collections.abc import Callable
from types import FrameType, TracebackType
from typing import Any, cast

from .containment import GROUP_TYPES
from .frameless import frameless

PACKAGE = __name__[: __name__.rindex("._internal.")]
WITHIN = f"{PACKAGE}."

# Clearing a suspended frame closes it, and a traceback can lead to a frame of another request
# that is still suspended, when both raised the same exception object. From 3.13 Python refuses to
# clear one; before that a coroutine's or a generator's frame is left alone.
MAY_BE_SUSPENDED = (
    0
    if sys.version_info >= (3, 13)
    else inspect.CO_COROUTINE | inspect.CO_GENERATOR | inspect.CO_ASYNC_GENERATOR
)

_TRACEBACK = BaseException.__dict__["__traceback__"].__get__
_CAUSE = BaseException.__dict__["__cause__"].__get__
_CONTEXT = BaseException.__dict__["__context__"].__get__
_MEMBERS = GROUP_TYPES[0].__dict__["exceptions"].__get__
_GET: Callable[[dict[str, Any], str], object] = dict[str, Any].get


def empty_own_frames(error: BaseException | None) -> None:
    """Clear this package's finished frames on `error`, its links and a group's members.

    Never raises an `Exception`: one met here is dropped, without its traceback, and the caller
    logs the accident whatever became of this.
    """
    try:
        # Each error is kept until the walk ends, so that no other object can take its id.
        seen: dict[int, BaseException] = {}
        pending: list[BaseException | None] = [error]
        while pending:
            current = pending.pop()
            if current is None or id(current) in seen:
                continue
            seen[id(current)] = current
            _emptied(current)
            pending += (_CAUSE(current), _CONTEXT(current), *_members(current))
    except Exception as unmade:  # noqa: BLE001 - the accident is what the caller has to log
        frameless(unmade)


def _emptied(error: BaseException) -> None:
    traceback: TracebackType | None = _TRACEBACK(error)
    while traceback is not None:
        frame = traceback.tb_frame
        traceback = traceback.tb_next
        if not _is_own(frame) or frame.f_code.co_flags & MAY_BE_SUSPENDED:
            continue
        try:
            frame.clear()
        except RuntimeError:  # Python refuses to clear this one
            continue


def _is_own(frame: FrameType) -> bool:
    name = _GET(frame.f_globals, "__name__")
    return type(name) is str and (name == PACKAGE or name.startswith(WITHIN))


def _members(error: BaseException) -> tuple[BaseException, ...]:
    if not issubclass(type(error), GROUP_TYPES):
        return ()
    try:
        return cast("tuple[BaseException, ...]", _MEMBERS(error))
    except Exception as unmade:  # noqa: BLE001 - on 3.10 a group's class can take part in the read
        frameless(unmade)
        return ()
