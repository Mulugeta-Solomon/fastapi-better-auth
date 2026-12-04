"""The instrument for what a log handler can read while a contained accident is being logged.

`tests/refusal_frames.py` walks a refusal's frames after the request, when every `finally` has
run. A handler attached to this library's logger runs earlier: inside `logger.exception`, from
inside the `except` that contains the accident, so the frame that caught it is still live and
whatever it has not dropped yet is there to read. Sentry's logging integration and any
locals-capturing formatter read it exactly then. `watching` attaches such a handler and, inside
`emit`, records what each frame on the logged traceback holds (`holding`) and shows (`repr`).

After the request it can also say which locals on that traceback still hold an exception other
than the logged one. Such a local keeps a refusal alive for as long as the log record lives, and
with it every frame the refusal was raised through, unless the framework cleared them.

Every helper returns names (`file:function.local`) and type names, never a value, so a failing
assertion cannot print a credential. `test_emit_time_frames.py` proves the instrument first.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Collection, Generator, Iterator
from dataclasses import dataclass, field
from types import FrameType

from tests.log_hygiene import LIBRARY_LOGGER
from tests.refusal_frames import holding

LIBRARY_PACKAGE = "fastapi_better_auth"


def is_library(frame: FrameType) -> bool:
    """Decided by the frame's module name, which no path layout or file name can collide with."""
    module: object = frame.f_globals.get("__name__")
    return isinstance(module, str) and module.split(".", 1)[0] == LIBRARY_PACKAGE


def function_of(frame: FrameType) -> str:
    file = frame.f_code.co_filename.replace("\\", "/").rsplit("/", 1)[-1]
    return f"{file}:{frame.f_code.co_name}"


def where(frame: FrameType, local: str) -> str:
    return f"{function_of(frame)}.{local}"


def traceback_frames(exc: BaseException) -> Iterator[FrameType]:
    """The frames on this exception's own traceback, outermost first."""
    traceback = exc.__traceback__
    while traceback is not None:
        yield traceback.tb_frame
        traceback = traceback.tb_next


def chained(exc: BaseException) -> Iterator[BaseException]:
    """This exception and everything it chains to, each once: what `holding` walks."""
    seen: set[int] = set()
    pending = [exc]
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        pending.extend(
            link for link in (current.__cause__, current.__context__) if link is not None
        )


@dataclass(frozen=True)
class Shown:
    """Which locals show a needle in their `repr`, and which `repr` raised instead."""

    everywhere: tuple[str, ...]
    in_library: tuple[str, ...]
    unrepresentable: tuple[str, ...]


def _shows(value: object, needles: Collection[str]) -> bool | None:
    """Whether `repr(value)` carries a needle; `None` when the `repr` itself raised."""
    try:
        text = repr(value)
    except Exception:  # noqa: BLE001 - a reporter writes a placeholder; recorded, not hidden
        return None
    return any(needle in text for needle in needles)


def shown(exc: BaseException, needles: Collection[str], ignore: Collection[object]) -> Shown:
    excluded = {id(item) for item in ignore}
    everywhere: set[str] = set()
    in_library: set[str] = set()
    unrepresentable: set[str] = set()
    for current in chained(exc):
        for frame in traceback_frames(current):
            for local, value in list(frame.f_locals.items()):
                if id(value) in excluded:
                    continue
                verdict = _shows(value, needles)
                if verdict is None:
                    unrepresentable.add(where(frame, local))
                elif verdict:
                    everywhere.add(where(frame, local))
                    if is_library(frame):
                        in_library.add(where(frame, local))
    return Shown(
        tuple(sorted(everywhere)), tuple(sorted(in_library)), tuple(sorted(unrepresentable))
    )


def library_locals(exc: BaseException) -> frozenset[str]:
    """Every `file:function.local` of a library frame on this exception and its chain."""
    return frozenset(
        where(frame, local)
        for current in chained(exc)
        for frame in traceback_frames(current)
        if is_library(frame)
        for local in frame.f_locals
    )


def library_frames(exc: BaseException) -> tuple[str, ...]:
    """Every `file:function` of a library frame on this exception's own traceback."""
    return tuple(function_of(frame) for frame in traceback_frames(exc) if is_library(frame))


def kept_exceptions(exc: BaseException, *, library_only: bool = True) -> list[str]:
    """Every local on `exc`'s traceback that is an exception other than `exc`, by identity.

    Read off the frames' locals directly, not through `holding`: a kept refusal whose own
    traceback the framework cleared holds no frame and no credential, and is still kept.
    """
    return sorted(
        f"{where(frame, local)}<{type(value).__name__}>"
        for frame in traceback_frames(exc)
        if is_library(frame) or not library_only
        for local, value in list(frame.f_locals.items())
        if isinstance(value, BaseException) and value is not exc
    )


@dataclass(frozen=True)
class Emitted:
    """One record of this library's logger, and what its traceback's frames held at `emit`."""

    message: str
    level: int
    logged: BaseException | None = field(repr=False)
    held: tuple[str, ...] = ()
    held_in_library: tuple[str, ...] = ()
    shown: Shown = field(default_factory=lambda: Shown((), (), ()))
    library_frames: tuple[str, ...] = ()

    def kept(self, *, library_only: bool = True) -> list[str]:
        """Read when called, so after the request it says what the finished frames kept."""
        return (
            [] if self.logged is None else kept_exceptions(self.logged, library_only=library_only)
        )


def observed(
    record: logging.LogRecord, needles: Collection[str], ignore: Collection[object]
) -> Emitted:
    message, level = record.getMessage(), record.levelno
    logged = record.exc_info[1] if record.exc_info else None
    if logged is None:
        return Emitted(message, level, None)
    ignored = list(ignore)
    held = sorted({name for needle in needles for name in holding(logged, needle, ignore=ignored)})
    owned = library_locals(logged)
    return Emitted(
        message,
        level,
        logged,
        held=tuple(held),
        held_in_library=tuple(name for name in held if name in owned),
        shown=shown(logged, needles, ignore),
        library_frames=library_frames(logged),
    )


class _AtEmit(logging.Handler):
    def __init__(
        self,
        needles: Collection[str],
        ignore: Collection[object],
        into: list[Emitted],
        broken: list[str],
    ) -> None:
        super().__init__(logging.DEBUG)
        self._needles = needles
        self._ignore = ignore
        self._into = into
        self._broken = broken

    def emit(self, record: logging.LogRecord) -> None:
        # A raise here leaves `logger.exception` inside the dispatcher's handler: a 500, not a row.
        try:
            self._into.append(observed(record, self._needles, self._ignore))
        except Exception as exc:  # noqa: BLE001 - recorded by type and failed on at exit
            self._broken.append(type(exc).__name__)


@contextlib.contextmanager
def watching(
    needles: Collection[str], *, ignore: Collection[object] = ()
) -> Generator[list[Emitted], None, None]:
    """Every record of this library's logger, observed at `emit`; the handler always comes off."""
    emitted: list[Emitted] = []
    broken: list[str] = []
    library = logging.getLogger(LIBRARY_LOGGER)
    handler = _AtEmit(tuple(needles), tuple(ignore), emitted, broken)
    library.addHandler(handler)
    try:
        yield emitted
    finally:
        library.removeHandler(handler)
    assert broken == [], f"the instrument raised inside emit: {broken}"
