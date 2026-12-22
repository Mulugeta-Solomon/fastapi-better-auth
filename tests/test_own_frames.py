"""The clean-up itself: which frames it empties, which it leaves, and that it never raises.

`empty_own_frames` is called by the two functions that log a contained accident, just before they
do. It is given the error about to be logged, and empties the finished frames of this library on
that error's traceback, on the errors linked to it and on a group's members. What the record then
holds is `test_logged_own_frames.py`; two requests that share an error are
`test_own_frames_shared_error.py`.
"""

from __future__ import annotations

import contextlib
import importlib
import pathlib
import sys
from collections.abc import Callable, Generator
from types import FrameType, ModuleType
from typing import Any

import pytest
from exceptiongroup import ExceptionGroup

import fastapi_better_auth
from fastapi_better_auth import InvalidCredential
from fastapi_better_auth._internal import own_frames
from fastapi_better_auth._internal.own_frames import empty_own_frames
from tests import cookies
from tests.emit_frames import watching
from tests.planted import Asks, Planted, left_by, through_the_dispatcher
from tests.skips import platform_lacks_if

HELD = "a-made-up-value-0123456789"
OURS = "fastapi_better_auth._internal.made_up"

SOURCE = """
def raises(held, error):
    raise error


def calls(held, call):
    return call()


def catches(held, error, then):
    try:
        raise error
    except BaseException:
        return then(error)


def yields(held, error):
    try:
        raise error
    finally:
        yield


async def awaits(held, error, turn):
    try:
        raise error
    finally:
        await turn


async def yields_awaited(held, error):
    try:
        raise error
    finally:
        yield


async def finishes(held, error):
    raise error
"""


def module(name: object) -> dict[str, Any]:
    """`SOURCE` as a module called `name`: whose a frame is, is read from that."""
    scope: dict[str, Any] = {"__name__": name}
    exec(compile(SOURCE, "made_up.py", "exec"), scope)  # noqa: S102 - this file's own text
    return scope


def raised(scope: dict[str, Any], error: Exception) -> Exception:
    try:
        scope["raises"](HELD, error)
    except Exception as caught:  # noqa: BLE001 - the same object is returned
        return caught
    raise AssertionError("it did not raise")


def frame_of(error: BaseException, name: str) -> FrameType:
    traceback = error.__traceback__
    while traceback is not None:
        if traceback.tb_frame.f_code.co_name == name:
            return traceback.tb_frame
        traceback = traceback.tb_next
    raise AssertionError(f"{name} is not on the traceback")


def holds(error: BaseException, name: str = "raises") -> bool:
    return frame_of(error, name).f_locals.get("held") == HELD


# ---------------------------------------------------------------- whose frames


@pytest.mark.parametrize("name", ["fastapi_better_auth", OURS])
def test_a_finished_frame_of_this_package_is_emptied(name: str) -> None:
    error = raised(module(name), Planted())
    assert holds(error)

    empty_own_frames(error)

    assert not holds(error)


@pytest.mark.parametrize(
    "name",
    ["application.auth", "sqlalchemy.engine", "fastapi_better_auth_extras", "fastapi", "", None, 7],
)
def test_a_frame_of_any_other_module_keeps_its_locals(name: object) -> None:
    """An application's and a third party's frames are the operator's to read. A package whose
    name only begins as this one's does is another package."""
    error = raised(module(name), Planted())

    empty_own_frames(error)

    assert holds(error)


def test_a_module_with_no_name_keeps_its_locals() -> None:
    scope = module(OURS)
    del scope["__name__"]
    error = raised(scope, Planted())

    empty_own_frames(error)

    assert holds(error)


def test_frames_of_both_kinds_on_one_traceback_are_told_apart() -> None:
    ours, theirs = module(OURS), module("application.auth")
    error = Planted()
    try:
        theirs["calls"](HELD, lambda: ours["raises"](HELD, error))
    except Planted:
        pass

    empty_own_frames(error)

    assert (holds(error, "calls"), holds(error, "raises")) == (True, False)


def test_the_package_is_the_one_this_module_is_in() -> None:
    assert own_frames.PACKAGE == fastapi_better_auth.__name__


@contextlib.contextmanager
def vendored() -> Generator[ModuleType]:
    """`own_frames` of a second copy of the package, imported from the same files as
    `myapp._vendor.fastapi_better_auth`, and gone from `sys.modules` afterwards."""
    parents = {name: ModuleType(name) for name in ("myapp", "myapp._vendor")}
    for parent in parents.values():
        parent.__path__ = [str(pathlib.Path(*fastapi_better_auth.__path__).parent)]
    sys.modules.update(parents)
    try:
        yield importlib.import_module("myapp._vendor.fastapi_better_auth._internal.own_frames")
    finally:
        for name in [name for name in sys.modules if name.partition(".")[0] == "myapp"]:
            del sys.modules[name]


def test_a_vendored_copy_leaves_the_application_s_frames_alone() -> None:
    """The package is then beneath the application's own top-level name."""
    application = module("myapp.auth")
    error = Planted()
    with vendored() as copy:
        assert copy is not own_frames
        beneath = module("myapp._vendor.fastapi_better_auth._internal.made_up")
        try:
            application["calls"](HELD, lambda: beneath["raises"](HELD, error))
        except Planted:
            pass

        copy.empty_own_frames(error)

    assert (holds(error, "calls"), holds(error, "raises")) == (True, False)
    assert not [name for name in sys.modules if name.partition(".")[0] == "myapp"]
    assert sys.modules[own_frames.__name__] is own_frames


@pytest.mark.anyio
async def test_an_application_s_frame_is_whole_in_the_record() -> None:
    """Through the dispatcher: the application's own verifier frame shows what it held."""

    async def ask() -> None:
        held = HELD
        raise Planted if held else AssertionError

    with watching([HELD]) as emitted:
        left = await left_by(through_the_dispatcher(Asks(ask), cookies.http()))

    assert type(left) is InvalidCredential
    assert emitted[0].held == ("test_own_frames.py:ask.held",)


# ---------------------------------------------------------------- which errors


def linked(how: str) -> tuple[Exception, Exception]:
    """An error with a frame of this package, and the one it is reached from."""
    inner, outer = raised(module(OURS), Planted()), RuntimeError("the application's own")
    if how == "cause":
        outer.__cause__ = inner
    elif how == "context":
        outer.__context__ = inner
    elif how == "suppressed context":
        outer.__context__ = inner
        outer.__suppress_context__ = True
    elif how == "a member":
        return inner, ExceptionGroup("a task group", [ValueError(), inner])
    else:
        nested = ExceptionGroup("within", [inner])
        middle = ValueError()
        middle.__context__ = nested
        outer.__cause__ = middle
    return inner, outer


@pytest.mark.parametrize(
    "how", ["cause", "context", "suppressed context", "a member", "a member of a link's link"]
)
def test_every_error_the_logged_one_leads_to_is_visited(how: str) -> None:
    inner, outer = linked(how)

    empty_own_frames(outer)

    assert not holds(inner)


def test_a_cycle_of_links_ends() -> None:
    first, second = raised(module(OURS), Planted()), raised(module(OURS), Planted())
    first.__cause__, second.__cause__ = second, first
    first.__context__ = ExceptionGroup("a task group", [second])

    empty_own_frames(first)

    assert (holds(first), holds(second)) == (False, False)


def test_no_error_is_nothing_to_do() -> None:
    empty_own_frames(None)


def test_an_error_with_no_traceback_is_nothing_to_do() -> None:
    empty_own_frames(Planted())


# ---------------------------------------------------------------- errors with ideas of their own


class LinksRaise(Exception):
    """An error whose links raise when they are read the usual way."""

    @property
    def __cause__(self) -> BaseException | None:  # pyright: ignore[reportIncompatibleVariableOverride]
        raise LookupError("its cause is nobody's business")

    @property
    def __context__(self) -> BaseException | None:  # pyright: ignore[reportIncompatibleVariableOverride]
        raise LookupError("its context is nobody's business")

    @property
    def __traceback__(self) -> Any:  # pyright: ignore[reportIncompatibleVariableOverride]
        raise LookupError("its traceback is nobody's business")


class SaysItIsNone(Exception):
    """An error that raises when it is asked what class it is of."""

    @property
    def __class__(self) -> Any:  # pyright: ignore[reportIncompatibleMethodOverride]
        raise LookupError("its class is nobody's business")


def test_an_error_is_not_asked_what_it_is() -> None:
    inner = raised(module(OURS), Planted())
    outer = SaysItIsNone()
    outer.__cause__ = inner

    empty_own_frames(outer)

    assert not holds(inner)


def slot(name: str) -> Any:
    return BaseException.__dict__[name]


def test_an_error_whose_links_raise_when_read_is_read_past_its_class() -> None:
    inner = raised(module(OURS), Planted())
    outer = LinksRaise()
    slot("__cause__").__set__(outer, inner)
    try:
        module(OURS)["raises"](HELD, outer)
    except LinksRaise:
        pass

    empty_own_frames(outer)

    assert not holds(inner)
    frames: list[FrameType] = []
    traceback = slot("__traceback__").__get__(outer)
    while traceback is not None:
        frames.append(traceback.tb_frame)
        traceback = traceback.tb_next
    assert [frame.f_locals.get("held") for frame in frames][-1] is None


class Shifting(ExceptionGroup[Exception]):
    """A group whose `exceptions` raises on the first read, and answers a stranger on the next."""

    reads = 0

    @property
    def exceptions(self) -> tuple[Exception, ...]:
        self.reads += 1
        if self.reads == 1:
            raise LookupError("not yet")
        return (ValueError(),)


def test_a_group_that_answers_differently_on_each_read_is_not_asked() -> None:
    inner = raised(module(OURS), Planted())
    group = Shifting("a task group", [inner])

    empty_own_frames(group)

    assert not holds(inner)
    assert group.reads == 0


@platform_lacks_if(
    sys.version_info >= (3, 11),
    reason="from Python 3.11 a group's members are read in C, which cannot raise",
)
def test_a_group_whose_members_cannot_be_read_still_leads_to_its_links() -> None:
    inner = raised(module(OURS), Planted())
    group = ExceptionGroup("a task group", [ValueError()])
    group.__cause__ = inner
    del vars(group)["_exceptions"]
    with pytest.raises(AttributeError):
        _ = group.exceptions

    empty_own_frames(group)

    assert not holds(inner)


class SaysItIsAGroup(Exception):
    """An ordinary error whose `__class__` answers a group's, and which has no members."""

    @property
    def __class__(self) -> type[Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return ExceptionGroup

    @property
    def exceptions(self) -> tuple[Exception, ...]:
        raise AssertionError("it was asked for its members")


def test_an_error_that_only_says_it_is_a_group_is_not_read_as_one() -> None:
    inner = raised(module(OURS), Planted())
    error = SaysItIsAGroup()
    error.__cause__ = inner

    empty_own_frames(error)

    assert not holds(inner)


# ---------------------------------------------------------------- frames that have not finished


def test_a_frame_that_is_running_is_left_and_the_rest_are_emptied() -> None:
    ours = module(OURS)
    inner = raised(ours, Planted())

    def then(error: BaseException) -> tuple[bool, bool]:
        error.__context__ = inner
        empty_own_frames(error)
        return holds(error, "catches"), holds(inner)

    assert ours["catches"](HELD, Planted(), then) == (True, False)


class Turn:
    def __await__(self) -> Generator[None, None, None]:
        yield


def stepped(kind: str, error: BaseException) -> Callable[[], object]:
    """A coroutine or a generator of either kind, suspended while `error` unwinds it: call it to
    go on."""
    if kind == "generator":
        generator = module(OURS)["yields"](HELD, error)
        next(generator)
        return lambda: next(generator)
    if kind == "async generator":
        asynchronous = module(OURS)["yields_awaited"](HELD, error)
        with pytest.raises(StopIteration):  # how one step that reaches a `yield` ends
            asynchronous.asend(None).send(None)
        return lambda: asynchronous.asend(None).send(None)
    coroutine = module(OURS)["awaits"](HELD, error, Turn())
    coroutine.send(None)
    return lambda: coroutine.send(None)


@pytest.mark.parametrize(
    ("kind", "name"),
    [("coroutine", "awaits"), ("generator", "yields"), ("async generator", "yields_awaited")],
    ids=["coroutine", "gen", "async gen"],
)
def test_a_suspended_frame_is_left_and_goes_on(kind: str, name: str) -> None:
    """On every Python, and by the error it was unwinding with."""
    error = Planted()
    goes_on = stepped(kind, error)

    empty_own_frames(error)

    assert holds(error, name)
    with pytest.raises(Planted) as left:
        goes_on()
    assert left.value is error


@platform_lacks_if(
    sys.version_info >= (3, 13), reason="from Python 3.13 a suspended frame refuses to be cleared"
)
def test_cleared_before_it_finished_a_coroutine_does_not_go_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What the version rule is for: with it switched off, the row above fails."""
    monkeypatch.setattr(own_frames, "MAY_BE_SUSPENDED", 0)
    error = Planted()
    goes_on = stepped("coroutine", error)

    empty_own_frames(error)

    with pytest.raises(RuntimeError, match="cannot reuse already awaited coroutine"):
        goes_on()


@platform_lacks_if(
    sys.version_info < (3, 13),
    reason="before Python 3.13 a suspended frame can be cleared, which closes it, so a coroutine's"
    " frame is left alone, finished or not",
)
def test_a_finished_coroutine_s_frame_is_emptied() -> None:
    error = Planted()
    with pytest.raises(Planted):
        module(OURS)["finishes"](HELD, error).send(None)
    assert holds(error, "finishes")

    empty_own_frames(error)

    assert not holds(error, "finishes")


# ---------------------------------------------------------------- it never raises


@pytest.mark.anyio
@pytest.mark.parametrize("failure", [RecursionError, MemoryError, RuntimeError, LookupError])
async def test_an_error_inside_it_is_dropped_and_the_record_is_made(
    failure: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    broken = failure()

    def breaks(error: BaseException) -> None:
        del error
        raise broken

    async def ask() -> None:
        raise Planted

    monkeypatch.setattr(own_frames, "_emptied", breaks)
    with watching([]) as emitted:
        left = await left_by(through_the_dispatcher(Asks(ask), cookies.http()))

    assert type(left) is InvalidCredential
    assert getattr(left, "reason", None) == "Planted escaped Asks.verify"
    assert [(each.message, type(each.logged)) for each in emitted] == [
        ("Asks.verify raised", Planted)
    ]
    assert (broken.__traceback__, broken.__context__, broken.__cause__) == (None, None, None)
