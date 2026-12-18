"""Each building site cuts the error loose in its own frame, between its handler and its `raise`.

Each of the ten building sites (`tests/constructor_sites.py`) keeps whatever the construction
raised in `failure` and, outside the handler, makes four calls into `BaseException` on it before
it raises it: `with_traceback`, then the setters of `__cause__`, `__context__` and
`__suppress_context__` taken from `BaseException.__dict__`. Each is a call into C, made from the
site's own frame. With `sys.settrace`, and each line found in the site's source as the tripwire
in `test_constructor_frames.py` finds the guard:

* after the handler's `failure = exc`, and until the site raises, no `call` event has the site's
  frame as its caller; a function shaped like a site, with a Python call among the four, shows
  that the check sees one;
* when a trace function raises an error of its own on the `line` event of one of the four calls
  or of the `raise`, that error is what leaves, and while it is still held, with the collector
  paused, the stand-in's frame and the constructor's error are both freed: the site's `finally`
  has dropped `failure`. So for an error the constructor raised plainly, and for one it raised
  linked beneath an earlier error.

The trace functions read what they need off the frame they are handed, keep nothing of a frame
or an error, and the previous trace function is put back after each call.
"""

from __future__ import annotations

import ast
import inspect
import sys
from collections.abc import Callable
from dataclasses import dataclass
from types import CodeType, FrameType, ModuleType
from typing import Any

import pytest

from fastapi_better_auth import StoredSession
from tests.constructor_sites import (
    LINKED_BENEATH,
    PLACES,
    SITE_CALLS,
    SITES,
    PlantedValueError,
    Planting,
)
from tests.recursion_limit import collector_paused
from tests.test_constructor_frames import CUT_CALLS, Guard, guard_in, is_cut_call, plant

TraceFunction = Callable[[FrameType, str, Any], Any]


@dataclass(frozen=True)
class Traced:
    """How a trace function knows a site's frame, and the site's guard in its source."""

    filename: str
    function: str
    first_line: int
    guard: Guard

    @classmethod
    def of(cls, module: ModuleType, function: str, built: str) -> Traced:
        filename = module.__file__
        assert filename is not None
        guard = guard_in(inspect.getsource(module), function, built)
        return cls(filename, function, guard.first_line, guard)

    def is_site(self, code: CodeType) -> bool:
        return (
            code.co_filename == self.filename
            and code.co_name == self.function
            and code.co_firstlineno == self.first_line
        )


def traced_site(site: str) -> Traced:
    _, function, built = PLACES[site]
    return Traced.of(SITES[site].module, function, built)


def left_while_tracing(call: Callable[[], object], trace: TraceFunction) -> BaseException:
    """What `call` raises while `trace` is the trace function; the previous one is put back."""
    previous = sys.gettrace()
    sys.settrace(trace)
    try:
        call()
    except BaseException as error:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return error
    finally:
        sys.settrace(previous)
    raise AssertionError("the call returned")


def constructor_error() -> BaseException:
    return PlantedValueError("the constructor refused a value")


# ---------------------------------------------------------------- no Python frame is entered


def calls_after_the_handler(traced: Traced, call: Callable[[], object]) -> tuple[bool, list[str]]:
    """Whether the handler's `failure = exc` ran, and the name of each Python function called
    from the site's frame after it, until the site raises."""
    handler = traced.guard.kept.lineno
    state = {"seen": False, "open": False}
    called: list[str] = []

    def local(frame: FrameType, event: str, arg: Any) -> TraceFunction:
        if event == "line" and frame.f_lineno == handler:
            state["seen"] = state["open"] = True
        elif event == "exception" and state["open"]:
            state["open"] = False
        return local

    def tracer(frame: FrameType, event: str, arg: Any) -> TraceFunction | None:
        code = frame.f_code
        if traced.is_site(code):
            return local
        caller = frame.f_back
        if state["open"] and caller is not None and traced.is_site(caller.f_code):
            called.append(code.co_name)
        return None

    left_while_tracing(call, tracer)
    return state["seen"], called


@pytest.mark.parametrize("site", list(SITE_CALLS))
def test_no_python_frame_is_entered_between_a_sites_handler_and_its_raise(
    site: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    planting = Planting(constructor_error)
    plant(monkeypatch, site, planting)

    seen, called = calls_after_the_handler(traced_site(site), SITE_CALLS[site])

    assert len(planting.raised) == 1, "the site was not reached"
    assert seen, "the trace never reached the handler's `failure = exc`"
    assert called == []


def planted_call() -> None:
    """A Python function, called from the frame of `a_site_with_a_call_planted`."""


NOTHING: dict[str, Any] = {}


def a_site_with_a_call_planted() -> StoredSession:
    """A site's guard around a real `StoredSession` handed nothing, which raises a `TypeError`,
    with a Python call between the first of the four calls and the second."""
    failure: BaseException | None = None
    try:
        try:
            return StoredSession(**NOTHING)
        except BaseException as exc:  # noqa: BLE001 - the same object is raised below
            failure = exc
        BaseException.with_traceback(failure, None)
        planted_call()
        BaseException.__dict__["__cause__"].__set__(failure, None)
        BaseException.__dict__["__context__"].__set__(failure, None)
        BaseException.__dict__["__suppress_context__"].__set__(failure, False)
        raise failure
    finally:
        failure = None


def test_the_check_sees_a_python_call_planted_between_the_handler_and_the_raise() -> None:
    traced = Traced.of(sys.modules[__name__], "a_site_with_a_call_planted", "StoredSession")

    seen, called = calls_after_the_handler(traced, a_site_with_a_call_planted)

    assert seen, "the trace never reached the handler's `failure = exc`"
    assert called == ["planted_call"]


# ---------------------------------------------------------------- an error raised among the four


class Planted(BaseException):
    """What the trace function raises: an error that is no `Exception`."""


LINES = ("with_traceback", "__cause__", "__context__", "__suppress_context__", "raise")
"""The four calls, in `CUT_CALLS`'s order, and the `raise`."""

PLAINLY = "raised plainly"


def line_of(guard: Guard, line: str) -> int:
    """The line in the site's file of one of `LINES`, wherever in the function it is."""
    index = LINES.index(line)
    if index < len(CUT_CALLS):
        what = CUT_CALLS[index].format(name=guard.name)
        found = [each for each in guard.statements if is_cut_call(each, index, guard.name)]
    else:
        what = f"raise {guard.name}"
        found = [
            each
            for each in guard.statements
            if isinstance(each, ast.Raise)
            and isinstance(each.exc, ast.Name)
            and each.exc.id == guard.name
        ]
    assert len(found) == 1, f"the site has {len(found)} of `{what}`"
    return found[0].lineno


def raising_on(traced: Traced, line: int) -> TraceFunction:
    """A trace function that raises a `Planted`, once, on the `line` event of `line` in the
    site's frame."""
    is_site = traced.is_site
    fired: list[bool] = []

    def local(frame: FrameType, event: str, arg: Any) -> TraceFunction:
        hit = event == "line" and frame.f_lineno == line and not fired
        del frame, arg
        if hit:
            fired.append(True)
            raise Planted("raised by the trace function")
        return local

    def tracer(frame: FrameType, event: str, arg: Any) -> TraceFunction | None:
        code = frame.f_code
        del frame, arg
        return local if is_site(code) else None

    return tracer


@pytest.mark.parametrize("kind", [PLAINLY, *LINKED_BENEATH])
@pytest.mark.parametrize("line", LINES)
@pytest.mark.parametrize("site", list(SITE_CALLS))
def test_an_error_raised_among_the_four_leaves_from_the_sites_own_frame(
    site: str, line: str, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    traced = traced_site(site)
    target = line_of(traced.guard, line)
    planting = Planting(constructor_error, weak=True, beneath=None if kind == PLAINLY else kind)
    plant(monkeypatch, site, planting)

    with collector_paused():
        left = left_while_tracing(SITE_CALLS[site], raising_on(traced, target))

        assert type(left) is Planted, f"{type(left).__name__} left, not the planted error"
        assert len(planting.raised_weakly) == 1, "the site was not reached"
        assert planting.kept[0]() is None, "something keeps the constructor's frame"
        assert planting.raised_weakly[0]() is None, "something keeps the constructor's error"
