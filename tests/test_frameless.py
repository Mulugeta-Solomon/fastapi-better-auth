"""`frameless`: a `MemoryError` is cut loose from what is beneath, and nothing is built doing it.

After the call the failure has no traceback, no cause and no context, and `__suppress_context__` is
`False`, whatever was linked to it: no chain, chains Python made, a cause and a context that
differ, an error raised `from None` beneath, a linked group, a linked error whose class refuses
writes. The traceback is cleared through `BaseException` itself. The links are assigned only for
an instance of `MemoryError` itself; an instance of any other class has them written through
`BaseException`'s own setters, and nothing is read through its class, so none of its code runs.
Only when a setter's call cannot be built is that link assigned instead, and what the class refuses
or ignores there stays.
The same outcome holds for a class that refuses a write, in the eighteen ways of
`REFUSING_KINDS`, for one that takes a write without making it, in the seven ways of
`DROPPING_KINDS`, and for one whose reads through the class raise. The slots of such a failure
are read through `BaseException` (`slots_of`), never through the instance.

"Nothing is built" is measured with `tracemalloc`: from the moment the peak is reset to the moment
it is read, the only code that runs is the call, so any allocation it makes, freed or kept, raises
the peak. `tracemalloc` counts every thread, so each reading is taken with the interpreter held
(`tests/held_interpreter.py`). With `drained` the free lists the interpreter hands small tuples
from are emptied first, so a call that needs a tuple has to build one. The instrument is proved
first, on a twin that builds one tuple and on a call that needs one. A `MemoryError` itself builds
nothing; an instance of any other class costs one base-setter call at a time.
"""

from __future__ import annotations

import ast
import contextlib
import gc
import inspect
import math
import os
import subprocess
import sys
import textwrap
import tracemalloc
from collections.abc import Callable
from typing import Any

import pytest
from exceptiongroup import ExceptionGroup

import fastapi_better_auth._internal.frameless as helper_module
from fastapi_better_auth._internal.containment import GROUP_TYPES
from fastapi_better_auth._internal.frameless import frameless
from tests import held_interpreter
from tests.held_interpreter import Neighbour, allocating_beside, interpreter_held
from tests.memory_sites import (
    DROPPING_KINDS,
    REFUSING_KINDS,
    Interrupted,
    refusing_the_write_of,
    slots_of,
)


def raised(error: BaseException) -> BaseException:
    """`error`, raised and caught here, so it carries a traceback of its own."""
    try:
        raise error
    except BaseException as caught:  # noqa: BLE001 - every kind is the shape's own
        return caught


def tree(depth: int, label: str = "t", top: type[BaseException] = ValueError) -> BaseException:
    """A full binary tree of raised errors, every cause and every context a distinct error: a
    `top` at the root, a `ValueError` everywhere beneath it."""
    node = raised(top(label))
    if depth > 0:
        node.__cause__ = tree(depth - 1, f"{label}c")
        node.__context__ = tree(depth - 1, f"{label}x")
    return node


def python_chain(length: int) -> BaseException:
    """`length` errors, each raised while the one before it was handled, every second one
    `from` a cause of its own: the links CPython makes, not ones a test assigns."""
    if length == 1:
        return raised(KeyError("first"))
    try:
        raise python_chain(length - 1)
    except BaseException:  # noqa: BLE001 - re-raised as the context of the next one
        try:
            if length % 2:
                raise MemoryError(f"link {length}") from LookupError(f"cause {length}")
            raise MemoryError(f"link {length}")
        except MemoryError as caught:
            return caught


def cause_cycle() -> BaseException:
    first, second = raised(MemoryError("first")), raised(ValueError("second"))
    first.__cause__ = second
    second.__cause__ = first
    return first


def context_chain_under_a_cause() -> BaseException:
    deep = raised(OSError("deep"))
    middle = raised(RuntimeError("middle"))
    middle.__context__ = deep
    handled = raised(LookupError("handled"))
    handled.__context__ = middle
    top = raised(MemoryError())
    top.__cause__ = raised(TypeError("cause"))
    top.__context__ = handled
    return top


def group_of(*members: BaseException) -> BaseException:
    """An exception group of `members`, raised and caught here, so it has a traceback of its own."""
    return raised(
        ExceptionGroup("a group", [each for each in members if isinstance(each, Exception)])
    )


def member(label: str = "member") -> BaseException:
    return raised(ValueError(label))


def a_group_at_context() -> BaseException:
    top = raised(MemoryError())
    top.__context__ = group_of(member())
    return top


def a_group_at_cause() -> BaseException:
    top = raised(MemoryError())
    group = group_of(member())
    top.__cause__ = group
    top.__context__ = group
    return top


def a_group_two_links_down() -> BaseException:
    top = raised(MemoryError())
    middle = raised(RuntimeError("middle"))
    middle.__context__ = group_of(member())
    top.__context__ = middle
    return top


def a_member_with_its_own_chain() -> BaseException:
    inner = member("member")
    inner.__cause__ = raised(LookupError("the member's cause"))
    inner.__context__ = raised(OSError("the member's context"))
    top = raised(MemoryError())
    top.__context__ = group_of(inner)
    return top


def a_nested_group() -> BaseException:
    top = raised(MemoryError())
    top.__context__ = group_of(group_of(member()), member("second"))
    return top


GROUP_SHAPES: dict[str, Callable[[], BaseException]] = {
    "a group at the context": a_group_at_context,
    "a group at the cause": a_group_at_cause,
    "a group two links down": a_group_two_links_down,
    "a member with its own chain": a_member_with_its_own_chain,
    "a nested group": a_nested_group,
}

SHAPES: dict[str, Callable[[], BaseException]] = {
    "a lone error": lambda: raised(MemoryError()),
    "a full tree, one link deep": lambda: tree(1, top=MemoryError),
    "a full tree, three links deep": lambda: tree(3, top=MemoryError),
    "a full tree, nine links deep": lambda: tree(9, top=MemoryError),
    "a chain Python made, three long": lambda: python_chain(3),
    "a chain Python made, thirteen long": lambda: python_chain(13),
    "a cycle of causes": cause_cycle,
    "a context chain under a different cause": context_chain_under_a_cause,
}


def everything_reachable(top: BaseException) -> list[BaseException]:
    """`top` and every error reachable from it through causes, contexts and group members."""
    found: dict[int, BaseException] = {}
    pending = [top]
    while pending:
        current = pending.pop()
        if id(current) in found:
            continue
        found[id(current)] = current
        pending.extend(
            link for link in (current.__cause__, current.__context__) if link is not None
        )
        if isinstance(current, GROUP_TYPES):
            pending.extend(getattr(current, "exceptions", ()))
    return list(found.values())


@pytest.mark.parametrize("shape", list(GROUP_SHAPES))
def test_a_linked_group_is_cut_from_the_chain_and_nothing_reachable_has_a_traceback(
    shape: str,
) -> None:
    top = GROUP_SHAPES[shape]()
    assert any(isinstance(each, GROUP_TYPES) for each in everything_reachable(top))

    frameless(top)

    reachable = everything_reachable(top)
    assert [type(each).__name__ for each in reachable if isinstance(each, GROUP_TYPES)] == []
    assert [str(each) for each in reachable if each.__traceback__ is not None] == []


def test_a_cause_that_is_no_group_is_cut_with_the_context_group() -> None:
    top = a_group_at_context()
    top.__cause__ = raised(LookupError("the cause"))

    frameless(top)

    assert (top.__cause__, top.__context__) == (None, None)


def raised_from_none_beneath() -> BaseException:
    try:
        try:
            raise ValueError("beneath")
        except ValueError:
            raise MemoryError from None
    except MemoryError as caught:
        return caught


def a_chain_three_deep() -> BaseException:
    return python_chain(4)


def a_cause_and_a_context_that_differ() -> BaseException:
    top = raised(MemoryError())
    top.__cause__ = raised(LookupError("the cause"))
    top.__context__ = raised(OSError("the context"))
    return top


def a_linked_error_that_refuses_writes() -> BaseException:
    top = raised(MemoryError())
    top.__context__ = raised(Locked("a link"))
    return top


CUT_SHAPES: dict[str, Callable[[], BaseException]] = {
    "no chain": lambda: raised(MemoryError()),
    "a chain three deep": a_chain_three_deep,
    "a cause and a context that differ": a_cause_and_a_context_that_differ,
    "raised from None beneath": raised_from_none_beneath,
    "a linked group": a_group_at_context,
    "a linked error that refuses writes": a_linked_error_that_refuses_writes,
}


@pytest.mark.parametrize("shape", list(CUT_SHAPES))
def test_frameless_cuts_the_failure_loose(shape: str) -> None:
    top = CUT_SHAPES[shape]()

    frameless(top)

    assert top.__traceback__ is None
    assert (top.__cause__, top.__context__, top.__suppress_context__) == (None, None, False)


def linked(kind: type[BaseException], *arguments: object) -> BaseException:
    """`kind(*arguments)`, or `kind("refuses")` with none, raised `from` a raised `LookupError`
    while an `OSError` is handled.

    Python's own `raise` sets the traceback, the cause, the context and the flag, so no setter of
    the class runs.
    """
    cause = raised(LookupError("the cause"))
    try:
        try:
            raise OSError("handled")
        except OSError:
            raise kind(*(arguments or ("refuses",))) from cause
    except BaseException as caught:  # noqa: BLE001 - what the shape raised, whatever its class
        return caught
    raise AssertionError("nothing was raised")


@pytest.mark.parametrize("kind", list(REFUSING_KINDS))
def test_frameless_clears_every_slot_whatever_the_class_refuses(kind: str) -> None:
    failure = linked(REFUSING_KINDS[kind])
    before = slots_of(failure)
    assert all(slot is not None for slot in before[:3])

    frameless(failure)

    assert slots_of(failure) == (None, None, None, False)


def a_call_that_cannot_be_made(error: BaseException, value: object) -> None:
    """A stand-in for one of the helper's setters whose call could not be built."""
    raise MemoryError("the call could not be made")


SETTERS = ("_SET_CAUSE", "_SET_CONTEXT", "_SET_SUPPRESS_CONTEXT")

WRITES_THAT_FAIL: dict[str, Callable[[str], type[BaseException]]] = {
    "refused": lambda refused: refusing_the_write_of(refused, AttributeError),
    "taken without being made": lambda refused: DROPPING_KINDS["links dropped by __setattr__"],
}
"""A class for the link a setter is replaced for: one that refuses its write, and one that takes
every write without making it."""


@pytest.mark.parametrize("kind", list(WRITES_THAT_FAIL))
@pytest.mark.parametrize(
    ("setter", "refused", "kept"),
    [
        ("_SET_CAUSE", "__cause__", (None, "kept", None, False)),
        ("_SET_CONTEXT", "__context__", (None, None, "kept", True)),
        ("_SET_SUPPRESS_CONTEXT", "__suppress_context__", (None, None, None, True)),
    ],
)
def test_frameless_returns_with_what_a_class_will_not_write_when_a_setter_call_fails(
    kind: str,
    setter: str,
    refused: str,
    kept: tuple[object, ...],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(helper_module, setter, a_call_that_cannot_be_made)
    failure = linked(WRITES_THAT_FAIL[kind](refused))
    before = slots_of(failure)

    frameless(failure)

    after = slots_of(failure)
    expected = tuple(before[index] if slot == "kept" else slot for index, slot in enumerate(kept))
    assert after == expected


@pytest.mark.parametrize("kind", list(DROPPING_KINDS))
def test_frameless_cuts_the_links_a_class_takes_without_writing(kind: str) -> None:
    failure = linked(DROPPING_KINDS[kind])
    before = slots_of(failure)
    assert all(slot is not None for slot in before[:3]) and before[3] is True

    frameless(failure)

    assert slots_of(failure) == (None, None, None, False)


def test_frameless_does_not_run_the_class_s_own_setter() -> None:
    written: list[str] = []

    class Recording(MemoryError):
        def __setattr__(self, attribute: str, value: object) -> None:
            written.append(attribute)
            super().__setattr__(attribute, value)

    failure = linked(Recording)

    frameless(failure)

    assert written == []
    assert slots_of(failure) == (None, None, None, False)


def test_frameless_tests_the_type_and_not_what_the_instance_says_its_class_is() -> None:
    written: list[str] = []

    class ClaimingToBeMemoryError(MemoryError):
        __class__ = property(lambda self: MemoryError)  # pyright: ignore[reportIncompatibleMethodOverride]

        def __setattr__(self, attribute: str, value: object) -> None:
            written.append(attribute)

    failure = linked(ClaimingToBeMemoryError)
    assert all(slot is not None for slot in slots_of(failure)[:3])
    assert slots_of(failure)[3] is True

    frameless(failure)

    assert written == []
    assert slots_of(failure) == (None, None, None, False)


@pytest.mark.parametrize(
    ("setter", "assigned"),
    [
        ("_SET_CAUSE", ["__cause__"]),
        ("_SET_CONTEXT", ["__context__", "__suppress_context__"]),
        ("_SET_SUPPRESS_CONTEXT", ["__context__", "__suppress_context__"]),
    ],
)
def test_frameless_runs_the_class_s_setter_only_for_the_links_whose_setter_call_failed(
    setter: str, assigned: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    written: list[str] = []

    class Recording(MemoryError):
        def __setattr__(self, attribute: str, value: object) -> None:
            written.append(attribute)
            super().__setattr__(attribute, value)

    monkeypatch.setattr(helper_module, setter, a_call_that_cannot_be_made)
    failure = linked(Recording)

    frameless(failure)

    assert written == assigned
    assert slots_of(failure) == (None, None, None, False)


@pytest.mark.parametrize("setter", SETTERS)
def test_an_error_a_failed_setter_call_raised_is_left_without_its_traceback(
    setter: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    kept = MemoryError("the call could not be made")

    def raises_the_kept_error(error: BaseException, value: object) -> None:
        raise kept

    monkeypatch.setattr(helper_module, setter, raises_the_kept_error)
    failure = linked(BareMemoryError)

    frameless(failure)

    assert slots_of(kept)[0] is None
    assert slots_of(failure) == (None, None, None, False)


@pytest.mark.parametrize("setter", ["_SET_CAUSE", "_SET_CONTEXT"])
def test_a_refusal_the_fallback_assignment_met_is_left_without_its_traceback(
    setter: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    refusal = AttributeError("refused")

    class Refusing(MemoryError):
        def __setattr__(self, attribute: str, value: object) -> None:
            raise refusal

    monkeypatch.setattr(helper_module, setter, a_call_that_cannot_be_made)
    failure = linked(Refusing)

    frameless(failure)

    assert slots_of(refusal)[0] is None


def test_frameless_returns_when_the_class_s_setter_would_raise_no_exception() -> None:
    class Interrupting(MemoryError):
        def __setattr__(self, attribute: str, value: object) -> None:
            raise Interrupted(attribute)

    failure = linked(Interrupting)

    frameless(failure)

    assert slots_of(failure) == (None, None, None, False)


@pytest.mark.parametrize("setter", SETTERS)
def test_an_error_that_is_no_exception_leaves_when_a_setter_call_fails_and_the_class_raises_it(
    setter: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Interrupting(MemoryError):
        def __setattr__(self, attribute: str, value: object) -> None:
            raise Interrupted(attribute)

    monkeypatch.setattr(helper_module, setter, a_call_that_cannot_be_made)
    failure = linked(Interrupting)

    with pytest.raises(Interrupted):
        frameless(failure)


class _InterruptedThroughTheClass:
    """A data descriptor for `name` that raises `Interrupted` when read through the class or
    written, and reads through an instance as `BaseException`'s own descriptor."""

    def __init__(self, name: str) -> None:
        self._base = BaseException.__dict__[name]

    def __get__(self, instance: object, owner: type | None = None) -> object:
        if instance is None:
            raise Interrupted("read through the class")
        return self._base.__get__(instance, owner)

    def __set__(self, instance: object, value: object) -> None:
        raise Interrupted("written")


class InterruptedWhenItsLinksAreRead(MemoryError):
    """A `MemoryError` whose three link names raise `Interrupted` when read through the class or
    written."""

    __cause__ = _InterruptedThroughTheClass("__cause__")  # pyright: ignore[reportAssignmentType]
    __context__ = _InterruptedThroughTheClass("__context__")  # pyright: ignore[reportAssignmentType]
    __suppress_context__ = _InterruptedThroughTheClass("__suppress_context__")  # pyright: ignore[reportAssignmentType]


ATTRIBUTE_HOOKS = frozenset(
    {"__setattr__", "__delattr__", "__cause__", "__context__", "__suppress_context__"}
)


class _InterruptingOnRead(type):
    """A metaclass whose `__getattribute__` raises `Interrupted` for an attribute hook or a link
    name read through the class."""

    def __getattribute__(cls, name: str) -> Any:
        if name in ATTRIBUTE_HOOKS:
            raise Interrupted(f"{name} read through the metaclass")
        return type.__getattribute__(cls, name)


class InterruptedByItsMetaclass(MemoryError, metaclass=_InterruptingOnRead):
    """A `MemoryError` whose metaclass raises `Interrupted` when an attribute hook or a link name
    is read through it, and whose `__setattr__` raises `Interrupted` too."""

    def __setattr__(self, attribute: str, value: object) -> None:
        raise Interrupted(attribute)


@pytest.mark.parametrize(
    "kind", [InterruptedWhenItsLinksAreRead, InterruptedByItsMetaclass], ids=["link", "metaclass"]
)
def test_frameless_reads_nothing_through_the_class(kind: type[BaseException]) -> None:
    failure = linked(kind)

    frameless(failure)

    assert slots_of(failure) == (None, None, None, False)


class Locked(Exception):
    """An error whose class refuses the write of `__traceback__`."""

    __traceback__ = property(lambda self: None)  # pyright: ignore[reportAssignmentType]


def test_an_error_with_no_links_loses_its_frames() -> None:
    error = raised(MemoryError())

    frameless(error)

    assert (error.__traceback__, error.__cause__, error.__context__) == (None, None, None)


# ---------------------------------------------------------------- nothing is built


def peak_while(
    call: Callable[[BaseException], object], argument: BaseException, *, drained: bool = False
) -> int:
    """Bytes above the level at the start that `call(argument)` reached; 0 when it built nothing.

    The first call frees whatever it cuts, so the measured one frees nothing, and anything it
    builds is gone by the time it returns: the peak then stands above the current level. The peak
    is reset just before the call and read just after it (`get_traced_memory` reads before it
    builds its answer).

    With `drained`, after the first call small tuples are built and kept alive until the free
    lists are empty, so a call that needs a tuple has to build one instead of being handed one.
    A tuple that goes back to a free list is still counted as allocated, so the reading is the
    peak above the level at the start, and the same reading for a call that does nothing is taken
    off (it holds the tuple the instrument itself needs).
    """
    if drained:
        return _drained_peak(call, argument) - _drained_peak(_does_nothing, argument)
    tracing = tracemalloc.is_tracing()
    tracer = sys.gettrace()
    with interpreter_held():
        if not tracing:
            tracemalloc.start()
        try:
            call(argument)
            sys.settrace(None)  # a coverage tracer records each line run: not the call's
            tracemalloc.reset_peak()
            call(argument)
            current, peak = tracemalloc.get_traced_memory()
        finally:
            sys.settrace(tracer)
            if not tracing:
                tracemalloc.stop()
    return peak - current


def _does_nothing(error: BaseException) -> None:
    del error


def _drained_peak(call: Callable[[BaseException], object], argument: BaseException) -> int:
    """The peak above the level at the start while `call(argument)` ran, free lists drained.

    The interpreter is held, and the garbage collector off, from before the drain until after the
    reading: another thread could also hand a tuple back to a drained free list.
    """
    tracing = tracemalloc.is_tracing()
    tracer = sys.gettrace()
    with interpreter_held():
        if not tracing:
            tracemalloc.start()
        try:
            call(argument)
            sys.settrace(None)
            kept = [[tuple([i] * size) for i in range(6000)] for size in (1, 2, 3, 4)]
            before = tracemalloc.get_traced_memory()  # kept alive: freed, it would feed the call
            tracemalloc.reset_peak()
            call(argument)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            sys.settrace(tracer)
            if not tracing:
                tracemalloc.stop()
    del kept
    return peak - before[0]


def builds_a_list(error: BaseException) -> object:
    """The instrument's control: one list of the error's links. (A small tuple can come from
    CPython's free list without an allocation, which is why the body is also read below.)"""
    return [error.__cause__, error.__context__]


def test_the_instrument_sees_an_allocation() -> None:
    assert peak_while(builds_a_list, tree(2)) > 0


def _is_name(node: ast.AST | None, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _attribute_writes(statements: list[ast.stmt]) -> list[tuple[str, object]]:
    """`failure.<name> = <constant>` for each statement, as `(name, constant)`."""
    found: list[tuple[str, object]] = []
    for each in statements:
        assert isinstance(each, ast.Assign) and len(each.targets) == 1
        (target,) = each.targets
        assert isinstance(target, ast.Attribute) and _is_name(target.value, "failure")
        found.append((target.attr, ast.literal_eval(each.value)))
    return found


def _setter_calls(statements: list[ast.stmt]) -> list[tuple[str, object]]:
    """`_SET_X(failure, <constant>)` for each statement, as `(name, constant)`."""
    found: list[tuple[str, object]] = []
    for each in statements:
        assert isinstance(each, ast.Expr) and isinstance(each.value, ast.Call)
        call = each.value
        assert isinstance(call.func, ast.Name) and not call.keywords and len(call.args) == 2
        assert _is_name(call.args[0], "failure")
        found.append((call.func.id, ast.literal_eval(call.args[1])))
    return found


def _guarded_by_exception(guard: ast.stmt) -> tuple[ast.Try, ast.ExceptHandler]:
    """`guard` as a `try` with one handler, `except Exception`, and no `else` or `finally`."""
    assert isinstance(guard, ast.Try)
    assert not guard.orelse and not guard.finalbody and len(guard.handlers) == 1
    (handler,) = guard.handlers
    assert _is_name(handler.type, "Exception") and handler.name is not None
    return guard, handler


def _clears_the_traceback_of(statement: ast.stmt, name: str | None) -> None:
    """`statement` is `BaseException.with_traceback(<name>, None)`."""
    assert name is not None
    assert isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
    call = statement.value
    assert isinstance(call.func, ast.Attribute) and call.func.attr == "with_traceback"
    assert _is_name(call.func.value, "BaseException") and not call.keywords
    assert len(call.args) == 2 and _is_name(call.args[0], name)
    assert isinstance(call.args[1], ast.Constant) and call.args[1].value is None


def _assigning_when_the_call_fails(
    guard: ast.stmt,
) -> tuple[list[tuple[str, object]], list[tuple[str, object]]]:
    """The setter calls in the body of `guard`, and the assignments in the `try` that follows the
    handler's clearing of the error it caught; the handler of that `try` clears its error too."""
    checked, handler = _guarded_by_exception(guard)
    assert len(handler.body) == 2
    clearing, inner = handler.body
    _clears_the_traceback_of(clearing, handler.name)
    assigning, refusal = _guarded_by_exception(inner)
    assert len(refusal.body) == 1
    _clears_the_traceback_of(refusal.body[0], refusal.name)
    return _setter_calls(checked.body), _attribute_writes(assigning.body)


def _exactly_a_memory_error(test: ast.expr) -> ast.Call:
    """`type(failure) is _MEMORY_ERROR`, and its call."""
    assert isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Is)
    assert len(test.comparators) == 1 and _is_name(test.comparators[0], "_MEMORY_ERROR")
    kind = test.left
    assert isinstance(kind, ast.Call) and _is_name(kind.func, "type") and not kind.keywords
    assert len(kind.args) == 1 and _is_name(kind.args[0], "failure")
    return kind


def test_the_helper_s_constants_are_memory_error_and_base_exception_s_own_setters() -> None:
    assert getattr(helper_module, "_MEMORY_ERROR", None) is MemoryError
    for setter, name in (
        ("_SET_CAUSE", "__cause__"),
        ("_SET_CONTEXT", "__context__"),
        ("_SET_SUPPRESS_CONTEXT", "__suppress_context__"),
    ):
        bound = getattr(helper_module, setter)
        assert bound.__name__ == "__set__" and bound.__self__ is BaseException.__dict__[name]


def test_the_helper_s_body_tests_the_exact_class_and_tries_base_setters_before_assigning() -> None:
    (function,) = ast.parse(textwrap.dedent(inspect.getsource(frameless))).body
    assert isinstance(function, ast.FunctionDef)
    statements = [
        each
        for each in function.body
        if not (isinstance(each, ast.Expr) and isinstance(each.value, ast.Constant))
    ]
    assert len(statements) == 4
    first, check, *fallbacks = statements
    assert isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
    call = first.value
    assert isinstance(call.func, ast.Attribute) and call.func.attr == "with_traceback"
    assert _is_name(call.func.value, "BaseException") and not call.keywords
    assert len(call.args) == 2 and _is_name(call.args[0], "failure")
    assert isinstance(call.args[1], ast.Constant) and call.args[1].value is None

    assert isinstance(check, ast.If) and not check.orelse
    kind = _exactly_a_memory_error(check.test)
    *writes, leaving = check.body
    assert _attribute_writes(writes) == [
        ("__cause__", None),
        ("__context__", None),
        ("__suppress_context__", False),
    ]
    assert isinstance(leaving, ast.Return) and leaving.value is None

    assert [_assigning_when_the_call_fails(guard) for guard in fallbacks] == [
        ([("_SET_CAUSE", None)], [("__cause__", None)]),
        (
            [("_SET_CONTEXT", None), ("_SET_SUPPRESS_CONTEXT", False)],
            [("__context__", None), ("__suppress_context__", False)],
        ),
    ]
    outside = [
        node
        for statement in (first, check)
        for node in ast.walk(statement)
        if isinstance(node, ast.Call)
    ]
    assert outside == [call, kind]
    loaded = sorted(
        ast.unparse(node)
        for node in ast.walk(function)
        if isinstance(node, ast.Attribute)
        and isinstance(node.ctx, ast.Load)
        and not _is_name(node.value, "BaseException")
    )
    assert loaded == [], "the helper reads an attribute through something other than BaseException"
    builders = sorted(
        {
            type(node).__name__
            for node in ast.walk(function)
            if isinstance(node, (ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Lambda))
        }
    )
    assert builders == []


ALL_SHAPES = {**SHAPES, **GROUP_SHAPES, **CUT_SHAPES}


def sets_the_cause_through_the_base_class(error: BaseException) -> None:
    helper_module._SET_CAUSE(error, None)  # pyright: ignore[reportPrivateUsage]


def test_the_drained_instrument_sees_a_tuple_built_for_a_call() -> None:
    assert (
        peak_while(sets_the_cause_through_the_base_class, raised(MemoryError()), drained=True) > 0
    )


@pytest.mark.parametrize("shape", list(ALL_SHAPES))
def test_frameless_allocates_nothing(shape: str) -> None:
    assert peak_while(frameless, ALL_SHAPES[shape](), drained=True) == 0


def one_base_setter_call() -> int:
    """The reading for one call of a `BaseException` setter: the most one call of the helper may
    build at a time for a class it does not assign through."""
    return peak_while(sets_the_cause_through_the_base_class, raised(MemoryError()), drained=True)


class BareMemoryError(MemoryError):
    """A subclass of `MemoryError` that defines nothing."""


class ArrayAllocationError(MemoryError):
    """A subclass shaped like a third-party array-allocation error: its own `__init__`, a
    property, a static method, `__str__`, and its `__name__` reassigned."""

    def __init__(self, shape: tuple[int, ...], dtype: str) -> None:
        self.shape = shape
        self.dtype = dtype

    @property
    def _size(self) -> int:
        return math.prod(self.shape)

    @staticmethod
    def _bytes(count: int) -> str:
        return f"{count} B"

    def __str__(self) -> str:
        return f"Unable to allocate {self._bytes(self._size)} for shape {self.shape}"


ArrayAllocationError.__name__ = "MemoryError"

SUBCLASSES: dict[str, tuple[type[BaseException], tuple[object, ...]]] = {
    **{name: (kind, ()) for name, kind in DROPPING_KINDS.items()},
    "a bare subclass": (BareMemoryError, ()),
    "an array-shaped subclass": (ArrayAllocationError, ((2, 3), "float64")),
    "every write": (REFUSING_KINDS["every write"], ()),
}
"""Classes that are not `MemoryError` itself, and the arguments each constructor takes."""

LEAVING_THE_WRITE_TO_BASE = {
    "a bare subclass": SUBCLASSES["a bare subclass"],
    "an array-shaped subclass": SUBCLASSES["an array-shaped subclass"],
}
"""Subclasses that define nothing about writing a link: `BaseException` does it."""


@pytest.mark.parametrize("setter", SETTERS)
@pytest.mark.parametrize("kind", list(LEAVING_THE_WRITE_TO_BASE))
def test_a_subclass_that_leaves_the_write_to_the_base_class_is_cut_when_a_setter_call_fails(
    kind: str, setter: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    subclass, arguments = LEAVING_THE_WRITE_TO_BASE[kind]
    monkeypatch.setattr(helper_module, setter, a_call_that_cannot_be_made)
    failure = linked(subclass, *arguments)

    frameless(failure)

    assert slots_of(failure) == (None, None, None, False)


def assigns_the_three_links(error: BaseException) -> None:
    error.__cause__ = None
    error.__context__ = None
    error.__suppress_context__ = False


@pytest.mark.parametrize("kind", list(LEAVING_THE_WRITE_TO_BASE))
def test_assigning_the_links_of_a_subclass_that_leaves_the_write_to_the_base_class_builds_nothing(
    kind: str,
) -> None:
    subclass, arguments = LEAVING_THE_WRITE_TO_BASE[kind]
    failure = linked(subclass, *arguments)
    assert all(slot is not None for slot in slots_of(failure)[:3])

    reading = peak_while(assigns_the_three_links, failure, drained=True)

    assert slots_of(failure)[1:] == (None, None, False)
    assert reading == 0


@pytest.mark.parametrize("kind", list(SUBCLASSES))
def test_a_subclass_has_its_links_cut_through_base_setters_at_one_call_s_cost(kind: str) -> None:
    subclass, arguments = SUBCLASSES[kind]
    failure = linked(subclass, *arguments)
    frameless(failure)
    control = one_base_setter_call()

    reading = peak_while(frameless, linked(subclass, *arguments), drained=True)

    assert slots_of(failure) == (None, None, None, False)
    assert 0 < reading <= control, f"{reading} bytes; one base-setter call reads {control}"


@pytest.mark.parametrize("kind", [each for each in REFUSING_KINDS if each != "every write"])
def test_a_class_that_refuses_a_write_costs_one_base_setter_call_at_a_time(kind: str) -> None:
    control = one_base_setter_call()

    reading = peak_while(frameless, linked(REFUSING_KINDS[kind]), drained=True)

    assert 0 < reading <= control, f"{reading} bytes; one base-setter call reads {control}"


KEPT: list[object] = []


def keeps_a_list(error: BaseException) -> None:
    """The second instrument's control: a list that outlives the call."""
    KEPT.append([error.__cause__, error.__context__])


def kept_by(call: Callable[[BaseException], object], argument: BaseException) -> int:
    """How many blocks allocated on a line of `call`'s own file are still alive after it ran.

    The peak cannot see a block that is still alive when it is read: this counts those.
    """
    file = inspect.getsourcefile(call)
    assert file is not None
    tracer = sys.gettrace()
    with interpreter_held():
        tracemalloc.start()
        try:
            call(argument)
            sys.settrace(None)
            call(argument)
            sys.settrace(tracer)
            snapshot = tracemalloc.take_snapshot()
        finally:
            sys.settrace(tracer)
            tracemalloc.stop()
    traces = snapshot.filter_traces([tracemalloc.Filter(True, file)]).traces
    return len(traces)


def test_the_second_instrument_sees_a_kept_allocation() -> None:
    try:
        assert kept_by(keeps_a_list, tree(1)) > 0
    finally:
        KEPT.clear()


@pytest.mark.parametrize("shape", list(ALL_SHAPES))
def test_frameless_keeps_nothing(shape: str) -> None:
    assert kept_by(frameless, ALL_SHAPES[shape]()) == 0


# ---------------------------------------------------------------- beside another thread

BLOCK = 1 << 20
"""What the neighbour allocates: far more than any call here builds."""


def holds_a_block() -> None:
    KEPT.append(bytearray(BLOCK))


def drops_a_block() -> None:
    bytearray(BLOCK)


def builds_and_drops_a_page(error: BaseException) -> None:
    """A call the undrained instrument reads in thousands of bytes, past any small change."""
    del error
    bytearray(4096)


def meeting(
    neighbour: Neighbour, first: Callable[[BaseException], object] = _does_nothing
) -> Callable[[BaseException], None]:
    """A call that runs `first` and then keeps the interpreter until `neighbour` has acted or a
    while has passed. Each instrument runs its call twice; only the second, measured, run cues."""
    turns = iter((False, True))

    def call(error: BaseException) -> None:
        first(error)
        neighbour.meet(cue=next(turns))

    return call


def alone_and_beside(
    read: Callable[[Neighbour], int], act: Callable[[], object]
) -> tuple[int, int]:
    """`read`'s answer with no other thread running, and beside a neighbour that runs `act`."""
    try:
        read(Neighbour(act))  # what a first run builds once is not the reading
        alone = read(Neighbour(act))
        with allocating_beside(act) as neighbour:
            beside = read(neighbour)
            neighbour.wait_until_it_acted()
    finally:
        KEPT.clear()
    return alone, beside


@pytest.mark.parametrize(
    "slowed", ["the measured call", "the call that does nothing"], ids=["too much", "too little"]
)
def test_the_drained_instrument_reads_the_same_beside_an_allocating_thread(
    slowed: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The drained reading is a difference of two: the thread's block in the first reads too
    much, and in the second too little, below zero."""

    def read(neighbour: Neighbour) -> int:
        call = sets_the_cause_through_the_base_class
        if slowed == "the measured call":
            call = meeting(neighbour, call)
        else:
            monkeypatch.setattr(sys.modules[__name__], "_does_nothing", meeting(neighbour))
        return peak_while(call, raised(MemoryError()), drained=True)

    alone, beside = alone_and_beside(read, holds_a_block)

    assert beside == alone


@pytest.mark.parametrize("act", [drops_a_block, holds_a_block], ids=["too much", "too little"])
def test_the_undrained_instrument_reads_the_same_beside_an_allocating_thread(
    act: Callable[[], None],
) -> None:
    """A block the thread drops raises the peak; one it keeps raises the level the peak is
    measured from, and hides what the call built and freed."""

    def read(neighbour: Neighbour) -> int:
        return peak_while(meeting(neighbour, builds_and_drops_a_page), raised(MemoryError()))

    alone, beside = alone_and_beside(read, act)

    assert alone >= 4096
    assert beside == alone


def test_the_second_instrument_reads_the_same_beside_an_allocating_thread() -> None:
    """It counts by the file of the call, so this is a thread that runs a line of that file."""

    def read(neighbour: Neighbour) -> int:
        return kept_by(meeting(neighbour), tree(1))

    alone, beside = alone_and_beside(read, holds_a_block)

    assert beside == alone


@pytest.mark.parametrize("leaves", ["returns", "raises"])
@pytest.mark.parametrize("seconds", [0.005, 0.1, 0.000057])
def test_the_hold_puts_the_interval_and_the_collector_back(seconds: float, leaves: str) -> None:
    """To the microsecond: CPython truncates, so the number read and set again can lose one."""
    interval = sys.getswitchinterval()
    sys.setswitchinterval(seconds)
    before = sys.getswitchinterval()
    try:
        with contextlib.suppress(Interrupted), interpreter_held():
            assert not gc.isenabled()
            if leaves == "raises":
                raise Interrupted("out of the block")

        assert (sys.getswitchinterval(), gc.isenabled()) == (before, True)
    finally:
        sys.setswitchinterval(interval)


def test_the_hold_leaves_a_collector_that_was_off_as_it_was() -> None:
    gc.disable()
    try:
        with interpreter_held():
            pass

        assert not gc.isenabled()
    finally:
        gc.enable()


def test_the_longest_reading_ends_before_a_waiting_thread_asks() -> None:
    """At or past the interval, a reading with a neighbour in it would pass the clock."""
    assert held_interpreter.LONGEST_READING_SECONDS < held_interpreter.HELD_SECONDS


def test_the_hold_fails_a_reading_that_outlasts_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(held_interpreter, "LONGEST_READING_SECONDS", 0.0)

    with pytest.raises(AssertionError, match="proves nothing"), interpreter_held():
        pass


# ---------------------------------------------------------------- the first call

FRESH = """
import sys
import tracemalloc

from fastapi_better_auth._internal.frameless import frameless


def noop(error):
    return error


def probe(error, call):
    tracemalloc.reset_peak()
    before = tracemalloc.get_traced_memory()[0]
    call(error)
    current, peak = tracemalloc.get_traced_memory()
    return peak - before


def deep(depth, error):
    if depth:
        return deep(depth - 1, error)
    control = probe(error, noop)
    return control, probe(error, frameless)


noop(None)
error = MemoryError()
tracemalloc.start()
sys.settrace(None)
tracemalloc.get_traced_memory()
control, measured = deep(int(sys.argv[1]), error)
print(control, measured)
"""

FREE_FRAMES = 200
"""CPython 3.10 keeps up to this many finished frames ready for reuse (`PyFrame_MAXFREELIST`)."""


def test_the_first_call_the_module_makes_itself_allocates_nothing() -> None:
    """In an interpreter that has only imported the module, with more calls open than 3.10 keeps
    ready-made frames, the first call to `frameless` allocates no more than a call to a function
    that has already run once. Without the module's own first call, that call has to allocate its
    frame on 3.10; on 3.13 frames are not allocated one by one, so it reads the same either way.

    A child process, because the point is what the first call in a process costs.
    """
    clean = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("COV_CORE", "COVERAGE"))
    }

    done = subprocess.run(
        [sys.executable, "-I", "-c", FRESH, str(FREE_FRAMES + 100)],
        capture_output=True,
        text=True,
        env=clean,
        timeout=120,
        check=False,
    )

    assert done.returncode == 0, done.stderr
    control, measured = (int(word) for word in done.stdout.split())
    assert measured <= control, f"the first call allocated {measured - control} bytes more"
