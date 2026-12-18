"""`frameless`: a `MemoryError` is cut loose from what is beneath, and nothing is built doing it.

After the call the failure has no traceback, no cause and no context, and `__suppress_context__` is
`False`, whatever was linked to it: no chain, chains Python made, a cause and a context that
differ, an error raised `from None` beneath, a linked group, a linked error whose class refuses
writes. The traceback is cleared through `BaseException` itself. The links are assigned only when
the failure's class writes them as `BaseException` does; any other class has them written through
`BaseException`'s own setters, and its own setter is not run. The same outcome holds for a class
that refuses a write, in the eighteen ways of `REFUSING_KINDS`, and for one that takes a write
without making it, in the four ways of `DROPPING_KINDS`. The slots of such a failure are read
through `BaseException` (`slots_of`), never through the instance.

"Nothing is built" is measured with `tracemalloc`: from the moment the peak is reset to the moment
it is read, the only code that runs is the call, so any allocation it makes, freed or kept, raises
the peak. With `drained` the free lists the interpreter hands small tuples from are emptied first,
so a call that needs a tuple has to build one. The instrument is proved first, on a twin that
builds one tuple and on a call that needs one. A plain class builds nothing, also the first time
the helper sees it; a class the helper does not assign through costs one base-setter call at a
time.
"""

from __future__ import annotations

import ast
import gc
import inspect
import math
import os
import subprocess
import sys
import textwrap
import tracemalloc
from collections.abc import Callable

import pytest
from exceptiongroup import ExceptionGroup

import fastapi_better_auth._internal.frameless as helper_module
from fastapi_better_auth._internal.containment import GROUP_TYPES
from fastapi_better_auth._internal.frameless import frameless
from tests.memory_sites import (
    DROPPING_KINDS,
    REFUSING_KINDS,
    DeletingByItsOwnDelattr,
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


def tree(depth: int, label: str = "t") -> BaseException:
    """A full binary tree of raised errors, every cause and every context a distinct error."""
    node = raised(ValueError(label))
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
    first, second = raised(ValueError("first")), raised(ValueError("second"))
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
    "a full tree, one link deep": lambda: tree(1),
    "a full tree, three links deep": lambda: tree(3),
    "a full tree, nine links deep": lambda: tree(9),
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


@pytest.mark.parametrize(
    ("setter", "refused", "kept"),
    [
        ("_SET_CAUSE", "__cause__", (None, "kept", None, False)),
        ("_SET_CONTEXT", "__context__", (None, None, "kept", True)),
        ("_SET_SUPPRESS_CONTEXT", "__suppress_context__", (None, None, None, True)),
    ],
)
def test_frameless_returns_when_a_fallback_write_fails(
    setter: str,
    refused: str,
    kept: tuple[object, ...],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing(error: BaseException, value: object) -> None:
        raise MemoryError("the call could not be made")

    monkeypatch.setattr(helper_module, setter, failing)
    failure = linked(refusing_the_write_of(refused, AttributeError))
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


def test_frameless_returns_when_the_class_s_setter_would_raise_no_exception() -> None:
    class Interrupting(MemoryError):
        def __setattr__(self, attribute: str, value: object) -> None:
            raise Interrupted(attribute)

    failure = linked(Interrupting)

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
    call: Callable[[BaseException], object],
    argument: BaseException,
    *,
    drained: bool = False,
    warm: BaseException | None = None,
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

    With `warm`, the first call is `call(warm)`, so the measured call is the first that sees
    `argument` and its class, and it frees what it cuts: the traceback of `argument`, and its
    cause and context with everything only they hold. Those were all allocated before tracing
    started, so freeing them leaves the traced level where it was, and anything the call builds
    after them still raises the peak. Were they traced, their freeing could make room under the
    peak for an allocation that then went unseen, so `warm` is refused while tracing is already
    on.
    """
    if warm is not None and tracemalloc.is_tracing():
        raise RuntimeError("with `warm`, start no tracing before the call: the argument is traced")
    if drained:
        return _drained_peak(call, argument, warm) - _drained_peak(_does_nothing, argument, warm)
    tracing = tracemalloc.is_tracing()
    tracer = sys.gettrace()
    if not tracing:
        tracemalloc.start()
    try:
        call(argument if warm is None else warm)
        sys.settrace(None)  # a coverage tracer records each line run, and that is not the call's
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


def _drained_peak(
    call: Callable[[BaseException], object],
    argument: BaseException,
    warm: BaseException | None = None,
) -> int:
    """The peak above the level at the start while `call(argument)` ran, free lists drained.

    The first call is `call(warm)` when `warm` is given. The garbage collector is off from before
    the drain until after the reading.
    """
    tracing = tracemalloc.is_tracing()
    tracer = sys.gettrace()
    collecting = gc.isenabled()
    gc.disable()
    if not tracing:
        tracemalloc.start()
    try:
        call(argument if warm is None else warm)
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
        if collecting:
            gc.enable()
    del kept
    return peak - before[0]


def builds_a_list(error: BaseException) -> object:
    """The instrument's control: one list of the error's links. (A small tuple can come from
    CPython's free list without an allocation, which is why the body is also read below.)"""
    return [error.__cause__, error.__context__]


def test_the_instrument_sees_an_allocation() -> None:
    assert peak_while(builds_a_list, tree(2)) > 0


def test_the_instrument_refuses_warm_while_tracing() -> None:
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        with pytest.raises(RuntimeError, match="start no tracing"):
            peak_while(frameless, raised(MemoryError()), drained=True, warm=raised(MemoryError()))
    finally:
        if not tracing:
            tracemalloc.stop()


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


def _passing_on_exception(guard: ast.stmt) -> ast.Try:
    """`guard` as a `try` with one handler, `except Exception: pass`, and no `else` or `finally`."""
    assert isinstance(guard, ast.Try)
    assert not guard.orelse and not guard.finalbody and len(guard.handlers) == 1
    (handler,) = guard.handlers
    assert _is_name(handler.type, "Exception") and handler.name is None
    assert [type(each) for each in handler.body] == [ast.Pass]
    return guard


def _identity_tests(test: ast.expr) -> list[tuple[str, str]]:
    """`kind.<name> is <constant>` for each operand of the `and` `test`, as `(name, constant)`."""
    assert isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And)
    found: list[tuple[str, str]] = []
    for each in test.values:
        assert isinstance(each, ast.Compare) and len(each.ops) == 1
        assert isinstance(each.ops[0], ast.Is) and len(each.comparators) == 1
        (constant,) = each.comparators
        assert isinstance(each.left, ast.Attribute) and _is_name(each.left.value, "kind")
        assert isinstance(constant, ast.Name)
        found.append((each.left.attr, constant.id))
    return found


def _type_of_failure(statement: ast.stmt) -> ast.Call:
    """`kind = type(failure)`, and its call."""
    assert isinstance(statement, ast.Assign) and len(statement.targets) == 1
    assert _is_name(statement.targets[0], "kind")
    value = statement.value
    assert isinstance(value, ast.Call) and _is_name(value.func, "type") and not value.keywords
    assert len(value.args) == 1 and _is_name(value.args[0], "failure")
    return value


CLASS_TEST = [
    ("__setattr__", "_SETATTR"),
    ("__delattr__", "_DELATTR"),
    ("__cause__", "_CAUSE"),
    ("__context__", "_CONTEXT"),
    ("__suppress_context__", "_SUPPRESS_CONTEXT"),
]
"""The class test's identity comparisons, in the order of the source."""


def test_the_class_test_compares_with_base_exception_s_own_objects() -> None:
    expected: dict[str, object] = {
        "_SETATTR": BaseException.__setattr__,
        "_DELATTR": BaseException.__delattr__,
        "_CAUSE": BaseException.__dict__["__cause__"],
        "_CONTEXT": BaseException.__dict__["__context__"],
        "_SUPPRESS_CONTEXT": BaseException.__dict__["__suppress_context__"],
    }
    wrong = [
        name for name, value in expected.items() if getattr(helper_module, name, None) is not value
    ]
    assert wrong == []
    for setter, descriptor in (
        ("_SET_CAUSE", "_CAUSE"),
        ("_SET_CONTEXT", "_CONTEXT"),
        ("_SET_SUPPRESS_CONTEXT", "_SUPPRESS_CONTEXT"),
    ):
        bound = getattr(helper_module, setter)
        assert bound.__name__ == "__set__" and bound.__self__ is expected[descriptor]


def test_the_helper_s_body_is_one_call_a_guarded_class_test_and_two_tries_of_base_setters() -> None:
    (function,) = ast.parse(textwrap.dedent(inspect.getsource(frameless))).body
    assert isinstance(function, ast.FunctionDef)
    statements = [
        each
        for each in function.body
        if not (isinstance(each, ast.Expr) and isinstance(each.value, ast.Constant))
    ]
    assert len(statements) == 4
    first, guarded, *fallbacks = statements
    assert isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
    call = first.value
    assert isinstance(call.func, ast.Attribute) and call.func.attr == "with_traceback"
    assert _is_name(call.func.value, "BaseException") and not call.keywords
    assert len(call.args) == 2 and _is_name(call.args[0], "failure")
    assert isinstance(call.args[1], ast.Constant) and call.args[1].value is None

    reading, check = _passing_on_exception(guarded).body
    kind = _type_of_failure(reading)
    assert isinstance(check, ast.If) and not check.orelse
    assert _identity_tests(check.test) == CLASS_TEST
    *writes, leaving = check.body
    assert _attribute_writes(writes) == [
        ("__cause__", None),
        ("__context__", None),
        ("__suppress_context__", False),
    ]
    assert isinstance(leaving, ast.Return) and leaving.value is None

    assert [_setter_calls(_passing_on_exception(guard).body) for guard in fallbacks] == [
        [("_SET_CAUSE", None)],
        [("_SET_CONTEXT", None), ("_SET_SUPPRESS_CONTEXT", False)],
    ]
    outside = [
        node
        for statement in (first, guarded)
        for node in ast.walk(statement)
        if isinstance(node, ast.Call)
    ]
    assert outside == [call, kind]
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


NOT_PLAIN: dict[str, type[BaseException]] = {
    **DROPPING_KINDS,
    "only __delattr__": DeletingByItsOwnDelattr,
    "every write": REFUSING_KINDS["every write"],
}
"""Classes the helper does not assign through: each of them costs it base-setter calls."""


@pytest.mark.parametrize("kind", list(NOT_PLAIN))
def test_a_class_that_is_not_plain_costs_one_base_setter_call_at_a_time(kind: str) -> None:
    control = one_base_setter_call()

    reading = peak_while(frameless, linked(NOT_PLAIN[kind]), drained=True)

    assert 0 < reading <= control, f"{reading} bytes; one base-setter call reads {control}"


@pytest.mark.parametrize("kind", [each for each in REFUSING_KINDS if each != "every write"])
def test_a_class_that_refuses_a_write_costs_no_more_than_one_base_setter_call(kind: str) -> None:
    control = one_base_setter_call()

    reading = peak_while(frameless, linked(REFUSING_KINDS[kind]), drained=True)

    assert reading <= control, f"{reading} bytes; one base-setter call reads {control}"


def test_a_class_with_its_own_traceback_property_builds_nothing() -> None:
    # The property is on `__traceback__`, which is cleared through `BaseException`: the class
    # writes the three links as `BaseException` does, so they are assigned.
    failure = linked(REFUSING_KINDS["__traceback__ by a property"])

    assert peak_while(frameless, failure, drained=True) == 0


def a_bare_subclass() -> type[MemoryError]:
    """A new subclass of `MemoryError` that defines nothing."""

    class Bare(MemoryError):
        pass

    return Bare


def an_array_shaped_subclass() -> type[MemoryError]:
    """A new subclass shaped like a third-party array-allocation error: its own `__init__`, a
    property, a static method, `__str__`, and its `__name__` reassigned."""

    class ArrayAllocationError(MemoryError):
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
    return ArrayAllocationError


PLAIN_SUBCLASSES: dict[str, tuple[Callable[[], type[MemoryError]], tuple[object, ...]]] = {
    "a bare subclass": (a_bare_subclass, ()),
    "an array-shaped subclass": (an_array_shaped_subclass, ((2, 3), "float64")),
}
"""A maker of a new class each call, and the arguments its constructor takes."""


@pytest.mark.parametrize("kind", list(PLAIN_SUBCLASSES))
def test_a_plain_subclass_builds_nothing(kind: str) -> None:
    make, arguments = PLAIN_SUBCLASSES[kind]

    assert peak_while(frameless, linked(make(), *arguments), drained=True) == 0


@pytest.mark.parametrize("kind", list(PLAIN_SUBCLASSES))
def test_a_plain_subclass_the_helper_has_never_seen_builds_nothing(kind: str) -> None:
    make, arguments = PLAIN_SUBCLASSES[kind]
    failure = linked(make(), *arguments)

    assert peak_while(frameless, failure, drained=True, warm=linked(MemoryError)) == 0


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


# ---------------------------------------------------------------- the first call

FRESH = """
import gc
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


def drained_probe(error, call):
    # The small-tuple free lists are emptied first, so a call that needs a tuple builds one; the
    # tuple `before` is kept, or it would go back to a free list and feed the call.
    kept = [[tuple([i] * size) for i in range(6000)] for size in (1, 2, 3, 4)]
    tracemalloc.reset_peak()
    before = tracemalloc.get_traced_memory()
    call(error)
    current, peak = tracemalloc.get_traced_memory()
    del kept
    return peak - before[0]


def deep(depth, error, unseen):
    if depth:
        return deep(depth - 1, error, unseen)
    control = probe(error, noop)
    measured = probe(error, frameless)
    gc.disable()
    unseen_control = drained_probe(unseen, noop)
    return control, measured, unseen_control, drained_probe(unseen, frameless)


class Unseen(MemoryError):
    pass


noop(None)
error = MemoryError()
unseen = Unseen()
tracemalloc.start()
sys.settrace(None)
tracemalloc.get_traced_memory()
print(*deep(int(sys.argv[1]), error, unseen))
"""

FREE_FRAMES = 200
"""CPython 3.10 keeps up to this many finished frames ready for reuse (`PyFrame_MAXFREELIST`)."""


def test_the_first_call_the_module_makes_itself_allocates_nothing() -> None:
    """In an interpreter that has only imported the module, with more calls open than 3.10 keeps
    ready-made frames, the first call to `frameless` allocates no more than a call to a function
    that has already run once. Without the module's own first call, that call has to allocate its
    frame on 3.10; on 3.13 frames are not allocated one by one, so it reads the same either way.
    The next call, on an instance of a plain subclass the child defines and the helper has not
    seen, is measured with the small-tuple free lists emptied, so a setter call would have to
    build its tuple: it allocates no more than a call to the same do-nothing function measured
    the same way.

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
    control, measured, unseen_control, unseen = (int(word) for word in done.stdout.split())
    assert measured <= control, f"the first call allocated {measured - control} bytes more"
    assert unseen <= unseen_control, (
        f"the first call on a class the helper had not seen allocated {unseen - unseen_control}"
        " bytes more"
    )
