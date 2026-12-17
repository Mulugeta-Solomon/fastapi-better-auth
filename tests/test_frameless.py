"""`frameless`: a `MemoryError` is cut loose from what is beneath, and nothing is built doing it.

After the call the failure has no traceback, no cause and no context, and `__suppress_context__` is
`False`, whatever was linked to it: no chain, chains Python made, a cause and a context that
differ, an error raised `from None` beneath, a linked group, a linked error whose class refuses
writes.

"Nothing is built" is measured with `tracemalloc`: from the moment the peak is reset to the moment
it is read, the only code that runs is the call, so any allocation it makes, freed or kept, raises
the peak. The instrument is proved first, on a twin that builds one tuple.
"""

from __future__ import annotations

import ast
import inspect
import os
import subprocess
import sys
import textwrap
import tracemalloc
from collections.abc import Callable

import pytest
from exceptiongroup import ExceptionGroup

from fastapi_better_auth._internal.containment import GROUP_TYPES
from fastapi_better_auth._internal.frameless import frameless
from tests.memory_sites import refusing_the_write_of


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


WRITTEN: dict[str, dict[str, object]] = {
    "__traceback__": {"__cause__": None, "__context__": None, "__suppress_context__": False},
    "__cause__": {"__traceback__": None, "__context__": None},
    # The flag is reset right after the context write, which this refusal skips: it keeps the
    # `True` that the cause write left.
    "__context__": {"__traceback__": None, "__cause__": None, "__suppress_context__": True},
    "__suppress_context__": {"__traceback__": None, "__cause__": None, "__context__": None},
}
"""For each write the class refuses, the attributes the helper still writes and their values."""


@pytest.mark.parametrize(
    "refusal", [AttributeError, TypeError, RuntimeError], ids=lambda c: c.__name__
)
@pytest.mark.parametrize("refused", list(WRITTEN))
def test_frameless_makes_each_write_the_class_does_not_refuse(
    refused: str, refusal: type[Exception]
) -> None:
    failure = raised(refusing_the_write_of(refused, refusal)("refuses"))
    failure.armed = False  # pyright: ignore[reportAttributeAccessIssue]
    failure.__cause__ = raised(LookupError("the cause"))
    failure.__context__ = raised(OSError("the context"))
    failure.armed = True  # pyright: ignore[reportAttributeAccessIssue]

    frameless(failure)

    made = {name: getattr(failure, name) for name in WRITTEN[refused]}
    assert made == WRITTEN[refused]


class Locked(Exception):
    """An error whose class refuses the write of `__traceback__`."""

    __traceback__ = property(lambda self: None)  # pyright: ignore[reportAssignmentType]


def test_an_error_with_no_links_loses_its_frames() -> None:
    error = raised(MemoryError())

    frameless(error)

    assert (error.__traceback__, error.__cause__, error.__context__) == (None, None, None)


# ---------------------------------------------------------------- nothing is built


def peak_while(call: Callable[[BaseException], object], argument: BaseException) -> int:
    """Bytes above the level at the start that `call(argument)` reached; 0 when it built nothing.

    The first call frees whatever it cuts, so the measured one frees nothing, and anything it
    builds is gone by the time it returns: the peak then stands above the current level. The peak
    is reset just before the call and read just after it (`get_traced_memory` reads before it
    builds its answer).
    """
    tracing = tracemalloc.is_tracing()
    tracer = sys.gettrace()
    if not tracing:
        tracemalloc.start()
    try:
        call(argument)
        sys.settrace(None)  # a coverage tracer records each line run, and that is not the call's
        tracemalloc.reset_peak()
        call(argument)
        current, peak = tracemalloc.get_traced_memory()
    finally:
        sys.settrace(tracer)
        if not tracing:
            tracemalloc.stop()
    return peak - current


def builds_a_list(error: BaseException) -> object:
    """The instrument's control: one list of the error's links. (A small tuple can come from
    CPython's free list without an allocation, which is why the body is also read below.)"""
    return [error.__cause__, error.__context__]


def test_the_instrument_sees_an_allocation() -> None:
    assert peak_while(builds_a_list, tree(2)) > 0


def test_the_helper_s_body_is_three_tries_of_attribute_writes_and_no_call() -> None:
    (function,) = ast.parse(textwrap.dedent(inspect.getsource(frameless))).body
    assert isinstance(function, ast.FunctionDef)
    statements = [
        each
        for each in function.body
        if not (isinstance(each, ast.Expr) and isinstance(each.value, ast.Constant))
    ]
    assert all(isinstance(each, ast.Try) for each in statements)
    tries = [each for each in statements if isinstance(each, ast.Try)]

    writes = [
        [
            (target.attr, ast.literal_eval(each.value))
            for each in guard.body
            if isinstance(each, ast.Assign)
            for target in each.targets
            if isinstance(target, ast.Attribute) and _is_failure(target.value)
        ]
        for guard in tries
    ]
    handlers = [
        [
            (
                isinstance(handler.type, ast.Name) and handler.type.id,
                [type(s) for s in handler.body],
            )
            for handler in guard.handlers
        ]
        for guard in tries
    ]
    anything_else = sorted(
        {
            type(node).__name__
            for statement in statements
            for node in ast.walk(statement)
            if isinstance(node, (ast.Call, ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Lambda))
        }
    )

    assert writes == [
        [("__traceback__", None)],
        [("__cause__", None)],
        [("__context__", None), ("__suppress_context__", False)],
    ]
    assert [len(guard.body) for guard in tries] == [1, 1, 2]
    assert handlers == [[("Exception", [ast.Pass])]] * 3
    assert anything_else == []


def _is_failure(node: ast.expr) -> bool:
    return isinstance(node, ast.Name) and node.id == "failure"


ALL_SHAPES = {**SHAPES, **GROUP_SHAPES, **CUT_SHAPES}


@pytest.mark.parametrize("shape", list(ALL_SHAPES))
def test_frameless_allocates_nothing(shape: str) -> None:
    assert peak_while(frameless, ALL_SHAPES[shape]()) == 0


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
