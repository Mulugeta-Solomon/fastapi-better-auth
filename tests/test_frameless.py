"""`frameless`: every error a `MemoryError` links to loses its frames, and nothing is built doing it.

The shapes are the ones the walk has to get right: a full tree of distinct causes and contexts
deeper than the bound, the chains Python makes when one error is raised while another is handled,
a cycle of causes, and a context chain under a different cause. For each, an error reachable in
fewer than `LINK_DEPTH` links keeps its message and its links, every reachable error loses its
traceback, and an error reached at `LINK_DEPTH` links has both links cut.

"Nothing is built" is measured with `tracemalloc`: from the moment the peak is reset to the moment
it is read, the only code that runs is the walk, so any allocation it makes, freed or kept, raises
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
from collections.abc import Callable, Iterator

import pytest

from fastapi_better_auth._internal.frameless import LINK_DEPTH, frameless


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


SHAPES: dict[str, Callable[[], BaseException]] = {
    "a lone error": lambda: raised(MemoryError()),
    "a full tree, one link deep": lambda: tree(1),
    "a full tree, three links deep": lambda: tree(3),
    "a full tree, at the bound": lambda: tree(LINK_DEPTH),
    "a full tree, past the bound": lambda: tree(LINK_DEPTH + 1),
    "a chain Python made, three long": lambda: python_chain(3),
    "a chain Python made, at the bound": lambda: python_chain(LINK_DEPTH + 1),
    "a chain Python made, past the bound": lambda: python_chain(LINK_DEPTH + 5),
    "a cycle of causes": cause_cycle,
    "a context chain under a different cause": context_chain_under_a_cause,
}


def reached(top: BaseException) -> Iterator[tuple[int, BaseException]]:
    """Every `(links from the top, error)` pair, up to `LINK_DEPTH` links, by every route."""
    pending: list[tuple[int, BaseException]] = [(0, top)]
    while pending:
        depth, error = pending.pop()
        yield depth, error
        if depth < LINK_DEPTH:
            pending.extend(
                (depth + 1, linked)
                for linked in (error.__cause__, error.__context__)
                if linked is not None
            )


def snapshot(top: BaseException) -> dict[int, tuple[BaseException, int, bool, str]]:
    """What each reachable error is before the walk: itself, the shallowest depth it is reached
    at, whether it is reached at the bound, and its message."""
    seen: dict[int, tuple[BaseException, int, bool, str]] = {}
    for depth, error in reached(top):
        before = seen.get(id(error))
        shallowest = depth if before is None else min(depth, before[1])
        at_bound = depth == LINK_DEPTH or (before is not None and before[2])
        seen[id(error)] = (error, shallowest, at_bound, str(error))
    return seen


@pytest.mark.parametrize("shape", list(SHAPES))
def test_every_linked_error_loses_its_frames_and_keeps_its_message_and_links(shape: str) -> None:
    top = SHAPES[shape]()
    before = snapshot(top)
    links = {key: (error.__cause__, error.__context__) for key, (error, *_) in before.items()}
    suppressed = {key: error.__suppress_context__ for key, (error, *_) in before.items()}
    assert any(error.__traceback__ is not None for error, *_ in before.values())

    frameless(top)

    framed = [str(error) for error, *_ in before.values() if error.__traceback__ is not None]
    renamed = [text for error, _, _, text in before.values() if str(error) != text]
    kept = {
        key: (error.__cause__, error.__context__) == links[key]
        and error.__suppress_context__ == suppressed[key]
        for key, (error, _, at_bound, _) in before.items()
        if not at_bound
    }
    cut = [
        (error.__cause__, error.__context__) == (None, None)
        for error, _, at_bound, _ in before.values()
        if at_bound
    ]
    assert (framed, renamed) == ([], [])
    assert all(kept.values())
    assert all(cut)


def test_a_shape_past_the_bound_is_cut_there_and_nowhere_else() -> None:
    top = python_chain(LINK_DEPTH + 5)

    frameless(top)

    contexts = 0
    current = top
    while current.__context__ is not None:
        contexts += 1
        current = current.__context__
    assert contexts == LINK_DEPTH
    assert (current.__cause__, current.__context__) == (None, None)
    assert max(depth for depth, _ in reached(top)) == LINK_DEPTH


def test_an_error_with_no_links_loses_its_frames() -> None:
    error = raised(MemoryError())

    frameless(error)

    assert (error.__traceback__, error.__cause__, error.__context__) == (None, None, None)


# ---------------------------------------------------------------- nothing is built


def peak_while(call: Callable[[BaseException], object], argument: BaseException) -> int:
    """Bytes above the level at the start that `call(argument)` reached; 0 when it built nothing.

    The first call frees whatever the walk cuts, so the measured one frees nothing, and anything
    it builds is gone by the time it returns: the peak then stands above the current level. The
    peak is reset just before the call and read just after it (`get_traced_memory` reads before
    it builds its answer).
    """
    tracing = tracemalloc.is_tracing()
    tracer = sys.gettrace()
    if not tracing:
        tracemalloc.start()
    try:
        call(argument)
        sys.settrace(None)  # a coverage tracer records each line run, and that is not the walk's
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


BUILDING = (
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.JoinedStr,
    ast.Lambda,
    ast.Call,
    ast.FunctionDef,
    ast.LShift,
    ast.RShift,
)
"""What the walk may not contain: a container, a comprehension, an f-string, a closure, a call
(`range` included), and the shifts that allocate on 3.10."""


def test_the_walk_s_body_builds_nothing_by_its_shape() -> None:
    (function,) = ast.parse(textwrap.dedent(inspect.getsource(frameless))).body
    assert isinstance(function, ast.FunctionDef)

    found = sorted(
        {
            type(node).__name__
            for statement in function.body
            for node in ast.walk(statement)
            if isinstance(node, BUILDING)
        }
    )

    assert found == []


@pytest.mark.parametrize("shape", list(SHAPES))
def test_the_walk_allocates_nothing(shape: str) -> None:
    assert peak_while(frameless, SHAPES[shape]()) == 0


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


@pytest.mark.parametrize("shape", list(SHAPES))
def test_the_walk_keeps_nothing(shape: str) -> None:
    assert kept_by(frameless, SHAPES[shape]()) == 0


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
