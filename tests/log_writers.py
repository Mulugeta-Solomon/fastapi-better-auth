"""Which functions of `src/` write a line, themselves or through another, and where one is called
with an error in flight.

`sys.exc_info()` gives a log handler the error in flight, and through its traceback the frames that
error passed. There can be one in an `except` and a `finally`, in `__exit__` and `__aexit__`, and in
a `@contextmanager` after its `yield`. So a line is written after those, from what was noted there.
`test_log_writers.py` holds `src/` to that.

A name is followed to the function it means: one of the same module, or one imported from another
module of this package. An attribute is followed by its name alone, whatever object it is called on,
so one that shares its name with a function that writes a line counts as that one. A function that is
handed on, to be called elsewhere, is not followed.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from tests.log_hygiene import LEVELS, LOGGER_BINDING

Function = ast.FunctionDef | ast.AsyncFunctionDef
Place = tuple[str, str]
"""A module and a function in it."""


@dataclass
class Module:
    """One module: its functions and methods by name, and what its imports mean."""

    name: str
    functions: dict[str, list[Function]] = field(default_factory=dict[str, list[Function]])
    imported: dict[str, Place] = field(default_factory=dict[str, Place])


def read_module(tree: ast.Module, name: str) -> Module:
    module = Module(name)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            module.functions.setdefault(node.name, []).append(node)
        elif isinstance(node, ast.ImportFrom) and node.module:
            source = node.module.rpartition(".")[2]
            for alias in node.names:
                module.imported[alias.asname or alias.name] = (source, alias.name)
    return module


def _runs(node: ast.AST) -> Iterator[ast.AST]:
    """`node` and what runs with it: a function made there runs when somebody calls it."""
    yield node
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        return
    for child in ast.iter_child_nodes(node):
        yield from _runs(child)


def _calls(statements: Iterable[ast.stmt]) -> Iterator[ast.Call]:
    for statement in statements:
        for node in _runs(statement):
            if isinstance(node, ast.Call):
                yield node


def _is_a_line(call: ast.Call) -> bool:
    return (
        isinstance(call.func, ast.Attribute)
        and call.func.attr in LEVELS
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id == LOGGER_BINDING
    )


EXITS = frozenset({"__exit__", "__aexit__"})
CONTEXT_MANAGERS = frozenset({"contextmanager", "asynccontextmanager"})


def _with_an_error_in_flight(function: Function) -> list[ast.Call]:
    """The calls of `function` that can run while `sys.exc_info()` has an error, each once."""
    calls = list(_calls(function.body))
    if function.name in EXITS:
        return calls
    beneath = [node for statement in function.body for node in _runs(statement)]
    found = {
        id(call)
        for node in beneath
        for statements in (
            node.body if isinstance(node, ast.ExceptHandler) else [],
            node.finalbody if isinstance(node, ast.Try) else [],
        )
        for call in _calls(statements)
    }
    if _is_a_context_manager(function):
        # The error of the `with` block is thrown in at the `yield`, and stays in flight in the
        # frame that threw it: also for what stands after an `except` that caught it here.
        given = min(
            _place(node) for node in beneath if isinstance(node, (ast.Yield, ast.YieldFrom))
        )
        found |= {id(call) for call in calls if _place(call) > given}
    return [call for call in calls if id(call) in found]


def _place(node: ast.expr) -> tuple[int, int]:
    return node.lineno, node.col_offset


def _is_a_context_manager(function: Function) -> bool:
    return any(
        ast.unparse(decorator).rpartition(".")[2] in CONTEXT_MANAGERS
        for decorator in function.decorator_list
    )


class Writers:
    """The functions that write a line, over all of the modules given."""

    def __init__(self, modules: Iterable[tuple[ast.Module, str]]) -> None:
        self._modules = [read_module(tree, name) for tree, name in modules]
        self._found: set[Place] = set()
        while True:
            more = {
                (module.name, name)
                for module in self._modules
                for name, bodies in module.functions.items()
                if (module.name, name) not in self._found
                and any(self.writes(call, module) for body in bodies for call in _calls(body.body))
            }
            if not more:
                break
            self._found |= more

    def writes(self, call: ast.Call, module: Module) -> bool:
        """Whether this call writes a line, or runs a function that does."""
        if _is_a_line(call):
            return True
        if isinstance(call.func, ast.Attribute):
            return any((each.name, call.func.attr) in self._found for each in self._modules)
        if not isinstance(call.func, ast.Name):
            return False
        name = call.func.id
        meant = (module.name, name) if name in module.functions else module.imported.get(name)
        return meant in self._found

    def in_flight(self) -> Counter[tuple[str, str, str]]:
        """Module, function and call of each line that is written where an error can be in flight, and
        how many times that call stands there."""
        return Counter(
            (module.name, name, ast.unparse(call.func))
            for module in self._modules
            for name, bodies in module.functions.items()
            for body in bodies
            for call in _with_an_error_in_flight(body)
            if self.writes(call, module)
        )
