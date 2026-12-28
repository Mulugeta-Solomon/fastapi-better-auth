"""Which functions of `src/` write a line, themselves or through another, and where one is called
inside an `except`.

While a handler runs, `sys.exc_info()` gives a log handler the error in flight, and through its
traceback the frames that error passed. So a line is written after the `except`, from what was noted
in it. `test_log_writers.py` holds `src/` to that.

A name is followed to the function it means: one of the same module, or one imported from another
module of this package. An attribute is followed by its name alone, whatever object it is called on,
so one that shares its name with a function that writes a line counts as that one. A function that is
handed on, to be called elsewhere, is not followed.
"""

from __future__ import annotations

import ast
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

    def in_handlers(self) -> list[tuple[str, str, str]]:
        """Module, function and call, for each line that is written while an error is handled."""
        found: list[tuple[str, str, str]] = []
        for module in self._modules:
            for name, bodies in module.functions.items():
                handlers = [
                    node
                    for body in bodies
                    for statement in body.body
                    for node in _runs(statement)
                    if isinstance(node, ast.ExceptHandler)
                ]
                found += [
                    (module.name, name, ast.unparse(call.func))
                    for handler in handlers
                    for call in _calls(handler.body)
                    if self.writes(call, module)
                ]
        return sorted(set(found))
