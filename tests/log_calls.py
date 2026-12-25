"""Every log call in `src/`, read by its syntax tree: which function makes it, and what guards it.

A call is guarded when it is written inside `with best_effort:`, the one place that drops what a
deployment's log filter or handler raises. The block may hold log calls, and an `if` that chooses
between them and calls nothing: whatever else stood there would have its own errors dropped too.
`test_log_calls.py` holds `src/` to it, and `test_log_changes_no_answer.py` reads the function and
the lines a record must name.
"""

from __future__ import annotations

import ast
import pathlib
from collections.abc import Iterator
from dataclasses import dataclass

from tests.log_hygiene import LEVELS, LOGGER_BINDING, LogSite, collect_log_sites, src_files

GUARD = "best_effort"
"""The guard's name, and the name of the module in `_internal` that has it."""


@dataclass(frozen=True)
class LogCall:
    """One log call: its site, where it is, and whether `with best_effort:` is around it."""

    site: LogSite
    path: pathlib.Path
    function: str
    first_line: int
    last_line: int
    guarded: bool
    gives_an_error: bool

    @property
    def place(self) -> str:
        return f"{self.path.name}:{self.first_line} ({self.function})"


def _is_log_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in LEVELS
    )


def _is_guard(statement: ast.With) -> bool:
    return any(
        isinstance(item.context_expr, ast.Name) and item.context_expr.id == GUARD
        for item in statement.items
    )


def _imports_the_guard(tree: ast.Module) -> bool:
    """At module level and under its own name, so that the name in a `with` is the guard's."""
    return any(
        isinstance(statement, ast.ImportFrom)
        and (statement.module or "").rpartition(".")[2] == GUARD
        and any(alias.name == GUARD and alias.asname is None for alias in statement.names)
        for statement in tree.body
    )


def calls_in(tree: ast.Module, path: pathlib.Path) -> list[LogCall]:
    found: list[LogCall] = []
    known = _imports_the_guard(tree)

    def visit(node: ast.AST, function: str, guarded: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # A function made inside the block is called whenever its caller likes.
            function, guarded = node.name, False
        elif isinstance(node, ast.Lambda):
            function, guarded = "<lambda>", False
        elif isinstance(node, ast.With) and known and _is_guard(node):
            for each in node.body:
                visit(each, function, True)
            return
        elif isinstance(node, ast.Call) and _is_log_call(node):
            (site,) = collect_log_sites(ast.Module([ast.Expr(_alone(node))], []), path.stem)
            last = node.end_lineno or node.lineno
            gives = site.level == "exception" or any(k.arg == "exc_info" for k in node.keywords)
            found.append(LogCall(site, path, function, node.lineno, last, guarded, gives))
        for child in ast.iter_child_nodes(node):
            visit(child, function, guarded)

    visit(tree, "<module>", False)
    return found


def _alone(call: ast.Call) -> ast.Call:
    """The call without what its arguments call, so that one site is read from it."""
    return ast.Call(func=call.func, args=call.args[:1], keywords=[])


def log_calls() -> list[LogCall]:
    return [
        call
        for path in src_files()
        for call in calls_in(ast.parse(path.read_text(encoding="utf-8")), path)
    ]


def _only_log_calls(statements: list[ast.stmt]) -> bool:
    return all(
        (isinstance(each, ast.Expr) and _is_log_call(each.value))
        or (
            isinstance(each, ast.If)
            and not any(isinstance(node, ast.Call) for node in ast.walk(each.test))
            and _only_log_calls(each.body)
            and _only_log_calls(each.orelse)
        )
        for each in statements
    )


def crowded_guards(tree: ast.Module, path: pathlib.Path) -> list[str]:
    """Every `with best_effort:` around something that is no log call."""
    return [
        f"{path.name}:{node.lineno} has more than log calls inside `with {GUARD}:`; whatever else"
        " is there has its errors dropped as well, so move it out"
        for node in ast.walk(tree)
        if isinstance(node, ast.With) and _is_guard(node) and not _only_log_calls(node.body)
    ]


def loose_loggers(tree: ast.Module, path: pathlib.Path) -> list[str]:
    """Every use of `logger` that is not a log call on it: an alias would hide its calls."""
    called = {
        id(node.func.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in LEVELS
    }
    return [
        f"{path.name}:{node.lineno} uses `{LOGGER_BINDING}` for something other than a log call;"
        " write the call on it where the line is said, so that these tests see it"
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and node.id == LOGGER_BINDING
        and isinstance(node.ctx, ast.Load)
        and id(node) not in called
    ]


def parsed_files() -> Iterator[tuple[ast.Module, pathlib.Path]]:
    for path in src_files():
        yield ast.parse(path.read_text(encoding="utf-8")), path
