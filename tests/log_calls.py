"""Every log call in `src/`, read by its syntax tree: which function makes it, and what guards it.

A call is guarded when it is written inside `with best_effort:`, or `with best_effort.beside(error):`
for a line about an error, which drops what a deployment's log filter or handler raises. The block may hold log calls, and an `if` that chooses
between them and calls nothing: whatever else stood there would have its own errors dropped too,
and so would an error of what a line's arguments call, unless `ALLOWED_IN_ARGUMENTS` names it.

The calls are found on a module's own `logger`, so `src/` uses `logging` to make that logger and for
its types, and no module takes another's. `test_log_calls.py` holds `src/` to all of it, and `test_log_changes_no_answer.py` reads the function and
the lines a record must name.
"""

from __future__ import annotations

import ast
import pathlib
from collections.abc import Iterator
from dataclasses import dataclass

from tests.log_hygiene import (
    LEVELS,
    LIBRARY_LOGGER,
    LOGGER_BINDING,
    LogSite,
    collect_log_sites,
    logger_binding_violations,
    src_files,
)

GUARD = "best_effort"
"""The guard's name, and the name of the module in `_internal` that has it."""

FROM_LOGGING = frozenset({"LogRecord", "Logger", "getLogger"})
"""What `src/` may take from `logging`: the module's logger, and types."""

ALLOWED_IN_ARGUMENTS = ("safe_label", "', '.join")
"""What a line inside the guard may call in its arguments, as `ast.unparse` writes it."""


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
    return any(ast.unparse(_guard_in(item.context_expr)) == GUARD for item in statement.items)


def _guard_in(manager: ast.expr) -> ast.expr:
    """`best_effort` in `best_effort.beside(error)`, the guard's form for a line about an error, whose
    one argument is a name; any other manager as it is."""
    match manager:
        case ast.Call(
            func=ast.Attribute(value=ast.Name() as guard, attr="beside"),
            args=[ast.Name()],
            keywords=[],
        ):
            return guard
        case _:
            return manager


def _imports_the_guard(tree: ast.Module) -> bool:
    """At module level, under its own name, and with nothing else in the module that binds the name:
    then the name in a `with` is the guard's, whatever function it stands in."""
    imported = any(
        isinstance(statement, ast.ImportFrom)
        and (statement.module or "").rpartition(".")[2] == GUARD
        and any(alias.name == GUARD and alias.asname is None for alias in statement.names)
        for statement in tree.body
    )
    return imported and sum(_binds_the_guard(node) for node in ast.walk(tree)) == 1


def _binds_the_guard(node: ast.AST) -> bool:
    """Whether `node` gives the guard's name a meaning, or takes it away."""
    match node:
        case ast.Name(id=name, ctx=ast.Store() | ast.Del()) | ast.arg(arg=name):
            return name == GUARD
        case ast.alias(name=name, asname=other):
            return (other or name) == GUARD
        case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name):
            return name == GUARD
        case ast.ExceptHandler(name=name) | ast.MatchAs(name=name) | ast.MatchStar(name=name):
            return name == GUARD
        case ast.MatchMapping(rest=name):
            return name == GUARD
        case _:
            return False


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
    """Every `with best_effort:` around something that is no log call, or beside another manager."""
    return [
        f"{path.name}:{node.lineno} has more than log calls inside `with {GUARD}:`, or another"
        " manager in the same `with`; whatever else is there has its errors dropped as well, so move"
        " it out"
        for node in ast.walk(tree)
        if isinstance(node, ast.With)
        and _is_guard(node)
        and (len(node.items) > 1 or not _only_log_calls(node.body))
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


def busy_arguments(tree: ast.Module, path: pathlib.Path) -> list[str]:
    """Every call in the arguments of a guarded line that `ALLOWED_IN_ARGUMENTS` does not name."""
    return [
        f"{path.name}:{inner.lineno} calls `{ast.unparse(inner.func)}` in the arguments of a line"
        f" inside `with {GUARD}:`, where its error is dropped as well: compute it before the `with`"
        f" (only {ALLOWED_IN_ARGUMENTS} may be called there)"
        for block in ast.walk(tree)
        if isinstance(block, ast.With) and _is_guard(block)
        for call in ast.walk(block)
        if isinstance(call, ast.Call) and _is_log_call(call)
        for argument in [*call.args, *(keyword.value for keyword in call.keywords)]
        for inner in ast.walk(argument)
        if isinstance(inner, ast.Call) and ast.unparse(inner.func) not in ALLOWED_IN_ARGUMENTS
    ]


def _takes_from_logging(node: ast.ImportFrom) -> bool:
    """Whether a `from logging...` import brings in more than `FROM_LOGGING`."""
    module = node.module or ""
    if node.level or module.partition(".")[0] != "logging":
        return False
    return module != "logging" or any(alias.name not in FROM_LOGGING for alias in node.names)


def foreign_logging(tree: ast.Module, path: pathlib.Path) -> list[str]:
    """Every use of `logging` that is neither `getLogger` nor a type."""
    bound = {
        alias.asname or "logging"
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
        if alias.name.partition(".")[0] == "logging"
    }
    allowed = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr in FROM_LOGGING
    }
    return [
        f"{path.name}:{node.lineno} takes more from `logging` than `getLogger` and types; write the"
        f" line on the module's own `{LOGGER_BINDING}`, so that these tests see it"
        for node in ast.walk(tree)
        if (isinstance(node, ast.Name) and node.id in bound and id(node) not in allowed)
        or (isinstance(node, ast.ImportFrom) and _takes_from_logging(node))
    ]


def _is_own_logger(value: ast.expr | None) -> bool:
    """`logging.getLogger("fastapi_better_auth")`, and nothing else."""
    return (
        isinstance(value, ast.Call)
        and ast.unparse(value.func) in ("logging.getLogger", "getLogger")
        and not value.keywords
        and [ast.unparse(argument) for argument in value.args] == [repr(LIBRARY_LOGGER)]
    )


def _takes_a_logger(node: ast.AST) -> bool:
    if isinstance(node, ast.ImportFrom):
        return any(alias.name == LOGGER_BINDING for alias in node.names)
    if isinstance(node, ast.Attribute):
        return node.attr == LOGGER_BINDING
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        named = any(isinstance(t, ast.Name) and t.id == LOGGER_BINDING for t in targets)
        return named and not _is_own_logger(node.value)
    return False


def borrowed_loggers(tree: ast.Module, path: pathlib.Path) -> list[str]:
    """Every `logger` that is not the module's own, and every own one made under another name."""
    borrowed = [
        f"{path.name}:{getattr(node, 'lineno', 0)} has a `{LOGGER_BINDING}` that is not its own"
        f" module's. Make it as `{LOGGER_BINDING} = logging.getLogger('{LIBRARY_LOGGER}')` and"
        " take no other module's"
        for node in ast.walk(tree)
        if _takes_a_logger(node)
    ]
    return [*borrowed, *logger_binding_violations(tree, path.name)]


def references(tree: ast.Module, path: pathlib.Path, name: str, *, method: bool) -> list[str]:
    """`file:function` for every place that reads `name`, to call it or to hand it on: as an
    attribute or through `getattr`, and, unless it is a `method`, as a name or an import's alias."""
    names = {name} | {
        alias.asname
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if alias.name == name and alias.asname
    }
    found: list[str] = []

    def reads(node: ast.AST) -> bool:
        if isinstance(node, ast.Attribute):
            return node.attr == name and isinstance(node.ctx, ast.Load)
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "getattr":
            return any(isinstance(a, ast.Constant) and a.value == name for a in node.args[1:2])
        if method or not isinstance(node, ast.Name):
            return False
        return node.id in names and isinstance(node.ctx, ast.Load)

    def visit(node: ast.AST, function: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if reads(node):
            found.append(f"{path.name}:{function}")
        for child in ast.iter_child_nodes(node):
            visit(child, function)

    visit(tree, "<module>")
    return found


def parsed_files() -> Iterator[tuple[ast.Module, pathlib.Path]]:
    for path in src_files():
        yield ast.parse(path.read_text(encoding="utf-8")), path
