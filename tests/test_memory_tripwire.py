"""The tripwire: every public entry point keeps a memory failure off its traceback, by its shape.

`tests/memory_sites.py` names every site. These tests read `src/` and the package's exports, and
fail when:

* a public callable of an exported name is neither a site nor exempt with a reason;
* a name in the lists is no longer in `src/`;
* a raise site lacks any part of the guard, or a logging place lacks any part of its own shape;
* a raise site's `finally` leaves a parameter alone that `MAY_STAY` does not name, or builds
  anything;
* a listed site has no row (`@covers`), or a logging place no row that reads the log record;
* a function in `src/` that logs is not in the lists, or a listed one no longer does.

The rows that drive each site are in the `test_memory_sites_*.py` files; these only read source.
Constructors and properties are no sites by kind: they run while the application is built, or
read a value already stored.
"""

from __future__ import annotations

import ast
import inspect
import pathlib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import cast

import pytest

import fastapi_better_auth as package
from tests.memory_sites import (
    DEPENDENCY_FILES,
    EXEMPT,
    EXEMPT_DEPENDENCIES,
    FRAMELESS_LOGGERS,
    GUIDE,
    LOGGING_SITES,
    MAY_STAY,
    OLDER_LOGGERS,
    RAISE_SITES,
)

SRC = pathlib.Path(__file__).resolve().parent.parent / "src"
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
PUBLIC_DUNDERS = frozenset({"__aenter__", "__aexit__", "__call__", "__enter__", "__exit__"})
REFUSALS = frozenset({"BetterAuthError", "SessionError", "AuthorizationRefused"})
KEPT = "starved"

LOGGING_GUIDE = (
    "a place that contains an accident must log a memory failure with no stack: an"
    " `except MemoryError as exc: starved = failure = exc` after every refusal's own clause and"
    " before `except Exception`, `failure = unwrapped(exc)` and"
    " `starved = starved_leaf(failure, ...)` in that clause for a task group's one leaf, then"
    " `_contained_frameless(starved, ...)` once the handler is left (see `_verified`)"
)


# ---------------------------------------------------------------- reading src


@dataclass(frozen=True)
class Function:
    file: str
    qualname: str
    node: ast.FunctionDef | ast.AsyncFunctionDef


def functions(tree: ast.Module, file: str) -> Iterator[Function]:
    """Every function in `tree`, named as Python names it in `__qualname__`."""

    def walk(node: ast.AST, prefix: str) -> Iterator[Function]:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                yield from walk(child, f"{prefix}{child.name}.")
            elif isinstance(child, FUNCTIONS):
                qualname = f"{prefix}{child.name}"
                yield Function(file, qualname, child)
                yield from walk(child, f"{qualname}.<locals>.")
            else:
                yield from walk(child, prefix)

    yield from walk(tree, "")


def src_functions() -> dict[tuple[str, str], Function]:
    found: dict[tuple[str, str], Function] = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for each in functions(tree, path.name):
            found[(each.file, each.qualname)] = each
    return found


def public_entry_points() -> frozenset[tuple[str, str]]:
    """Every public method and function an exported name offers, inherited ones included, by the
    file and qualified name of its definition. Constructors and properties are left out by kind,
    and so are protocols, which only declare."""
    found: set[tuple[str, str]] = set()
    for name in package.__all__:
        value = getattr(package, name)
        if inspect.isfunction(value):
            found.add(_located(value))
        elif inspect.isclass(value) and not getattr(value, "_is_protocol", False):
            found.update(_methods(value))
    return frozenset(found)


def _methods(kind: type) -> Iterator[tuple[str, str]]:
    seen: set[str] = set()
    for owner in kind.__mro__:
        if not getattr(owner, "__module__", "").startswith(package.__name__):
            continue
        members: dict[str, object] = dict(vars(owner))
        for attr, member in members.items():
            if attr in seen or not (attr in PUBLIC_DUNDERS or not attr.startswith("_")):
                continue
            seen.add(attr)
            function: object = getattr(member, "__func__", member)
            if isinstance(member, (classmethod, staticmethod)) or inspect.isfunction(member):
                yield _located(function)


def _located(function: object) -> tuple[str, str]:
    unwrapped = inspect.unwrap(function)  # pyright: ignore[reportArgumentType]
    file = inspect.getsourcefile(unwrapped)
    assert file is not None
    return pathlib.Path(file).name, unwrapped.__qualname__


# ---------------------------------------------------------------- judging a raise site


def _body(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.stmt]:
    """The statements after the docstring."""
    body = node.body
    first = body[0] if body else None
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
        return body[1:]
    return body


def _binds_nothing_built(statement: ast.stmt) -> bool:
    """An assignment of a constant, a name or an empty literal: nothing beneath it to keep."""
    value = _assigned(statement)
    if isinstance(value, (ast.Constant, ast.Name)):
        return True
    if isinstance(value, (ast.List, ast.Tuple)):
        return not value.elts
    return isinstance(value, ast.Dict) and not value.keys


def _assigned(statement: ast.stmt) -> ast.expr | None:
    if isinstance(statement, (ast.AnnAssign, ast.Assign)):
        return statement.value
    return None


def _targets(statement: ast.stmt) -> list[str]:
    if isinstance(statement, ast.Assign):
        return [t.id for t in statement.targets if isinstance(t, ast.Name)]
    if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
        return [statement.target.id]
    return []


def _is_name(node: ast.expr | None, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _keeps_memory_error(handler: ast.ExceptHandler) -> bool:
    return (
        _is_name(handler.type, "MemoryError")
        and handler.name == "exc"
        and len(handler.body) == 1
        and KEPT in _targets(handler.body[0])
        and _is_name(_assigned(handler.body[0]), "exc")
    )


def _cuts_then_raises(statements: list[ast.stmt]) -> bool:
    if len(statements) != 2:
        return False
    cut, raised = statements
    return (
        isinstance(cut, ast.Expr)
        and isinstance(cut.value, ast.Call)
        and _is_name(cut.value.func, "frameless")
        and [_is_name(arg, KEPT) for arg in cut.value.args] == [True]
        and isinstance(raised, ast.Raise)
        and _is_name(raised.exc, KEPT)
        and raised.cause is None
    )


def _resets_kept(statements: list[ast.stmt]) -> bool:
    return any(
        KEPT in _targets(each)
        and isinstance(value := _assigned(each), ast.Constant)
        and value.value is None
        for each in statements
    )


def _clears_without_building(statement: ast.stmt) -> bool:
    """One statement that allocates nothing: a rebind to a constant, an empty tuple, a name or an
    attribute; a `del` of names; a bare `.clear()` call; or an `if name is not None:` with no
    `else`, around statements of those kinds (a dict that may not exist yet is cleared so)."""
    if isinstance(statement, ast.If):
        test = statement.test
        return (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.IsNot)
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value is None
            and not statement.orelse
            and all(_clears_without_building(each) for each in statement.body)
        )
    if isinstance(statement, ast.Delete):
        return all(isinstance(target, ast.Name) for target in statement.targets)
    if isinstance(statement, ast.Expr):
        call = statement.value
        return (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "clear"
            and not call.args
            and not call.keywords
        )
    value = _assigned(statement)
    if isinstance(value, ast.Tuple):
        return not value.elts
    return isinstance(value, (ast.Constant, ast.Name, ast.Attribute))


def _building_in(finalbody: list[ast.stmt]) -> str | None:
    for statement in finalbody:
        if not _clears_without_building(statement):
            return (
                f"line {statement.lineno}: the outer `finally` runs after memory failed, so it may"
                " only rebind to a constant, a name or an attribute, `del` names, or call a bare"
                " `.clear()`; write `None` (or `()`) where this builds a `{}`, a `[]` or a call"
            )
    return None


def parameters_of(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """Every parameter but `self` and `cls`, by `ast`."""
    arguments = node.args
    named = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
    named += [each for each in (arguments.vararg, arguments.kwarg) if each is not None]
    return [each.arg for each in named if each.arg not in ("self", "cls")]


def _dealt_with(finalbody: list[ast.stmt]) -> set[str]:
    """Every name the outer `finally` rebinds or deletes."""
    return {
        each.id
        for statement in finalbody
        for each in ast.walk(statement)
        if isinstance(each, ast.Name) and isinstance(each.ctx, (ast.Store, ast.Del))
    }


def parameters_problem(
    node: ast.FunctionDef | ast.AsyncFunctionDef, staying: Mapping[str, str]
) -> str | None:
    """A parameter the outer `finally` neither rebinds nor deletes, and `staying` does not name."""
    outer = _body(node)[-1]
    assert isinstance(outer, ast.Try)
    dealt = _dealt_with(outer.finalbody)
    parameters = parameters_of(node)
    left = [name for name in parameters if name not in dealt and name not in staying]
    if left:
        return (
            f"parameter(s) {left} are neither rebound nor deleted in the outer `finally`: rebind"
            " each to a constant there, or name it in `MAY_STAY` in tests/memory_sites.py with"
            " the reason the frame may keep it"
        )
    stale = [name for name in staying if name not in parameters or name in dealt]
    if stale:
        return f"`MAY_STAY` names {stale}, which are no parameter or are dealt with: remove them"
    return None


def raise_site_problem(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """What is missing from the guard, or `None` when the whole shape is there."""
    body = _body(node)
    outer = body[-1] if body else None
    if not isinstance(outer, ast.Try):
        return "its body does not end in the outer `try`"
    prologue = body[:-1]
    if not all(_binds_nothing_built(each) for each in prologue):
        return "something before the outer `try` is more than a binding of a constant or a name"
    if KEPT not in [name for each in prologue for name in _targets(each)]:
        return f"`{KEPT}` is not bound before the outer `try`"
    if outer.handlers or not outer.finalbody:
        return "the outer `try` has a handler, or no `finally`"
    inner = outer.body[0] if outer.body else None
    if not isinstance(inner, ast.Try):
        return "the outer `try` does not start with the inner one"
    after = outer.body[1:]
    if [_keeps_memory_error(handler) for handler in inner.handlers] != [True]:
        return f"the inner `try` has handlers other than `except MemoryError as exc: {KEPT} = exc`"
    if inner.finalbody or inner.orelse:
        return "the inner `try` has an `else` or a `finally`"
    # At some sites no behaviour row sees the next two (`raise starved` with no `from`, the reset).
    if not _cuts_then_raises(after):
        return f"`frameless({KEPT})` and `raise {KEPT}` do not follow the inner `try`"
    if not _resets_kept(outer.finalbody):
        return f"the outer `finally` does not set `{KEPT} = None`"
    return _building_in(outer.finalbody)


# ---------------------------------------------------------------- judging a logging place


def _handler_names(handler: ast.ExceptHandler) -> list[str]:
    kind = handler.type
    if isinstance(kind, ast.Tuple):
        return [each.id for each in kind.elts if isinstance(each, ast.Name)]
    return [kind.id] if isinstance(kind, ast.Name) else []


def _logs_outside(node: ast.FunctionDef | ast.AsyncFunctionDef, handler: ast.Try) -> bool:
    """`_contained_frameless(starved, ...)` is called, and not inside any handler."""
    inside = {id(each) for h in handler.handlers for each in ast.walk(h)}
    return any(
        isinstance(each, ast.Call)
        and _is_name(each.func, "_contained_frameless")
        and each.args
        and _is_name(each.args[0], KEPT)
        and id(each) not in inside
        for each in ast.walk(node)
    )


def _keeps_the_single_leaf(handler: ast.ExceptHandler) -> bool:
    """`starved = ... = starved_leaf(...)`, a statement of the clause's own body."""
    return any(
        isinstance(each, ast.Assign)
        and any(_is_name(target, KEPT) for target in each.targets)
        and isinstance(each.value, ast.Call)
        and _is_name(each.value.func, "starved_leaf")
        for each in handler.body
    )


def logging_place_problem(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    tries = [each for each in ast.walk(node) if isinstance(each, ast.Try)]
    guarded = [
        each for each in tries if any(_handler_names(h) == ["MemoryError"] for h in each.handlers)
    ]
    if len(guarded) != 1:
        return "no single `try` has an `except MemoryError` clause"
    (guard,) = guarded
    order = [_handler_names(h) for h in guard.handlers]
    memory = order.index(["MemoryError"])
    if any(set(names) & REFUSALS for names in order[memory + 1 :]):
        return "a refusal's clause comes after `except MemoryError`"
    if ["Exception"] not in order[memory + 1 :]:
        return "`except Exception` does not come after `except MemoryError`"
    handler = guard.handlers[memory]
    kept = [name for each in handler.body for name in _targets(each)]
    if handler.name != "exc" or KEPT not in kept:
        return f"the `except MemoryError` clause does not keep the error in `{KEPT}`"
    if not _keeps_the_single_leaf(guard.handlers[order.index(["Exception"])]):
        return f"the `except Exception` clause does not bind `{KEPT}` from `starved_leaf(...)`"
    if not _logs_outside(node, guard):
        return f"`_contained_frameless({KEPT}, ...)` is not called outside the handlers"
    return None


def frameless_logger_problem(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    body = _body(node)
    first = body[0] if body else None
    if not (
        isinstance(first, ast.Expr)
        and isinstance(first.value, ast.Call)
        and _is_name(first.value.func, "frameless")
    ):
        return "its first statement is not `frameless(failure)`"
    calls = [
        (each.func.attr, each.keywords)
        for each in ast.walk(node)
        if isinstance(each, ast.Call)
        and isinstance(each.func, ast.Attribute)
        and _is_name(each.func.value, "logger")
    ]
    explicit = [
        level
        for level, keywords in calls
        if any(k.arg == "exc_info" and _is_name(k.value, "failure") for k in keywords)
    ]
    if len(calls) != 1 or explicit != ["error"]:
        return "it does not make exactly one `logger.error(..., exc_info=failure)` call"
    return None


# ---------------------------------------------------------------- the tripwire


def unlisted(universe: frozenset[tuple[str, str]]) -> list[tuple[str, str]]:
    return sorted(universe - RAISE_SITES - set(EXEMPT))


def dependencies() -> frozenset[tuple[str, str]]:
    """Every closure where the dependencies FastAPI calls are built."""
    return frozenset(
        key for key in src_functions() if key[0] in DEPENDENCY_FILES and "<locals>" in key[1]
    )


def test_every_public_entry_point_is_a_site_or_exempt_with_a_reason() -> None:
    universe = public_entry_points()

    new = unlisted(universe)
    assert not new, "\n".join(f"{file}:{name} is no site: {GUIDE}" for file, name in new)
    stale = sorted(set(EXEMPT) - universe)
    assert not stale, f"EXEMPT names what is no public entry point: {stale}"
    assert all(reason.strip() for reason in EXEMPT.values())
    assert not set(EXEMPT) & RAISE_SITES


def test_every_dependency_is_a_site_or_exempt_with_a_reason() -> None:
    """The dependencies no export names: FastAPI calls them, so they are entry points too."""
    found = dependencies()

    new = sorted(found - RAISE_SITES - set(EXEMPT_DEPENDENCIES))
    assert not new, "\n".join(f"{file}:{name} is no site: {GUIDE}" for file, name in new)
    stale = sorted(set(EXEMPT_DEPENDENCIES) - found)
    assert not stale, f"EXEMPT_DEPENDENCIES names what src/ no longer has: {stale}"
    assert all(reason.strip() for reason in EXEMPT_DEPENDENCIES.values())


def test_every_listed_site_is_in_src_with_its_whole_shape() -> None:
    found = src_functions()

    gone = sorted((RAISE_SITES | LOGGING_SITES | FRAMELESS_LOGGERS) - set(found))
    assert not gone, f"tests/memory_sites.py names what src/ no longer has: {gone}"

    found_problems: list[tuple[tuple[str, str], str | None]] = []
    for key in sorted(RAISE_SITES):
        node = found[key].node
        found_problems.append(
            (key, raise_site_problem(node) or parameters_problem(node, MAY_STAY.get(key, {})))
        )
    found_problems += [
        (key, logging_place_problem(found[key].node)) for key in sorted(LOGGING_SITES)
    ]
    found_problems += [
        (key, frameless_logger_problem(found[key].node)) for key in sorted(FRAMELESS_LOGGERS)
    ]
    problems = [f"{file}:{name}: {problem}" for (file, name), problem in found_problems if problem]
    assert not problems, "\n".join([*problems, GUIDE, LOGGING_GUIDE])


def _own_nodes(node: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.AST]:
    """Every node of a function's own body; a nested function is its own entry in the walk."""
    pending: list[ast.AST] = list(node.body)
    while pending:
        each = pending.pop()
        yield each
        if not isinstance(each, (*FUNCTIONS, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(each))


def _calls_the_frameless_logger(call: ast.Call) -> bool:
    return _is_name(call.func, "_contained_frameless")


def _passes_exc_info_or_is_exception(call: ast.Call) -> bool:
    """`.exception(...)`, or any call that passes `exc_info`."""
    return (isinstance(call.func, ast.Attribute) and call.func.attr == "exception") or any(
        keyword.arg == "exc_info" for keyword in call.keywords
    )


def functions_with_a_call(
    found: Iterable[Function], wanted: Callable[[ast.Call], bool]
) -> frozenset[tuple[str, str]]:
    """Every function whose own body makes a call `wanted` accepts."""
    return frozenset(
        (each.file, each.qualname)
        for each in found
        if any(isinstance(n, ast.Call) and wanted(n) for n in _own_nodes(each.node))
    )


def list_problem(
    what: str, derived: frozenset[tuple[str, str]], listed: frozenset[tuple[str, str]]
) -> str | None:
    missing, extra = sorted(derived - listed), sorted(listed - derived)
    if not missing and not extra:
        return None
    return (
        f"{what}: src/ has {missing} that tests/memory_sites.py does not list, and the list has"
        f" {extra} that src/ no longer has: put each logging place in the list that names its"
        " kind, or take the stale entry out"
    )


def test_the_logging_places_are_found_by_search_and_are_the_listed_ones() -> None:
    found = src_functions().values()

    problem = list_problem(
        "the functions that call `_contained_frameless`",
        functions_with_a_call(found, _calls_the_frameless_logger),
        LOGGING_SITES,
    )

    assert problem is None, problem


def test_every_function_that_passes_exc_info_or_calls_exception_is_a_listed_logger() -> None:
    found = src_functions().values()

    problem = list_problem(
        "the functions that log with `exc_info` or `.exception(`",
        functions_with_a_call(found, _passes_exc_info_or_is_exception),
        FRAMELESS_LOGGERS | OLDER_LOGGERS,
    )

    assert problem is None, problem


# ---------------------------------------------------------------- a row for every site


ROW_DIR = pathlib.Path(__file__).resolve().parent
ROW_FILE_OF = {
    "core.py": "core",
    "authz.py": "core",
    "cookie_verifier.py": "verifiers",
    "jwt_verifier.py": "verifiers",
    "csrf.py": "csrf",
    "sqlalchemy_store.py": "stores",
    "redis_store.py": "stores",
    "httpx_transports.py": "transports",
    "parsing.py": "parsing",
}


def row_file_for(file: str, name: str) -> str:
    """The `tests/test_memory_sites_*.py` a site's row belongs in, by what the site is."""
    if file == "remote_verifier.py":
        kind = "core" if name.endswith((".prepare", ".probe")) else "verifiers"
    else:
        kind = ROW_FILE_OF.get(file, "<core|verifiers|csrf|stores|transports|parsing>")
    return f"tests/test_memory_sites_{kind}.py"


def where_to_add(file: str, name: str, *, log: bool) -> str:
    reading = ", log=True" if log else ""
    uses = ", a row that uses `at_emit`" if log else ""
    return (
        f"add `@covers(({file!r}, {name!r}){reading})` to a row in {row_file_for(file, name)}{uses}"
    )


@dataclass(frozen=True)
class Row:
    file: str
    name: str
    sites: frozenset[tuple[str, str]]
    logs: bool
    reads_log: bool


def rows_in(source: str, file: str) -> list[Row]:
    """Every test function that carries `@covers(...)`, with the sites it names."""
    found: list[Row] = []
    for node in ast.parse(source).body:
        if not isinstance(node, FUNCTIONS) or not node.name.startswith("test_"):
            continue
        for decorator in node.decorator_list:
            if not (isinstance(decorator, ast.Call) and _is_name(decorator.func, "covers")):
                continue
            logs = any(
                keyword.arg == "log" and ast.literal_eval(keyword.value) is True
                for keyword in decorator.keywords
            )
            reads_log = any(
                isinstance(each, ast.Name) and each.id == "at_emit" for each in ast.walk(node)
            )
            sites: frozenset[tuple[str, str]] = frozenset(
                cast("tuple[str, str]", ast.literal_eval(argument)) for argument in decorator.args
            )
            found.append(Row(file, node.name, sites, logs, reads_log))
    return found


def rows() -> list[Row]:
    return [
        row
        for path in sorted(ROW_DIR.glob("test_memory_sites_*.py"))
        for row in rows_in(path.read_text(encoding="utf-8"), path.name)
    ]


def row_problems(
    found: list[Row],
    raise_sites: frozenset[tuple[str, str]],
    logging_sites: frozenset[tuple[str, str]],
) -> list[str]:
    """Every listed site that no row drives, and every row that names or claims what is not so."""
    named = {site for row in found for site in row.sites}
    reading = {site for row in found if row.logs and row.reads_log for site in row.sites}
    listed = raise_sites | logging_sites
    problems = [
        f"{file}:{name} is listed and has no row: {where_to_add(file, name, log=False)}"
        for file, name in sorted(raise_sites - named)
    ]
    problems += [
        f"{file}:{name} logs, and no row that reads the log record names it:"
        f" {where_to_add(file, name, log=True)}"
        for file, name in sorted(logging_sites - reading)
    ]
    problems += [
        f"{row.file}:{row.name} names {sorted(row.sites - listed)}, which no list has: remove it"
        for row in found
        if row.sites - listed
    ]
    problems += [
        f"{row.file}:{row.name} says `log=True` and never calls `at_emit`"
        for row in found
        if row.logs and not row.reads_log
    ]
    return problems


def test_every_listed_site_has_a_row_and_every_logging_place_a_row_that_reads_the_log() -> None:
    problems = row_problems(rows(), RAISE_SITES, LOGGING_SITES)

    assert not problems, "\n".join(problems)


# ---------------------------------------------------------------- the instrument, both ways


GUARDED = '''
async def fetch(token):
    """A docstring is not part of the shape."""
    starved: MemoryError | None = None
    found = ()
    try:
        try:
            return await lookup(token)
        except MemoryError as exc:
            starved = exc
        frameless(starved)
        raise starved
    finally:
        token = ""
        found = starved = None
'''


def judged(source: str) -> str | None:
    (function,) = [each for each in functions(ast.parse(source), "planted.py")]
    return raise_site_problem(function.node)


def test_the_tripwire_passes_the_whole_shape() -> None:
    assert judged(GUARDED) is None


@pytest.mark.parametrize(
    ("what", "broken", "expected"),
    [
        ("no guard at all", "def fetch(token):\n    return lookup(token)\n", "outer `try`"),
        (
            "a call before the guard",
            GUARDED.replace("    found = ()\n", "    found = token.strip()\n"),
            "before the outer `try`",
        ),
        (
            "no reset",
            GUARDED.replace("found = starved = None", "found = None"),
            "does not set `starved = None`",
        ),
        (
            "no cut",
            GUARDED.replace("        frameless(starved)\n", ""),
            "do not follow the inner `try`",
        ),
        (
            "raised from None",
            GUARDED.replace("raise starved\n", "raise starved from None\n"),
            "do not follow the inner `try`",
        ),
        (
            "every exception kept",
            GUARDED.replace("except MemoryError", "except Exception"),
            "handlers other than",
        ),
        (
            "a second handler",
            GUARDED.replace(
                "        except MemoryError as exc:\n",
                "        except ValueError:\n            raise\n        except MemoryError as exc:\n",
            ),
            "handlers other than",
        ),
        (
            "a dict built in the finally",
            GUARDED.replace('token = ""', "token = {}"),
            "line 14: the outer `finally`",
        ),
        (
            "a list built in the finally",
            GUARDED.replace("found = starved = None", "found = []\n        starved = None"),
            "line 15: the outer `finally`",
        ),
        (
            "a call in the finally",
            GUARDED.replace('token = ""', "token = str(token)"),
            "line 14: the outer `finally`",
        ),
        (
            "a dict built under a condition",
            GUARDED.replace('token = ""', "if found is not None:\n            found = {}"),
            "line 14: the outer `finally`",
        ),
        (
            "a condition that is no presence check",
            GUARDED.replace('token = ""', "if found:\n            found.clear()"),
            "line 14: the outer `finally`",
        ),
    ],
)
def test_the_tripwire_judges_the_whole_shape_of_a_guard(
    what: str, broken: str, expected: str
) -> None:
    problem = judged(broken)

    assert problem is not None and expected in problem, what


@pytest.mark.parametrize(
    "clearing",
    [
        "token = other",
        "token = self.empty",
        "del token, found",
        "found.clear()",
        "found = ()",
        "if found is not None:\n            found.clear()",
    ],
)
def test_the_tripwire_lets_a_finally_clear_without_building(clearing: str) -> None:
    source = GUARDED.replace('token = ""', clearing)

    assert judged(source) is None, clearing


def parameters_of_guarded(source: str, staying: Mapping[str, str]) -> str | None:
    (function,) = [each for each in functions(ast.parse(source), "planted.py")]
    return parameters_problem(function.node, staying)


TWO_PARAMETERS = GUARDED.replace("fetch(token)", "fetch(self, token, *, scope, **extra)")


def test_the_tripwire_wants_every_parameter_dealt_with_or_named() -> None:
    problem = parameters_of_guarded(TWO_PARAMETERS, {})

    assert problem is not None
    assert "['scope', 'extra']" in problem and "MAY_STAY" in problem


@pytest.mark.parametrize(
    "finally_line",
    ["scope = None", "del scope", "scope = extra = other"],
)
def test_the_tripwire_takes_a_rebind_or_a_delete_as_dealing_with_a_parameter(
    finally_line: str,
) -> None:
    source = TWO_PARAMETERS.replace('token = ""', f'token = ""\n        {finally_line}')
    staying = {"extra": "kept on purpose"} if "extra" not in finally_line else {}

    assert parameters_of_guarded(source, staying) is None


def test_the_tripwire_takes_a_named_parameter_with_its_reason() -> None:
    staying = {"scope": "a class", "extra": "a mapping from configuration"}

    assert parameters_of_guarded(TWO_PARAMETERS, staying) is None


def test_the_tripwire_refuses_a_stay_that_names_nothing_left() -> None:
    staying = {"scope": "a class", "extra": "a mapping", "token": "rebound anyway", "gone": "x"}

    problem = parameters_of_guarded(TWO_PARAMETERS, staying)

    assert problem is not None and "'token'" in problem and "'gone'" in problem


def test_the_tripwire_says_where_a_finally_builds() -> None:
    problem = judged(GUARDED.replace('token = ""', "token = {}"))

    assert problem is not None
    assert "write `None`" in problem and "line 14" in problem


LOGGED = """
def contain(verifier, connection):
    starved = None
    try:
        credential = verifier.extract(connection)
    except BetterAuthError:
        raise
    except MemoryError as exc:
        starved = failure = exc
    except Exception as exc:
        failure = unwrapped(exc)
        starved = starved_leaf(failure, ())
        if starved is None:
            failure = resolved(failure)
    else:
        return credential
    if starved is not None:
        failure = _contained_frameless(starved, verifier, "extract")
    raise failure from None
"""


def logged(source: str) -> str | None:
    (function,) = [each for each in functions(ast.parse(source), "planted.py")]
    return logging_place_problem(function.node)


@pytest.mark.parametrize(
    ("what", "broken", "expected"),
    [
        ("the whole shape", LOGGED, None),
        (
            "a refusal after the memory clause",
            LOGGED.replace("    except BetterAuthError:\n        raise\n", "").replace(
                "    except Exception as exc:\n",
                "    except BetterAuthError:\n        raise\n    except Exception as exc:\n",
            ),
            "a refusal's clause comes after",
        ),
        (
            "logged inside the handler",
            LOGGED.replace(
                "        starved = failure = exc\n",
                "        starved = failure = exc\n"
                "        failure = _contained_frameless(starved, verifier, 'extract')\n",
            ).replace(
                '    if starved is not None:\n        failure = _contained_frameless(starved, verifier, "extract")\n',
                "",
            ),
            "not called outside",
        ),
        (
            "no memory clause",
            LOGGED.replace("    except MemoryError as exc:\n        starved = failure = exc\n", ""),
            "no single `try`",
        ),
        (
            "a group's one leaf not kept",
            LOGGED.replace(
                "starved = starved_leaf(failure, ())", "failure = starved_leaf(failure, ())"
            ),
            "from `starved_leaf(...)`",
        ),
    ],
)
def test_the_tripwire_judges_a_logging_place(what: str, broken: str, expected: str | None) -> None:
    problem = logged(broken)

    assert (
        (problem is None) if expected is None else (problem is not None and expected in problem)
    ), what


def test_the_universe_holds_what_the_lists_name_and_sees_a_new_public_method(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The instrument's other half: an exported name's new public method is in the universe, so
    an unlisted one fails the first test above."""
    universe = public_entry_points()
    assert ("parsing.py", "parse_user") in universe
    assert ("sqlalchemy_store.py", "CoreStore.connect") in universe

    def lookup_everything(self: object) -> None:
        del self

    monkeypatch.setattr(
        package.CookieVerifier, "lookup_everything", lookup_everything, raising=False
    )

    planted = ("test_memory_tripwire.py", lookup_everything.__qualname__)
    assert unlisted(public_entry_points()) == [planted]


LOGGING = """
def outer(failure):
    def inner(starved):
        return _contained_frameless(starved, "x")
    logger.error("kept", exc_info=failure)
    return inner

class Place:
    def record(self):
        logger.exception("through exception")

    def quiet(self):
        logger.error("plain")
"""


def test_the_search_for_logging_places_credits_a_call_to_its_own_function() -> None:
    found = list(functions(ast.parse(LOGGING), "planted.py"))

    assert functions_with_a_call(found, _calls_the_frameless_logger) == {
        ("planted.py", "outer.<locals>.inner")
    }
    assert functions_with_a_call(found, _passes_exc_info_or_is_exception) == {
        ("planted.py", "outer"),
        ("planted.py", "Place.record"),
    }


def test_a_logging_place_missing_from_its_list_or_stale_in_it_is_named() -> None:
    derived = frozenset({("core.py", "a"), ("core.py", "b")})

    assert list_problem("x", derived, derived) is None
    assert "('core.py', 'b')" in str(list_problem("x", derived, frozenset({("core.py", "a")})))
    assert "('core.py', 'c')" in str(list_problem("x", derived, derived | {("core.py", "c")}))


ROWS = """
@covers(("core.py", "a"), ("core.py", "b"))
@pytest.mark.anyio
async def test_one():
    pass

@covers(("core.py", "log"), log=True)
async def test_two():
    with at_emit() as seen:
        pass

def helper():
    pass

@covers(("core.py", "ignored"))
def not_a_row():
    pass
"""
RAISING = frozenset({("core.py", "a"), ("core.py", "b")})
LOGGING_ONE = frozenset({("core.py", "log")})


def test_the_tripwire_reads_the_sites_and_the_log_claim_of_a_row() -> None:
    found = rows_in(ROWS, "test_memory_sites_planted.py")

    assert [(row.name, sorted(row.sites), row.logs, row.reads_log) for row in found] == [
        ("test_one", [("core.py", "a"), ("core.py", "b")], False, False),
        ("test_two", [("core.py", "log")], True, True),
    ]
    assert row_problems(found, RAISING, LOGGING_ONE) == []


@pytest.mark.parametrize(
    ("what", "listed", "logging", "expected"),
    [
        ("a site with no row", RAISING | {("core.py", "c")}, LOGGING_ONE, "core.py:c is listed"),
        ("a logging place with no row", RAISING, LOGGING_ONE | {("core.py", "d")}, "core.py:d"),
        ("a row naming no listed site", RAISING - {("core.py", "b")}, LOGGING_ONE, "no list has"),
    ],
)
def test_the_tripwire_names_a_site_without_a_row_and_a_row_without_a_site(
    what: str,
    listed: frozenset[tuple[str, str]],
    logging: frozenset[tuple[str, str]],
    expected: str,
) -> None:
    problems = row_problems(rows_in(ROWS, "test_memory_sites_planted.py"), listed, logging)

    assert any(expected in problem for problem in problems), what


def test_the_message_names_the_file_the_row_belongs_in() -> None:
    assert "test_memory_sites_core.py" in where_to_add("remote_verifier.py", "R.probe", log=False)
    assert "test_memory_sites_verifiers.py" in where_to_add(
        "remote_verifier.py", "R.verify", log=False
    )
    assert "test_memory_sites_stores.py" in where_to_add("redis_store.py", "S.f", log=False)
    asked = where_to_add("authz.py", "granted", log=True)
    assert "test_memory_sites_core.py" in asked and "log=True" in asked and "at_emit" in asked
    assert all(
        "<" not in row_file_for(file, "X.extract") for file in (*ROW_FILE_OF, "remote_verifier.py")
    )
    assert {row_file_for(file, name) for file, name in RAISE_SITES | LOGGING_SITES} <= {
        f"tests/test_memory_sites_{kind}.py"
        for kind in ("core", "verifiers", "csrf", "stores", "transports", "parsing")
    }


def test_a_logging_place_needs_a_row_that_reads_the_log_record() -> None:
    quiet = ROWS.replace("with at_emit() as seen:\n        pass", "pass")
    plain = ROWS.replace(", log=True", "")

    for source in (quiet, plain):
        problems = row_problems(
            rows_in(source, "test_memory_sites_planted.py"), RAISING, LOGGING_ONE
        )
        assert problems, source
    assert any(
        "never calls `at_emit`" in p
        for p in row_problems(rows_in(quiet, "x.py"), RAISING, LOGGING_ONE)
    )
    assert any(
        "no row that reads the log record" in p
        for p in row_problems(rows_in(plain, "x.py"), RAISING, LOGGING_ONE)
    )
