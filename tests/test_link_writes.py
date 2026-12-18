"""No code under `src/` writes an error's traceback or links, except `frameless`'s own assignments.

An assignment to `__traceback__`, `__cause__`, `__context__` or `__suppress_context__`, a
`setattr` or a `__setattr__` call with one of those names, a `del` of one, and a `delattr` or
`__delattr__` call with one of those names, go through the error's own class, which can refuse the
write or take it without making it. So does any call of `<receiver>.with_traceback(...)` whose
receiver is not exactly the name `BaseException`: the method is looked up through the error's class,
which can override it. A traceback is cleared with `BaseException.with_traceback(error, None)`, and
the links are cut with `frameless` (`_internal/frameless.py`), which assigns them to an instance of
`MemoryError` itself and, for any other class, only where a `BaseException` setter's call could not
be built. The check reads every module by syntax tree; it is proved first on a planted source.
"""

from __future__ import annotations

import ast
import pathlib
from collections.abc import Iterator

PACKAGE = pathlib.Path(__file__).resolve().parent.parent / "src" / "fastapi_better_auth"

LINK_NAMES = frozenset({"__traceback__", "__cause__", "__context__", "__suppress_context__"})

ALLOWED: frozenset[tuple[str, str, str]] = frozenset(
    ("_internal/frameless.py", "frameless", name)
    for name in ("__cause__", "__context__", "__suppress_context__")
)
"""`(file, function, name)` of the three assignments `frameless` makes: on its fast path, and for a
link whose `BaseException` setter call could not be built."""

GUIDE = (
    "a write, a delete or a `with_traceback` call goes through the error's own class, which can"
    " refuse it, take it without making it, or override it: clear a traceback with"
    " `BaseException.with_traceback(error, None)`, and cut the links with `frameless`"
    " (`_internal/frameless.py`)"
)

NAMED_CALLS = {
    "setattr": "sets by setattr",
    "__setattr__": "sets by __setattr__",
    "delattr": "deletes by delattr",
    "__delattr__": "deletes by __delattr__",
}
"""The calls that write or delete an attribute by name, and how a failure line says each."""

WITH_TRACEBACK_ADVICE = "write BaseException.with_traceback(error, None)"


def _targets(node: ast.AST) -> list[ast.expr]:
    """What `node` assigns to, if it is a statement or clause that assigns."""
    if isinstance(node, ast.Assign):
        return list(node.targets)
    if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.For, ast.AsyncFor, ast.comprehension)):
        return [node.target]
    if isinstance(node, ast.withitem) and node.optional_vars is not None:
        return [node.optional_vars]
    return []


def _attributes(target: ast.expr) -> Iterator[ast.Attribute]:
    """Each attribute `target` assigns, inside a tuple, a list or a starred target too."""
    if isinstance(target, ast.Attribute):
        yield target
    elif isinstance(target, (ast.Tuple, ast.List)):
        for each in target.elts:
            yield from _attributes(each)
    elif isinstance(target, ast.Starred):
        yield from _attributes(target.value)


def _link_name(node: ast.expr) -> str | None:
    """The link name `node` spells as a string constant, if it does."""
    if isinstance(node, ast.Constant) and node.value in LINK_NAMES:
        return str(node.value)
    return None


def _named_writes(node: ast.AST) -> Iterator[tuple[str, str]]:
    """`(how, name)` for a `setattr(x, "<name>", ...)` or a `delattr(x, "<name>")`, a
    `....__setattr__(...)` or `....__delattr__(...)` with a link name among its first two
    arguments, a `del x.<name>`, or a `<receiver>.with_traceback(...)` whose receiver is not
    exactly the name `BaseException`."""
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name) and func.id in ("setattr", "delattr") and len(node.args) >= 2:
            name = _link_name(node.args[1])
            if name is not None:
                yield NAMED_CALLS[func.id], name
        if isinstance(func, ast.Attribute) and func.attr in ("__setattr__", "__delattr__"):
            for argument in node.args[:2]:
                name = _link_name(argument)
                if name is not None:
                    yield NAMED_CALLS[func.attr], name
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "with_traceback"
            and not (isinstance(func.value, ast.Name) and func.value.id == "BaseException")
        ):
            yield "calls with_traceback through the error's class:", WITH_TRACEBACK_ADVICE
    if isinstance(node, ast.Delete):
        for target in node.targets:
            for attribute in _attributes(target):
                if attribute.attr in LINK_NAMES:
                    yield "deletes", attribute.attr


def _writes_in(node: ast.AST, file: str, function: str) -> Iterator[str]:
    """Each write of a link name `node` makes itself, outside `ALLOWED`."""
    line = getattr(node, "lineno", 0)
    for target in _targets(node):
        for attribute in _attributes(target):
            if attribute.attr in LINK_NAMES and (file, function, attribute.attr) not in ALLOWED:
                yield f"{file}:{attribute.lineno} assigns {attribute.attr} in {function}"
    for how, name in _named_writes(node):
        yield f"{file}:{line} {how} {name} in {function}"


def link_writes(tree: ast.Module, file: str) -> Iterator[str]:
    """`file:line <how> <name> in <function>` for each write of a link name outside `ALLOWED`:
    an assignment, a `setattr`, `__setattr__`, `delattr` or `__delattr__` call, or a `del`; and
    `file:line calls with_traceback ...` for each call of it on a receiver other than
    `BaseException`, in any file."""
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    pending: list[tuple[ast.AST, str]] = [(tree, "<module>")]
    while pending:
        node, function = pending.pop()
        yield from _writes_in(node, file, function)
        inner = node.name if isinstance(node, functions) else function
        pending.extend((child, inner) for child in ast.iter_child_nodes(node))


def src_link_writes() -> list[str]:
    found: list[str] = []
    for path in sorted(PACKAGE.rglob("*.py")):
        file = path.relative_to(PACKAGE).as_posix()
        found.extend(link_writes(ast.parse(path.read_text(encoding="utf-8")), file))
    return sorted(found)


def test_no_module_under_src_assigns_an_error_s_traceback_or_links() -> None:
    found = src_link_writes()

    assert not found, "\n".join([*found, GUIDE])


PLANTED = (
    "def frameless(failure):\n"
    "    failure.__cause__ = None\n"
    "    failure.__context__ = None\n"
    "    failure.__suppress_context__ = False\n"
    "    failure.__traceback__ = None\n"
    "def build(failure, other):\n"
    "    BaseException.with_traceback(failure, None)\n"
    "    failure.__traceback__ = None\n"
    "    failure.__cause__ = other.__context__ = None\n"
    "    failure.__suppress_context__ += True\n"
    "    failure.__context__: object = None\n"
    "    (failure.__cause__, *failure.__context__) = (None, None)\n"
    "    failure.args = ()\n"
    "    traceback = failure.__traceback__\n"
    "    setattr(failure, '__cause__', None)\n"
    "    setattr(failure, 'args', ())\n"
    "    BaseException.__setattr__(failure, '__context__', None)\n"
    "    failure.__setattr__('__traceback__', None)\n"
    "    object.__setattr__(failure, '__suppress_context__', False)\n"
    "    del failure.__cause__\n"
    "    del failure.args\n"
    "    getattr(failure, '__cause__')\n"
    "    failure.with_traceback(None)\n"
    "    exc.with_traceback(tb)\n"
    "    delattr(failure, '__cause__')\n"
    "    object.__delattr__(failure, '__context__')\n"
    "    delattr(failure, 'args')\n"
    "    failure.__delattr__('args')\n"
    "    BaseException.with_traceback(failure, None)\n"
)


THROUGH_THE_CLASS = (
    "calls with_traceback through the error's class: "
    "write BaseException.with_traceback(error, None)"
)


def test_the_check_names_each_write_and_spares_only_frameless_s_assignments() -> None:
    assert sorted(link_writes(ast.parse(PLANTED), "_internal/frameless.py")) == sorted(
        [
            "_internal/frameless.py:5 assigns __traceback__ in frameless",
            "_internal/frameless.py:8 assigns __traceback__ in build",
            "_internal/frameless.py:9 assigns __cause__ in build",
            "_internal/frameless.py:9 assigns __context__ in build",
            "_internal/frameless.py:10 assigns __suppress_context__ in build",
            "_internal/frameless.py:11 assigns __context__ in build",
            "_internal/frameless.py:12 assigns __cause__ in build",
            "_internal/frameless.py:12 assigns __context__ in build",
            "_internal/frameless.py:15 sets by setattr __cause__ in build",
            "_internal/frameless.py:17 sets by __setattr__ __context__ in build",
            "_internal/frameless.py:18 sets by __setattr__ __traceback__ in build",
            "_internal/frameless.py:19 sets by __setattr__ __suppress_context__ in build",
            "_internal/frameless.py:20 deletes __cause__ in build",
            f"_internal/frameless.py:23 {THROUGH_THE_CLASS} in build",
            f"_internal/frameless.py:24 {THROUGH_THE_CLASS} in build",
            "_internal/frameless.py:25 deletes by delattr __cause__ in build",
            "_internal/frameless.py:26 deletes by __delattr__ __context__ in build",
        ]
    )


def test_the_check_spares_no_named_write_or_delete_in_frameless() -> None:
    source = (
        "def frameless(failure):\n"
        "    setattr(failure, '__cause__', None)\n"
        "    BaseException.__setattr__(failure, '__context__', None)\n"
        "    del failure.__suppress_context__\n"
        "    delattr(failure, '__traceback__')\n"
        "    failure.with_traceback(None)\n"
    )

    assert sorted(link_writes(ast.parse(source), "_internal/frameless.py")) == [
        "_internal/frameless.py:2 sets by setattr __cause__ in frameless",
        "_internal/frameless.py:3 sets by __setattr__ __context__ in frameless",
        "_internal/frameless.py:4 deletes __suppress_context__ in frameless",
        "_internal/frameless.py:5 deletes by delattr __traceback__ in frameless",
        f"_internal/frameless.py:6 {THROUGH_THE_CLASS} in frameless",
    ]


def test_the_check_names_a_with_traceback_call_on_any_receiver_but_the_bare_base_class() -> None:
    source = (
        "TB = None\n"
        "raise_it = lambda failure: failure.with_traceback(TB)\n"
        "class Wrapper(ValueError):\n"
        "    def clear(self):\n"
        "        return super().with_traceback(None)\n"
        "    def again(self, other):\n"
        "        raise other.args[0].with_traceback(None)\n"
        "    def qualified(self):\n"
        "        return builtins.BaseException.with_traceback(self, None)\n"
        "    def spared(self):\n"
        "        return BaseException.with_traceback(self, None)\n"
    )

    assert sorted(link_writes(ast.parse(source), "_internal/elsewhere.py")) == [
        f"_internal/elsewhere.py:2 {THROUGH_THE_CLASS} in <module>",
        f"_internal/elsewhere.py:5 {THROUGH_THE_CLASS} in clear",
        f"_internal/elsewhere.py:7 {THROUGH_THE_CLASS} in again",
        f"_internal/elsewhere.py:9 {THROUGH_THE_CLASS} in qualified",
    ]


def test_the_check_spares_frameless_s_assignments_in_no_other_file() -> None:
    found = list(link_writes(ast.parse(PLANTED), "_internal/elsewhere.py"))

    assert sorted(each for each in found if each.endswith(" in frameless")) == [
        "_internal/elsewhere.py:2 assigns __cause__ in frameless",
        "_internal/elsewhere.py:3 assigns __context__ in frameless",
        "_internal/elsewhere.py:4 assigns __suppress_context__ in frameless",
        "_internal/elsewhere.py:5 assigns __traceback__ in frameless",
    ]
