"""No code under `src/` assigns an error's traceback or links, except `frameless`'s own fast path.

An assignment to `__traceback__`, `__cause__`, `__context__` or `__suppress_context__` goes
through the error's own class, which can refuse the write or take it without making it. A
traceback is cleared with `BaseException.with_traceback(error, None)`, and the links are cut with
`frameless` (`_internal/frameless.py`), which assigns them only where the class writes them as
`BaseException` does. The check reads every module by syntax tree; it is proved first on a planted
source.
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
"""`(file, function, name)` of the three assignments `frameless` makes on its fast path."""

GUIDE = (
    "an assignment goes through the error's own class, which can refuse it or take it without"
    " making it: clear a traceback with `BaseException.with_traceback(error, None)`, and cut the"
    " links with `frameless` (`_internal/frameless.py`)"
)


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


def link_writes(tree: ast.Module, file: str) -> Iterator[str]:
    """`file:line assigns <name> in <function>` for each assignment to a link name outside
    `ALLOWED`."""
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    pending: list[tuple[ast.AST, str]] = [(tree, "<module>")]
    while pending:
        node, function = pending.pop()
        for target in _targets(node):
            for attribute in _attributes(target):
                if attribute.attr in LINK_NAMES and (file, function, attribute.attr) not in ALLOWED:
                    yield f"{file}:{attribute.lineno} assigns {attribute.attr} in {function}"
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
)


def test_the_check_names_each_assignment_and_spares_only_frameless_s_fast_path() -> None:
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
        ]
    )


def test_the_check_spares_frameless_s_assignments_in_no_other_file() -> None:
    found = list(link_writes(ast.parse(PLANTED), "_internal/elsewhere.py"))

    assert sorted(each for each in found if each.endswith(" in frameless")) == [
        "_internal/elsewhere.py:2 assigns __cause__ in frameless",
        "_internal/elsewhere.py:3 assigns __context__ in frameless",
        "_internal/elsewhere.py:4 assigns __suppress_context__ in frameless",
        "_internal/elsewhere.py:5 assigns __traceback__ in frameless",
    ]
