"""Every skip under `tests/` goes through `tests/skips.py`, so every skip says which class it is.

A raw `pytest.skip`, `pytest.importorskip`, `pytest.mark.skip` or `pytest.mark.skipif` anywhere
else fails this file. The check reads the syntax tree, not the text: a docstring or a comment that
mentions one of the four is not a use, and an alias (`import pytest as p`, `from pytest import
skip`, `from pytest import mark`) is still one.
"""

from __future__ import annotations

import ast
import pathlib
from typing import NamedTuple

import pytest

TESTS = pathlib.Path(__file__).resolve().parent
HELPER = TESTS / "skips.py"
RAW = frozenset({"pytest.skip", "pytest.importorskip", "pytest.mark.skip", "pytest.mark.skipif"})
FEWEST_FILES = 100
"""Fewer Python files than this under tests/ means the walk is broken, not that the tree shrank."""


class Use(NamedTuple):
    line: int
    name: str


def pytest_aliases(tree: ast.Module) -> dict[str, str]:
    """Each local name bound to pytest or to something in it, mapped to its dotted pytest name."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "pytest":
                    local = alias.asname or "pytest"
                    aliases[local] = alias.name if alias.asname else "pytest"
        elif (
            isinstance(node, ast.ImportFrom)
            and node.level == 0
            and node.module
            and node.module.split(".")[0] == "pytest"
        ):
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def dotted(node: ast.expr, aliases: dict[str, str]) -> str | None:
    """`node` as a dotted pytest name, when it is a name or attribute chain rooted in pytest."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id)
    if isinstance(node, ast.Attribute):
        base = dotted(node.value, aliases)
        return None if base is None else f"{base}.{node.attr}"
    return None


def raw_skip_uses(source: str) -> list[Use]:
    """Every use, or import, of one of the four raw pytest skip names in `source`."""
    tree = ast.parse(source)
    aliases = pytest_aliases(tree)
    uses = [
        Use(node.lineno, name)
        for node in ast.walk(tree)
        if isinstance(node, ast.Name | ast.Attribute) and (name := dotted(node, aliases)) in RAW
    ]
    uses += [
        Use(node.lineno, f"{node.module}.{alias.name}")
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module
        for alias in node.names
        if f"{node.module}.{alias.name}" in RAW
    ]
    return sorted(uses)


IMPORT_ERRORS = frozenset({"ImportError", "ModuleNotFoundError"})
CLASSIFIERS = frozenset(
    {
        "build_predates",
        "build_predates_if",
        "platform_lacks",
        "platform_lacks_if",
        "environment_gap",
        "require_module",
    }
)
"""Every entry point of tests/skips.py that decides a class itself. `unimportable` is the one a
caught ImportError may reach: it decides from the missing module's name."""


def catches_an_import_error(handler: ast.ExceptHandler) -> bool:
    """Whether `handler` names ImportError or ModuleNotFoundError, alone or in a tuple."""
    caught = handler.type
    names = caught.elts if isinstance(caught, ast.Tuple) else [caught]
    return any(isinstance(name, ast.Name) and name.id in IMPORT_ERRORS for name in names)


def imported_as(tree: ast.Module) -> dict[str, frozenset[str]]:
    """Each name a `from ... import` binds anywhere in the module, with every name it stands for.

    Every binding counts, whichever function holds it. Two scopes may bind one name to two helpers;
    the guard reads a call as any of them instead of working out which scope the call sits in.
    """
    bindings = [
        (alias.asname or alias.name, alias.name)
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    ]
    return {
        local: frozenset(original for name, original in bindings if name == local)
        for local, _ in bindings
    }


def called_names(call: ast.Call, imported: dict[str, frozenset[str]]) -> frozenset[str]:
    """Every name a call may reach: `f(...)` under each name `f` stands for, or `module.f(...)`."""
    if isinstance(call.func, ast.Name):
        return imported.get(call.func.id, frozenset({call.func.id}))
    if isinstance(call.func, ast.Attribute):
        return frozenset({call.func.attr})
    return frozenset()


def classified_in_import_handlers(source: str) -> list[Use]:
    """Every call that may decide a skip class inside a handler catching an import error.

    A classifier imported under another name is followed to its own name, and a name that two
    scopes bind to different helpers counts as each of them, so reusing a name passes nothing. A
    name rebound by an assignment (`old = skips.build_predates`) or wrapped in another function is
    not followed: this reads imports and calls, it does not run the module.
    """
    tree = ast.parse(source)
    imported = imported_as(tree)
    handlers = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ExceptHandler) and catches_an_import_error(node)
    ]
    uses = [
        Use(node.lineno, name)
        for handler in handlers
        for statement in handler.body
        for node in ast.walk(statement)
        if isinstance(node, ast.Call)
        for name in called_names(node, imported) & CLASSIFIERS
    ]
    return sorted(uses)


def python_files() -> list[pathlib.Path]:
    return sorted(path for path in TESTS.rglob("*.py") if "__pycache__" not in path.parts)


def test_no_file_but_the_helper_skips_directly() -> None:
    found = {
        str(path.relative_to(TESTS.parent)): uses
        for path in python_files()
        if path != HELPER and (uses := raw_skip_uses(path.read_text(encoding="utf-8")))
    }

    assert not found, (
        "skip through tests/skips.py, naming the class (environment gap, build predates,"
        f" platform lacks), never with pytest directly: {found}"
    )


def test_the_walk_covers_the_whole_tree() -> None:
    files = python_files()

    assert len(files) >= FEWEST_FILES
    assert HELPER in files
    assert TESTS / "e2e" / "conftest.py" in files


class TestTheCheckItself:
    """Proven against planted sources, so a green tree means clean and not blind."""

    def test_a_raw_importorskip_is_found(self) -> None:
        source = 'import pytest\n\npytest.importorskip("asyncpg")\n'

        assert raw_skip_uses(source) == [Use(3, "pytest.importorskip")]

    def test_a_raw_skip_mark_and_skipif_mark_are_found(self) -> None:
        source = (
            "import pytest\n"
            "@pytest.mark.skipif(True, reason='r')\n"
            "def test_a(): ...\n"
            "@pytest.mark.skip\n"
            "def test_b(): ...\n"
            "pytest.skip('r', allow_module_level=True)\n"
        )

        assert [use.name for use in raw_skip_uses(source)] == [
            "pytest.mark.skipif",
            "pytest.mark.skip",
            "pytest.skip",
        ]

    def test_aliases_are_found(self) -> None:
        source = (
            "import pytest as p\n"
            "from pytest import mark, skip as s\n"
            "p.importorskip('x')\n"
            "mark.skipif(True, reason='r')\n"
            "s('r')\n"
        )

        assert [use.name for use in raw_skip_uses(source)] == [
            "pytest.skip",
            "pytest.importorskip",
            "pytest.mark.skipif",
            "pytest.skip",
        ]

    def test_reaching_through_a_raw_name_counts(self) -> None:
        assert raw_skip_uses("import pytest\nE = pytest.skip.Exception\n") == [
            Use(2, "pytest.skip")
        ]

    def test_a_docstring_or_a_comment_is_not_a_use(self) -> None:
        source = (
            '"""A skip written as `pytest.skip(...)` or pytest.importorskip("x")."""\n'
            "import pytest\n"
            "# pytest.mark.skipif(True)\n"
            "RUNNER = 'except pytest.skip.Exception'\n"
            "pytest.fail('not a skip')\n"
        )

        assert raw_skip_uses(source) == []

    def test_the_published_wheel_guards_docstring_does_not_fool_it(self) -> None:
        """Its docstring quotes a raw `pytest.skip(...)` at line 6; its runner is a string."""
        path = TESTS / "test_published_wheel_import_guard.py"
        source = path.read_text(encoding="utf-8")

        assert "pytest.skip(" in source
        assert raw_skip_uses(source) == []

    def test_other_libraries_skip_names_are_not_pytests(self) -> None:
        source = "import unittest\nfrom other import skip\nskip()\nunittest.skip('r')\n"

        assert raw_skip_uses(source) == []


def test_an_import_error_is_classified_only_by_unimportable() -> None:
    """The rule that started this: a guard catching `ImportError` may not decide the class itself.

    `except ImportError: build_predates(...)` would hide a missing dependency as an old wheel, as
    eight live modules did; only `unimportable` reads the missing module's name and decides.
    """
    found = {
        str(path.relative_to(TESTS.parent)): uses
        for path in python_files()
        if path != HELPER
        and (uses := classified_in_import_handlers(path.read_text(encoding="utf-8")))
    }

    assert not found, f"route a caught ImportError through unimportable(exc, ...): {found}"


class TestTheImportHandlerCheck:
    """Proven against planted sources, like the raw-call check above."""

    def test_a_class_decided_inside_an_import_error_handler_is_found(self) -> None:
        source = (
            "from tests.skips import build_predates\n"
            "try:\n"
            "    from fastapi_better_auth import New\n"
            "except ImportError:\n"
            "    build_predates('this build predates New')\n"
        )

        assert classified_in_import_handlers(source) == [Use(5, "build_predates")]

    def test_every_entry_point_but_unimportable_is_found_however_it_is_reached(self) -> None:
        source = (
            "from tests import skips\n"
            "from tests.skips import platform_lacks\n"
            "try:\n"
            "    import x\n"
            "except (OSError, ModuleNotFoundError) as exc:\n"
            "    skips.environment_gap('x', provide='y')\n"
            "    skips.require_module('x')\n"
            "    platform_lacks('x')\n"
            "    skips.build_predates_if(True, reason='x')\n"
            "    skips.platform_lacks_if(True, reason='x')\n"
        )

        assert [use.name for use in classified_in_import_handlers(source)] == [
            "environment_gap",
            "require_module",
            "platform_lacks",
            "build_predates_if",
            "platform_lacks_if",
        ]

    def test_a_classifier_imported_under_another_name_is_found(self) -> None:
        """`from tests.skips import build_predates as old_build` is still `build_predates`."""
        source = (
            "from tests import skips as s\n"
            "from tests.skips import build_predates as old_build, require_module as need\n"
            "try:\n"
            "    from fastapi_better_auth import New\n"
            "except ImportError:\n"
            "    old_build('this build predates New')\n"
            "    need('asyncpg')\n"
            "    s.platform_lacks('x')\n"
        )

        assert classified_in_import_handlers(source) == [
            Use(6, "build_predates"),
            Use(7, "require_module"),
            Use(8, "platform_lacks"),
        ]

    @pytest.mark.parametrize("classifier_first", [True, False])
    def test_one_name_bound_to_two_helpers_is_read_as_either(self, classifier_first: bool) -> None:
        """Two functions may bind one name to different helpers; reusing a name passes nothing."""
        hides = (
            "def feature_probe():\n"
            "    from tests.skips import build_predates as classify\n"
            "    try:\n"
            "        import missing\n"
            "    except ImportError:\n"
            "        classify('old build')\n"
        )
        allowed = "def dependency_probe():\n    from tests.skips import unimportable as classify\n"
        source = hides + allowed if classifier_first else allowed + hides
        line = 6 if classifier_first else 8

        assert classified_in_import_handlers(source) == [Use(line, "build_predates")]

    def test_a_plain_import_counts_when_another_scope_reuses_its_name(self) -> None:
        source = (
            "def feature_probe():\n"
            "    from tests.skips import build_predates\n"
            "    try:\n"
            "        import missing\n"
            "    except ImportError:\n"
            "        build_predates('old build')\n"
            "def dependency_probe():\n"
            "    from tests.skips import unimportable as build_predates\n"
        )

        assert classified_in_import_handlers(source) == [Use(6, "build_predates")]

    def test_a_classifier_no_import_in_view_names_is_read_by_its_own_name(self) -> None:
        source = (
            "from tests.skips import *\n"
            "try:\n"
            "    import x\n"
            "except ImportError:\n"
            "    build_predates('r')\n"
        )

        assert classified_in_import_handlers(source) == [Use(5, "build_predates")]

    def test_unimportable_under_another_name_is_still_allowed(self) -> None:
        source = (
            "from tests.skips import unimportable as classify\n"
            "try:\n"
            "    import x\n"
            "except ImportError as exc:\n"
            "    classify(exc, predates='r')\n"
        )

        assert classified_in_import_handlers(source) == []

    def test_unimportable_is_the_one_allowed_classifier(self) -> None:
        source = (
            "from tests.skips import unimportable\n"
            "try:\n"
            "    import x\n"
            "except ImportError as exc:\n"
            "    unimportable(exc, predates='r')\n"
        )

        assert classified_in_import_handlers(source) == []

    def test_other_handlers_and_code_outside_handlers_are_not_its_business(self) -> None:
        source = (
            "from tests.skips import build_predates, environment_gap\n"
            "try:\n"
            "    import x\n"
            "except OSError:\n"
            "    environment_gap('x', provide='y')\n"
            "build_predates('r')\n"
        )

        assert classified_in_import_handlers(source) == []
