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
