"""`tests/script_loader.py` knows which `.github/scripts` modules other scripts import.

A script loaded by path finds a sibling only if the loader registered it first, so a sibling it
does not name loads only when some earlier test happened to load it.
"""

from __future__ import annotations

import ast
import pathlib

from tests.script_loader import SCRIPTS, SIBLINGS, sibling_names


def imported_siblings(path: pathlib.Path) -> set[str]:
    """What the module imports as it loads: its own top level only, so an import inside a
    function or under `TYPE_CHECKING`, which breaks a cycle, is not one."""
    found: set[str] = set()
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            found.add(node.module)
    return found & sibling_names()


def test_every_script_another_imports_is_named_before_it() -> None:
    wrong: list[tuple[str, str]] = []
    for path in sorted(SCRIPTS.glob("*.py")):
        name = path.stem
        loaded_first = SIBLINGS[: SIBLINGS.index(name)] if name in SIBLINGS else SIBLINGS
        wrong += [
            (name, needed)
            for needed in sorted(imported_siblings(path))
            if needed not in loaded_first
        ]

    assert wrong == [], f"(script, sibling it imports that the loader does not load first): {wrong}"
