"""Load a `.github/scripts` module by path, the way the workflow's python3 would find it.

The workflow runs each script as `python3 .github/scripts/<name>.py`, which puts the script's
own directory first on `sys.path`, so a script imports its siblings (`canary_tags`) by bare
name. Tests load by file path instead, so each sibling a script imports is loaded first and
registered under that bare name, which is where the script's `import` finds it.
"""

from __future__ import annotations

import functools
import importlib.util
import pathlib
import sys
from types import ModuleType

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".github" / "scripts"
SIBLINGS = (
    "assert_published_wheel",
    "canary_tags",
    "canary_results",
    "upstream_release_watch",
    "upstream_watch_list",
)
"""The modules other scripts import, in dependency order: each imports only those before it."""


@functools.cache
def load_script_module(name: str) -> ModuleType:
    """`.github/scripts/<name>.py`, executed once and registered as `sys.modules[name]`."""
    before = SIBLINGS[: SIBLINGS.index(name)] if name in SIBLINGS else SIBLINGS
    for sibling in before:
        load_script_module(sibling)
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Siblings import each other by bare name, and `dataclasses` resolves string annotations
    # through sys.modules[cls.__module__].
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def sibling_names() -> frozenset[str]:
    """Every module in `.github/scripts`, by the bare name a sibling would import it as."""
    return frozenset(path.stem for path in SCRIPTS.glob("*.py"))
