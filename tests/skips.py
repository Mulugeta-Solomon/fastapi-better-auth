"""Every skip in this suite goes through here, and says which of three kinds it is.

A skipped test is green, so a lane that lost a whole class of tests would still pass. The rule:

1. **The environment is incomplete** - a driver or test dependency is not installed, a test helper
   cannot be imported, the harness cannot be reached. Under `CI` this FAILS, naming what is
   missing and how the lane should have provided it; everywhere else it skips as before.
   `require_module`, `environment_gap`, and `unimportable` for a name some other module lacks.
2. **The build under test predates the feature** - the published-wheel leg runs today's tests
   against an older release. Skips everywhere. `build_predates`, `build_predates_if`, and
   `unimportable` for a name the library itself lacks.
3. **The interpreter or platform lacks something.** Skips everywhere. `platform_lacks`,
   `platform_lacks_if`.

`tests/test_skip_sites.py` holds every other file to this: none may call pytest's skip functions
or marks directly. Standard library and pytest only, so the published-wheel leg can import it.
"""

from __future__ import annotations

import importlib
import os
from types import ModuleType
from typing import NoReturn

import pytest

Skipped = pytest.skip.Exception
"""What a skip raises, for tests that assert one."""
Failed = pytest.fail.Exception
"""What a failure raises, for tests that assert one."""

NOT_CI = frozenset({"", "0", "false", "no", "off"})
"""The values of `CI` that mean "not CI", compared stripped and lower-cased. Anything else means
CI: a value nobody anticipated turns the rule on, never off."""

LIBRARY = "fastapi_better_auth"
DETAIL_CHARS = 200
"""How much of an import error's own text a message carries."""
INSTALL_HINT = (
    "install it in this lane: the dev group in pyproject.toml, or the published-wheel leg's"
    " install line in .github/workflows/canary.yml"
)
TEST_PACKAGE = "tests"
CHECKOUT_HINT = (
    "it is part of this repository's tests/, which no install line provides: run the lane from a"
    " full checkout of the commit under test, and if the module or name is missing there, the"
    " test suite itself is broken"
)


def ci_enabled() -> bool:
    """Whether this run is CI, from the `CI` variable GitHub Actions sets to `true`."""
    return os.environ.get("CI", "").strip().lower() not in NOT_CI


def environment_gap(missing: str, *, provide: str) -> NoReturn:
    """Class 1: `missing` is absent. Fails under `CI`, naming it and how to provide it; skips
    elsewhere. Neither message may carry a connection string, password or token."""
    __tracebackhide__ = True
    if ci_enabled():
        pytest.fail(f"incomplete CI environment: {missing}; {provide}", pytrace=False)
    pytest.skip(missing, allow_module_level=True)


def require_module(name: str, *, reason: str | None = None) -> ModuleType:
    """Class 1: the module, imported. Absent, it fails under `CI`; elsewhere it skips exactly as
    `pytest.importorskip(name, reason=reason)` does."""
    __tracebackhide__ = True
    if not ci_enabled():
        module: ModuleType = pytest.importorskip(name, reason=reason)
        return module
    try:
        return importlib.import_module(name)
    except ImportError as exc:
        detail = f"{type(exc).__name__}: {exc}"[:DETAIL_CHARS]
        environment_gap(f"{name} is not importable ({detail})", provide=INSTALL_HINT)


def is_the_library(name: str | None) -> bool:
    """Whether an import error's `name` is this library or one of its modules."""
    return name is not None and (name == LIBRARY or name.startswith(f"{LIBRARY}."))


def is_a_test_helper(name: str | None) -> bool:
    """Whether an import error's `name` is this repository's test package or one of its modules."""
    return name is not None and (name == TEST_PACKAGE or name.startswith(f"{TEST_PACKAGE}."))


def unimportable(exc: ImportError, *, predates: str) -> NoReturn:
    """A module guard's caught `ImportError`, classified by the module that was missing.

    The library lacking a name is class 2 and skips with the guard's own reason, `predates`. Any
    other name - a third-party package, a `tests` helper, or a name that cannot be read - is
    class 1, and the message names it instead of claiming the build is too old. A `tests` helper
    gets the checkout hint, since no install line provides one.
    """
    __tracebackhide__ = True
    if is_the_library(exc.name):
        build_predates(predates)
    environment_gap(
        f"module {exc.name!r} could not be imported, so this test module cannot run",
        provide=CHECKOUT_HINT if is_a_test_helper(exc.name) else INSTALL_HINT,
    )


def build_predates(reason: str) -> NoReturn:
    """Class 2: the build under test predates what this test needs. Skips everywhere."""
    __tracebackhide__ = True
    pytest.skip(reason, allow_module_level=True)


def build_predates_if(condition: bool, *, reason: str) -> pytest.MarkDecorator:
    """Class 2, as a mark: skip where `condition` says the build predates the feature."""
    return pytest.mark.skipif(condition, reason=reason)


def platform_lacks(reason: str) -> NoReturn:
    """Class 3: this interpreter or platform lacks what the test needs. Skips everywhere."""
    __tracebackhide__ = True
    pytest.skip(reason, allow_module_level=True)


def platform_lacks_if(condition: bool, *, reason: str) -> pytest.MarkDecorator:
    """Class 3, as a mark: skip where `condition` says this interpreter lacks it."""
    return pytest.mark.skipif(condition, reason=reason)
