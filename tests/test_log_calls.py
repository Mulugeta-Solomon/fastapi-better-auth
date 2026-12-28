"""Every log call in `src/` stands inside `with best_effort:`, or is listed here with its reason.

`logging` lets the error of a deployment's own filter or handler out of `logger.warning(...)`. A
line may not change an answer, so the library drops such an error. This file reads `src/` by its
syntax tree and fails on a new log call that is outside `with best_effort:`, on a new caller of a
line listed here, and on a way of logging that the reading would not see.
"""

from __future__ import annotations

import ast
import pathlib
from collections import Counter
from collections.abc import Iterable, Mapping

import pytest

from tests.log_calls import (
    GUARD,
    LogCall,
    borrowed_loggers,
    busy_arguments,
    calls_in,
    crowded_guards,
    foreign_logging,
    log_calls,
    loose_loggers,
    parsed_files,
    references,
)
from tests.log_hygiene import LogSite, log_sites, manifest_site

CONTAINED_WITH_ITS_LATCH = (
    "its caller's `except Exception` covers the latch and the clock as well as the line"
)

UNGUARDED: Mapping[LogSite, str] = {
    manifest_site("session store lookup could not complete"): CONTAINED_WITH_ITS_LATCH,
    manifest_site("session store lookups are failing in more"): CONTAINED_WITH_ITS_LATCH,
    manifest_site("get-session at %s could not be used: %s"): CONTAINED_WITH_ITS_LATCH,
    manifest_site("get-session at %s could not be used in more"): CONTAINED_WITH_ITS_LATCH,
    manifest_site("CookieVerifier: the store's statement_timeout"): (
        "written at construction only, where its caller drops what the store or the log raises"
    ),
}
"""The log calls that need no `with best_effort:` of their own, each with the reason. The rows that
prove each are in `test_store_lookup_warning.py`, `test_contained_store_warning.py`,
`test_remote_outage_hygiene.py` and `test_store_published_bound.py`."""

CALLERS_OF_UNGUARDED: Mapping[str, Mapping[str, int]] = {
    "diagnostics.py:lookup_failed": {"outage.py:report_once": 1},
    "diagnostics.py:lookup_kinds_suppressed": {"outage.py:report_once": 1},
    "diagnostics.py:bound_not_below_deadline": {"cookie_verifier.py:_warn_of_a_late_bound": 1},
    "remote_outage.py:failed": {
        "remote_probe.py:_probe_get": 1,
        "remote_response.py:_unusable": 1,
        "remote_verifier.py:_acquire": 1,
        "remote_verifier.py:_get": 1,
    },
}
"""Each function that writes a line of `UNGUARDED`, and every place in `src/` that reads its name."""

METHODS = frozenset({"failed"})
"""Those of them that are methods: a plain name spelled the same is something else."""


def problems(calls: list[LogCall], listed: Mapping[LogSite, str]) -> list[str]:
    unlisted = [
        f"{call.place} logs outside `with {GUARD}:`. A log filter or handler that raises would"
        f" change the answer there. Put the call, and nothing else, inside `with {GUARD}:`"
        f" (`_internal/{GUARD}.py`; import it at the top of the module, and bind its name to"
        " nothing else), or list it in `UNGUARDED` in tests/test_log_calls.py with the reason"
        " nothing it raises can reach an answer"
        for call in calls
        if not call.guarded and call.site not in listed
    ]
    guarded = {call.site for call in calls if call.guarded}
    unguarded = {call.site for call in calls if not call.guarded}
    stale = [
        f"`UNGUARDED` lists {site.module}'s {site.template[:40]!r}, which is guarded or gone:"
        " remove it"
        for site in listed
        if site not in unguarded or site in guarded
    ]
    return [*unlisted, *stale]


def test_every_log_call_in_src_is_guarded_or_listed_with_a_reason() -> None:
    found = problems(log_calls(), UNGUARDED)

    assert not found, "\n".join(found)


def test_no_guard_in_src_holds_more_than_log_calls() -> None:
    found = [each for tree, path in parsed_files() for each in crowded_guards(tree, path)]

    assert not found, "\n".join(found)


def test_no_module_in_src_uses_its_logger_but_to_write_a_line() -> None:
    found = [each for tree, path in parsed_files() for each in loose_loggers(tree, path)]

    assert not found, "\n".join(found)


def caller_problems(
    trees: Iterable[tuple[ast.Module, pathlib.Path]], writer: str, listed: Mapping[str, int]
) -> list[str]:
    name = writer.partition(":")[2]
    found = Counter(
        place
        for tree, path in trees
        for place in references(tree, path, name, method=name in METHODS)
    )
    if found == listed:
        return []
    said = (
        f"`{name}` is read at {dict(found)} and listed at {dict(listed)}. Its line stands outside"
        f" `with {GUARD}:`, so only another guard drops what the logging raises there: `failed` has"
        " its own, and each other line has its listed caller's. Without one the error changes the"
        " answer. See to that, then list the caller in `CALLERS_OF_UNGUARDED`"
    )
    return [said]


def test_the_listed_lines_are_written_by_the_functions_whose_callers_are_listed() -> None:
    writers = {f"{call.path.name}:{call.function}" for call in log_calls() if not call.guarded}

    assert writers == set(CALLERS_OF_UNGUARDED)


@pytest.mark.parametrize("writer", list(CALLERS_OF_UNGUARDED))
def test_a_listed_line_is_reached_by_its_listed_callers_only(writer: str) -> None:
    found = caller_problems(parsed_files(), writer, CALLERS_OF_UNGUARDED[writer])

    assert not found, "\n".join(found)


def test_src_takes_nothing_from_logging_but_its_logger_and_types() -> None:
    found = [each for tree, path in parsed_files() for each in foreign_logging(tree, path)]

    assert not found, "\n".join(found)


def test_every_module_in_src_writes_on_a_logger_of_its_own() -> None:
    found = [each for tree, path in parsed_files() for each in borrowed_loggers(tree, path)]

    assert not found, "\n".join(found)


def test_no_line_in_a_guard_calls_more_than_the_listed_names() -> None:
    found = [each for tree, path in parsed_files() for each in busy_arguments(tree, path)]

    assert not found, "\n".join(found)


def test_the_calls_read_here_are_the_manifest_s_sites() -> None:
    """One reader could go blind where the other sees, so the two are held to each other."""
    assert {call.site for call in log_calls()} == log_sites()
    assert len(log_calls()) == len(log_sites()), "two calls share a level and a template"


# ---------------------------------------------------------------- the reader itself

IMPORTED = "from .best_effort import best_effort\n"
PLANTED = pathlib.Path("planted.py")


def read(source: str) -> list[bool]:
    return [call.guarded for call in calls_in(ast.parse(source), PLANTED)]


@pytest.mark.parametrize(
    ("source", "guarded"),
    [
        (IMPORTED + "with best_effort:\n    logger.warning('x')\n", [True]),
        (IMPORTED + "with best_effort:\n    if a:\n        logger.info('x')\n", [True]),
        (IMPORTED + "with best_effort.beside(e):\n    logger.exception('x')\n", [True]),
        (IMPORTED + "with best_effort.beside(find()):\n    logger.exception('x')\n", [False]),
        (IMPORTED + "with best_effort.other(e):\n    logger.exception('x')\n", [False]),
        (IMPORTED + "with other.beside(e):\n    logger.exception('x')\n", [False]),
        ("with best_effort.beside(e):\n    logger.exception('x')\n", [False]),
        (IMPORTED + "logger.warning('x')\n", [False]),
        (IMPORTED + "with best_effort:\n    pass\nlogger.warning('x')\n", [False]),
        (IMPORTED + "with other:\n    logger.warning('x')\n", [False]),
        ("with best_effort:\n    logger.warning('x')\n", [False]),
        ("from x import best_effort\nwith best_effort:\n    logger.warning('x')\n", [False]),
        (IMPORTED + "with best_effort:\n    f = lambda: logger.warning('x')\n", [False]),
        (IMPORTED + "with best_effort:\n    def f():\n        logger.info('x')\n", [False]),
        (IMPORTED + "try:\n    logger.error('x')\nexcept Exception:\n    raise\n", [False]),
        (IMPORTED + "audit.warning('x')\n", [False]),
    ],
)
def test_the_reader_says_which_call_is_guarded(source: str, guarded: list[bool]) -> None:
    assert read(source) == guarded


@pytest.mark.parametrize(
    "bound_again",
    [
        "def f(best_effort):\n    ...\n",
        "async def f(*, best_effort=None):\n    ...\n",
        "def f():\n    best_effort = nullcontext()\n",
        "def f():\n    for best_effort in guards:\n        ...\n",
        "def f():\n    with nullcontext() as best_effort:\n        ...\n",
        "def f():\n    from contextlib import nullcontext as best_effort\n",
        "def best_effort():\n    ...\n",
        "class best_effort:\n    ...\n",
        "try:\n    ...\nexcept E as best_effort:\n    ...\n",
        "match a:\n    case best_effort:\n        ...\n",
        "match a:\n    case [*best_effort]:\n        ...\n",
        "match a:\n    case {**best_effort}:\n        ...\n",
        "import best_effort\n",
        "del best_effort\n",
    ],
)
def test_a_guard_s_name_that_something_else_binds_guards_nothing(bound_again: str) -> None:
    """Nothing here says which of the two a `with` means, so the module's calls count as bare."""
    line = "with best_effort:\n    logger.warning('x')\n"

    assert read(IMPORTED + line) == [True]
    assert read(IMPORTED + bound_again + line) == [False]


def test_a_call_that_is_neither_is_named_with_what_to_do() -> None:
    source = "def later():\n    logger.warning('a new line')\n"

    (problem,) = problems(calls_in(ast.parse(source), PLANTED), {})

    assert problem.startswith("planted.py:2 (later) logs outside `with best_effort:`")
    assert "`UNGUARDED`" in problem


def test_a_reason_for_a_call_that_is_guarded_or_gone_is_stale() -> None:
    source = IMPORTED + "with best_effort:\n    logger.warning('x')\n"
    guarded = LogSite("planted", "warning", "x")
    gone = LogSite("planted", "warning", "y")

    found = problems(calls_in(ast.parse(source), PLANTED), {guarded: "", gone: ""})

    assert ["guarded or gone" in each for each in found] == [True, True]


@pytest.mark.parametrize(
    "body",
    [
        "fire()",
        "logger.warning('x')\n    fire()",
        "if a:\n        fire()",
        "if fire():\n        logger.warning('x')",
    ],
)
def test_a_guard_around_anything_else_is_found(body: str) -> None:
    tree = ast.parse(f"{IMPORTED}with best_effort:\n    {body}\n")

    assert len(crowded_guards(tree, PLANTED)) == 1


@pytest.mark.parametrize("managers", ["best_effort, work()", "work(), best_effort"])
def test_a_guard_that_shares_its_with_is_found(managers: str) -> None:
    """The guard drops what a manager after it raises, and the line is never written."""
    tree = ast.parse(f"{IMPORTED}with {managers}:\n    logger.warning('x')\n")

    assert len(crowded_guards(tree, PLANTED)) == 1


@pytest.mark.parametrize("use", ["say = logger.warning", "tell(logger)", "getattr(logger, 'info')"])
def test_a_logger_used_for_anything_else_is_found(use: str) -> None:
    assert len(loose_loggers(ast.parse(f"{use}\nlogger.info('x')\n"), PLANTED)) == 1


OWN_LOGGER = 'import logging\nlogger = logging.getLogger("fastapi_better_auth")\n'


@pytest.mark.parametrize(
    "source",
    [
        'from logging import warning as _w\n_w("bare")',
        'from logging import *\nwarning("x")',
        "from logging.handlers import MemoryHandler",
        'import logging\nlogging.warning("x")',
        'import logging as log\nlog.warning("x")',
        'import logging\nlogging.root.warning("x")',
        'import logging\ngetattr(logging, "warning")("x")',
    ],
)
def test_another_way_into_logging_is_found(source: str) -> None:
    (problem,) = foreign_logging(ast.parse(source), PLANTED)

    assert problem.startswith("planted.py:")


@pytest.mark.parametrize(
    "source",
    [
        "from .core import logger as audit",
        "from .core import logger",
        "from . import core\ncore.logger.warning('x')",
        "logger = audit",
        'import logging\nlogger = logging.getLogger("another")',
        'import logging\naudit = logging.getLogger("fastapi_better_auth")',
    ],
)
def test_a_logger_that_is_not_the_module_s_own_is_found(source: str) -> None:
    (problem,) = borrowed_loggers(ast.parse(source), PLANTED)

    assert problem.startswith("planted.py")


def test_a_module_s_own_logger_and_the_types_are_no_problem() -> None:
    source = OWN_LOGGER + "def f(to: logging.Logger, record: logging.LogRecord) -> None: ...\n"
    tree = ast.parse(source)

    assert foreign_logging(tree, PLANTED) == []
    assert borrowed_loggers(tree, PLANTED) == []


@pytest.mark.parametrize(
    "line",
    [
        "logger.warning('%s', fingerprint(x))",
        "logger.warning('%s', safe_label(fingerprint(x)))",
        "logger.warning('%s', ', '.join(fingerprint(n) for n in x))",
        "logger.warning('%s', ' '.join(x))",
        "logger.error('x', exc_info=failure())",
    ],
)
def test_a_call_in_a_guarded_line_s_arguments_is_found(line: str) -> None:
    (problem,) = busy_arguments(ast.parse(f"with best_effort:\n    {line}\n"), PLANTED)

    assert "compute it before the `with`" in problem


def test_the_named_calls_may_stand_in_a_guarded_line_s_arguments() -> None:
    line = "logger.warning('%s %s', safe_label(x), ', '.join(safe_label(n) for n in x))"

    assert busy_arguments(ast.parse(f"with best_effort:\n    {line}\n"), PLANTED) == []


@pytest.mark.parametrize(
    ("writer", "source"),
    [
        ("diagnostics.py:lookup_failed", "lookup_failed('x', None, 'm')"),
        ("diagnostics.py:lookup_failed", "diagnostics.lookup_failed('x', None, 'm')"),
        ("diagnostics.py:lookup_kinds_suppressed", "say = lookup_kinds_suppressed"),
        ("diagnostics.py:bound_not_below_deadline", "bound_not_below_deadline(1.0, 1.0)"),
        ("remote_outage.py:failed", "outage.failed('x')"),
        ("remote_outage.py:failed", "getattr(outage, 'failed')('x')"),
    ],
)
def test_a_new_caller_of_a_listed_line_is_found(writer: str, source: str) -> None:
    tree = ast.parse(f"def later():\n    {source}\n")

    (problem,) = caller_problems([(tree, PLANTED)], writer, {})

    assert "'planted.py:later': 1" in problem
    assert "Without one the error changes the answer" in problem


def test_a_caller_by_an_import_s_alias_is_found() -> None:
    tree = ast.parse("from .diagnostics import lookup_failed as say\nsay('x', None, 'm')\n")

    (problem,) = caller_problems([(tree, PLANTED)], "diagnostics.py:lookup_failed", {})

    assert "'planted.py:<module>': 1" in problem
