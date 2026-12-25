"""Every log call in `src/` stands inside `with best_effort:`, or is listed here with its reason.

`logging` lets the error of a deployment's own filter or handler out of `logger.warning(...)`. A
line may not change an answer, so the library drops such an error, in one place. This file reads
`src/` by its syntax tree and fails on a new log call that is outside that place.
"""

from __future__ import annotations

import ast
import pathlib
from collections.abc import Mapping

import pytest

from tests.log_calls import (
    GUARD,
    LogCall,
    calls_in,
    crowded_guards,
    log_calls,
    loose_loggers,
    parsed_files,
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


def problems(calls: list[LogCall], listed: Mapping[LogSite, str]) -> list[str]:
    unlisted = [
        f"{call.place} logs outside `with {GUARD}:`. A log filter or handler that raises would"
        f" change the answer there. Put the call, and nothing else, inside `with {GUARD}:`"
        f" (`_internal/{GUARD}.py`), or list it in `UNGUARDED` in tests/test_log_calls.py with"
        " the reason nothing it raises can reach an answer"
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


@pytest.mark.parametrize("use", ["say = logger.warning", "tell(logger)", "getattr(logger, 'info')"])
def test_a_logger_used_for_anything_else_is_found(use: str) -> None:
    assert len(loose_loggers(ast.parse(f"{use}\nlogger.info('x')\n"), PLANTED)) == 1
