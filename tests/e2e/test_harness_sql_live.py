"""`harness_sql` against the real harness database: what it tells apart, proven on real psql.

A statement psql refuses is a defect in the test and must fail, `CI` or not; only an unreachable
database is an environment gap. psql 17, 18 and 19 say which with their exit status only when the
statement arrives as a script (exit 3, `EXIT_USER`, `src/bin/psql/mainloop.c:589-590` in all three);
with `-c` a refused statement exits 1 (`src/bin/psql/startup.c:377-385` at REL_17_12), the status
an unreachable container shares. Each backend line runs this against its own Postgres image's psql.
The assertions name the wording and the status, so the `-c` form fails here in `CI` as well.

Imports nothing newer than 0.1.0, so it runs on the published-wheel leg too.
"""

from __future__ import annotations

import pytest

from tests import skips

from .conftest import harness_sql

pytestmark = pytest.mark.e2e

MARKER = "wp43-statement-text"
"""Appears only in the statement, never in psql's first error line, so a message that carries it
carried the statement."""
ABSENT_RELATION = "wp43_no_such_relation"
REFUSED_STATEMENT = f"SELECT '{MARKER}' FROM {ABSENT_RELATION}"
REFUSAL = f'relation "{ABSENT_RELATION}" does not exist'
"""psql's own error line for the statement above."""


def outcome_of(sql: str) -> BaseException | None:
    """What `harness_sql` raised, caught here so a skip cannot pass for a red test."""
    try:
        harness_sql(sql)
    except (skips.Skipped, skips.Failed) as outcome:
        return outcome
    return None


def test_a_statement_that_runs_returns_quietly(harness: str) -> None:
    assert outcome_of("SELECT 1") is None


def test_a_statement_psql_refuses_fails_naming_psql_and_its_status(harness: str) -> None:
    outcome = outcome_of(REFUSED_STATEMENT)

    assert isinstance(outcome, skips.Failed), f"a refused statement must fail, got {outcome!r}"
    message = str(outcome)
    assert "psql refused this test's statement" in message
    assert "exit 3" in message
    assert REFUSAL in message
    assert MARKER not in message
