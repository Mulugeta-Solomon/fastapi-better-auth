"""`harness_sql` (tests/e2e/conftest.py): an unreachable harness database is an environment gap,
a statement psql refused is a defect in the test.

Docker is never run: `subprocess.run` is replaced by a fake that honours `check=` the way the real
one does. Exit status 3 is what psql returns when a script statement fails with `ON_ERROR_STOP`
set (psql's documentation); any other non-zero status means psql never ran the statement - the
docker CLI, Compose or the container is not there.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Sequence
from typing import Any

import pytest

from tests import skips
from tests.e2e import conftest

STATEMENT = "UPDATE session SET \"expiresAt\" = now() WHERE token = 'secret-token-value'"
UNREACHABLE = 'service "postgres" is not running'
REFUSED = 'ERROR:  relation "sesion" does not exist'

Run = Callable[..., "subprocess.CompletedProcess[bytes]"]


def fake_run(returncode: int, stderr: str = "", *, missing: bool = False) -> Run:
    def run(args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if missing:
            raise FileNotFoundError(2, "The system cannot find the file specified")
        completed = subprocess.CompletedProcess(list(args), returncode, b"", stderr.encode())
        if kwargs.get("check") and returncode:
            raise subprocess.CalledProcessError(returncode, list(args), b"", stderr.encode())
        return completed

    return run


def outcome_of(sql: str) -> BaseException | None:
    """What `harness_sql` raised, caught here so a skip cannot pass for a red test."""
    try:
        conftest.harness_sql(sql)
    except (skips.Skipped, skips.Failed) as outcome:
        return outcome
    return None


@pytest.fixture(params=["ci", "local"])
def ci(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    if request.param == "ci":
        monkeypatch.setenv("CI", "true")
        return True
    monkeypatch.delenv("CI", raising=False)
    return False


def test_a_statement_that_ran_returns_quietly(monkeypatch: pytest.MonkeyPatch, ci: bool) -> None:
    monkeypatch.setattr(subprocess, "run", fake_run(0))

    assert outcome_of(STATEMENT) is None


@pytest.mark.parametrize(
    "run",
    [fake_run(0, missing=True), fake_run(1, UNREACHABLE), fake_run(125, UNREACHABLE)],
    ids=["no-docker-cli", "exit-1", "exit-125"],
)
def test_an_unreachable_harness_database_is_an_environment_gap(
    monkeypatch: pytest.MonkeyPatch, ci: bool, run: Run
) -> None:
    monkeypatch.setattr(subprocess, "run", run)
    expected = skips.Failed if ci else skips.Skipped

    outcome = outcome_of(STATEMENT)

    assert isinstance(outcome, expected)
    message = str(outcome)
    assert "harness database" in message
    assert "secret-token-value" not in message
    assert "UPDATE" not in message


def test_the_exit_code_and_the_first_stderr_line_are_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(subprocess, "run", fake_run(1, f"{UNREACHABLE}\nsecond line"))

    failed = outcome_of(STATEMENT)
    assert isinstance(failed, skips.Failed)

    assert "exit 1" in str(failed)
    assert UNREACHABLE in str(failed)
    assert "second line" not in str(failed)


def test_a_statement_psql_refused_fails_everywhere(
    monkeypatch: pytest.MonkeyPatch, ci: bool
) -> None:
    """Exit 3 means psql reached the database and the test's own SQL is wrong. Skipping that
    would hide a broken test as an absent harness, so it fails with or without `CI`."""
    monkeypatch.setattr(subprocess, "run", fake_run(3, f"{REFUSED}\nLINE 1: {STATEMENT}"))

    failed = outcome_of(STATEMENT)
    assert isinstance(failed, skips.Failed)

    message = str(failed)
    assert "exit 3" in message
    assert REFUSED in message
    assert "secret-token-value" not in message


def test_a_long_stderr_line_is_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(subprocess, "run", fake_run(1, "x" * 5000))

    failed = outcome_of(STATEMENT)
    assert isinstance(failed, skips.Failed)

    assert len(str(failed)) < 1000
