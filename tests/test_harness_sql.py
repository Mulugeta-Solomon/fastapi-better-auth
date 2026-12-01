"""`harness_sql` (tests/e2e/conftest.py): an unreachable harness database is an environment gap,
a statement psql refused is a defect in the test.

Docker is never run: `subprocess.run` is replaced by a fake that honours `check=` the way the real
one does, and `fake_psql` answers a refused statement the way psql 17, 18 and 19 do (REL_17_12,
REL_18_7 and REL_19_0, the psql in each backend line's Postgres image; line numbers in that order):

- a statement given with `-c` that fails exits 1, `ON_ERROR_STOP` or not
  (`src/bin/psql/startup.c:377-385`, `:382-390`, `:386-394`,
  `SendQuery(...) ? EXIT_SUCCESS : EXIT_FAILURE`);
- a statement read as a script (a file, or standard input) that fails with `ON_ERROR_STOP` set
  exits 3, `EXIT_USER` (`src/bin/psql/mainloop.c:589-590` in all three);
- a connection psql cannot make or keep exits 2, `EXIT_BADCONN` (`startup.c:306`, `:311`, `:312`).

So only a statement sent on standard input can be told apart from an unreachable database.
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


def fake_psql(calls: list[dict[str, Any]], *, refuse: bool) -> Run:
    """psql inside `docker compose exec`, answering as its source does; records each call."""

    def run(args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append({"args": list(args), **kwargs})
        script = "-c" not in args and "ON_ERROR_STOP=1" in args
        code = (3 if script else 1) if refuse else 0
        statement = bytes(kwargs.get("input") or args[-1].encode()).decode()
        stderr = f"psql:<stdin>:1: {REFUSED}\nLINE 1: {statement}\n".encode() if refuse else b""
        if kwargs.get("check") and code:
            raise subprocess.CalledProcessError(code, list(args), b"", stderr)
        return subprocess.CompletedProcess(list(args), code, b"", stderr)

    return run


def outcome_of(sql: str) -> BaseException | None:
    """What `harness_sql` raised, caught here so a skip cannot pass for a red test."""
    try:
        conftest.harness_sql(sql)
    except (skips.Skipped, skips.Failed) as outcome:
        return outcome
    return None


@pytest.fixture(autouse=True)
def harness_up(monkeypatch: pytest.MonkeyPatch) -> None:
    """The /healthz gate answers, so each test here reaches the faked psql it is about.
    `tests/test_harness_sql_gate.py` covers the gate itself, with the harness down."""

    def answered(url: str) -> str:
        return url

    monkeypatch.setattr(conftest, "default_harness_up", answered)


@pytest.fixture(params=["ci", "local"])
def ci(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    if request.param == "ci":
        monkeypatch.setenv("CI", "true")
        return True
    monkeypatch.delenv("CI", raising=False)
    return False


def test_a_statement_that_ran_returns_quietly(monkeypatch: pytest.MonkeyPatch, ci: bool) -> None:
    monkeypatch.setattr(subprocess, "run", fake_psql([], refuse=False))

    assert outcome_of(STATEMENT) is None


def test_the_statement_goes_to_psql_on_standard_input_never_on_its_command_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Off the command line, a session token in the statement is not in the process list, and a
    refusal is psql's script exit (3), not the `-c` exit (1) an unreachable database shares."""
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(subprocess, "run", fake_psql(calls, refuse=False))

    conftest.harness_sql(STATEMENT)

    [call] = calls
    assert call["input"] == STATEMENT.encode()
    assert not any("secret-token-value" in arg for arg in call["args"])
    assert "-c" not in call["args"]
    assert {"-T", "ON_ERROR_STOP=1"} <= set(call["args"])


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
    monkeypatch.setattr(subprocess, "run", fake_psql([], refuse=True))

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
