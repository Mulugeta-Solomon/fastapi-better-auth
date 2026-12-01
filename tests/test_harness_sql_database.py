"""`harness_sql` (tests/e2e/conftest.py) on a database other than `harness`, and the gate in front.

The id-mode servers each migrate a database of their own (`harness_serial`, `harness_uuid`), so
`harness_sql` takes the database to run in, `harness` by default. Whatever it is given, the default
harness's `/healthz` is asked before any process starts, and a name that is not one of the harness's
databases is refused before anything runs: psql would exit 2 on it, and an exit 2 reads as an
unreachable harness, which skips locally instead of naming the typo.

Docker is never run: `subprocess.run` records each call and answers as psql would.
`tests/test_harness_sql.py` and `tests/test_harness_sql_gate.py` cover the default database.
"""

from __future__ import annotations

import socket
import subprocess
from collections.abc import Iterator, Sequence
from typing import Any

import pytest

from tests import skips
from tests.e2e import conftest

STATEMENT = "UPDATE session SET \"expiresAt\" = now() WHERE token = 'secret-token-value'"
UNREACHABLE = 'service "postgres" is not running'
LOOPBACK = "127.0.0.1"
HEALTHZ_GAP = "default harness not reachable at its /healthz"
ID_MODE_DATABASES = sorted(conftest.ID_MODE_DATABASES.values())


def recorded(calls: list[dict[str, Any]], returncode: int = 0, stderr: str = "") -> Any:
    """A `subprocess.run` that records each call and answers with `returncode`."""

    def run(args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append({"args": list(args), **kwargs})
        return subprocess.CompletedProcess(list(args), returncode, b"", stderr.encode())

    return run


def database_argument(args: list[str]) -> str:
    """The value psql is given after `-d`, the one place a database is named."""
    assert args.count("-d") == 1, args
    return args[args.index("-d") + 1]


def outcome_of(sql: str, database: str) -> BaseException | None:
    """What `harness_sql` raised, caught here so a skip cannot pass for a red test."""
    try:
        conftest.harness_sql(sql, database=database)
    except (skips.Skipped, skips.Failed) as outcome:
        return outcome
    return None


@pytest.fixture
def harness_up(monkeypatch: pytest.MonkeyPatch) -> None:
    def answered(url: str) -> str:
        return url

    monkeypatch.setattr(conftest, "default_harness_up", answered)


@pytest.fixture
def closed_harness(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """The harness URL, pointed at a loopback port this test holds and nothing listens on."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
        held.bind((LOOPBACK, 0))
        url = f"http://{LOOPBACK}:{held.getsockname()[1]}"
        monkeypatch.setattr(conftest, "HARNESS_URL", url)
        yield url


@pytest.mark.usefixtures("harness_up")
def test_the_default_database_is_still_harness(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(subprocess, "run", recorded(calls))

    conftest.harness_sql(STATEMENT)

    [call] = calls
    assert database_argument(call["args"]) == conftest.DEFAULT_DATABASE
    assert call["input"] == STATEMENT.encode()


@pytest.mark.usefixtures("harness_up")
@pytest.mark.parametrize("database", ID_MODE_DATABASES)
def test_a_named_database_is_the_one_psql_is_given(
    monkeypatch: pytest.MonkeyPatch, database: str
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(subprocess, "run", recorded(calls))

    conftest.harness_sql(STATEMENT, database=database)

    [call] = calls
    assert database_argument(call["args"]) == database
    assert call["input"] == STATEMENT.encode()
    assert not any("secret-token-value" in arg for arg in call["args"])
    assert {"-T", "ON_ERROR_STOP=1"} <= set(call["args"])


@pytest.mark.usefixtures("harness_up")
@pytest.mark.parametrize("database", ID_MODE_DATABASES)
def test_an_unreachable_named_database_is_named_in_the_gap(
    monkeypatch: pytest.MonkeyPatch, database: str
) -> None:
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(subprocess, "run", recorded([], returncode=1, stderr=UNREACHABLE))

    outcome = outcome_of(STATEMENT, database)

    assert isinstance(outcome, skips.Failed)
    message = str(outcome)
    assert f"the {database} database is not reachable" in message
    assert "secret-token-value" not in message


@pytest.mark.parametrize("database", ["harness_serail", "-l", ""])
def test_a_database_the_harness_does_not_have_is_refused_before_anything_runs(
    monkeypatch: pytest.MonkeyPatch, database: str
) -> None:
    """Checked before the gate too, so the refusal is the same with the harness up or down."""
    calls: list[dict[str, Any]] = []
    asked: list[str] = []
    monkeypatch.setattr(subprocess, "run", recorded(calls))
    monkeypatch.setattr(conftest, "default_harness_up", asked.append)

    with pytest.raises(ValueError, match="not a harness database"):
        conftest.harness_sql(STATEMENT, database=database)

    assert calls == []
    assert asked == []


@pytest.mark.parametrize("ci", [False, True], ids=["local", "ci"])
@pytest.mark.parametrize("database", ID_MODE_DATABASES)
def test_with_the_harness_down_no_process_starts_whatever_the_database(
    monkeypatch: pytest.MonkeyPatch, closed_harness: str, ci: bool, database: str
) -> None:
    if ci:
        monkeypatch.setenv("CI", "true")
    else:
        monkeypatch.delenv("CI", raising=False)
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(subprocess, "run", recorded(calls))

    outcome = outcome_of(STATEMENT, database)

    assert calls == [], "a process started before the harness was asked"
    assert isinstance(outcome, skips.Failed if ci else skips.Skipped)
    message = str(outcome)
    assert HEALTHZ_GAP in message
    assert closed_harness not in message
