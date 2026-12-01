"""`harness_sql` (tests/e2e/conftest.py) asks whether the harness is up before it starts a process.

A module fixture in `test_store_columns_live.py` calls `harness_sql` with no harness fixture in
front of it, so with the harness down the live lane ran `docker compose exec` anyway. The check now
sits at the one entry point: the default harness's `/healthz`, asked as the `harness` fixture asks
it. Docker is never run here: the harness URL is a loopback port that is bound and never listened
on, and `subprocess.run` records a call instead of making one.
"""

from __future__ import annotations

import socket
import subprocess
from collections.abc import Iterator
from typing import Any

import pytest

from tests import skips
from tests.e2e import conftest

STATEMENT = "UPDATE session SET \"expiresAt\" = now() WHERE token = 'secret-token-value'"
LOOPBACK = "127.0.0.1"
HEALTHZ_GAP = "default harness not reachable at its /healthz"
"""The `harness` fixture's own message for a default posture that is down."""


@pytest.fixture
def closed_harness(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """The harness URL, pointed at a loopback port this test holds and nothing listens on."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
        held.bind((LOOPBACK, 0))
        url = f"http://{LOOPBACK}:{held.getsockname()[1]}"
        monkeypatch.setattr(conftest, "HARNESS_URL", url)
        yield url


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, ...]]:
    """Every process `harness_sql` tried to start. Not `pytest.fail`: the caller catches that."""
    calls: list[tuple[Any, ...]] = []

    def run(*args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append(args)
        raise AssertionError("harness_sql started a process with the harness down")

    monkeypatch.setattr(subprocess, "run", run)
    return calls


def outcome_of(sql: str) -> BaseException | None:
    """What `harness_sql` raised, caught here so a skip cannot pass for a red test."""
    try:
        conftest.harness_sql(sql)
    except (skips.Skipped, skips.Failed) as outcome:
        return outcome
    return None


@pytest.mark.parametrize("ci", [False, True], ids=["local", "ci"])
def test_with_the_harness_down_no_process_starts(
    monkeypatch: pytest.MonkeyPatch,
    closed_harness: str,
    started: list[tuple[Any, ...]],
    ci: bool,
) -> None:
    if ci:
        monkeypatch.setenv("CI", "true")
    else:
        monkeypatch.delenv("CI", raising=False)

    outcome = outcome_of(STATEMENT)

    assert started == [], "a process started before the harness was asked"
    assert isinstance(outcome, skips.Failed if ci else skips.Skipped)
    message = str(outcome)
    assert HEALTHZ_GAP in message
    assert closed_harness not in message
    assert "secret-token-value" not in message
