"""Results a re-run carries: the lane's "failed without recording its result" issue.

"Re-run failed jobs" keeps the artifacts of the legs that passed. A green lane closes the issue
only when the issue was last updated strictly before the newest result among the lane's covering
results: after "Re-run failed jobs" a re-run leg's fresh pass is newer than the issue the first
attempt filed, so it closes; a report re-run alone carries only old results and closes nothing
newer than them.
"""

from __future__ import annotations

import datetime as dt
import pathlib

import pytest

from tests.canary_report_support import (
    T0,
    Gh,
    Report,
    close_comments,
    load_script,
    numbers,
    record,
    report,
)

HEAD_UNRECORDED = "canary: a HEAD conformance leg failed without recording its result"
WHEEL_UNRECORDED = "canary: a published-wheel leg failed without recording its result"
MINUTE = dt.timedelta(minutes=1)
HOUR = dt.timedelta(hours=1)


def stamp(moment: dt.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(scope="module")
def script() -> Report:
    return load_script()


@pytest.fixture(autouse=True)
def no_workflow_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


def pass_head(
    script: Report, results: pathlib.Path, version: str, at: dt.datetime, attempt: str = "1"
) -> None:
    record(script, results, lane="head", version=version, outcome="success", harness=version,
           attempt=attempt, now=at)  # fmt: skip


# --- the lane's unrecorded issue ---------------------------------------------------------------


def test_a_fresh_green_run_closes_an_older_unrecorded_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    pass_head(script, tmp_path, "1.7.1", T0)
    gh = Gh({44: HEAD_UNRECORDED}, updated={44: stamp(T0 - HOUR)})

    assert report(script, tmp_path, gh, now=T0 + MINUTE) == 0

    assert numbers(gh.of("close")) == ["44"]
    assert "Every HEAD conformance leg recorded its result" in close_comments(gh)["44"]


def test_a_re_run_leg_that_passed_is_newer_than_the_issue_the_first_attempt_filed(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Attempt 1: 1.7.5 died before recording, so the report filed #44 at T0 + 30 minutes.
    Attempt 2 re-ran only 1.7.5, which passed at T0 + 2 hours; 1.7.1 keeps attempt 1's pass."""
    pass_head(script, tmp_path, "1.7.1", T0)
    pass_head(script, tmp_path, "1.7.5", T0 + 2 * HOUR, attempt="2")
    gh = Gh({44: HEAD_UNRECORDED}, updated={44: stamp(T0 + 30 * MINUTE)})

    code = report(script, tmp_path, gh, attempt="2", now=T0 + 3 * HOUR)

    assert code == 0
    assert numbers(gh.of("close")) == ["44"]


@pytest.mark.parametrize(
    ("updated", "closes"),
    [
        (-MINUTE, True),
        (-1 * HOUR, True),
        (MINUTE * 0, False),
        (MINUTE, False),
        (30 * MINUTE, False),
    ],
    ids=["a-minute-before", "an-hour-before", "the-same-second", "a-minute-after", "later"],
)
def test_a_report_re_run_alone_closes_nothing_newer_than_the_old_results_it_carries(
    script: Report, tmp_path: pathlib.Path, updated: dt.timedelta, closes: bool
) -> None:
    """Both legs passed in attempt 1, the newest at T0 + 5 minutes; the report job alone is
    re-run in attempt 2, days later, and is handed those old passes and a green lane."""
    pass_head(script, tmp_path, "1.7.1", T0)
    pass_head(script, tmp_path, "1.7.5", T0 + 5 * MINUTE)
    gh = Gh({44: HEAD_UNRECORDED}, updated={44: stamp(T0 + 5 * MINUTE + updated)})

    code = report(script, tmp_path, gh, attempt="2", now=T0 + 72 * HOUR)

    assert code == 0
    assert numbers(gh.of("close")) == (["44"] if closes else [])
    assert gh.of("create") == []
    assert gh.of("comment") == []


def test_the_newest_covering_result_is_the_evidence_not_the_oldest(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """#44 was updated between the two passes: the newer pass is after it, so it closes."""
    pass_head(script, tmp_path, "1.7.1", T0)
    pass_head(script, tmp_path, "1.7.5", T0 + 10 * MINUTE)
    gh = Gh({44: HEAD_UNRECORDED}, updated={44: stamp(T0 + 5 * MINUTE)})

    report(script, tmp_path, gh, now=T0 + HOUR)

    assert numbers(gh.of("close")) == ["44"]


def test_each_lane_is_judged_by_its_own_newest_result(
    script: Report, tmp_path: pathlib.Path
) -> None:
    pass_head(script, tmp_path, "1.7.1", T0 + 10 * MINUTE)
    record(script, tmp_path, lane="wheel", version="1.7.1", outcome="success", harness="1.7.1",
           wheel="0.8.0", now=T0)  # fmt: skip
    updated = {44: stamp(T0 + 5 * MINUTE), 45: stamp(T0 + 5 * MINUTE)}
    gh = Gh({44: HEAD_UNRECORDED, 45: WHEEL_UNRECORDED}, updated=updated)

    report(script, tmp_path, gh, now=T0 + HOUR)

    assert numbers(gh.of("close")) == ["44"], "the wheel lane's newest pass is before #45"
