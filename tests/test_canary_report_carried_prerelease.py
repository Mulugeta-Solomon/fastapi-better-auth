"""A pre-release leg's earlier failure, carried by a re-run, files its issue when none is open.

A pre-release leg (`canary_tags.is_prerelease`) fails no job, so "Re-run failed jobs" does not
re-run it and its earlier failure is carried into the next attempt. If the first attempt's
`gh issue create` failed, no issue exists until some later run files one, so the reporter files it
once when no open issue has exactly that title, and never comments. A released-version leg's
earlier failure is stale and plans nothing; a current failure files or comments as it always has.
"""

from __future__ import annotations

import datetime as dt
import pathlib

import pytest

from tests.canary_report_support import (
    T0,
    Gh,
    Report,
    created_titles,
    load_script,
    numbers,
    record,
    report,
)

HOUR = dt.timedelta(hours=1)
MINUTE = dt.timedelta(minutes=1)
PRE = "canary: pre-release of Better Auth: "
BETA = "1.8.0-beta.12"
BETA_FAILURE = f"{PRE}conformance failure against better-auth@beta ({BETA})"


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


def fail_beta_in_attempt_1(script: Report, results: pathlib.Path, outcome: str = "failure") -> None:
    """1.7.29 passed and beta failed, both in attempt 1; beta's failure failed no job."""
    pass_head(script, results, "1.7.29", T0)
    record(script, results, lane="head", version="beta", outcome=outcome, harness=BETA,
           attempt="1", now=T0)  # fmt: skip


def first_line(gh: Gh, title: str) -> str:
    (call,) = [c for c in gh.of("create") if c[c.index("--title") + 1] == title]
    return call[call.index("--body") + 1].splitlines()[0]


@pytest.mark.parametrize("lane_job", ["success", "failure"])
def test_a_carried_pre_release_failure_files_its_issue_when_none_is_open(
    script: Report, tmp_path: pathlib.Path, lane_job: str
) -> None:
    """The first attempt's `gh issue create` may have failed, and nothing re-runs the leg."""
    fail_beta_in_attempt_1(script, tmp_path)
    gh = Gh({})

    code = report(script, tmp_path, gh, attempt="2", jobs={"head": lane_job}, now=T0 + HOUR)

    assert code == 0
    assert created_titles(gh) == [BETA_FAILURE]
    assert first_line(gh, BETA_FAILURE).startswith("This is a pre-release of Better Auth")
    assert gh.of("comment") == []
    assert gh.of("close") == []


def test_a_carried_pre_release_failure_that_could_not_run_files_its_issue_too(
    script: Report, tmp_path: pathlib.Path
) -> None:
    fail_beta_in_attempt_1(script, tmp_path, outcome="skipped")
    gh = Gh({})

    report(script, tmp_path, gh, attempt="2", jobs={"head": "success"}, now=T0 + HOUR)

    assert created_titles(gh) == [
        f"{PRE}HEAD conformance lane cannot run against better-auth@beta ({BETA})"
    ]


@pytest.mark.parametrize("lane_job", ["success", "failure"])
def test_a_carried_pre_release_failure_with_its_issue_open_plans_nothing(
    script: Report, tmp_path: pathlib.Path, lane_job: str
) -> None:
    fail_beta_in_attempt_1(script, tmp_path)
    gh = Gh({50: BETA_FAILURE})

    code = report(script, tmp_path, gh, attempt="2", jobs={"head": lane_job}, now=T0 + HOUR)

    assert code == 0
    assert gh.of("create") == []
    assert gh.of("comment") == []
    assert "50" not in numbers(gh.of("close"))


def test_only_an_issue_with_exactly_that_title_counts_as_open(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """An issue for an earlier resolution of the tag is another title: it is left as it is."""
    fail_beta_in_attempt_1(script, tmp_path)
    earlier = f"{PRE}conformance failure against better-auth@beta (1.8.0-beta.11)"
    gh = Gh({51: earlier})

    report(script, tmp_path, gh, attempt="2", jobs={"head": "failure"}, now=T0 + HOUR)

    assert created_titles(gh) == [BETA_FAILURE]
    assert gh.of("comment") == []
    assert gh.of("close") == []


def test_a_carried_failure_of_a_released_leg_still_plans_nothing_for_that_leg(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Stale: a released leg's failure failed its job, so it is always re-run."""
    record(script, tmp_path, lane="head", version="1.7.29", outcome="failure", harness="1.7.29",
           attempt="1", now=T0)  # fmt: skip
    pass_head(script, tmp_path, "1.7.28", T0 + MINUTE, attempt="2")
    gh = Gh({})

    report(script, tmp_path, gh, attempt="2", jobs={"head": "failure"}, now=T0 + HOUR)

    assert "canary: conformance failure against better-auth@1.7.29" not in created_titles(gh)
    assert gh.of("comment") == []
    assert gh.of("close") == []


@pytest.mark.parametrize("repeat", [False, True], ids=["files", "comments"])
def test_a_current_pre_release_failure_files_or_comments_as_before(
    script: Report, tmp_path: pathlib.Path, repeat: bool
) -> None:
    pass_head(script, tmp_path, "1.7.29", T0, attempt="2")
    record(script, tmp_path, lane="head", version="beta", outcome="failure", harness=BETA,
           attempt="2", now=T0)  # fmt: skip
    gh = Gh({50: BETA_FAILURE} if repeat else {})

    report(script, tmp_path, gh, attempt="2", jobs={"head": "success"}, now=T0 + HOUR)

    if repeat:
        assert numbers(gh.of("comment")) == ["50"]
        assert gh.of("create") == []
    else:
        assert created_titles(gh) == [BETA_FAILURE]
        assert gh.of("comment") == []


# --- a carried pre-release PASS files nothing ---------------------------------------------------
# `failure_issue` falls through to the "lane cannot run" title for any outcome that is not
# `conformance-failed`, so a pass sent to `refile_carried` would be filed as a failure.


def test_a_carried_pre_release_pass_with_no_open_issue_plans_nothing(
    script: Report, tmp_path: pathlib.Path
) -> None:
    fail_beta_in_attempt_1(script, tmp_path, outcome="success")
    gh = Gh({})

    code = report(script, tmp_path, gh, attempt="2", jobs={"head": "success"}, now=T0 + HOUR)

    assert code == 0
    assert gh.of("create") == []
    assert gh.of("comment") == []
    assert gh.of("close") == []


def test_a_carried_pre_release_pass_closes_the_older_open_issue_when_the_lane_is_green(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """As any earlier pass does: the issue was last updated (October) before the pass (T0)."""
    fail_beta_in_attempt_1(script, tmp_path, outcome="success")
    gh = Gh({50: BETA_FAILURE})

    code = report(script, tmp_path, gh, attempt="2", jobs={"head": "success"}, now=T0 + HOUR)

    assert code == 0
    assert numbers(gh.of("close")) == ["50"]
    assert gh.of("create") == []
    assert gh.of("comment") == []


def test_a_carried_pre_release_pass_plans_nothing_for_the_open_issue_when_the_lane_failed(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """The lane's own "every leg recorded a pass" issue is the lane's, not beta's: only what is
    planned for beta's issue is asserted."""
    fail_beta_in_attempt_1(script, tmp_path, outcome="success")
    gh = Gh({50: BETA_FAILURE})

    report(script, tmp_path, gh, attempt="2", jobs={"head": "failure"}, now=T0 + HOUR)

    assert [title for title in created_titles(gh) if "better-auth@beta" in title] == []
    assert gh.of("comment") == []
    assert gh.of("close") == []


# --- either lane, whatever the lane's job says ---------------------------------------------------

WHEEL = "0.8.0"
WHEEL_FAILURE = f"{PRE}published wheel {WHEEL} fails conformance against better-auth@beta ({BETA})"


def fail_beta_wheel_in_attempt_1(script: Report, results: pathlib.Path) -> None:
    """The published-wheel beta leg failed its conformance tests in attempt 1, a wheel installed."""
    record(script, results, lane="wheel", version="beta", outcome="failure", harness=BETA,
           wheel=WHEEL, attempt="1", now=T0)  # fmt: skip


def test_a_carried_published_wheel_pre_release_failure_files_its_issue_when_none_is_open(
    script: Report, tmp_path: pathlib.Path
) -> None:
    fail_beta_wheel_in_attempt_1(script, tmp_path)
    gh = Gh({})

    code = report(script, tmp_path, gh, attempt="2", jobs={"wheel": "success"}, now=T0 + HOUR)

    assert code == 0
    assert created_titles(gh) == [WHEEL_FAILURE]
    assert first_line(gh, WHEEL_FAILURE).startswith("This is a pre-release of Better Auth")
    assert gh.of("comment") == []
    assert gh.of("close") == []


def test_a_carried_published_wheel_pre_release_failure_with_its_issue_open_plans_nothing(
    script: Report, tmp_path: pathlib.Path
) -> None:
    fail_beta_wheel_in_attempt_1(script, tmp_path)
    gh = Gh({50: WHEEL_FAILURE})

    code = report(script, tmp_path, gh, attempt="2", jobs={"wheel": "success"}, now=T0 + HOUR)

    assert code == 0
    assert gh.calls == []


@pytest.mark.parametrize("lane_job", ["cancelled", "skipped"])
def test_a_carried_pre_release_failure_files_its_issue_whatever_the_lane_job_says(
    script: Report, tmp_path: pathlib.Path, lane_job: str
) -> None:
    """The report's early exit does not swallow either: the legs' results keep it going."""
    fail_beta_in_attempt_1(script, tmp_path)
    gh = Gh({})

    report(script, tmp_path, gh, attempt="2", jobs={"head": lane_job}, now=T0 + HOUR)

    assert created_titles(gh) == [BETA_FAILURE]
    assert gh.of("comment") == []
    assert gh.of("close") == []
