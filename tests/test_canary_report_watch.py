"""The reporter's plan for the daily upstream watch: could it decide, and did it say so.

The `upstream-check` job decides on the daily tick whether Better Auth published, so the sweep
can be skipped on a quiet day. Its result reaches `canary_report.py report`, which:

- on `failure` files, or comments on, the could-not-read issue;
- on `success` closes that issue, if it was last updated before the watch answered
  (`--upstream-watch-at`; see `test_canary_report_answer_time.py`);
- on `cancelled` does the same as on `failure`, and its issue says the watch was cancelled before
  it finished, most likely by its time limit, and that the sweep ran anyway: the report job runs
  only when the run itself was not cancelled, so a cancelled watch ran out of time or lost its
  runner, and a watch that hangs must not stay quiet for ever (the gates fail open, so every
  daily tick would run the whole matrix and nothing would say why);
- on `skipped` plans nothing and closes nothing: the weekly cron and a manual dispatch skip the
  watch on every run, and a skip must never read as "the watch read npm".

Each test asserts on the planned `gh` call and its title, not only on an exit code.
"""

from __future__ import annotations

import pathlib

import pytest

from tests.canary_report_support import (
    RUN_URL,
    WATCH_TITLE,
    Gh,
    Report,
    created_titles,
    load_script,
    numbers,
    record,
    report,
)

NOTHING_RAN = {"head": "skipped", "wheel": "skipped"}


@pytest.fixture(scope="module")
def script() -> Report:
    return load_script()


@pytest.fixture(autouse=True)
def no_workflow_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


def body_of(gh: Gh, title: str) -> str:
    (call,) = [c for c in gh.of("create") if c[c.index("--title") + 1] == title]
    return call[call.index("--body") + 1]


# --- cancelled: it ran out of time or lost its runner ------------------------------------------


def test_a_cancelled_watch_files_the_issue_and_says_why(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """No leg ran and no artifact exists, which is where the report used to stop early: a
    cancelled watch is not "nothing to report"."""
    gh = Gh({})

    code = report(script, tmp_path / "never-downloaded", gh, watch="cancelled", jobs=NOTHING_RAN)

    assert code == 0
    assert created_titles(gh) == [WATCH_TITLE]
    body = body_of(gh, WATCH_TITLE)
    assert RUN_URL in body
    assert "cancelled before it finished" in body
    assert "time limit" in body
    assert "ran anyway" in body
    assert "gates fail open" in body


def test_a_cancelled_watch_comments_on_the_open_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({7: WATCH_TITLE})

    code = report(script, tmp_path / "never-downloaded", gh, watch="cancelled", jobs=NOTHING_RAN)

    assert code == 0
    assert numbers(gh.of("comment")) == ["7"]
    comment = gh.of("comment")[0][-1]
    assert "cancelled before it finished" in comment
    assert RUN_URL in comment
    assert gh.of("create") == []
    assert gh.of("close") == []


def test_a_cancelled_watch_files_beside_the_legs_that_did_run(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """The sweep ran anyway: the legs' own plans are unchanged and the watch's issue is filed."""
    record(script, tmp_path, lane="head", version="1.7.1", outcome="success", harness="1.7.1")
    gh = Gh({95: "canary: conformance failure against better-auth@1.7.1"})

    code = report(script, tmp_path, gh, watch="cancelled", jobs={"wheel": "skipped"})

    assert code == 0
    assert created_titles(gh) == [WATCH_TITLE]
    assert numbers(gh.of("close")) == ["95"]


def test_a_failed_watch_does_not_say_it_was_cancelled(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({})

    report(script, tmp_path / "never-downloaded", gh, watch="failure", jobs=NOTHING_RAN)

    assert created_titles(gh) == [WATCH_TITLE]
    assert "cancelled" not in body_of(gh, WATCH_TITLE)


# --- skipped: nothing was decided and nothing is claimed ---------------------------------------


def test_a_skipped_watch_plans_nothing_and_never_closes_its_open_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Another job's result keeps the report from stopping early, so this holds for the plan
    itself and not for the early exit."""
    gh = Gh({7: WATCH_TITLE})

    code = report(
        script,
        tmp_path / "never-downloaded",
        gh,
        watch="skipped",
        jobs=NOTHING_RAN,
        files="success",
    )

    assert code == 0
    assert gh.calls == []


def test_a_skipped_watch_with_nothing_else_to_report_touches_nothing(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({7: WATCH_TITLE})

    code = report(script, tmp_path / "never-downloaded", gh, watch="skipped", jobs=NOTHING_RAN)

    assert code == 0
    assert gh.calls == []
