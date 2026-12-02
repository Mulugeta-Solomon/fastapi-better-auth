"""The reporter's plan for the upstream-files job: one quiet issue per released line.

The `upstream-files` job compares the Better Auth files this library reads with the recorded
baseline (`.github/scripts/upstream_files.py check`). Its result and its `changed` output reach
`canary_report.py report`, which:

- on `failure` files, or comments on, one issue saying the files could not be compared;
- on `success` closes that issue, then for each released tag files an issue when the tag changed
  and none is open under its title, does nothing when one is open (never a comment), and closes
  it when the tag no longer differs from the baseline; each close needs an issue last updated
  before the job answered (`--upstream-files-at`; see `test_canary_report_answer_time.py`);
- on `cancelled` does the same as on `failure`, and its issue says the job was cancelled before it
  finished, most likely by its time limit: the report job runs only when the run itself was not
  cancelled, so a cancelled job ran out of time or lost its runner, and a watch that hangs must
  not stay quiet for ever;
- on `skipped` plans nothing and closes nothing: the daily tick skips the job on every day
  without a release, and a skip must never read as "caught up";
- refuses a malformed `changed` value with an `::error::` and fails the report, while every other
  plan still runs; on `success` it plans nothing for this job, and on `failure` or `cancelled`,
  whose `changed` means nothing, the could-not-compare issue is filed all the same.

The issue's text is ours: the tag, the checked version, the run, where the diff is and where the
procedure is. No path and no upstream text.
"""

from __future__ import annotations

import pathlib

import pytest

from tests.canary_report_support import (
    RUN_URL,
    WATCH_TITLE,
    Gh,
    Report,
    close_comments,
    created_titles,
    load_script,
    numbers,
    report,
)
from tests.script_loader import load_script_module

FAILED = "canary: the upstream files this library reads cannot be compared with the baseline"
LATEST = "canary: Better Auth changed files this library reads, on better-auth@latest"
LINE_1_6 = "canary: Better Auth changed files this library reads, on better-auth@release-1.6"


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


# --- the job could not compare -------------------------------------------------------------------


def test_a_failed_comparison_files_its_issue_then_comments(
    script: Report, tmp_path: pathlib.Path
) -> None:
    first, second = Gh({}), Gh({41: FAILED})

    report(script, tmp_path, first, files="failure")
    report(script, tmp_path, second, files="failure")

    assert created_titles(first) == [FAILED]
    assert RUN_URL in body_of(first, FAILED)
    assert numbers(second.of("comment")) == ["41"]
    assert second.of("create") == []


def test_a_failed_comparison_leaves_the_per_tag_issues_alone(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({42: LATEST, 43: LINE_1_6})

    report(script, tmp_path, gh, files="failure")

    assert gh.of("close") == []
    assert created_titles(gh) == [FAILED]


# --- the job compared ------------------------------------------------------------------------------


def test_a_comparison_closes_the_could_not_compare_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({41: FAILED})

    report(script, tmp_path, gh, files="success")

    assert numbers(gh.of("close")) == ["41"]
    assert RUN_URL in close_comments(gh)["41"]
    assert gh.of("create") == []


def test_a_changed_tag_with_no_open_issue_files_one(script: Report, tmp_path: pathlib.Path) -> None:
    gh = Gh({})

    report(script, tmp_path, gh, files="success", changed="latest=1.7.30")

    assert created_titles(gh) == [LATEST]
    body = body_of(gh, LATEST)
    assert "better-auth@latest" in body
    assert "1.7.30" in body
    assert RUN_URL in body
    assert "summary" in body
    assert "CONTRIBUTING.md" in body
    assert "dist/" not in body


@pytest.mark.parametrize(
    ("changed", "title", "tag"),
    [("latest=1.7.30", LATEST, "latest"), ("release-1.6=1.6.36", LINE_1_6, "release-1.6")],
)
def test_the_issue_says_where_the_difference_is_once_the_tag_has_moved_again(
    script: Report, tmp_path: pathlib.Path, changed: str, title: str, tag: str
) -> None:
    """The issue is filed once and never commented on, so it names the way to the current
    difference: the newest run's summary, or `diff` on the maintainer's machine."""
    gh = Gh({})

    report(script, tmp_path, gh, files="success", changed=changed)

    body = body_of(gh, title)
    assert "moved again" in body
    assert "newest canary run's summary" in body
    assert f"`python .github/scripts/upstream_files.py diff --tag {tag}`" in body


def test_the_title_names_the_line_and_never_a_version(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """One title per released line, so a later release on it finds the same open issue."""
    first, second = Gh({}), Gh({})

    report(script, tmp_path, first, files="success", changed="latest=1.7.30")
    report(script, tmp_path, second, files="success", changed="latest=1.7.31")

    assert created_titles(first) == created_titles(second) == [LATEST]


def test_a_changed_tag_whose_issue_is_open_plans_nothing(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Never a comment: the issue says where to look, and a comment on every run is noise."""
    gh = Gh({42: LATEST})

    report(script, tmp_path, gh, files="success", changed="latest=1.7.31")

    assert gh.calls == []


def test_every_changed_released_tag_files_its_own_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({})

    report(script, tmp_path, gh, files="success", changed="latest=1.7.30 release-1.6=1.6.36")

    assert sorted(created_titles(gh)) == sorted([LATEST, LINE_1_6])
    assert "1.6.36" in body_of(gh, LINE_1_6)


def test_the_could_not_compare_issue_closes_while_a_line_that_is_still_changed_is_left_alone(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({41: FAILED, 42: LATEST})

    report(script, tmp_path, gh, files="success", changed="latest=1.7.31")

    assert numbers(gh.of("close")) == ["41"]
    assert [call for call in gh.calls if call[:2] != ["issue", "close"]] == []


def test_every_open_issue_under_a_line_title_closes_when_the_line_is_back_at_its_baseline(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({42: LATEST, 44: LATEST, 43: LINE_1_6})

    report(script, tmp_path, gh, files="success", changed="release-1.6=1.6.36")

    assert numbers(gh.of("close")) == ["42", "44"]
    assert gh.of("create") == []


def test_a_tag_back_at_its_baseline_closes_its_issue_naming_the_run(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({42: LATEST, 43: LINE_1_6})

    report(script, tmp_path, gh, files="success", changed="release-1.6=1.6.36")

    assert numbers(gh.of("close")) == ["42"]
    assert RUN_URL in close_comments(gh)["42"]
    assert gh.of("create") == []
    assert gh.of("comment") == []


def test_a_comparison_that_found_no_released_change_plans_nothing(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """`check` puts a pre-release change in `changed-prerelease`, which the report job is never
    handed; with `changed` empty and no issue open, nothing is filed or closed."""
    gh = Gh({})

    report(script, tmp_path, gh, files="success", changed="")

    assert gh.calls == []


# --- the job did not run ----------------------------------------------------------------------------


def test_a_skipped_job_plans_and_closes_nothing(script: Report, tmp_path: pathlib.Path) -> None:
    gh = Gh({41: FAILED, 42: LATEST, 43: LINE_1_6})

    code = report(script, tmp_path / "never-downloaded", gh, files="skipped")

    assert code == 0
    assert gh.calls == []


def test_a_skipped_job_closes_nothing_when_the_other_plans_run(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """The watch decided, so the report does not stop early and every plan runs: this job's
    issues are still left alone, by the plan itself and not by the early exit."""
    gh = Gh({41: FAILED, 42: LATEST, 43: LINE_1_6})

    code = report(script, tmp_path, gh, watch="success", files="skipped")

    assert code == 0
    assert gh.calls == []


# --- the job was cancelled: it ran out of time or lost its runner -----------------------------------


def test_a_cancelled_job_files_the_could_not_compare_issue_and_says_why(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """The report job runs only when the run was not cancelled, so a cancelled upstream-files
    job is one that passed its `timeout-minutes` or lost its runner. A watch that hangs must not
    stay quiet for ever. The report does not stop early on it."""
    gh = Gh({})

    code = report(script, tmp_path / "never-downloaded", gh, files="cancelled")

    assert code == 0
    assert created_titles(gh) == [FAILED]
    body = body_of(gh, FAILED)
    assert RUN_URL in body
    assert "cancelled before it finished" in body
    assert "time limit" in body


def test_a_cancelled_job_comments_on_the_open_could_not_compare_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({41: FAILED})

    report(script, tmp_path / "never-downloaded", gh, files="cancelled")

    assert numbers(gh.of("comment")) == ["41"]
    assert "cancelled before it finished" in gh.of("comment")[0][-1]
    assert gh.of("create") == []
    assert gh.of("close") == []


def test_a_cancelled_job_leaves_the_per_tag_issues_alone_and_closes_nothing(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({42: LATEST, 43: LINE_1_6})

    report(script, tmp_path, gh, watch="success", files="cancelled")

    assert gh.of("close") == []
    assert gh.of("comment") == []
    assert created_titles(gh) == [FAILED]


def test_a_failed_job_does_not_say_it_was_cancelled(script: Report, tmp_path: pathlib.Path) -> None:
    gh = Gh({})

    report(script, tmp_path, gh, files="failure")

    assert "cancelled" not in body_of(gh, FAILED)


def test_a_comparison_alone_is_something_to_report(script: Report, tmp_path: pathlib.Path) -> None:
    """No leg ran and the watch did not decide, yet the files were compared: that is not
    "nothing to report"."""
    gh = Gh({42: LATEST})

    code = report(
        script,
        tmp_path / "never-downloaded",
        gh,
        jobs={"head": "skipped", "wheel": "skipped"},
        files="success",
    )

    assert code == 0
    assert numbers(gh.of("close")) == ["42"]


# --- a malformed `changed` -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "changed",
    [
        "beta=1.8.0-beta.12",
        "next=1.0.0",
        "latest",
        "latest=",
        "latest=1.7.x",
        "latest=1.7.30 latest=1.7.31",
        "latest=1.7.30\nrelease-1.6=1.6.36",
        " latest=1.7.30",
        "latest=1.7.30  release-1.6=1.6.36",
        "latest=1.7.30 ",
        "latest=1.7.30,release-1.6=1.6.36",
        "latest=<b>1.7.30</b>",
        "latest=" + chr(0x661) + "." + chr(0x662) + "." + chr(0x663),
        "latest=" + "1" * 49 + "." + "2" * 48 + ".3",
    ],
    ids=[
        "pre-release-tag",
        "unknown-tag",
        "no-version",
        "empty-version",
        "range",
        "twice",
        "newline",
        "leading-space",
        "double-space",
        "trailing-space",
        "comma",
        "markup",
        "arabic-indic-digits",
        "a-hundred-characters",
    ],
)
def test_a_malformed_changed_value_files_nothing_for_this_plan_and_fails_the_job(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], changed: str
) -> None:
    gh = Gh({7: WATCH_TITLE, 41: FAILED, 42: LATEST})

    code = report(script, tmp_path, gh, watch="success", files="success", changed=changed)

    assert code == 1
    assert "::error::" in capsys.readouterr().err
    assert numbers(gh.of("close")) == ["7"], "the watch's own plan still runs"
    assert gh.of("create") == []
    assert gh.of("comment") == []


@pytest.mark.parametrize("result", ["failure", "cancelled"])
def test_a_job_that_did_not_compare_files_its_issue_whatever_its_changed_says(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], result: str
) -> None:
    """A failed or cancelled job's `changed` means nothing, so a malformed one must not hide the
    could-not-compare issue; it still fails the report, as it does for every result."""
    gh = Gh({})

    code = report(script, tmp_path, gh, files=result, changed="latest=1.7.x")

    assert code == 1
    assert "::error::" in capsys.readouterr().err
    assert created_titles(gh) == [FAILED]
    assert gh.of("close") == []


@pytest.mark.parametrize("result", ["failure", "cancelled"])
def test_a_job_that_did_not_compare_ignores_a_well_formed_changed_too(
    script: Report, tmp_path: pathlib.Path, result: str
) -> None:
    gh = Gh({})

    code = report(script, tmp_path, gh, files=result, changed="latest=1.7.30")

    assert code == 0
    assert created_titles(gh) == [FAILED]


def test_a_malformed_changed_value_fails_the_job_even_with_nothing_else_to_report(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = Gh({})

    code = report(
        script, tmp_path / "never-downloaded", gh, files="skipped", changed="latest=1.7.x"
    )

    assert code == 1
    assert "::error::" in capsys.readouterr().err
    assert gh.calls == []


def test_what_check_emits_is_what_the_reporter_accepts() -> None:
    """One version pattern on both sides: a version `check` writes into `changed` is never one
    the reporter then refuses."""
    files = load_script_module("upstream_files")
    results = load_script_module("canary_results")

    assert files.EXACT_VERSION is results.VERSION


@pytest.mark.parametrize("result", ["", "succeeded", "success\n"])
def test_an_unknown_job_result_is_refused_before_any_call(
    script: Report, tmp_path: pathlib.Path, result: str
) -> None:
    gh = Gh({})

    with pytest.raises(SystemExit) as exited:
        report(script, tmp_path, gh, files=result)

    assert exited.value.code == 1
    assert gh.calls == []
