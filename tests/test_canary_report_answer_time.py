"""Nothing is closed on evidence older than the issue: the watch's and the file check's success.

"Re-run failed jobs" re-runs the failed jobs and their dependents and keeps a succeeded job's
result and outputs from the earlier attempt. A re-run of an old run, days later, hands the report
job an old success, so a success closes an issue only when the issue was last updated before the
job answered (`--upstream-watch-at`, `--upstream-files-at`), as a leg's pass already does. The
comparison is strict. A success whose time is missing, malformed or ahead of the report's clock
plans nothing for that job and fails the report with one `::error::` line, and everything else is
planned all the same. A failed, cancelled or skipped job's time is never read.

Each test asserts on the planned `gh` calls, and the refusals each have an open issue that a good
time would close, so an early exit cannot be what plans nothing.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import pathlib

import pytest

from tests.canary_report_support import (
    ANSWERED,
    STALE_OCTOBER,
    T0,
    WATCH_TITLE,
    Gh,
    Report,
    created_titles,
    load_script,
    numbers,
    record,
    report,
)

FAILED = "canary: the upstream files this library reads cannot be compared with the baseline"
LATEST = "canary: Better Auth changed files this library reads, on better-auth@latest"
LINE_1_6 = "canary: Better Auth changed files this library reads, on better-auth@release-1.6"
MINUTE = dt.timedelta(minutes=1)
ANSWER = T0 - 10 * MINUTE
"""When the job answered in these tests; the report runs at T0, ten minutes later."""


def stamp(moment: dt.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclasses.dataclass(frozen=True)
class Place:
    """One of the three places a job's success closes an issue."""

    name: str
    number: int
    title: str
    """The open issue this place closes, and its number."""
    argument: str
    """The report argument whose value the test varies; the other job's time stays good."""
    other_number: int
    other_title: str
    """The other job's own issue: its good time still closes it."""

    def gh(self, *, updated: str | None = None) -> Gh:
        issues = {**STALE_OCTOBER, self.number: self.title, self.other_number: self.other_title}
        return Gh(issues, updated=None if updated is None else {self.number: updated})

    def report(
        self, script: Report, results: pathlib.Path, gh: Gh, value: str, now: dt.datetime = T0
    ) -> int:
        """Both jobs succeed; this place's time is `value` and the other's is a good one."""
        vary_watch = self.argument == "--upstream-watch-at"
        return report(
            script,
            results,
            gh,
            watch="success",
            files="success",
            watch_at=value if vary_watch else ANSWERED,
            files_at=ANSWERED if vary_watch else value,
            now=now,
        )


PLACES = [
    Place("the watch", 7, WATCH_TITLE, "--upstream-watch-at", 41, FAILED),
    Place("cannot be compared", 41, FAILED, "--upstream-files-at", 7, WATCH_TITLE),
    Place("a released line", 42, LATEST, "--upstream-files-at", 7, WATCH_TITLE),
]
"""With nothing `changed`, every released line is back at its baseline, so #42 would close."""
PLACE_IDS = [place.name for place in PLACES]


@pytest.fixture(scope="module")
def script() -> Report:
    return load_script()


@pytest.fixture(autouse=True)
def no_workflow_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


def pass_leg(script: Report, results: pathlib.Path) -> None:
    """A leg whose pass closes #95, recorded at T0 so it is never ahead of the report."""
    record(
        script, results, lane="head", version="1.7.1", outcome="success", harness="1.7.1", now=T0
    )


def errors(capsys: pytest.CaptureFixture[str]) -> list[str]:
    return [line for line in capsys.readouterr().err.splitlines() if line.startswith("::error::")]


# --- closed only when older than the answer ----------------------------------------------------


@pytest.mark.parametrize("place", PLACES, ids=PLACE_IDS)
def test_an_issue_last_updated_before_the_answer_is_closed(
    script: Report, tmp_path: pathlib.Path, place: Place
) -> None:
    gh = place.gh(updated=stamp(ANSWER - MINUTE))

    code = place.report(script, tmp_path, gh, stamp(ANSWER))

    assert code == 0
    assert str(place.number) in numbers(gh.of("close"))
    assert gh.of("create") == []
    assert gh.of("comment") == []


@pytest.mark.parametrize("place", PLACES, ids=PLACE_IDS)
def test_an_issue_last_updated_after_the_answer_stays_open_and_nothing_else_is_planned_for_it(
    script: Report, tmp_path: pathlib.Path, place: Place
) -> None:
    """A newer run filed it between the old answer and this re-run."""
    gh = place.gh(updated=stamp(ANSWER + MINUTE))

    code = place.report(script, tmp_path, gh, stamp(ANSWER))

    assert code == 0
    assert str(place.number) not in numbers(gh.of("close"))
    assert gh.of("comment") == []
    assert gh.of("create") == []
    assert numbers(gh.of("close")) == [str(place.other_number)], "the other job's close is kept"


@pytest.mark.parametrize("place", PLACES, ids=PLACE_IDS)
def test_an_issue_updated_in_the_very_second_of_the_answer_stays_open(
    script: Report, tmp_path: pathlib.Path, place: Place
) -> None:
    """The comparison is strict, as a leg's: an equal second says nothing about order."""
    gh = place.gh(updated=stamp(ANSWER))

    place.report(script, tmp_path, gh, stamp(ANSWER))

    assert str(place.number) not in numbers(gh.of("close"))


def test_a_released_line_back_at_its_baseline_closes_only_its_older_issues(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Each issue is judged by its own update time: #42 is older than the answer, #44 is not."""
    gh = Gh(
        {42: LATEST, 44: LATEST, 43: LINE_1_6},
        updated={42: stamp(ANSWER - MINUTE), 44: stamp(ANSWER + MINUTE), 43: stamp(ANSWER)},
    )

    report(script, tmp_path, gh, files="success", changed="release-1.6=1.6.36", now=T0,
           files_at=stamp(ANSWER))  # fmt: skip

    assert numbers(gh.of("close")) == ["42"]


def test_a_changed_line_with_no_open_issue_is_filed_whatever_the_age_of_the_answer(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({})

    report(script, tmp_path, gh, files="success", changed="latest=1.7.30", now=T0,
           files_at=stamp(T0 - 30 * 24 * 60 * MINUTE))  # fmt: skip

    assert created_titles(gh) == [LATEST]


def test_an_old_answer_never_comments_on_an_open_changed_line_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({42: LATEST}, updated={42: stamp(ANSWER + MINUTE)})

    report(script, tmp_path, gh, files="success", changed="latest=1.7.31", now=T0,
           files_at=stamp(ANSWER))  # fmt: skip

    assert gh.calls == []


# --- a success whose time cannot be used -------------------------------------------------------

REFUSED_TIMES = [
    pytest.param("", id="missing"),
    pytest.param("yesterday", id="not-a-time"),
    pytest.param("2026-11-24T11:50:00+00:00", id="an-offset-not-a-Z"),
    pytest.param("2026-11-24T11:50:00Z\n", id="a-newline"),
    pytest.param("2026-13-24T11:50:00Z", id="no-such-month"),
    pytest.param(" 2026-11-24T11:50:00Z", id="a-leading-space"),
    pytest.param(stamp(T0 + 61 * dt.timedelta(seconds=1)), id="a-minute-and-a-second-ahead"),
    pytest.param("2099-01-01T00:00:00Z", id="far-in-the-future"),
]


@pytest.mark.parametrize("place", PLACES, ids=PLACE_IDS)
@pytest.mark.parametrize("value", REFUSED_TIMES)
def test_a_success_with_an_unusable_time_plans_nothing_for_its_job_and_the_rest_still_runs(
    script: Report,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    place: Place,
    value: str,
) -> None:
    pass_leg(script, tmp_path)
    gh = place.gh()  # every issue is older than any good time, so a good time would close them

    code = place.report(script, tmp_path, gh, value)

    assert code == 1
    (error,) = errors(capsys)
    assert place.argument in error
    assert error.endswith(f"job: {value!r}"), "the quoted value comes last, after a space"
    assert sorted(numbers(gh.of("close"))) == sorted(["95", str(place.other_number)]), (
        "the leg's close and the other job's close are kept; this job's own issue is not closed"
    )
    assert gh.of("create") == []
    assert gh.of("comment") == []


def test_a_refused_file_check_time_files_no_changed_line_either(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = Gh({41: FAILED, 42: LATEST})

    code = report(script, tmp_path, gh, files="success", changed="release-1.6=1.6.36 latest=1.7.30",
                  files_at="", now=T0)  # fmt: skip

    assert code == 1
    assert len(errors(capsys)) == 1
    assert gh.calls == []


def test_both_times_refused_is_one_error_line_each_and_the_legs_still_run(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pass_leg(script, tmp_path)
    gh = Gh({**STALE_OCTOBER, 7: WATCH_TITLE, 41: FAILED})

    code = report(script, tmp_path, gh, watch="success", files="success", watch_at="soon",
                  files_at="", now=T0)  # fmt: skip

    assert code == 1
    first, second = errors(capsys)
    assert "--upstream-watch-at" in first and "'soon'" in first
    assert "--upstream-files-at" in second and "''" in second
    assert numbers(gh.of("close")) == ["95"]


@pytest.mark.parametrize("place", PLACES, ids=PLACE_IDS)
def test_a_time_a_minute_ahead_of_the_report_is_within_the_clock_skew_a_leg_has(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], place: Place
) -> None:
    """The bound is the one a leg's result has: ahead by more than 60 seconds is refused."""
    gh = place.gh()

    code = place.report(script, tmp_path, gh, stamp(T0 + MINUTE))

    assert code == 0
    assert errors(capsys) == []
    assert str(place.number) in numbers(gh.of("close"))


# --- a job that did not succeed has no time to read --------------------------------------------


@pytest.mark.parametrize(
    "value", ["", "yesterday", "2099-01-01T00:00:00Z"], ids=["empty", "junk", "future"]
)
def test_a_failed_watch_files_its_issue_whatever_its_time_says(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    gh = Gh({})

    code = report(script, tmp_path, gh, watch="failure", watch_at=value, now=T0)

    assert code == 0
    assert created_titles(gh) == [WATCH_TITLE]
    assert errors(capsys) == []


@pytest.mark.parametrize("result", ["failure", "cancelled"])
@pytest.mark.parametrize("value", ["", "yesterday"], ids=["empty", "junk"])
def test_a_job_that_did_not_succeed_comments_and_closes_nothing_with_no_usable_time(
    script: Report,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    result: str,
    value: str,
) -> None:
    gh = Gh({7: WATCH_TITLE, 41: FAILED, 42: LATEST})  # #42 is left alone, as before

    code = report(script, tmp_path, gh, watch=result, files=result, watch_at=value,
                  files_at=value, now=T0)  # fmt: skip

    assert code == 0
    assert numbers(gh.of("comment")) == ["7", "41"]
    assert gh.of("close") == []
    assert gh.of("create") == []
    assert errors(capsys) == []


@pytest.mark.parametrize("value", ["", "yesterday"], ids=["empty", "junk"])
def test_a_skipped_job_plans_nothing_with_no_usable_time(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    """Both jobs are skipped here; the leg's pass keeps the report from stopping early, so this
    is the plan."""
    pass_leg(script, tmp_path)
    gh = Gh({**STALE_OCTOBER, 7: WATCH_TITLE, 41: FAILED, 42: LATEST})

    code = report(script, tmp_path, gh, watch="skipped", files="skipped", watch_at=value,
                  files_at=value, now=T0)  # fmt: skip

    assert code == 0
    assert numbers(gh.of("close")) == ["95"]
    assert errors(capsys) == []
