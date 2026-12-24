"""The reporter's plan for the Dependabot job: one issue when it cannot check, one per failed key.

The `dependabot-runs` job (`dependabot_runs.py`) reads Dependabot's own update runs and answers
which ecosystem-and-directory keys have a failed or a passed latest scheduled run. Its result and
its `failed`, `passed` and `at` outputs reach `canary_report.py report`, which:

- on `failure` or `cancelled` files, or comments on, one issue saying the runs could not be
  checked, and leaves the per-key issues alone;
- on `success` closes that issue, files one issue per failed key that has none open under exactly
  its title (never a comment on an open one), and closes the open issues of every passed key; each
  close needs an issue last updated before the job answered (`--dependabot-at`);
- on `skipped` plans nothing and closes nothing;
- refuses a refused time or a malformed `failed` or `passed` with one `::error::`, fails the
  report, and plans nothing for this job, while every other plan still runs.

Each refusal test holds an open issue that a good value would close, an issue it would file, and
a leg, so an early exit cannot be what plans nothing.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import pathlib
import re

import pytest

from tests.canary_report_support import (
    ANSWERED,
    RUN_URL,
    STALE_OCTOBER,
    T0,
    WATCH_TITLE,
    Gh,
    Report,
    close_comments,
    created_titles,
    load_script,
    numbers,
    record,
    report,
)
from tests.dependabot_runs_support import (
    NOW,
    FakeGh,
    Row,
    Workflow,
    load_dependabot_runs,
    page,
    point_the_workflow_files_at,
    real_rows,
    row,
    run_script,
)
from tests.script_loader import load_script_module

CANNOT = "canary: Dependabot's own runs cannot be checked"
LATEST = "canary: Better Auth changed files this library reads, on better-auth@latest"
MINUTE = dt.timedelta(minutes=1)
ANSWER = T0 - 10 * MINUTE
"""When the job answered in these tests; the report runs at T0, ten minutes later."""
FAILED_RUN = "46366856786"


def key_title(ecosystem: str, directory: str) -> str:
    return f"canary: Dependabot's scheduled run failed: {ecosystem} in {directory}"


UV = key_title("uv", "/")
DOCKER = key_title("docker", "/harness/auth-server")
HARNESS = key_title("docker_compose", "/harness")
NEWEST = key_title("docker_compose", "/harness/backends/newest")


def load_dependabot_runs_window() -> dt.timedelta:
    return load_script_module("dependabot_runs").WINDOW


def stamp(moment: dt.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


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


def body_of(gh: Gh, title: str) -> str:
    (call,) = [c for c in gh.of("create") if c[c.index("--title") + 1] == title]
    return call[call.index("--body") + 1]


def answered(
    script: Report,
    results: pathlib.Path,
    gh: Gh,
    *,
    failed: str = "",
    passed: str = "",
    at: str = stamp(ANSWER),
    run_url: str = RUN_URL,
) -> int:
    """The job succeeded and answered at ANSWER; the report runs at T0."""
    return report(
        script,
        results,
        gh,
        dependabot="success",
        dependabot_failed=failed,
        dependabot_passed=passed,
        dependabot_at=at,
        now=T0,
        run_url=run_url,
    )


# --- the job could not check ---------------------------------------------------------------------


def test_a_failed_job_files_its_issue_then_comments(script: Report, tmp_path: pathlib.Path) -> None:
    first, second = Gh({}), Gh({41: CANNOT})

    code = report(script, tmp_path, first, dependabot="failure")
    report(script, tmp_path, second, dependabot="failure")

    assert code == 0
    assert created_titles(first) == [CANNOT]
    assert RUN_URL in body_of(first, CANNOT)
    assert numbers(second.of("comment")) == ["41"]
    assert second.of("create") == []


def test_a_cancelled_job_files_its_issue_and_says_why(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """The report job runs only when the run was not cancelled, so a cancelled job passed its
    time limit or lost its runner."""
    gh = Gh({})

    code = report(script, tmp_path / "never-downloaded", gh, dependabot="cancelled")

    assert code == 0
    assert created_titles(gh) == [CANNOT]
    body = body_of(gh, CANNOT)
    assert RUN_URL in body
    assert "cancelled before it finished" in body
    assert "time limit" in body


def test_a_cancelled_job_comments_on_the_open_issue(script: Report, tmp_path: pathlib.Path) -> None:
    gh = Gh({41: CANNOT})

    report(script, tmp_path, gh, dependabot="cancelled")

    assert numbers(gh.of("comment")) == ["41"]
    assert "cancelled before it finished" in gh.of("comment")[0][-1]
    assert gh.of("create") == []
    assert gh.of("close") == []


def test_a_failed_job_does_not_say_it_was_cancelled(script: Report, tmp_path: pathlib.Path) -> None:
    gh = Gh({})

    report(script, tmp_path, gh, dependabot="failure")

    assert "cancelled" not in body_of(gh, CANNOT)


@pytest.mark.parametrize("result", ["failure", "cancelled"])
def test_a_job_that_could_not_check_leaves_the_per_key_issues_alone(
    script: Report, tmp_path: pathlib.Path, result: str
) -> None:
    gh = Gh({42: UV, 43: DOCKER})

    report(script, tmp_path, gh, dependabot=result)

    assert gh.of("close") == []
    assert gh.of("comment") == []
    assert created_titles(gh) == [CANNOT]


@pytest.mark.parametrize("result", ["failure", "cancelled"])
def test_a_job_that_could_not_check_has_its_outputs_and_time_ignored(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], result: str
) -> None:
    """Its outputs mean nothing, so garbage in them must not hide the issue or fail the report."""
    gh = Gh({})

    code = report(
        script,
        tmp_path,
        gh,
        dependabot=result,
        dependabot_failed="uv:/",
        dependabot_passed="UV",
        dependabot_at="yesterday",
        now=T0,
    )

    assert code == 0
    assert created_titles(gh) == [CANNOT]
    assert errors(capsys) == []


def test_a_job_that_could_not_check_does_not_stop_the_rest_of_the_plan(
    script: Report, tmp_path: pathlib.Path
) -> None:
    pass_leg(script, tmp_path)
    gh = Gh({**STALE_OCTOBER, 7: WATCH_TITLE})

    report(script, tmp_path, gh, watch="success", dependabot="failure", now=T0)

    assert sorted(numbers(gh.of("close"))) == ["7", "95"]
    assert created_titles(gh) == [CANNOT]


# --- the job checked: the could-not-check issue ---------------------------------------------------


def test_a_check_closes_the_could_not_check_issue_naming_the_run(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({41: CANNOT}, updated={41: stamp(ANSWER - MINUTE)})

    code = answered(script, tmp_path, gh)

    assert code == 0
    assert numbers(gh.of("close")) == ["41"]
    assert RUN_URL in close_comments(gh)["41"]
    assert gh.of("create") == []
    assert gh.of("comment") == []


@pytest.mark.parametrize(
    "updated",
    [stamp(ANSWER), stamp(ANSWER + MINUTE)],
    ids=["the-very-second-of-the-answer", "after-the-answer"],
)
def test_the_could_not_check_issue_stays_open_when_it_is_not_older_than_the_answer(
    script: Report, tmp_path: pathlib.Path, updated: str
) -> None:
    """A re-run keeps a succeeded job's outputs, so an old success must not close a newer issue."""
    gh = Gh({41: CANNOT}, updated={41: updated})

    code = answered(script, tmp_path, gh)

    assert code == 0
    assert gh.calls == []


def test_a_check_that_found_nothing_to_report_plans_nothing_else(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({})

    code = answered(script, tmp_path, gh, failed="", passed="")

    assert code == 0
    assert gh.calls == []


# --- a failed key ---------------------------------------------------------------------------------


def test_a_failed_key_with_no_open_issue_files_one_that_links_the_failed_run(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({})

    code = answered(script, tmp_path, gh, failed=f"uv:/={FAILED_RUN}")

    assert code == 0
    assert created_titles(gh) == [UV]
    body = body_of(gh, UV)
    assert "uv in /" in body
    assert f"https://github.com/acme/bridge/actions/runs/{FAILED_RUN}" in body
    assert "closes by itself when a later scheduled run" in body
    assert "passes" in body
    assert "filed again" in body
    assert "closed by hand" in body


def test_the_failed_runs_link_drops_the_attempt_of_the_reports_own_url(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({})

    answered(script, tmp_path, gh, failed=f"uv:/={FAILED_RUN}",
             run_url=f"{RUN_URL}/attempts/2")  # fmt: skip

    body = body_of(gh, UV)
    assert f"actions/runs/{FAILED_RUN}" in body
    assert "attempts" not in body
    assert f"runs/{RUN_URL.rsplit('/', 1)[1]}" not in body, "the report's own run id is not used"


def test_the_title_names_the_key_and_never_the_run(script: Report, tmp_path: pathlib.Path) -> None:
    """One title per key, so a later failure of the same key finds the same open issue."""
    first, second = Gh({}), Gh({})

    answered(script, tmp_path, first, failed="uv:/=1")
    answered(script, tmp_path, second, failed="uv:/=2")

    assert created_titles(first) == created_titles(second) == [UV]


@pytest.mark.parametrize(
    ("failed", "title"),
    [
        ("uv:/=1", UV),
        ("docker:/harness/auth-server=2", DOCKER),
        ("docker_compose:/harness=3", HARNESS),
        ("docker:/harness/auth-server=none", DOCKER),
    ],
)
def test_a_failed_key_whose_issue_is_open_plans_nothing_not_even_a_comment(
    script: Report, tmp_path: pathlib.Path, failed: str, title: str
) -> None:
    gh = Gh({42: title}, updated={42: stamp(ANSWER - MINUTE)})

    code = answered(script, tmp_path, gh, failed=failed)

    assert code == 0
    assert gh.calls == []


def test_a_failed_key_is_not_covered_by_an_open_issue_of_a_neighbouring_title(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Exactly its title: `docker_compose in /harness` is not `docker_compose in /harness/x`."""
    gh = Gh({42: NEWEST, 43: key_title("uv", "/other"), 44: UV + " "})

    answered(script, tmp_path, gh, failed="docker_compose:/harness=3 uv:/=1")

    assert sorted(created_titles(gh)) == sorted([HARNESS, UV])


def test_two_failed_keys_file_two_issues_each_under_its_own_title(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({})

    answered(script, tmp_path, gh, failed=f"docker:/harness/auth-server=2 uv:/={FAILED_RUN}")

    assert sorted(created_titles(gh)) == sorted([DOCKER, UV])
    assert "actions/runs/2" in body_of(gh, DOCKER)
    assert FAILED_RUN in body_of(gh, UV)
    assert FAILED_RUN not in body_of(gh, DOCKER)


def test_a_failed_key_is_filed_whatever_the_age_of_the_answer(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Nothing is closed on old evidence, but a failure with no issue is always worth one."""
    gh = Gh({})

    answered(script, tmp_path, gh, failed="uv:/=1", at=stamp(T0 - 30 * 24 * 60 * MINUTE))

    assert created_titles(gh) == [UV]


# --- a passed key ---------------------------------------------------------------------------------


def test_a_passed_key_closes_its_issue_when_older_than_the_answer(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({42: UV}, updated={42: stamp(ANSWER - MINUTE)})

    code = answered(script, tmp_path, gh, passed="uv:/")

    assert code == 0
    assert numbers(gh.of("close")) == ["42"]
    assert RUN_URL in close_comments(gh)["42"]
    assert "uv in /" in close_comments(gh)["42"]
    assert gh.of("create") == []
    assert gh.of("comment") == []


@pytest.mark.parametrize(
    "updated",
    [stamp(ANSWER), stamp(ANSWER + MINUTE)],
    ids=["the-very-second-of-the-answer", "after-the-answer"],
)
def test_a_passed_keys_issue_stays_open_when_not_older_than_the_answer(
    script: Report, tmp_path: pathlib.Path, updated: str
) -> None:
    """A newer run filed it between the old answer and this re-run."""
    gh = Gh({42: UV}, updated={42: updated})

    answered(script, tmp_path, gh, passed="uv:/")

    assert gh.calls == []


def test_every_open_issue_under_a_passed_keys_title_closes_if_older(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh(
        {42: UV, 44: UV, 45: UV},
        updated={
            42: stamp(ANSWER - MINUTE),
            44: stamp(ANSWER + MINUTE),
            45: stamp(ANSWER - MINUTE),
        },
    )

    answered(script, tmp_path, gh, passed="uv:/")

    assert numbers(gh.of("close")) == ["42", "45"]


def test_a_key_in_neither_list_closes_nothing(script: Report, tmp_path: pathlib.Path) -> None:
    """A key with only per-dependency runs, or none in the window, says nothing either way."""
    gh = Gh({42: UV, 43: DOCKER})

    answered(script, tmp_path, gh, failed="", passed="docker_compose:/harness")

    assert gh.calls == []


def test_a_passed_keys_close_never_touches_another_keys_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """`/harness` is a prefix of `/harness/backends/newest`: titles are matched whole."""
    gh = Gh({41: HARNESS, 42: NEWEST, 43: UV})

    answered(script, tmp_path, gh, passed="docker_compose:/harness")

    assert numbers(gh.of("close")) == ["41"]


def test_a_failed_key_and_a_passed_key_each_act_on_their_own_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({41: HARNESS, 42: CANNOT, 43: UV})

    code = answered(script, tmp_path, gh, failed="uv:/=1", passed="docker_compose:/harness")

    assert code == 0
    assert sorted(numbers(gh.of("close"))) == ["41", "42"]
    assert gh.of("create") == [], "the failed key's issue is open already"
    assert gh.of("comment") == []


# --- a time or a value that cannot be used -------------------------------------------------------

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
HUNDRED_AND_ONE_FAILED = " ".join(f"uv:/d{n}={n}" for n in range(1, 102))
HUNDRED_AND_ONE_PASSED = " ".join(f"uv:/d{n}" for n in range(1, 102))
LONG_DIRECTORY = "a" * 150
"""With its slash, 151 characters: one past what a title can carry."""


def refusal_gh() -> Gh:
    """Everything a good answer would act on: the could-not-check issue (older than any good
    time), a passed key's issue, and a leg's issue; a failed key that has no issue."""
    return Gh({**STALE_OCTOBER, 7: CANNOT, 42: DOCKER})


def assert_this_job_planned_nothing(
    gh: Gh, code: int, capsys: pytest.CaptureFixture[str], argument: str
) -> None:
    assert code == 1
    (error,) = errors(capsys)
    assert argument in error
    assert numbers(gh.of("close")) == ["95"], "only the leg's close; the job's own closes are not"
    assert gh.of("create") == []
    assert gh.of("comment") == []


@pytest.mark.parametrize("value", REFUSED_TIMES)
def test_a_success_with_an_unusable_time_plans_nothing_for_its_job_and_the_rest_still_runs(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    pass_leg(script, tmp_path)
    gh = refusal_gh()

    code = answered(script, tmp_path, gh, failed="uv:/=1", passed="docker:/harness/auth-server",
                    at=value)  # fmt: skip

    assert_this_job_planned_nothing(gh, code, capsys, "--dependabot-at")


def test_the_refused_time_is_quoted_last_after_a_space(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = refusal_gh()

    answered(script, tmp_path, gh, at="soon")

    (error,) = errors(capsys)
    assert error.endswith("job: 'soon'")


@pytest.mark.parametrize(
    "failed",
    [
        "uv:/",
        "uv:/=",
        "uv:=1",
        "uv=1",
        ":/=1",
        "uv:/=abc",
        "uv:/=0",
        "uv:/=01",
        "uv:/=-1",
        "uv:/=1.5",
        "uv:/=" + "1" * 21,
        "uv:/=" + chr(0x661),
        "UV:/=1",
        "1uv:/=1",
        "u" * 33 + ":/=1",
        "uv:relative=1",
        f"uv:/{LONG_DIRECTORY}=1",
        "uv:/a b=1",
        "uv:/a:b=1",
        "uv:/=1 uv:/=2",
        "uv:/=1 uv:/=1",
        " uv:/=1",
        "uv:/=1 ",
        "uv:/=1  docker:/a=2",
        "uv:/=1\ndocker:/a=2",
        "uv:/=1,docker:/a=2",
        "uv:/=1\n",
        "uv:/<b>=1",
        HUNDRED_AND_ONE_FAILED,
    ],
    ids=[
        "no-run",
        "empty-run",
        "no-directory",
        "no-colon",
        "no-ecosystem",
        "letters-for-a-run",
        "zero-run",
        "leading-zero",
        "negative-run",
        "decimal-run",
        "twenty-one-digit-run",
        "arabic-indic-run",
        "capital-ecosystem",
        "digit-first-ecosystem",
        "long-ecosystem",
        "relative-directory",
        "long-directory",
        "space-in-directory",
        "colon-in-directory",
        "key-twice",
        "same-entry-twice",
        "leading-space",
        "trailing-space",
        "double-space",
        "newline-between",
        "comma",
        "trailing-newline",
        "markup",
        "a-hundred-and-one",
    ],
)
def test_a_malformed_failed_value_plans_nothing_for_this_job_and_the_rest_still_runs(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], failed: str
) -> None:
    pass_leg(script, tmp_path)
    gh = refusal_gh()

    code = answered(script, tmp_path, gh, failed=failed, passed="docker:/harness/auth-server")

    assert_this_job_planned_nothing(gh, code, capsys, "--dependabot-failed")


@pytest.mark.parametrize(
    "passed",
    [
        "uv:/=1",
        "uv",
        "uv:",
        "uv /",
        "UV:/",
        "uv:relative",
        f"uv:/{LONG_DIRECTORY}",
        "uv:/ docker:/a b",
        "uv:/ uv:/",
        " uv:/",
        "uv:/ ",
        "uv:/  docker:/a",
        "uv:/\ndocker:/a",
        "uv:/,docker:/a",
        "uv:/\n",
        HUNDRED_AND_ONE_PASSED,
    ],
    ids=[
        "a-run-id-where-none-belongs",
        "no-colon",
        "no-directory",
        "no-separator",
        "capital-ecosystem",
        "relative-directory",
        "long-directory",
        "space-in-directory",
        "key-twice",
        "leading-space",
        "trailing-space",
        "double-space",
        "newline-between",
        "comma",
        "trailing-newline",
        "a-hundred-and-one",
    ],
)
def test_a_malformed_passed_value_plans_nothing_for_this_job_and_the_rest_still_runs(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], passed: str
) -> None:
    pass_leg(script, tmp_path)
    gh = refusal_gh()

    code = answered(script, tmp_path, gh, failed="uv:/=1", passed=passed)

    assert_this_job_planned_nothing(gh, code, capsys, "--dependabot-passed")


def test_a_key_in_both_lists_plans_nothing_for_this_job(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pass_leg(script, tmp_path)
    gh = refusal_gh()

    code = answered(
        script, tmp_path, gh, failed="uv:/=1", passed="docker:/harness/auth-server uv:/"
    )

    assert code == 1
    (error,) = errors(capsys)
    assert "uv" in error
    assert numbers(gh.of("close")) == ["95"]
    assert gh.of("create") == []


@pytest.mark.parametrize(
    ("at", "failed", "passed", "arguments"),
    [
        ("soon", "oops", "docker:/harness/auth-server", ["--dependabot-at", "--dependabot-failed"]),
        (stamp(ANSWER), "oops", "nope", ["--dependabot-failed", "--dependabot-passed"]),
        ("soon", "oops", "nope", ["--dependabot-at", "--dependabot-failed", "--dependabot-passed"]),
    ],
    ids=["time-and-failed", "failed-and-passed", "all-three"],
)
def test_two_refusals_at_once_print_one_line_each_and_plan_nothing_for_this_job(
    script: Report,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    at: str,
    failed: str,
    passed: str,
    arguments: list[str],
) -> None:
    pass_leg(script, tmp_path)
    gh = refusal_gh()

    code = answered(script, tmp_path, gh, failed=failed, passed=passed, at=at)

    assert code == 1
    lines = errors(capsys)
    assert len(lines) == len(arguments)
    for argument in arguments:
        assert len([line for line in lines if argument in line]) == 1, argument
    assert numbers(gh.of("close")) == ["95"], "only the leg's close; the job's own closes are not"
    assert gh.of("create") == []
    assert gh.of("comment") == []


def test_a_directory_of_a_hundred_and_fifty_characters_is_read(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = "/" + "a" * 149
    gh = Gh({})

    code = answered(script, tmp_path, gh, failed=f"uv:{directory}=1", passed="docker:" + directory)

    assert code == 0
    assert errors(capsys) == []
    assert created_titles(gh) == [key_title("uv", directory)]


CLASS_OR_SLASH = re.compile(r"(?P<slash>/)|\[[^\]]*\](?:\{[0-9]+,(?P<most>[0-9]+)\})?")


def longest(pattern: str) -> int:
    """The most characters a pattern of slashes and character classes, each class with an optional
    `{m,n}`, admits: a slash or an unquantified class is one, a quantified class is its `n`."""
    return sum(
        1 if found["slash"] or found["most"] is None else int(found["most"])
        for found in CLASS_OR_SLASH.finditer(pattern)
    )


def test_the_longest_title_the_patterns_admit_fits_what_github_allows() -> None:
    """GitHub caps an issue title at 256 characters, and a title it refuses would fail the report
    job at `gh issue create` on every run. Built from the patterns' own bounds, so a bound that
    grows fails here."""
    reporter = load_script_module("canary_report")
    ecosystem, directory = (
        longest(reporter.DEPENDABOT_ECOSYSTEM),
        longest(reporter.DEPENDABOT_DIRECTORY),
    )
    frame = reporter.DEPENDABOT_FAILED.format(ecosystem="", directory="")

    assert ecosystem > 1
    assert directory > 1
    assert len(frame) + ecosystem + directory <= 256


def test_a_hundred_entries_are_read(script: Report, tmp_path: pathlib.Path) -> None:
    failed = " ".join(f"uv:/d{n}={n}" for n in range(1, 101))
    passed = " ".join(f"docker:/d{n}" for n in range(1, 101))
    gh = Gh({})

    code = answered(script, tmp_path, gh, failed=failed, passed=passed)

    assert code == 0
    assert len(created_titles(gh)) == 100


def test_a_malformed_value_does_not_stop_the_watch_the_files_job_or_the_legs(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pass_leg(script, tmp_path)
    gh = Gh({**STALE_OCTOBER, 8: WATCH_TITLE, 41: CANNOT, 42: LATEST})

    code = report(script, tmp_path, gh, watch="success", files="success", files_at=stamp(ANSWER),
                  dependabot="success", dependabot_failed="oops", dependabot_at=stamp(ANSWER),
                  now=T0)  # fmt: skip

    assert code == 1
    assert len(errors(capsys)) == 1
    assert sorted(numbers(gh.of("close"))) == ["42", "8", "95"]


def test_a_refusal_fails_the_report_even_with_nothing_else_to_report(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = Gh({41: CANNOT})

    code = answered(script, tmp_path / "never-downloaded", gh, at="")

    assert code == 1
    assert len(errors(capsys)) == 1
    assert gh.calls == []


# --- the job did not run ---------------------------------------------------------------------------


def test_a_skipped_job_plans_and_closes_nothing(script: Report, tmp_path: pathlib.Path) -> None:
    gh = Gh({41: CANNOT, 42: UV, 43: DOCKER})

    code = report(script, tmp_path / "never-downloaded", gh, dependabot="skipped")

    assert code == 0
    assert gh.calls == []


def test_a_skipped_job_plans_nothing_when_the_other_plans_run_and_reads_none_of_its_values(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pass_leg(script, tmp_path)
    gh = Gh({**STALE_OCTOBER, 41: CANNOT, 42: UV})

    code = report(script, tmp_path, gh, dependabot="skipped", dependabot_failed="oops",
                  dependabot_passed="oops", dependabot_at="yesterday", now=T0)  # fmt: skip

    assert code == 0
    assert numbers(gh.of("close")) == ["95"]
    assert errors(capsys) == []


def test_no_other_jobs_success_closes_a_dependabot_issue(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """The watch and the files job answered, with good times, and the Dependabot job did not run:
    its failed-key issue and its could-not-check issue are old, and neither is touched."""
    gh = Gh({41: CANNOT, 42: UV})

    code = report(
        script, tmp_path, gh, watch="success", files="success", dependabot="skipped", now=T0
    )

    assert code == 0
    assert gh.calls == []


def test_a_report_where_everything_is_skipped_still_says_nothing_to_report(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = Gh({})

    code = report(script, tmp_path / "never-downloaded", gh, dependabot="skipped")

    assert code == 0
    said = (
        "no leg ran, the watch did not decide, the upstream files were not compared and "
        "Dependabot's runs were not checked; nothing to report"
    )
    assert capsys.readouterr().out.splitlines() == [said]
    assert gh.calls == []


@pytest.mark.parametrize("result", ["success", "failure", "cancelled"])
def test_this_job_alone_is_something_to_report(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], result: str
) -> None:
    """No leg ran, the watch did not decide and the files were not compared, yet this job did."""
    gh = Gh({})

    code = report(
        script,
        tmp_path / "never-downloaded",
        gh,
        dependabot=result,
        dependabot_failed="uv:/=1",
        now=T0,
        dependabot_at=stamp(ANSWER),
    )

    assert code == 0
    assert "nothing to report" not in capsys.readouterr().out
    assert created_titles(gh) == ([CANNOT] if result != "success" else [UV])


# --- a quiet key: configured, with no completed scheduled run -------------------------------------

QUIET = "docker:/harness/auth-server=none"


def test_a_quiet_key_and_a_failed_key_each_file_an_issue_with_its_own_body(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({})

    code = answered(script, tmp_path, gh, failed=f"{QUIET} uv:/={FAILED_RUN}")

    assert code == 0
    assert sorted(created_titles(gh)) == sorted([DOCKER, UV])
    quiet, failed = body_of(gh, DOCKER), body_of(gh, UV)
    assert f"actions/runs/{FAILED_RUN}" in failed
    days = load_dependabot_runs_window().days
    assert f"completed in the last {days} days" in quiet
    assert "docker in /harness/auth-server" in quiet
    assert "Dependabot page" in quiet
    assert ".github/dependabot.yml" in quiet
    assert "closes by itself when a later scheduled run" in quiet
    assert "closed by hand" in quiet
    assert "/actions/runs/" not in quiet, "there is no run to link"
    assert "failed" not in quiet, "no run of it failed"


def test_a_quiet_keys_issue_closes_when_a_scheduled_run_of_it_passes(
    script: Report, tmp_path: pathlib.Path
) -> None:
    gh = Gh({44: DOCKER}, updated={44: stamp(ANSWER - MINUTE)})

    code = answered(script, tmp_path, gh, passed="docker:/harness/auth-server")

    assert code == 0
    assert numbers(gh.of("close")) == ["44"]


@pytest.mark.parametrize(
    ("failed", "passed"),
    [
        ("uv:/=None", ""),
        ("uv:/=NONE", ""),
        ("uv:/=null", ""),
        ("uv:/=never", ""),
        ("uv:/=nonex", ""),
        ("uv:/=none=1", ""),
        ("uv:/=", ""),
        ("none", ""),
        ("", "uv:/=none"),
        ("uv:/=none", "uv:/"),
    ],
)
def test_none_is_read_only_as_a_failed_keys_run_id(
    script: Report,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    failed: str,
    passed: str,
) -> None:
    gh = Gh({41: CANNOT}, updated={41: stamp(ANSWER - MINUTE)})

    code = answered(script, tmp_path, gh, failed=failed, passed=passed)

    assert code == 1
    assert len(errors(capsys)) == 1
    assert gh.calls == []


# --- the argument and the job result -----------------------------------------------------------------


REPORT_ARGV = [
    "report", "--results-dir", "r", "--run-url", RUN_URL, "--upstream-watch", "skipped",
    "--head-job", "skipped", "--wheel-job", "skipped", "--expected-versions", '["1.7.1"]',
    "--run-attempt", "1", "--upstream-files", "skipped", "--upstream-files-changed", "",
]  # fmt: skip


def test_the_job_result_is_required(script: Report) -> None:
    gh = Gh({})

    with pytest.raises(SystemExit) as exited:
        script.main(REPORT_ARGV, gh=gh)

    assert exited.value.code != 0
    assert gh.calls == []


@pytest.mark.parametrize("result", ["", "succeeded", "success\n", "Success"])
def test_an_unknown_job_result_is_refused_before_any_call(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], result: str
) -> None:
    gh = Gh({})

    with pytest.raises(SystemExit) as exited:
        report(script, tmp_path, gh, dependabot=result)

    assert exited.value.code == 1
    assert "--dependabot-runs is not a job result" in capsys.readouterr().err
    assert gh.calls == []


def test_the_other_three_arguments_default_to_empty() -> None:
    parse = load_script_module("canary_report").parse

    args = parse([*REPORT_ARGV, "--dependabot-runs", "skipped"])

    assert args.dependabot_runs == "skipped"
    assert (args.dependabot_failed, args.dependabot_passed, args.dependabot_at) == ("", "", "")


def test_the_three_answers_are_taken_as_arguments() -> None:
    parse = load_script_module("canary_report").parse
    given = [
        "--dependabot-runs", "success", "--dependabot-failed", "uv:/=1",
        "--dependabot-passed", "docker:/a", "--dependabot-at", ANSWERED,
    ]  # fmt: skip

    args = parse([*REPORT_ARGV, *given])

    assert (args.dependabot_failed, args.dependabot_passed) == ("uv:/=1", "docker:/a")
    assert args.dependabot_at == ANSWERED


# --- what the script writes is what the reporter reads ---------------------------------------------


@dataclasses.dataclass(frozen=True)
class Answer:
    failed: str
    passed: str
    at: str


def script_answer(
    monkeypatch: pytest.MonkeyPatch,
    folder: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    runs: list[Row],
) -> Answer:
    files: Workflow = point_the_workflow_files_at(monkeypatch, folder)
    outcome = run_script(load_dependabot_runs(), FakeGh([page(runs)]), files, capsys)
    assert outcome.code == 0
    values = outcome.outputs()
    return Answer(values["failed"], values["passed"], values["at"])


def test_what_the_script_writes_for_the_real_rows_is_what_the_reporter_accepts(
    script: Report,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    answer = script_answer(monkeypatch, tmp_path, capsys, real_rows())
    monkeypatch.delenv("GITHUB_OUTPUT")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")
    gh = Gh({41: HARNESS, 42: CANNOT}, updated={41: "2026-10-01T00:00:00Z", 42: ANSWERED})

    code = report(
        script, tmp_path / "never-downloaded", gh, dependabot="success",
        dependabot_failed=answer.failed, dependabot_passed=answer.passed,
        dependabot_at=answer.at, now=NOW + MINUTE,
    )  # fmt: skip

    assert code == 0
    assert capsys.readouterr().err == ""
    assert created_titles(gh) == [UV]
    assert FAILED_RUN in body_of(gh, UV)
    assert sorted(numbers(gh.of("close"))) == ["41", "42"]


def test_what_the_script_writes_for_a_quiet_key_is_what_the_reporter_files(
    script: Report,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    files = point_the_workflow_files_at(monkeypatch, tmp_path)
    outcome = run_script(
        load_dependabot_runs(), FakeGh([page(real_rows())]), files, capsys,
        expected=[("pip", "/quiet")],
    )  # fmt: skip
    values = outcome.outputs()
    monkeypatch.delenv("GITHUB_OUTPUT")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")
    gh = Gh({})

    code = report(
        script, tmp_path / "never-downloaded", gh, dependabot="success",
        dependabot_failed=values["failed"], dependabot_passed=values["passed"],
        dependabot_at=values["at"], now=NOW + MINUTE,
    )  # fmt: skip

    assert code == 0
    assert capsys.readouterr().err == ""
    quiet = key_title("pip", "/quiet")
    assert sorted(created_titles(gh)) == sorted([quiet, UV])
    assert "/actions/runs/" not in body_of(gh, quiet)


def test_the_most_the_script_writes_is_what_the_reporter_accepts(
    script: Report,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A hundred keys of the longest ecosystem, directory and run id each: the two sides keep the
    same bounds, or a long answer would be written by one and refused by the other."""
    runs = [
        row(
            10**19 + n,
            f"{'e' * 32} in /{str(n).zfill(3).ljust(149, 'd')} - Update #{n}",
            "failure",
            "2026-11-30T06:30:48Z",
        )
        for n in range(1, 101)
    ]
    answer = script_answer(monkeypatch, tmp_path, capsys, runs)
    monkeypatch.delenv("GITHUB_OUTPUT")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")
    assert len(answer.failed.split(" ")) == 100
    gh = Gh({})

    code = report(
        script, tmp_path / "never-downloaded", gh, dependabot="success",
        dependabot_failed=answer.failed, dependabot_passed=answer.passed,
        dependabot_at=answer.at, now=NOW + MINUTE,
    )  # fmt: skip

    assert code == 0
    assert capsys.readouterr().err == ""
    assert len(created_titles(gh)) == 100
