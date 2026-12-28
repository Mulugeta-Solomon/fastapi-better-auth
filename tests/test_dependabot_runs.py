"""`dependabot_runs.py`: which ecosystem-and-directory keys have a failed or a passed latest
scheduled Dependabot run.

GitHub's generated "Dependabot Updates" workflow holds one run per Dependabot update, and nothing
tells the maintainer when one fails. Only a scheduled run (`<ecosystem> in <directory> - Update
#n`) speaks for its key; a per-dependency run (`... for <names> - Update #n`) is never judged and
can never hide a failed scheduled run. The script answers or it cannot: a cannot-answer is one
`::error::` line, exit 1, and no output, and the line never holds a byte of the response, because
a title is untrusted text. Every test serves `gh` from a fake and a clock from the test.
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import subprocess
from types import SimpleNamespace
from typing import Any, cast

import pytest

from tests.dependabot_runs_support import (
    FAILED_OF_ROWS,
    KEYS_OF_ROWS,
    NOW,
    NOW_TEXT,
    PASSED_OF_ROWS,
    WORKFLOW_ID,
    WORKFLOW_PATH,
    WORKFLOWS_PATH,
    FakeGh,
    Outcome,
    Row,
    Script,
    Workflow,
    load_dependabot_runs,
    page,
    point_the_workflow_files_at,
    real_rows,
    row,
    run_script,
    served_workflows,
    workflows,
)
from tests.script_loader import SCRIPTS, load_script_module

MARKER = "zqmarker"
"""In every byte a cannot-answer test serves, so a leak of any of it shows."""
SCHEDULED = "uv in / - Update #11"


@pytest.fixture(scope="module")
def script() -> Script:
    return load_dependabot_runs()


@pytest.fixture(autouse=True)
def workflow(monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> Workflow:
    return point_the_workflow_files_at(monkeypatch, tmp_path)


def answer(
    script: Script,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    runs: list[Row],
    **options: Any,
) -> Outcome:
    return run_script(script, FakeGh([page(runs)]), workflow, capsys, **options)


def keys(outcome: Outcome) -> tuple[str, str]:
    values = outcome.outputs()
    return values["failed"], values["passed"]


# --- the rows of this repository ---------------------------------------------------------------


def test_the_real_rows_fail_the_uv_key_and_pass_the_six_others(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    outcome = answer(script, workflow, capsys, real_rows())

    assert outcome.code == 0
    assert outcome.output_names() == ["failed", "passed", "at"], "`at` is written last"
    assert outcome.outputs() == {
        "failed": FAILED_OF_ROWS,
        "passed": PASSED_OF_ROWS,
        "at": NOW_TEXT,
    }
    assert outcome.error_lines() == []


def test_it_prints_one_line_per_key_and_one_for_the_runs_it_did_not_judge(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    outcome = answer(script, workflow, capsys, real_rows())

    lines = outcome.stdout.splitlines()
    assert "uv in /: failure, run 46366856786" in lines
    assert "docker in /harness/auth-server: success" in lines
    assert "github_actions in /: success" in lines
    assert len([line for line in lines if ": success" in line or ": failure" in line]) == 7
    assert (
        "per-dependency runs not judged: 4, of which 1 did not succeed (run ids: 45367598346)"
    ) in lines
    assert outcome.summary == outcome.stdout, "the same lines go to the step summary"


def test_the_not_judged_line_says_none_failed_when_none_did(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = [row(1, SCHEDULED), row(2, "uv in / for a - Update #12")]

    outcome = answer(script, workflow, capsys, runs)

    assert "per-dependency runs not judged: 1, of which 0 did not succeed" in outcome.stdout


def test_no_name_from_a_title_is_ever_printed(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    outcome = answer(script, workflow, capsys, real_rows())

    for name in ("hono", "ioredis", "drizzle-adapter", "setup-uv", "starlette", "Update #"):
        assert name not in outcome.stdout
        assert name not in outcome.summary
        assert name not in outcome.output


# --- only a scheduled run speaks for its key ----------------------------------------------------


def test_a_failed_scheduled_run_stays_failed_when_a_later_per_dependency_run_passed(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = [
        row(3, "uv in / for fastapi - Update #3", "success", "2026-11-30T09:00:00Z"),
        row(2, "uv in / - Update #2", "failure", "2026-11-30T06:30:00Z"),
        row(1, "uv in / - Update #1", "success", "2026-11-29T06:30:00Z"),
    ]

    outcome = answer(script, workflow, capsys, runs)

    assert keys(outcome) == ("uv:/=2", "")


def test_a_passed_scheduled_run_stays_passed_when_a_later_per_dependency_run_failed(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """Rows 45367587521 and 45367598346 of this repository."""
    runs = [
        row(45367598346, "npm_and_yarn in /harness/auth-server for @better-auth/drizzle-adapter"
            " - Update #1727218674", "failure", "2026-11-24T09:41:36Z"),
        row(45367587521, "npm_and_yarn in /harness/auth-server - Update #1727218527",
            "success", "2026-11-24T09:41:32Z"),
    ]  # fmt: skip

    outcome = answer(script, workflow, capsys, runs)

    assert keys(outcome) == ("", "npm_and_yarn:/harness/auth-server")


def test_a_key_with_only_per_dependency_runs_is_neither_failed_nor_passed(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = [
        row(1, SCHEDULED),
        row(2, "npm_and_yarn in /harness/auth-server for hono - Update #2", "failure"),
    ]

    outcome = answer(script, workflow, capsys, runs)

    assert keys(outcome) == ("", "uv:/")


@pytest.mark.parametrize(
    "title",
    [
        "uv in / for  - Update #4",
        "uv in / for fastapi, starlette - Update #4",
        "uv in / for @scope/pkg - Update #4",
    ],
)
def test_every_shape_of_per_dependency_title_is_left_unjudged(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], title: str
) -> None:
    runs = [row(1, SCHEDULED, "failure", "2026-11-29T00:00:00Z"), row(2, title, "success")]

    outcome = answer(script, workflow, capsys, runs)

    assert keys(outcome) == ("uv:/=1", "")


# --- one key, however the directory is written --------------------------------------------------


@pytest.mark.parametrize(
    ("older", "newer"), [("/.", "/"), ("/", "/.")], ids=["dot-then-slash", "slash-then-dot"]
)
def test_the_root_directory_written_two_ways_is_one_key(
    script: Script,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    older: str,
    newer: str,
) -> None:
    runs = [
        row(2, f"uv in {newer} - Update #2", "failure", "2026-11-30T06:00:00Z"),
        row(1, f"uv in {older} - Update #1", "success", "2026-11-29T06:00:00Z"),
    ]

    outcome = answer(script, workflow, capsys, runs)

    assert keys(outcome) == ("uv:/=2", ""), "the newer run decides for both spellings"


def test_a_dot_inside_a_longer_directory_is_not_the_root(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = [row(1, "uv in /. - Update #1"), row(2, "uv in /./sub - Update #2", "failure")]

    outcome = answer(script, workflow, capsys, runs)

    assert keys(outcome) == ("uv:/./sub=2", "uv:/")


# --- which run decides --------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["in_progress", "queued", "waiting", "requested", "pending"])
@pytest.mark.parametrize("earlier", ["success", "failure"])
def test_a_run_that_has_not_completed_is_ignored_and_the_completed_one_before_it_decides(
    script: Script,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    status: str,
    earlier: str,
) -> None:
    runs = [
        row(2, "uv in / - Update #2", None, "2026-11-30T09:00:00Z", status),
        row(1, "uv in / - Update #1", earlier, "2026-11-29T09:00:00Z"),
    ]

    outcome = answer(script, workflow, capsys, runs)

    assert keys(outcome) == (("uv:/=1", "") if earlier == "failure" else ("", "uv:/"))


@pytest.mark.parametrize(
    "conclusion",
    [
        "failure",
        "cancelled",
        "timed_out",
        "startup_failure",
        "skipped",
        "neutral",
        "action_required",
        "stale",
        None,
    ],
)
def test_every_conclusion_but_success_on_the_deciding_run_is_failed(
    script: Script,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    conclusion: str | None,
) -> None:
    runs = [row(2, "uv in / - Update #2", conclusion), row(1, "uv in / - Update #1")]

    outcome = answer(script, workflow, capsys, runs)

    assert outcome.code == 0
    assert keys(outcome) == ("uv:/=2", "")
    assert f"uv in /: {conclusion or 'unknown'}, run 2" in outcome.stdout


def test_the_latest_by_time_decides_and_then_the_larger_id(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """The list is served in the order that proves it: a newer time with a smaller id wins over an
    older one with a larger id, and the same second is settled by the id."""
    same_second = "2026-11-30T06:30:48Z"
    runs = [
        row(100, "uv in / - Update #1", "success", "2026-11-29T06:30:48Z"),
        row(7, "uv in / - Update #2", "failure", same_second),
        row(8, "uv in / - Update #3", "success", same_second),
        row(9, "docker in /a - Update #4", "success", same_second),
        row(10, "docker in /a - Update #5", "failure", same_second),
    ]

    outcome = answer(script, workflow, capsys, runs)

    assert keys(outcome) == ("docker:/a=10", "uv:/")


def test_the_order_the_runs_are_served_in_changes_nothing(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    forward = answer(script, workflow, capsys, real_rows())
    workflow.output.write_text("", encoding="utf-8")
    backward = answer(script, workflow, capsys, list(reversed(real_rows())))

    assert keys(forward) == keys(backward)


# --- paging -------------------------------------------------------------------------------------


def test_a_run_seen_on_two_pages_counts_once_and_both_pages_are_read(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    a, b, c = (
        row(1, "uv in / - Update #1"),
        row(2, "docker in /a - Update #2"),
        row(3, "npm_and_yarn in /b - Update #3", "failure"),
    )
    gh = FakeGh([page([a, b], 3), page([b, c], 3)])

    outcome = run_script(script, gh, workflow, capsys)

    assert outcome.code == 0
    assert keys(outcome) == ("npm_and_yarn:/b=3", "docker:/a uv:/")
    assert len(gh.runs_paths()) == 2


def test_a_repeated_run_never_makes_up_for_one_that_was_not_served(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """Page two holds only a repeat: counting it twice would reach the total and stop before the
    page that holds the failure."""
    a, b, c = (
        row(1, "uv in / - Update #1"),
        row(2, "docker in /a - Update #2"),
        row(3, "npm_and_yarn in /b - Update #3", "failure"),
    )
    gh = FakeGh([page([a, b], 3), page([b], 3), page([c], 3)])

    outcome = run_script(script, gh, workflow, capsys)

    assert keys(outcome) == ("npm_and_yarn:/b=3", "docker:/a uv:/")
    assert len(gh.runs_paths()) == 3


def test_the_pages_are_asked_for_in_order_from_the_first_with_the_window(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([page([row(1, SCHEDULED)], 2), page([row(2, "docker in /a - Update #2")], 2)])

    run_script(script, gh, workflow, capsys)

    base = f"repos/acme/bridge/actions/workflows/{WORKFLOW_ID}/runs?per_page=100"
    assert gh.calls[0] == ["api", WORKFLOWS_PATH]
    assert [call[1] for call in gh.calls[1:]] == [
        f"{base}&page=1&created=%3E%3D2026-11-11",
        f"{base}&page=2&created=%3E%3D2026-11-11",
    ]


def test_it_stops_when_it_holds_every_run_the_total_names(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([page([row(1, SCHEDULED)]), page([row(2, "docker in /a - Update #2")])])

    outcome = run_script(script, gh, workflow, capsys)

    assert outcome.code == 0
    assert len(gh.runs_paths()) == 1


def test_a_page_with_fewer_than_a_hundred_runs_does_not_end_the_read(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only the total and an empty page end it: a short page can be short and still have more."""
    gh = FakeGh([page([row(1, SCHEDULED)], 2), page([row(2, "docker in /a - Update #2")], 2)])

    outcome = run_script(script, gh, workflow, capsys)

    assert keys(outcome) == ("", "docker:/a uv:/")
    assert len(gh.runs_paths()) == 2


def test_a_total_that_grows_while_the_pages_are_read_is_read_to_the_new_total(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """Page one says two, page two says three: stopping at the first total would miss page three."""
    gh = FakeGh(
        [
            page([row(1, SCHEDULED)], 2),
            page([row(2, "docker in /a - Update #2")], 3),
            page([row(3, "npm_and_yarn in /b - Update #3", "failure")], 3),
        ]
    )

    outcome = run_script(script, gh, workflow, capsys)

    assert keys(outcome) == ("npm_and_yarn:/b=3", "docker:/a uv:/")
    assert len(gh.runs_paths()) == 3


def test_five_full_pages_of_five_hundred_runs_are_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    pages = [
        page([row(n * 100 + i, f"uv in /d{i % 10} - Update #{n}") for i in range(100)], 500)
        for n in range(1, 6)
    ]
    gh = FakeGh(pages)

    outcome = run_script(script, gh, workflow, capsys)

    assert outcome.code == 0
    assert len(gh.runs_paths()) == 5
    assert len(outcome.outputs()["passed"].split(" ")) == 10, "ten keys, five hundred runs"


def test_no_more_than_five_pages_are_read_and_a_total_beyond_them_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    pages = [
        page([row(n * 100 + i, f"uv in /d{n}{i} - Update #1") for i in range(100)], 600)
        for n in range(1, 6)
    ]
    gh = FakeGh(pages)

    outcome = run_script(script, gh, workflow, capsys)

    assert outcome.code == 1
    assert len(gh.runs_paths()) == 5
    assert outcome.output == ""


# --- what the script cannot answer --------------------------------------------------------------


def assert_cannot_answer(outcome: Outcome) -> None:
    """Exit 1, one `::error::` line, nothing written, and not a byte of what the answer held."""
    assert outcome.code == 1
    assert len(outcome.error_lines()) == 1
    assert outcome.output == "", "a script that cannot answer writes no output"
    assert MARKER not in outcome.stdout + outcome.stderr + outcome.summary
    assert outcome.stdout == ""


def marked(run_id: int, status: str = "completed", conclusion: str | None = "failure") -> Row:
    title = f"{MARKER} in /{MARKER} - Update #{run_id}"
    return row(run_id, title, conclusion, "2026-11-30T06:30:48Z", status)


def test_a_workflow_list_without_the_generated_workflow_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    others = workflows(".github/workflows/test.yml", "dynamic/dependabot/update-graph")
    gh = FakeGh([page([marked(1)])], workflow_list=others)

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert gh.runs_paths() == [], "no run is read from a workflow that was not found"


def test_two_workflows_with_that_path_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    both = workflows(WORKFLOW_PATH, WORKFLOW_PATH)
    gh = FakeGh([page([marked(1)])], workflow_list=both)

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert gh.runs_paths() == []


def test_the_workflow_is_found_by_its_path_and_not_by_its_name(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    listed = json.loads(served_workflows())
    listed["workflows"][3]["name"] = "something else"

    outcome = run_script(
        script,
        FakeGh([page([row(1, SCHEDULED)])], workflow_list=json.dumps(listed)),
        workflow,
        capsys,
    )

    assert keys(outcome) == ("", "uv:/")


@pytest.mark.parametrize("workflow_id", ["5150001", True, 1.5, None, 0, -3])
def test_a_workflow_whose_id_is_not_a_positive_integer_cannot_be_answered(
    script: Script,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    workflow_id: object,
) -> None:
    gh = FakeGh(
        [page([marked(1)])], workflow_list=workflows(WORKFLOW_PATH, workflow_id=workflow_id)
    )

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert gh.runs_paths() == []


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        "",
        "[]",
        '{"total_count": 1}',
        '{"workflows": {}}',
        '{"workflows": [5]}',
        '{"workflows": [{"id": 1}]}',
        '{"workflows": [{"id": 1, "path": 7}]}',
    ],
    ids=["text", "empty", "list", "no-workflows", "object", "number", "no-path", "path-number"],
)
def test_a_workflow_list_that_is_not_the_shape_described_is_not_retried_and_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], body: str
) -> None:
    gh = FakeGh([page([marked(1)])], workflow_list=body)

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert len(gh.calls) == 1, "an answer that is wrong is not asked for again"
    assert outcome.sleeps == ()


def test_gh_failing_three_times_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([page([marked(1)])], failing={"workflows": 3})

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert len(gh.calls) == 3
    assert len(outcome.sleeps) == 2, "a pause between attempts, none after the last"


@pytest.mark.parametrize("kind", ["workflows", "runs"])
def test_gh_succeeding_on_the_third_try_answers(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    gh = FakeGh([page(real_rows())], failing={kind: 2})

    outcome = run_script(script, gh, workflow, capsys)

    assert outcome.code == 0
    assert keys(outcome) == (FAILED_OF_ROWS, PASSED_OF_ROWS)
    assert len(outcome.sleeps) == 2
    assert all(pause > 0 for pause in outcome.sleeps)


def test_gh_failing_three_times_on_a_runs_page_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([page([marked(1)])], failing={"runs": 3})

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert len(gh.runs_paths()) == 3


def test_a_gh_that_cannot_start_is_three_failed_attempts(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[object] = []

    def gh_that_failed(argv: object) -> tuple[int, str]:
        calls.append(argv)
        return 127, ""

    outcome = run_script(script, gh_that_failed, workflow, capsys)

    assert outcome.code == 1
    assert len(calls) == 3
    assert len(outcome.error_lines()) == 1


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        "",
        "[]",
        "null",
        '{"total_count": 1}',
        '{"workflow_runs": []}',
        '{"total_count": "1", "workflow_runs": []}',
        '{"total_count": true, "workflow_runs": []}',
        '{"total_count": -1, "workflow_runs": []}',
        '{"total_count": 1.0, "workflow_runs": []}',
        '{"total_count": 1, "workflow_runs": {}}',
        '{"total_count": 1, "workflow_runs": [7]}',
        pytest.param("[" * 100000, marks=pytest.mark.reaches_recursion_limit),
    ],
    ids=[
        "text",
        "empty",
        "list",
        "null",
        "no-runs",
        "no-total",
        "string-total",
        "bool-total",
        "negative-total",
        "float-total",
        "object-runs",
        "number-run",
        "nested-too-deep",
    ],
)
def test_a_runs_page_that_is_not_the_shape_described_is_not_retried_and_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], body: str
) -> None:
    gh = FakeGh([body])

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert len(gh.runs_paths()) == 1
    assert outcome.sleeps == ()


# --- every run must be understood ---------------------------------------------------------------

BAD_TITLES = {
    "no-pattern": f"{MARKER} Updates",
    "no-update-number": f"{MARKER} in / - Update #",
    "for-with-nothing-after-it": f"{MARKER} in / for - Update #1",
    "no-directory": f"{MARKER} in  - Update #1",
    "relative-directory": f"{MARKER} in sub - Update #1",
    "capital-ecosystem": "Uv in / - Update #1",
    "digit-first-ecosystem": f"1{MARKER} in / - Update #1",
    "long-ecosystem": f"{'a' * 33} in / - Update #1",
    "long-directory": f"{MARKER} in /{'a' * 150} - Update #1",
    "long-update-number": f"{MARKER} in / - Update #{'1' * 21}",
    "trailing-text": f"{MARKER} in / - Update #1 done",
    "leading-text": f"x {MARKER} in / - Update #1",
    "lowercase-update": f"{MARKER} in / - update #1",
    "non-ascii-directory": f"{MARKER} in /{chr(0xE9)} - Update #1",
    "delete-in-names": f"{MARKER} in / for x{chr(0x7F)}y - Update #1",
    "null-in-names": f"{MARKER} in / for x{chr(0)}y - Update #1",
    "escape-in-names": f"{MARKER} in / for x{chr(0x1B)}[31my - Update #1",
    "arabic-indic-number": f"{MARKER} in / - Update #{chr(0x661)}",
    "line-break-in-names": f"{MARKER} in / for x\n::error::y - Update #1",
    "carriage-return-in-names": f"{MARKER} in / for x\r::error::y - Update #1",
    "tab-in-names": f"{MARKER} in / for x\ty - Update #1",
    "overlong-names": f"{MARKER} in / for {'x' * 2001} - Update #1",
    "line-break-after": f"{MARKER} in / - Update #1\n",
    "space-in-directory": f"{MARKER} in /a b - Update #1",
    "empty": "",
    "colon-in-directory": f"{MARKER} in /a:b - Update #1",
}


@pytest.mark.parametrize("title", list(BAD_TITLES.values()), ids=list(BAD_TITLES))
def test_one_run_with_a_title_that_does_not_fit_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], title: str
) -> None:
    """A title format GitHub changed must never read as "nothing failed"."""
    runs = [row(1, SCHEDULED), row(2, title, "success", "2026-11-29T00:00:00Z")]

    outcome = answer(script, workflow, capsys, runs)

    assert_cannot_answer(outcome)


@pytest.mark.parametrize(
    "title",
    [
        f"{'a' * 32} in / - Update #1",
        f"{MARKER} in /{'a' * 149} - Update #{'1' * 20}",
        f"{MARKER} in / for {'x' * 2000} - Update #1",
        f"{MARKER} in / for {''.join(chr(c) for c in range(32, 127))} - Update #1",
        f"{MARKER} in /a/b.c_d-e - Update #1",
        "docker_compose in /harness/backends/postgres-17-redis-7.4 - Update #1738710853",
    ],
    ids=["long-ecosystem", "long-directory", "long-names", "every-printable", "path", "real"],
)
def test_a_title_at_the_edge_of_what_fits_is_understood(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], title: str
) -> None:
    outcome = answer(script, workflow, capsys, [row(1, SCHEDULED), row(2, title)])

    assert outcome.code == 0
    assert outcome.error_lines() == []


@pytest.mark.parametrize("field", ["id", "display_title", "status", "created_at"])
def test_a_run_missing_a_field_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], field: str
) -> None:
    broken = marked(2)
    del broken[field]

    outcome = answer(script, workflow, capsys, [row(1, SCHEDULED), broken])

    assert_cannot_answer(outcome)


def test_a_run_without_a_conclusion_key_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """A null conclusion is a run that has not finished; a missing key is an answer that changed."""
    broken = marked(2)
    del broken["conclusion"]

    outcome = answer(script, workflow, capsys, [row(1, SCHEDULED), broken])

    assert_cannot_answer(outcome)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("id", f"{MARKER}"),
        ("id", True),
        ("id", 1.5),
        ("id", None),
        ("id", 0),
        ("id", -5),
        ("id", 10**20),
        ("display_title", 5),
        ("display_title", None),
        ("display_title", [MARKER]),
        ("status", None),
        ("status", 5),
        ("status", "In Progress"),
        ("status", f"{MARKER}\n::error::x"),
        ("conclusion", 5),
        ("conclusion", True),
        ("conclusion", ""),
        ("conclusion", "Failure"),
        ("conclusion", f"{MARKER} done"),
        ("conclusion", f"{MARKER}\n::error::x"),
        ("created_at", 5),
        ("created_at", None),
        ("created_at", "yesterday"),
        ("created_at", "2026-11-30T06:30:48"),
        ("created_at", "2026-11-30T06:30:48+00:00"),
        ("created_at", "2026-13-30T06:30:48Z"),
        ("created_at", "2026-11-30T06:30:48Z\n"),
    ],
)
def test_a_run_with_a_field_of_the_wrong_type_or_shape_cannot_be_answered(
    script: Script,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    field: str,
    value: object,
) -> None:
    broken = marked(2)
    broken[field] = value

    outcome = answer(script, workflow, capsys, [row(1, SCHEDULED), broken])

    assert_cannot_answer(outcome)


def test_a_run_that_does_not_fit_cannot_be_answered_whatever_its_status_and_age(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """An old run, a per-dependency run and one still running are not judged, but each is read."""
    for status, title in [
        ("in_progress", f"{MARKER} Updates"),
        ("completed", f"{MARKER} Updates"),
    ]:
        broken = row(2, title, None if status != "completed" else "success",
                     "2026-11-01T00:00:00Z", status)  # fmt: skip
        outcome = answer(script, workflow, capsys, [row(1, SCHEDULED), broken])
        assert_cannot_answer(outcome)


def test_a_bad_run_on_the_second_page_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([page([row(1, SCHEDULED)], 2), page([row(2, f"{MARKER} Updates")], 2)])

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)


def test_a_run_repeated_with_a_title_that_does_not_fit_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh(
        [
            page([row(1, SCHEDULED)], 2),
            page([row(1, f"{MARKER} Updates"), row(2, SCHEDULED)], 2),
        ]
    )

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)


def test_fewer_runs_than_the_total_names_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([page([marked(1), marked(2)], 5), page([], 5)])

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert len(gh.runs_paths()) == 2, "an empty page ends the read"


def test_a_repeat_does_not_fill_a_total_the_pages_never_held(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    a = marked(1)
    gh = FakeGh([page([a, a], 2), page([], 2)])

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)


def test_a_cannot_answer_line_holds_no_number_the_response_gave(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """`total_count` is the response's own text: the line names the cause and at most a run id."""
    gh = FakeGh([page([marked(1)], 987654), page([], 987654)])

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert "987654" not in outcome.stdout + outcome.stderr + outcome.summary


def test_the_failed_entries_are_sorted_as_the_strings_they_are(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """`=` sorts after `/`, so the entry for `/harness/backends/newest` comes before the one for
    `/harness`, though the key `/harness` is the shorter."""
    runs = [
        row(1, "docker_compose in /harness - Update #1", "failure"),
        row(2, "docker_compose in /harness/backends/newest - Update #2", "failure"),
        row(3, "docker in /a - Update #3", "failure"),
    ]

    outcome = answer(script, workflow, capsys, runs)

    failed = outcome.outputs()["failed"].split(" ")
    assert failed == [
        "docker:/a=3",
        "docker_compose:/harness/backends/newest=2",
        "docker_compose:/harness=1",
    ]
    assert failed == sorted(failed)


def test_the_passed_entries_are_sorted_as_the_strings_they_are(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = [
        row(1, "uv in /b - Update #1"),
        row(2, "docker_compose in /harness/backends/newest - Update #2"),
        row(3, "docker_compose in /harness - Update #3"),
        row(4, "uv in /a - Update #4"),
    ]

    outcome = answer(script, workflow, capsys, runs)

    passed = outcome.outputs()["passed"].split(" ")
    assert passed == sorted(passed)
    assert passed[:2] == ["docker_compose:/harness", "docker_compose:/harness/backends/newest"]


# --- the size of an answer ----------------------------------------------------------------------

CAP = 2_000_000


def padded(body: str, size: int) -> str:
    """Valid JSON, grown with trailing blanks to exactly `size` bytes."""
    return body + " " * (size - len(body.encode("utf-8")))


def test_a_runs_page_over_the_size_cap_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([padded(page([marked(1)]), CAP + 1)])

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert len(gh.runs_paths()) == 1


def test_a_workflow_list_over_the_size_cap_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([page([marked(1)])], workflow_list=padded(served_workflows(), CAP + 1))

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    assert gh.runs_paths() == []


def test_the_cap_counts_bytes_not_characters(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """The body is JSON the script would read, a good run and a field it ignores, so only its size
    can refuse it: under the cap in characters, over it in bytes."""
    document = {**json.loads(page([row(1, SCHEDULED)])), "unread": chr(0xE9) * (CAP // 2)}
    body = json.dumps(document, ensure_ascii=False)
    assert len(body) <= CAP < len(body.encode("utf-8"))
    gh = FakeGh([body])

    outcome = run_script(script, gh, workflow, capsys)

    assert_cannot_answer(outcome)
    (error,) = outcome.error_lines()
    assert "is larger than" in error


def test_an_answer_of_exactly_the_cap_is_read(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh(
        [padded(page([row(1, SCHEDULED)]), CAP)], workflow_list=padded(served_workflows(), CAP)
    )

    outcome = run_script(script, gh, workflow, capsys)

    assert outcome.code == 0
    assert keys(outcome) == ("", "uv:/")


# --- nothing to judge ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "runs",
    [
        [],
        [row(1, "uv in / for a - Update #1")],
        [row(1, "uv in / - Update #1", None, status="in_progress")],
        [row(1, "uv in / - Update #1", None, status="queued")],
    ],
    ids=["no-runs", "per-dependency-only", "in-progress-only", "queued-only"],
)
def test_no_completed_scheduled_run_in_the_window_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], runs: list[Row]
) -> None:
    """Dependabot may have stopped, or the read may be wrong: neither is "nothing failed"."""
    outcome = answer(script, workflow, capsys, runs)

    assert outcome.code == 1
    assert len(outcome.error_lines()) == 1
    assert outcome.output == ""


NON_ASCII_NAMES = f"caf{chr(0xE9)}, na{chr(0xEF)}ve-{chr(0x43F)}{chr(0x430)}{chr(0x43A)}, {chr(0x65E5)}{chr(0x672C)}"


def test_a_per_dependency_run_whose_names_are_not_ascii_is_read_and_not_judged(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """Registry names can hold any letter. None of them is ever output, so none can refuse the
    read for as long as the run stays in the window."""
    title = f"uv in / for {NON_ASCII_NAMES} - Update #2"
    runs = [row(1, SCHEDULED), row(2, title, "failure")]

    outcome = answer(script, workflow, capsys, runs)

    assert outcome.code == 0
    assert keys(outcome) == ("", "uv:/")
    assert "run ids: 2" in outcome.stdout
    for text in (outcome.stdout, outcome.stderr, outcome.output, outcome.summary):
        for name in (chr(0xE9), chr(0x65E5), chr(0x43F), "caf"):
            assert name not in text


@pytest.mark.parametrize("breaker", ["\n", "\r", "\t", chr(0x7F), chr(0)], ids=repr)
def test_a_control_character_among_non_ascii_names_still_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], breaker: str
) -> None:
    title = f"{MARKER} in / for {NON_ASCII_NAMES}{breaker}x - Update #2"

    outcome = answer(script, workflow, capsys, [row(1, SCHEDULED), row(2, title)])

    assert_cannot_answer(outcome)
    assert NON_ASCII_NAMES not in outcome.stdout + outcome.stderr


def test_the_non_ascii_names_are_bounded_to_two_thousand_characters(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    fits = answer(
        script,
        workflow,
        capsys,
        [row(1, SCHEDULED), row(2, f"uv in / for {chr(0xE9) * 2000} - Update #2")],
    )
    workflow.output.write_text("", encoding="utf-8")
    over = answer(
        script,
        workflow,
        capsys,
        [row(1, SCHEDULED), row(2, f"{MARKER} in / for {chr(0xE9) * 2001} - Update #2")],
    )

    assert fits.code == 0
    assert_cannot_answer(over)


# --- how many keys the reporter will read -------------------------------------------------------


def hundred_keys(count: int, conclusion: str) -> list[Row]:
    return [row(n, f"uv in /d{n} - Update #{n}", conclusion) for n in range(1, count + 1)]


@pytest.mark.parametrize("conclusion", ["success", "failure"])
def test_a_hundred_keys_are_answered_and_a_hundred_and_one_are_not(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], conclusion: str
) -> None:
    """The reporter reads at most 100 entries of each output; an answer it would refuse is not
    one to write."""
    for count, answered in ((100, True), (101, False)):
        workflow.output.write_text("", encoding="utf-8")
        gh = FakeGh([page(hundred_keys(count, conclusion))])
        outcome = run_script(script, gh, workflow, capsys)
        assert (outcome.code == 0) is answered, count
        assert (outcome.output != "") is answered, count


# --- the repository the runs are read from ------------------------------------------------------


@pytest.mark.parametrize(
    "repo",
    [
        "",
        "acme",
        "acme/",
        "/bridge",
        "acme/bridge/extra",
        "acme/br idge",
        "acme/bridge\n",
        "acme\n/bridge",
        "ac me/bridge",
        "a" * 40 + "/bridge",
        "acme/" + "b" * 101,
        "../..",
        "acme/..",
        "./bridge",
        "acme/.",
        "acme/br" + chr(0xE9) + "dge",
        "acme/bridge?x=1",
        "acme/bridge#x",
        "acme/bridge%2F..",
        "acme\\bridge",
        "-acme/bridge" + " ",
    ],
)
def test_a_repository_that_is_not_owner_and_name_is_refused_before_any_call(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], repo: str
) -> None:
    gh = FakeGh([page([row(1, SCHEDULED)])])

    outcome = run_script(script, gh, workflow, capsys, repo=repo)

    assert outcome.code == 1
    assert gh.calls == []
    assert len(outcome.error_lines()) == 1
    assert outcome.output == ""


@pytest.mark.parametrize(
    "repo", ["a/b", "a" * 39 + "/" + "b" * 100, "my.org/some_repo-1", "acme/.github", "A-1/B_2.x"]
)
def test_a_repository_in_the_shape_github_gives_is_read_from_its_own_path(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str], repo: str
) -> None:
    served: list[str] = []

    def gh(argv: Any) -> tuple[int, str]:
        served.append(argv[1])
        return 0, workflows(WORKFLOW_PATH) if argv[1].endswith("per_page=100") else page([])

    outcome = run_script(script, gh, workflow, capsys, repo=repo)

    assert outcome.code == 1, "the page is empty, so there is nothing to judge"
    assert served[0] == f"repos/{repo}/actions/workflows?per_page=100"
    assert served[1].startswith(f"repos/{repo}/actions/workflows/{WORKFLOW_ID}/runs?")


# --- the window and the clock -------------------------------------------------------------------


def test_the_window_opens_twenty_one_days_before_now_in_utc(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """00:30 at +02:00 is 22:30 UTC the day before: the date, and `at`, are the UTC ones."""
    late = dt.datetime(2026, 12, 2, 0, 30, 0, tzinfo=dt.timezone(dt.timedelta(hours=2)))
    seen: list[str] = []

    def gh(argv: Any) -> tuple[int, str]:
        seen.append(argv[1])
        return 0, workflows(WORKFLOW_PATH) if argv[1].endswith("per_page=100") else page(
            [row(1, SCHEDULED)]
        )

    outcome = run_script(script, gh, workflow, capsys, now=late)

    assert outcome.outputs()["at"] == "2026-12-01T22:30:00Z"
    assert seen[1].endswith("&created=%3E%3D2026-11-10")


def test_the_window_date_crosses_a_year_boundary(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[str] = []

    def gh(argv: Any) -> tuple[int, str]:
        seen.append(argv[1])
        return 0, workflows(WORKFLOW_PATH) if argv[1].endswith("per_page=100") else page(
            [row(1, SCHEDULED)]
        )

    now = dt.datetime(2027, 1, 10, 0, 30, 0, tzinfo=dt.timezone.utc)

    outcome = run_script(script, gh, workflow, capsys, now=now)

    assert outcome.code == 0
    assert seen[1].endswith("&created=%3E%3D2026-12-20")


# --- a title is text and never an instruction ---------------------------------------------------


def test_a_title_that_forges_a_workflow_command_reaches_nothing(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    hostile = "uv in / for x%0A::error::y - Update #1"
    runs = [row(1, SCHEDULED, "success", "2026-11-29T00:00:00Z"), row(2, hostile, "failure")]

    outcome = answer(script, workflow, capsys, runs)

    assert outcome.code == 0
    assert keys(outcome) == ("", "uv:/")
    for text in (outcome.stdout, outcome.stderr, outcome.output, outcome.summary):
        assert "x%0A" not in text
        assert "y - Update" not in text
        assert "::error::" not in text
    assert "run ids: 2" in outcome.stdout, "the run is counted, by its id only"


def test_a_title_with_a_real_line_break_cannot_be_answered_and_reaches_nothing(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    hostile = f"uv in / for {MARKER}\n::error::y - Update #1"
    runs = [row(1, SCHEDULED), row(2, hostile, "failure")]

    outcome = answer(script, workflow, capsys, runs)

    assert_cannot_answer(outcome)
    assert "y - Update" not in outcome.stdout + outcome.stderr
    (error,) = outcome.error_lines()
    assert "\n" not in error


def test_no_cannot_answer_line_holds_more_than_a_cause_and_a_run_id(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    outcome = answer(script, workflow, capsys, [row(77, f"{MARKER} Updates")])

    (error,) = outcome.error_lines()
    assert MARKER not in error
    assert "Updates" not in error
    assert "77" in error, "the run is named by its id"


# --- the default `gh` runner --------------------------------------------------------------------


def test_the_default_runner_calls_gh_with_an_argument_list_and_a_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = cast(Any, load_script_module("dependabot_runs"))
    seen: dict[str, Any] = {}

    def fake_run(argv: object, **kwargs: object) -> object:
        seen["argv"], seen["kwargs"] = argv, kwargs

        class Done:
            returncode = 0
            stdout = "{}"
            stderr = ""

        return Done()

    monkeypatch.setattr(subprocess, "run", fake_run)

    code, output = runner.run_gh(["api", "repos/acme/bridge/actions/workflows?per_page=100"])

    assert (code, output) == (0, "{}")
    assert seen["argv"] == ["gh", "api", "repos/acme/bridge/actions/workflows?per_page=100"]
    assert seen["kwargs"].get("shell", False) is False
    assert float(seen["kwargs"]["timeout"]) > 0
    assert seen["kwargs"]["check"] is False
    assert seen["kwargs"]["capture_output"] is True
    assert seen["kwargs"]["encoding"] == "utf-8"
    assert seen["kwargs"]["errors"] == "replace"


def test_main_without_a_gh_argument_reads_through_the_default_runner(
    script: Script,
    workflow: Workflow,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    served = FakeGh([page(real_rows())])
    seen: list[list[str]] = []

    def fake_run(argv: Any, **kwargs: object) -> object:
        seen.append(list(argv))
        code, output = served(argv[1:])
        return SimpleNamespace(returncode=code, stdout=output, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    code = script.main(["--repo", "acme/bridge"], clock=lambda: NOW, expected=KEYS_OF_ROWS)

    assert code == 0
    assert [call[:2] for call in seen] == [["gh", "api"], ["gh", "api"]]
    assert seen[0][2] == WORKFLOWS_PATH
    lines = workflow.output.read_text(encoding="utf-8").splitlines()
    values = {line.partition("=")[0]: line.partition("=")[2] for line in lines}
    assert values == {"failed": FAILED_OF_ROWS, "passed": PASSED_OF_ROWS, "at": NOW_TEXT}


def test_the_default_runner_prints_no_more_than_a_bounded_tail_of_stderr_and_no_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    runner = cast(Any, load_script_module("dependabot_runs"))

    def fake_run(argv: object, **kwargs: object) -> object:
        class Done:
            returncode = 1
            stdout = ""
            stderr = "head\n" + "x" * 5000 + "\n::error::forged\n::set-output name=a::b"

        return Done()

    monkeypatch.setattr(subprocess, "run", fake_run)

    code, output = runner.run_gh(["api", "x"])

    printed = capsys.readouterr()
    assert (code, output) == (1, "")
    assert len(printed.err) < 700
    assert "head" not in printed.err
    assert [
        line for line in (printed.out + printed.err).splitlines() if line.startswith("::")
    ] == []


@pytest.mark.parametrize("failure", [OSError("no gh"), subprocess.TimeoutExpired("gh", 1)])
def test_the_default_runner_turns_a_gh_that_cannot_run_into_a_failed_attempt(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], failure: Exception
) -> None:
    runner = cast(Any, load_script_module("dependabot_runs"))

    def fake_run(argv: object, **kwargs: object) -> object:
        raise failure

    monkeypatch.setattr(subprocess, "run", fake_run)

    assert runner.run_gh(["api", "x"]) == (1, "")
    assert "::error::" not in capsys.readouterr().err


def test_the_script_never_reads_prints_or_passes_the_token() -> None:
    """`gh` reads GH_TOKEN itself; nothing here needs to see it."""
    text = (SCRIPTS / "dependabot_runs.py").read_text(encoding="utf-8")

    assert "GH_TOKEN" not in text
    assert "environ" not in text
    assert "--token" not in text
    assert "shell=True" not in text


def test_the_script_uses_no_digit_class_that_matches_every_scripts_digits() -> None:
    text = (SCRIPTS / "dependabot_runs.py").read_text(encoding="utf-8")

    assert chr(92) + "d" not in text
