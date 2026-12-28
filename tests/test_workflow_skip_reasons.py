"""Every pytest run in `.github/workflows/test.yml` names each skip and its reason (`-rs`).

A skip is green, so a lane that lost a class of tests reads as passing; `-rs` is what puts each
skip and its reason in the job log for a reader to see. Only real pytest invocations count - `uv
run pytest`, `uv run --frozen pytest`, `python -m pytest` - never a line that merely names the
package, such as an install of `"pytest>=8"`.
"""

from __future__ import annotations

import pathlib
import re

import pytest

TEST_WORKFLOW = pathlib.Path(__file__).resolve().parents[1] / ".github" / "workflows" / "test.yml"
PYTEST_RUNS = 8
"""unit, os, floors, prerelease, the e2e job's unit and conformance steps, and one each in e2e-floors
and mysql."""
INVOCATION = re.compile(r"\buv run (?:--[\w-]+ )*pytest\b|(?<!\S)-m pytest\b")
REPORTS_SKIPS = re.compile(r"(?<!\S)-r[a-zA-Z]*s[a-zA-Z]*(?!\S)")
"""`-rs`, or any `-r` set that includes `s` (`-rsx`, `-rfEs`)."""


def pytest_runs(workflow: str) -> list[str]:
    """Each line of `workflow` that invokes pytest, comments left out."""
    lines = (line.split("#", 1)[0] for line in workflow.splitlines())
    return [line.strip() for line in lines if INVOCATION.search(line)]


def test_every_pytest_run_in_the_test_workflow_names_its_skips() -> None:
    runs = pytest_runs(TEST_WORKFLOW.read_text(encoding="utf-8"))

    assert len(runs) == PYTEST_RUNS, f"expected {PYTEST_RUNS} pytest steps, found: {runs}"
    assert [run for run in runs if not REPORTS_SKIPS.search(run)] == []


PYTEST_LINES = [
    "run: uv run pytest -q -rs",
    "run: uv run pytest -q -rs",
    "run: uv run --frozen pytest -q -rs",
    "run: uv run pytest -q -rs",
    "run: uv run pytest -q -rs --cov=fastapi_better_auth --cov-append",
    "run: uv run pytest -m e2e -q -rs --cov=fastapi_better_auth --cov-append --cov-fail-under=80",
    "run: uv run --frozen pytest -m e2e -q -rs",
    "run: uv run --no-sync pytest tests/e2e -m mysql -q -rs",
]
"""Each pytest run in `test.yml`, in file order: unit, os, floors, prerelease, then the e2e job's
unit and conformance steps, then e2e-floors' and mysql's. An option nobody noticed - `--collect-only`, `-k`,
`--ignore=`, `--deselect` - turns a lane that proves something into one that runs nothing and
stays green, and no other check reads a run's options."""
WORKFLOW = TEST_WORKFLOW.read_text(encoding="utf-8")
FLOORS_RUN = "run: uv run --frozen pytest -m e2e -q -rs"
LEG_RUN = PYTEST_LINES[5]


def test_every_pytest_run_in_the_test_workflow_is_held_to_its_exact_command_line() -> None:
    runs = pytest_runs(WORKFLOW)

    assert runs == PYTEST_LINES, (
        "a pytest run in test.yml gained, lost or changed an option. Change PYTEST_LINES only when "
        f"that is meant, and say in the pull request what the run no longer proves.\nfound: {runs}"
    )


@pytest.mark.parametrize("run", [FLOORS_RUN, LEG_RUN], ids=["floors-run", "leg-conformance-run"])
@pytest.mark.parametrize(
    "option",
    [
        "--collect-only",
        "--co",
        "-k 'not sqlalchemy'",
        "--ignore=tests/e2e/test_store_cancellation_live.py",
        "--deselect tests/e2e/test_store_cancellation_live.py::test_a_phase",
        "-x --maxfail=1",
    ],
    ids=["collect-only", "co", "k-expression", "ignore", "deselect", "stops-early"],
)
def test_a_planted_option_on_a_pytest_run_is_named(run: str, option: str) -> None:
    planted = WORKFLOW.replace(run, f"{run} {option}", 1)
    assert planted != WORKFLOW, "the planted edit did not apply"

    assert pytest_runs(planted) != PYTEST_LINES


@pytest.mark.parametrize(
    "line",
    [
        "run: uv run pytest -q -rs",
        "run: uv run --frozen pytest -q -rs",
        "run: uv run pytest -m e2e -q -rs --cov=fastapi_better_auth",
        'run: "$WHEEL_VENV/bin/python" -m pytest tests/e2e -m e2e -q -rs',
    ],
)
def test_a_real_invocation_is_counted(line: str) -> None:
    assert pytest_runs(line) == [line]


@pytest.mark.parametrize(
    "line",
    [
        '"fastapi-better-auth-bridge[httpx,httpx2]" "pytest>=8" "trio>=0.27" \\',
        "uv pip install pytest",
        "# Unit lanes take minutes; pytest's faulthandler_timeout dumps the stacks first.",
        "run: uv run ruff check .",
    ],
)
def test_a_line_that_only_names_pytest_is_not(line: str) -> None:
    assert pytest_runs(line) == []


@pytest.mark.parametrize(
    ("line", "reports"),
    [
        ("uv run pytest -q -rs", True),
        ("uv run pytest -q -rsx", True),
        ("uv run pytest -q", False),
        ("uv run pytest -q -rf", False),
        ("uv run pytest -q --rootdir=-rs-like", False),
    ],
)
def test_skip_reporting_is_read_from_the_flag(line: str, reports: bool) -> None:
    assert bool(REPORTS_SKIPS.search(line)) is reports
