"""The two job-level answers carry the time they were reached, as the step output `at`.

The reporter closes an issue on a job's success only when the issue is older than the answer, so
a "Re-run failed jobs" days later, which hands the report job an old success, cannot close what a
newer run filed. Each of `upstream_release_watch.py` and `upstream_files.py check` writes `at`
last, after its other outputs, in `canary_results.TIMESTAMP_FORMAT`, and only when it succeeds.
`canary.yml` carries the value from each job to the report job through `env`.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import pathlib
import re
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any, Protocol, cast

import pytest

from tests.script_loader import load_script_module
from tests.upstream_files_support import (
    ROOT,
    TAGS_RECORDED,
    Release,
    Workflow,
    adapter_at,
    build,
    later,
    load,
    record,
    recorded_releases,
    serve_document,
    workflow_files,
)

UTC = dt.timezone.utc
CANARY = pathlib.Path(__file__).resolve().parents[1] / ".github" / "workflows" / "canary.yml"
NOW = dt.datetime(2026, 12, 1, 9, 8, 7, 654321, tzinfo=UTC)
AT = "2026-12-01T09:08:07Z"
"""NOW in `canary_results.TIMESTAMP_FORMAT`: whole seconds, UTC, a trailing Z."""
SCHEDULE = "37 18 * * *"
PACKUMENT: dict[str, Any] = {
    "dist-tags": {"latest": "1.7.29", "release-1.6": "1.6.35", "beta": "1.8.0-beta.12"},
    "time": {
        "1.7.29": "2026-11-28T16:30:57.817Z",
        "1.6.35": "2026-11-19T11:01:35.550Z",
        "1.8.0-beta.12": "2026-11-28T18:14:23.944Z",
    },
}


class Watch(Protocol):
    def main(
        self,
        argv: Sequence[str] | None = None,
        clock: Callable[[], dt.datetime] | None = None,
        opener: Any = None,
        sleep: Callable[[float], None] = ...,
    ) -> int: ...


class Serving:
    """Stands in for urllib's opener: each `open` takes the next body, or raises it."""

    def __init__(self, *outcomes: bytes | BaseException) -> None:
        self.outcomes = list(outcomes)

    def open(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return io.BytesIO(outcome)


@pytest.fixture(scope="module")
def watch() -> Watch:
    load_script_module("upstream_files")  # imported by the watch's `main`, by bare name
    return cast(Watch, load_script_module("upstream_release_watch"))


@pytest.fixture(scope="module")
def files() -> Any:
    return load()


@pytest.fixture
def workflow(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Workflow:
    return workflow_files(tmp_path, monkeypatch)


def lines(workflow: Workflow) -> list[tuple[str, str]]:
    """The output file's lines in order, as (name, value)."""
    text = workflow.output.read_text(encoding="utf-8")
    return [cast("tuple[str, str]", tuple(line.split("=", 1))) for line in text.splitlines()]


def watch_run(script: Watch, opener: Serving, now: dt.datetime = NOW) -> int:
    argv = ["--schedule", SCHEDULE, "--attempts", "1", "--timeout", "5"]
    return script.main(argv, clock=lambda: now, opener=opener, sleep=lambda _: None)


# --- the upstream watch ----------------------------------------------------------------------


def test_the_watch_writes_the_time_of_its_answer_last(watch: Watch, workflow: Workflow) -> None:
    assert watch_run(watch, Serving(json.dumps(PACKUMENT).encode())) == 0

    names = [name for name, _ in lines(workflow)]
    assert names == ["should-run", "released", "at"]
    assert lines(workflow)[-1] == ("at", AT)


def test_the_watch_writes_the_time_in_utc_whatever_zone_its_clock_has(
    watch: Watch, workflow: Workflow
) -> None:
    plus_two = NOW.astimezone(dt.timezone(dt.timedelta(hours=2)))

    assert watch_run(watch, Serving(json.dumps(PACKUMENT).encode()), plus_two) == 0

    assert dict(lines(workflow))["at"] == AT


def test_the_watch_time_is_what_the_reporter_parses(watch: Watch, workflow: Workflow) -> None:
    results = load_script_module("canary_results")

    assert watch_run(watch, Serving(json.dumps(PACKUMENT).encode())) == 0

    (value,) = [value for name, value in lines(workflow) if name == "at"]
    assert results.TIMESTAMP.fullmatch(value)
    assert results.parse_timestamp(value) == NOW.replace(microsecond=0)


def test_a_watch_that_could_not_answer_writes_no_time(
    watch: Watch, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exited:
        watch_run(watch, Serving(OSError("no route")))

    assert exited.value.code == 1
    assert "::error::" in capsys.readouterr().err
    assert workflow.output.read_text(encoding="utf-8") == ""


# --- the upstream-files check ------------------------------------------------------------------


def check_run(script: Any, baseline: pathlib.Path, registry: Any, now: dt.datetime = NOW) -> int:
    argv = ["check", "--baseline", str(baseline)]
    return cast(int, script.main(argv, fetch=registry, clock=lambda: now))


@pytest.fixture
def baseline(files: Any, tmp_path: pathlib.Path, workflow: Workflow) -> pathlib.Path:
    path = tmp_path / "upstream-baseline.json"
    record(files, path, build(recorded_releases(), TAGS_RECORDED))
    workflow.summary.write_text("", encoding="utf-8")
    return path


def test_the_file_check_writes_the_time_of_its_answer_last(
    files: Any, baseline: pathlib.Path, workflow: Workflow
) -> None:
    moved = later(Release("1.7.29", files=adapter_at("// moved\n")), latest="1.7.29")

    assert check_run(files, baseline, moved) == 0

    assert [name for name, _ in lines(workflow)] == ["changed", "changed-prerelease", "at"]
    assert lines(workflow)[-1] == ("at", AT)


def test_the_file_check_writes_the_time_when_nothing_changed(
    files: Any, baseline: pathlib.Path, workflow: Workflow
) -> None:
    assert check_run(files, baseline, later()) == 0

    assert lines(workflow) == [("changed", ""), ("changed-prerelease", ""), ("at", AT)]


def test_the_file_check_writes_the_time_in_utc_whatever_zone_its_clock_has(
    files: Any, baseline: pathlib.Path, workflow: Workflow
) -> None:
    plus_two = NOW.astimezone(dt.timezone(dt.timedelta(hours=2)))

    assert check_run(files, baseline, later(), plus_two) == 0

    assert dict(lines(workflow))["at"] == AT


def test_the_file_check_time_is_what_the_reporter_parses(
    files: Any, baseline: pathlib.Path, workflow: Workflow
) -> None:
    results = load_script_module("canary_results")

    assert check_run(files, baseline, later()) == 0

    value = dict(lines(workflow))["at"]
    assert results.TIMESTAMP.fullmatch(value)
    assert results.parse_timestamp(value) == NOW.replace(microsecond=0)


def test_a_file_check_that_could_not_answer_writes_no_time(
    files: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = later()
    serve_document(broken, ROOT, ["not", "a", "packument"])

    with pytest.raises(SystemExit) as exited:
        check_run(files, baseline, broken)

    assert exited.value.code == 1
    assert "::error::" in capsys.readouterr().err
    assert workflow.output.read_text(encoding="utf-8") == ""


# --- canary.yml carries both through env ---------------------------------------------------------


def job_text(name: str) -> str:
    _, body = CANARY.read_text(encoding="utf-8").split("\njobs:\n", 1)
    parts = re.split(r"^  ([a-z][a-z0-9-]*):\s*$", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))[name]


def test_each_job_exposes_the_time_of_its_answer() -> None:
    watch_job = job_text("upstream-check")
    files_job = job_text("upstream-files")

    assert re.search(r"^        id: watch$", watch_job, re.MULTILINE)
    assert "      at: ${{ steps.watch.outputs.at }}\n" in watch_job
    assert re.search(r"^        id: files$", files_job, re.MULTILINE)
    assert "      at: ${{ steps.files.outputs.at }}\n" in files_job


def test_the_report_job_hands_both_times_over_through_env_never_inline() -> None:
    writer = job_text("report")
    assert "issues: write" in writer
    run = writer[writer.index("run: >-") :]

    assert "          UPSTREAM_WATCH_AT: ${{ needs.upstream-check.outputs.at }}\n" in writer
    assert "          UPSTREAM_FILES_AT: ${{ needs.upstream-files.outputs.at }}\n" in writer
    assert '--upstream-watch-at "$UPSTREAM_WATCH_AT"' in run
    assert '--upstream-files-at "$UPSTREAM_FILES_AT"' in run
    assert "outputs.at" not in run, "an output is never expanded inside `run`"


# --- the reporter takes both ---------------------------------------------------------------------

REPORT_ARGV = [
    "report",
    "--results-dir", "canary-results",
    "--run-url", "https://github.com/acme/bridge/actions/runs/123",
    "--upstream-watch", "success",
    "--head-job", "skipped",
    "--wheel-job", "skipped",
    "--expected-versions", '["1.7.1"]',
    "--run-attempt", "1",
    "--upstream-files", "success",
    "--upstream-files-changed", "",
    "--dependabot-runs", "skipped",
]  # fmt: skip


def test_the_reporter_takes_both_times_as_arguments() -> None:
    parse = load_script_module("canary_report").parse

    args = parse([*REPORT_ARGV, "--upstream-watch-at", AT, "--upstream-files-at", AT])

    assert args.upstream_watch_at == AT
    assert args.upstream_files_at == AT


def test_a_time_left_out_reads_as_empty_so_a_job_that_did_not_succeed_needs_none() -> None:
    parse = load_script_module("canary_report").parse

    args = parse(REPORT_ARGV)

    assert args.upstream_watch_at == ""
    assert args.upstream_files_at == ""
