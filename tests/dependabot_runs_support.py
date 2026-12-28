"""Shared helpers for the Dependabot-runs tests: the script loader, a `gh` stand-in that serves
the workflow list and the runs pages, and the rows read from this repository on 2026-12-02."""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol, cast

import pytest

from tests.script_loader import load_script_module

WORKFLOW_PATH = "dynamic/dependabot/dependabot-updates"
WORKFLOW_ID = 5150001
NOW = dt.datetime(2026, 12, 2, 9, 0, 0, tzinfo=dt.timezone.utc)
NOW_TEXT = "2026-12-02T09:00:00Z"
WINDOW_START = "2026-11-11"
"""Twenty-one days before NOW."""
WORKFLOWS_PATH = "repos/acme/bridge/actions/workflows?per_page=100"
Row = dict[str, object]

ROWS = [
    (46366858789, "docker_compose in /harness/backends/newest - Update #1738710895", "success",
     "2026-11-30T06:30:49Z"),
    (46366858149, "docker_compose in /harness/backends/postgres-17-redis-7.4 - Update #1738710853",
     "success", "2026-11-30T06:30:48Z"),
    (46366856786, "uv in /. - Update #1738710668", "failure", "2026-11-30T06:30:48Z"),
    (46366856682, "docker in /harness/auth-server - Update #1738710742", "success",
     "2026-11-30T06:30:48Z"),
    (46366856593, "npm_and_yarn in /harness/auth-server - Update #1738710705", "success",
     "2026-11-30T06:30:47Z"),
    (46366856580, "docker_compose in /harness - Update #1738710806", "success",
     "2026-11-30T06:30:47Z"),
    (46366856247, "github_actions in /. - Update #1738710631", "success", "2026-11-30T06:30:47Z"),
    (46184466906, ("npm_and_yarn in /harness/auth-server for @hono/node-server, hono, ioredis, pg"
     " - Update #1736315864"), "success", "2026-11-28T20:04:42Z"),
    (46184269636, "github_actions in / for astral-sh/setup-uv - Update #1736309427", "success",
     "2026-11-28T20:02:27Z"),
    (46184267227, "uv in /. - Update #1736309365", "success", "2026-11-28T20:02:25Z"),
    (45367598346, ("npm_and_yarn in /harness/auth-server for @better-auth/drizzle-adapter"
     " - Update #1727218674"), "failure", "2026-11-24T09:41:36Z"),
    (45367593609, "uv in / for fastapi, starlette, httpx2, hypothesis, ruff - Update #1727218584",
     "success", "2026-11-24T09:41:34Z"),
    (45367587521, "npm_and_yarn in /harness/auth-server - Update #1727218527", "success",
     "2026-11-24T09:41:32Z"),
]  # fmt: skip
"""Real rows: id, display_title, conclusion, created_at; every one is completed."""
FAILED_OF_ROWS = "uv:/=46366856786"
PASSED_OF_ROWS = (
    "docker:/harness/auth-server docker_compose:/harness docker_compose:/harness/backends/newest "
    "docker_compose:/harness/backends/postgres-17-redis-7.4 github_actions:/ "
    "npm_and_yarn:/harness/auth-server"
)
KEYS_OF_ROWS = (
    ("docker", "/harness/auth-server"),
    ("docker_compose", "/harness"),
    ("docker_compose", "/harness/backends/newest"),
    ("docker_compose", "/harness/backends/postgres-17-redis-7.4"),
    ("github_actions", "/"),
    ("npm_and_yarn", "/harness/auth-server"),
    ("uv", "/"),
)
"""The keys configured when the rows were read. A case that answers the rows whole expects these: a
block added since has no run among them."""


def row(
    run_id: int,
    title: str,
    conclusion: str | None = "success",
    created: str = "2026-11-30T06:30:48Z",
    status: str = "completed",
) -> Row:
    """One run as GitHub serves it, with fields the script does not read."""
    return {
        "id": run_id,
        "name": "Dependabot Updates",
        "display_title": title,
        "event": "dynamic",
        "status": status,
        "conclusion": conclusion,
        "created_at": created,
        "html_url": f"https://github.com/acme/bridge/actions/runs/{run_id}",
    }


def real_rows() -> list[Row]:
    return [row(run_id, title, conclusion, created) for run_id, title, conclusion, created in ROWS]


def page(runs: Sequence[Row], total: int | None = None) -> str:
    return json.dumps({"total_count": len(runs) if total is None else total, "workflow_runs": runs})


def workflows(*paths: str, workflow_id: object = WORKFLOW_ID) -> str:
    listed = [
        {"id": workflow_id, "name": "Dependabot Updates", "path": path, "state": "active"}
        for path in paths
    ]
    return json.dumps({"total_count": len(listed), "workflows": listed})


def served_workflows() -> str:
    """The workflow list as this repository serves it: the generated pair, and the others."""
    others = [
        {"id": 1, "name": "test", "path": ".github/workflows/test.yml", "state": "active"},
        {"id": 2, "name": "canary", "path": ".github/workflows/canary.yml", "state": "active"},
        {"id": 3, "name": "update graph", "path": "dynamic/dependabot/update-graph", "state": "x"},
        {"id": WORKFLOW_ID, "name": "Dependabot Updates", "path": WORKFLOW_PATH, "state": "x"},
        {"id": 5, "name": "release", "path": ".github/workflows/release.yml", "state": "active"},
    ]
    return json.dumps({"total_count": len(others), "workflows": others})


class FakeGh:
    """Stands in for the `gh` CLI: the workflow list, then the runs pages in order."""

    def __init__(
        self,
        pages: Sequence[str],
        *,
        workflow_list: str | None = None,
        failing: dict[str, int] | None = None,
    ) -> None:
        self.pages = list(pages)
        self.workflow_list = served_workflows() if workflow_list is None else workflow_list
        self.failing = dict(failing or {})
        """`workflows` or `runs` to the number of calls that exit non-zero before it answers."""
        self.calls: list[list[str]] = []

    def __call__(self, argv: Sequence[str]) -> tuple[int, str]:
        call = list(argv)
        self.calls.append(call)
        assert len(call) == 2 and call[0] == "api", call
        kind = "workflows" if call[1] == WORKFLOWS_PATH else "runs"
        if self.failing.get(kind, 0) > 0:
            self.failing[kind] -= 1
            return 1, ""
        if kind == "workflows":
            return 0, self.workflow_list
        found = re.fullmatch(
            rf"repos/acme/bridge/actions/workflows/{WORKFLOW_ID}/runs"
            rf"\?per_page=100&page=([0-9]+)&created=%3E%3D{WINDOW_START}",
            call[1],
        )
        assert found, f"an unexpected request: {call[1]}"
        number = int(found.group(1))
        assert number <= len(self.pages), f"page {number} was never served"
        return 0, self.pages[number - 1]

    def runs_paths(self) -> list[str]:
        return [call[1] for call in self.calls if call[1] != WORKFLOWS_PATH]


class Script(Protocol):
    def main(
        self,
        argv: Sequence[str] | None = ...,
        gh: Callable[[Sequence[str]], tuple[int, str]] | None = ...,
        clock: Callable[[], dt.datetime] | None = ...,
        sleep: Callable[[float], None] = ...,
        expected: Sequence[tuple[str, str]] = ...,
    ) -> int: ...


def load_dependabot_runs() -> Script:
    return cast(Script, load_script_module("dependabot_runs"))


@dataclass(frozen=True)
class Outcome:
    code: int
    stdout: str
    stderr: str
    output: str
    """What the script wrote to GITHUB_OUTPUT."""
    summary: str
    sleeps: tuple[float, ...]

    def outputs(self) -> dict[str, str]:
        pairs = [line.partition("=") for line in self.output.splitlines()]
        return {name: value for name, _, value in pairs}

    def output_names(self) -> list[str]:
        return [line.partition("=")[0] for line in self.output.splitlines()]

    def error_lines(self) -> list[str]:
        return [
            line
            for text in (self.stdout, self.stderr)
            for line in text.splitlines()
            if line.startswith("::error::")
        ]


@dataclass(frozen=True)
class Workflow:
    output: pathlib.Path
    summary: pathlib.Path


def point_the_workflow_files_at(monkeypatch: pytest.MonkeyPatch, folder: pathlib.Path) -> Workflow:
    output, summary = folder / "github-output", folder / "github-summary"
    output.write_text("", encoding="utf-8")
    summary.write_text("", encoding="utf-8")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    return Workflow(output, summary)


def run_script(
    script: Script,
    gh: Callable[[Sequence[str]], tuple[int, str]],
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    *,
    repo: str = "acme/bridge",
    now: dt.datetime = NOW,
    expected: Sequence[tuple[str, str]] = (),
) -> Outcome:
    """`main` once, with a fixed clock and a sleep that waits for nothing; a refusal is an exit
    code here, not an exception. No key is expected unless a test names one, so a test serves
    only the runs it is about."""
    sleeps: list[float] = []
    try:
        code = script.main(
            ["--repo", repo], gh=gh, clock=lambda: now, sleep=sleeps.append, expected=expected
        )
    except SystemExit as exited:
        code = exited.code if isinstance(exited.code, int) else -1
    captured = capsys.readouterr()
    return Outcome(
        code=code,
        stdout=captured.out,
        stderr=captured.err,
        output=workflow.output.read_text(encoding="utf-8"),
        summary=workflow.summary.read_text(encoding="utf-8"),
        sleeps=tuple(sleeps),
    )
