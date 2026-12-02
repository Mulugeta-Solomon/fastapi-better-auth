"""`upstream_files.py`: what is done with the text of a changed file before it is shown.

A changed file's text is upstream's, and a crafted file must not hurt whoever reads the summary
or runs `diff`. `difflib` is far slower than linear on lines that each repeat a little under one
percent of the time, so the summary diffs no file that has more lines than a cap on either side.
A character that is not printable (an escape sequence, a bidirectional override) never reaches the
summary or a terminal raw. A change that has no text difference says so instead of showing an
empty diff.
"""

from __future__ import annotations

import pathlib
from typing import Any

import pytest

from tests.upstream_files_support import (
    ADAPTER,
    TAGS_RECORDED,
    FakeRegistry,
    Release,
    Workflow,
    build,
    load,
    record,
    recorded_releases,
    workflow_files,
)

COMMAND = (
    "python .github/scripts/upstream_files.py diff --tag latest --package better-auth"
    f" --path {ADAPTER}"
)


@pytest.fixture(scope="module")
def script() -> Any:
    return load()


@pytest.fixture
def workflow(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Workflow:
    return workflow_files(tmp_path, monkeypatch)


def lines(count: int, prefix: str = "line") -> str:
    return "".join(f"export const {prefix}{n} = {n};\n" for n in range(count))


def moved(
    script: Any, tmp_path: pathlib.Path, workflow: Workflow, old: bytes | str, new: bytes | str
) -> tuple[pathlib.Path, FakeRegistry]:
    """A baseline recorded with `old` as the adapter, and the registry later with `new`."""
    before = old.encode() if isinstance(old, str) else old
    after = new.encode() if isinstance(new, str) else new
    recorded = [
        Release("1.7.28", files={"better-auth": {ADAPTER: before}}),
        *recorded_releases()[1:],
    ]
    path = tmp_path / "upstream-baseline.json"
    record(script, path, build(recorded, TAGS_RECORDED))
    workflow.summary.write_text("", encoding="utf-8")
    registry = build(
        [*recorded, Release("1.7.29", files={"better-auth": {ADAPTER: after}})],
        {**TAGS_RECORDED, "latest": "1.7.29"},
    )
    return path, registry


def check(
    script: Any, baseline: pathlib.Path, registry: FakeRegistry, capsys: pytest.CaptureFixture[str]
) -> tuple[int, str]:
    capsys.readouterr()
    code = script.main(["check", "--baseline", str(baseline)], fetch=registry)
    captured = capsys.readouterr()
    assert captured.err == ""
    return code, captured.out


def terminal_diff(
    script: Any, baseline: pathlib.Path, registry: FakeRegistry, capsys: pytest.CaptureFixture[str]
) -> str:
    capsys.readouterr()
    assert script.main(["diff", "--baseline", str(baseline)], fetch=registry) == 0
    return capsys.readouterr().out


def no_diff(*_: object, **__: object) -> None:
    raise AssertionError("difflib was asked to diff a file over the cap")


# --- the input to difflib is bounded --------------------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new", "counts"),
    [
        (lines(2), lines(60), "2 lines before and 60 lines after"),
        (lines(60), lines(2), "60 lines before and 2 lines after"),
    ],
    ids=["grown", "shrunk"],
)
def test_a_file_over_the_input_cap_on_either_side_is_not_diffed_in_the_summary(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    old: str,
    new: str,
    counts: str,
) -> None:
    baseline, registry = moved(script, tmp_path, workflow, old, new)
    monkeypatch.setattr(script, "MAX_DIFF_INPUT_LINES", 50)
    monkeypatch.setattr(script.difflib, "unified_diff", no_diff)

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert f"- changed: better-auth {ADAPTER}" in out
    summary = workflow.summary_text()
    assert "too large to diff here" in summary
    assert counts in summary
    assert "cap of 50 lines" in summary
    assert f"`{COMMAND}`" in summary
    assert "```" not in summary
    assert "line30" not in summary


def test_the_cap_is_20000_lines_a_side(script: Any) -> None:
    assert script.MAX_DIFF_INPUT_LINES == 20_000


def test_a_file_under_the_input_cap_is_diffed_as_before(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline, registry = moved(script, tmp_path, workflow, lines(2), lines(50))
    monkeypatch.setattr(script, "MAX_DIFF_INPUT_LINES", 50)

    check(script, baseline, registry, capsys)

    summary = workflow.summary_text()
    assert "too large" not in summary
    assert "+export const line49 = 49;" in summary


def test_a_diff_at_a_terminal_is_not_capped_by_input_lines(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A maintainer can interrupt it."""
    baseline, registry = moved(script, tmp_path, workflow, lines(2), lines(60))
    monkeypatch.setattr(script, "MAX_DIFF_INPUT_LINES", 50)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")

    out = terminal_diff(script, baseline, registry, capsys)

    assert "+export const line59 = 59;" in out
    assert "too large" not in out
