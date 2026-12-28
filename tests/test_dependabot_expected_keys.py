"""Every block of `.github/dependabot.yml` has a scheduled run, or the Dependabot job says so.

The job judges the keys it finds in the run list, so a configured ecosystem that stops running
while the others run has no run to judge. The script holds the list of configured keys, and these
tests hold that list to the file.
"""

from __future__ import annotations

import pathlib
import re
from typing import Any, cast

import pytest

from tests.dependabot_runs_support import (
    KEYS_OF_ROWS,
    NOW,
    FakeGh,
    Row,
    Script,
    Workflow,
    load_dependabot_runs,
    page,
    point_the_workflow_files_at,
    real_rows,
    row,
)

DEPENDABOT = pathlib.Path(__file__).resolve().parents[1] / ".github" / "dependabot.yml"
TITLE_NAMES = {
    "docker": "docker",
    "docker-compose": "docker_compose",
    "github-actions": "github_actions",
    "npm": "npm_and_yarn",
    "uv": "uv",
}
"""`package-ecosystem` as the file spells it, to the word GitHub puts in a run's title, read from
this repository's runs. An ecosystem that is not here fails until its title has been read."""
DOCKER = "docker in /harness/auth-server"


@pytest.fixture(scope="module")
def script() -> Script:
    return load_dependabot_runs()


@pytest.fixture(autouse=True)
def workflow(monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> Workflow:
    return point_the_workflow_files_at(monkeypatch, tmp_path)


def configured_keys(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for block in text.split("\n  - package-ecosystem: ")[1:]:
        directory = re.search(r"^    directory: (/\S*)$", block, re.MULTILINE)
        assert directory is not None, f"a block with no single `directory:` line: {block}"
        found.append((TITLE_NAMES[block.split("\n", 1)[0]], directory.group(1)))
    assert len(found) == text.count("package-ecosystem:"), (
        "a block that does not begin with `  - package-ecosystem: ` was not read"
    )
    return found


def test_the_expected_keys_are_the_blocks_of_the_dependabot_file(script: Script) -> None:
    configured = configured_keys(DEPENDABOT.read_text(encoding="utf-8"))

    assert sorted(cast(Any, script).EXPECTED_KEYS) == sorted(configured), (
        "change EXPECTED_KEYS in .github/scripts/dependabot_runs.py with the blocks of "
        ".github/dependabot.yml"
    )


def without_docker(replacement: list[Row]) -> list[Row]:
    kept = [run for run in real_rows() if not str(run["display_title"]).startswith(f"{DOCKER} -")]
    assert len(kept) == len(real_rows()) - 1
    return [*kept, *replacement]


@pytest.mark.parametrize(
    "instead",
    [
        [],
        [row(7, f"{DOCKER} for node - Update #7")],
        [row(7, f"{DOCKER} - Update #7", None, status="in_progress")],
    ],
    ids=["no-run", "only-a-per-dependency-run", "only-an-unfinished-run"],
)
def test_a_configured_key_with_no_completed_scheduled_run_is_answered_beside_the_others(
    script: Script,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    instead: list[Row],
) -> None:
    gh = FakeGh([page(without_docker(instead))])

    code = script.main(["--repo", "acme/bridge"], gh=gh, clock=lambda: NOW, expected=KEYS_OF_ROWS)

    assert code == 0
    values = dict(
        line.split("=", 1) for line in workflow.output.read_text(encoding="utf-8").splitlines()
    )
    assert values["failed"] == "docker:/harness/auth-server=none uv:/=46366856786"
    assert "docker:/harness/auth-server" not in values["passed"]
    printed = capsys.readouterr()
    assert f"{DOCKER}: no completed scheduled run in the window\n" in printed.out
    assert "::error::" not in printed.out + printed.err


def test_no_completed_scheduled_run_for_any_key_still_cannot_be_answered(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([page([row(7, f"{DOCKER} for node - Update #7")])])

    with pytest.raises(SystemExit) as exited:
        script.main(["--repo", "acme/bridge"], gh=gh, clock=lambda: NOW)

    assert exited.value.code == 1
    assert workflow.output.read_text(encoding="utf-8") == ""
    assert "::error::" in capsys.readouterr().err


def test_quiet_keys_count_toward_the_most_the_reporter_reads(
    script: Script, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh([page([row(7, "uv in / - Update #7", "failure")])])
    expected = [("pip", f"/{number}") for number in range(100)]

    with pytest.raises(SystemExit):
        script.main(["--repo", "acme/bridge"], gh=gh, clock=lambda: NOW, expected=expected)

    assert workflow.output.read_text(encoding="utf-8") == ""
    assert "more than 100 keys" in capsys.readouterr().err


def test_a_run_for_a_key_that_is_not_expected_is_still_judged(
    script: Script, workflow: Workflow
) -> None:
    runs = [*real_rows(), row(7, "pip in /elsewhere - Update #7", "failure")]

    code = script.main(["--repo", "acme/bridge"], gh=FakeGh([page(runs)]), clock=lambda: NOW)

    assert code == 0
    assert "pip:/elsewhere=7" in workflow.output.read_text(encoding="utf-8")
