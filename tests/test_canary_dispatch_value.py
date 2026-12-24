"""The dispatched `wheel-version` reaches each script's own check, whatever it begins with.

Three steps of canary.yml hand it to a script. Spelled as two words, a value that begins with `-`
reads to argparse as the next option, and the step stops with a usage message that names neither
the value nor what is wrong with it. Each test here builds the argument the way its step spells it.
"""

from __future__ import annotations

import pathlib
import re
from collections.abc import Callable, Sequence
from typing import Any, cast

import pytest

from tests.canary_report_support import RUN_URL
from tests.script_loader import load_script_module

CANARY = pathlib.Path(__file__).resolve().parents[1] / ".github" / "workflows" / "canary.yml"
SPELLED = re.compile(r'(--expect[a-z-]*)([= ])"\$EXPECTED_WHEEL_VERSION"')


def as_the_workflow_spells(step: int, value: str) -> list[str]:
    """The words the shell makes of the `step`th use of the input, in file order."""
    found = SPELLED.findall(CANARY.read_text(encoding="utf-8"))
    assert len(found) == 3, f"expected the install, guard and report steps, found: {found}"
    flag, joined = found[step]
    return [f"{flag}={value}"] if joined == "=" else [flag, value]


def installed(command: Sequence[str]) -> int:
    return 0


def no_version(python: str, dist: str) -> str | None:
    return None


def no_wait(seconds: float) -> None:
    return None


def no_gh(argv: Sequence[str]) -> tuple[int, str]:
    return 1, ""


def install(tmp_path: pathlib.Path, value: str) -> object:
    script = cast(Any, load_script_module("install_published_wheel"))
    argv = ["--python", "python", *as_the_workflow_spells(0, value), "a-requirement"]
    return script.main(argv, installer=installed, reader=no_version, sleeper=no_wait)


def guard(tmp_path: pathlib.Path, value: str) -> object:
    script = cast(Any, load_script_module("assert_published_wheel"))
    return script.main(as_the_workflow_spells(1, value))


def report(tmp_path: pathlib.Path, value: str) -> object:
    script = cast(Any, load_script_module("canary_report"))
    argv = ["report", "--results-dir", str(tmp_path), "--run-url", RUN_URL]
    argv += ["--upstream-watch", "skipped", "--head-job", "skipped", "--wheel-job", "skipped"]
    argv += ["--expected-versions", '["1.7.1"]', "--run-attempt", "1"]
    argv += ["--upstream-files", "skipped", "--upstream-files-changed", ""]
    argv += ["--dependabot-runs", "skipped", *as_the_workflow_spells(2, value)]
    return script.main(argv, gh=no_gh)


Step = Callable[[pathlib.Path, str], object]


@pytest.mark.parametrize("step", [install, guard, report])
def test_a_value_that_begins_with_a_dash_is_refused_as_an_implausible_version(
    step: Step, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exited:
        step(tmp_path, "-1.2.3")

    said = f"{exited.value.code}{capsys.readouterr().err}"
    assert "is not a plausible" in said
    assert "'-1.2.3'" in said


@pytest.mark.parametrize("step", [install, guard, report])
def test_the_empty_value_of_a_scheduled_run_is_still_no_requirement(
    step: Step, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    step(tmp_path, "")

    assert "is not a plausible" not in capsys.readouterr().err
