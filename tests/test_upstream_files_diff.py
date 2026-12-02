"""`upstream_files.py diff`: whole diffs, for a maintainer at a terminal, never in CI.

The summary `check` writes is capped; `diff` prints every changed watched file in full. It prints
upstream text to stdout, so it refuses to run when `GITHUB_ACTIONS` is set: there a line that
begins `::` is a command to the runner.
"""

from __future__ import annotations

import io
import os
import pathlib
import subprocess
import sys
from typing import Any

import pytest

from tests.script_loader import SCRIPTS, sibling_names
from tests.upstream_files_support import (
    ADAPTER,
    CONSTANTS,
    CORE,
    ROOT,
    SCHEMA_CHECK,
    TAGS_RECORDED,
    FakeRegistry,
    Release,
    build,
    load,
    record,
    recorded_releases,
)

LONG = "".join(f"export const line{n} = {n};\n" for n in range(200))


@pytest.fixture(scope="module")
def script() -> Any:
    return load()


@pytest.fixture(autouse=True)
def at_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_ACTIONS"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def baseline(script: Any, tmp_path: pathlib.Path) -> pathlib.Path:
    path = tmp_path / "upstream-baseline.json"
    record(script, path, build(recorded_releases(), TAGS_RECORDED))
    return path


def moved() -> FakeRegistry:
    release = Release(
        "1.7.29", files={ROOT: {ADAPTER: LONG.encode(), CONSTANTS: b"// constants moved\n"}}
    )
    return build([*recorded_releases(), release], {**TAGS_RECORDED, "latest": "1.7.29"})


def diff(
    script: Any,
    baseline: pathlib.Path,
    registry: FakeRegistry,
    capsys: pytest.CaptureFixture[str],
    *args: str,
) -> str:
    capsys.readouterr()
    assert script.main(["diff", "--baseline", str(baseline), *args], fetch=registry) == 0
    return capsys.readouterr().out


def refused(
    script: Any,
    baseline: pathlib.Path,
    registry: FakeRegistry,
    capsys: pytest.CaptureFixture[str],
    *args: str,
) -> str:
    capsys.readouterr()
    with pytest.raises(SystemExit) as exited:
        script.main(["diff", "--baseline", str(baseline), *args], fetch=registry)
    captured = capsys.readouterr()
    assert exited.value.code == 1
    assert captured.out == ""
    return captured.err


@pytest.mark.parametrize("value", ["true", "", "1"])
def test_diff_refuses_to_run_in_github_actions(
    script: Any,
    baseline: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    value: str,
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", value)
    registry = moved()

    err = refused(script, baseline, registry, capsys)

    assert "GITHUB_ACTIONS" in err
    assert registry.calls == []


def test_by_default_it_diffs_latest_from_its_baseline_in_full(
    script: Any,
    baseline: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(script, "MAX_DIFF_LINES", 5)
    monkeypatch.setattr(script, "MAX_DIFF_BYTES", 100)

    out = diff(script, baseline, moved(), capsys)

    assert f"--- better-auth@1.7.28/{ADAPTER}" in out
    assert f"+++ better-auth@1.7.29/{ADAPTER}" in out
    assert "+export const line199 = 199;" in out
    assert "+// constants moved" in out


def test_a_tag_is_diffed_from_its_baseline(
    script: Any, baseline: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = diff(script, baseline, moved(), capsys, "--tag", "beta")

    assert "better-auth@beta: 1.8.0-beta.11 to 1.8.0-beta.11: no watched file differs" in out


def test_one_path_can_be_chosen(
    script: Any, baseline: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = diff(script, baseline, moved(), capsys, "--package", ROOT, "--path", CONSTANTS)

    assert "+// constants moved" in out
    assert ADAPTER not in out


def test_two_versions_can_be_given_by_hand(
    script: Any, baseline: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = diff(script, baseline, moved(), capsys, "--from", "1.6.35", "--to", "1.7.29")

    assert "better-auth 1.6.35 to 1.7.29" in out
    assert "+++ @better-auth/core@1.7.29/dist/db/schema-check.mjs" in out
    assert "--- /dev/null" in out


@pytest.mark.parametrize(
    ("args", "cause"),
    [
        (("--from", "1.7.28"), "--from and --to"),
        (("--to", "1.7.29"), "--from and --to"),
        (("--from", "1.7.28", "--to", "1.7.29", "--tag", "beta"), "--tag"),
        (("--from", "1.x", "--to", "1.7.29"), "not a plausible version"),
        (("--tag", "next"), "not a tag the canary sweeps"),
        (("--path", "dist/not-watched.js"), "not a watched path"),
        (("--package", "better-call"), "not a watched package"),
    ],
    ids=["from-alone", "to-alone", "tag-with-versions", "range", "tag", "path", "package"],
)
def test_a_request_it_cannot_answer_is_refused(
    script: Any,
    baseline: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    args: tuple[str, ...],
    cause: str,
) -> None:
    assert cause in refused(script, baseline, moved(), capsys, *args)


def both_packages_moved() -> FakeRegistry:
    release = Release(
        "1.7.29",
        peer="1.4.7",
        files={ROOT: {ADAPTER: LONG.encode()}, CORE: {SCHEMA_CHECK: b"// core moved\n"}},
    )
    return build([*recorded_releases(), release], {**TAGS_RECORDED, "latest": "1.7.29"})


def test_one_package_alone_shows_that_packages_files_and_none_of_the_others(
    script: Any, baseline: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = diff(script, baseline, both_packages_moved(), capsys, "--package", CORE)

    assert "+// core moved" in out
    assert f"+++ {CORE}@1.7.29/{SCHEMA_CHECK}" in out
    assert ADAPTER not in out
    assert "line199" not in out
    assert "1 watched file differ" in out


def test_a_release_that_declares_another_better_call_says_so(
    script: Any, baseline: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = diff(script, baseline, both_packages_moved(), capsys)

    assert "better-auth@latest: 1.7.28 to 1.7.29: better-call 1.4.6 -> 1.4.7" in out


def test_a_release_that_declares_the_same_better_call_says_nothing_of_it(
    script: Any, baseline: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = diff(script, baseline, moved(), capsys)

    assert "better-call" not in out


def test_a_character_the_terminal_cannot_encode_is_printed_with_exit_0(
    script: Any, baseline: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Windows console is cp1252: U+2713 has no place in it, and `diff` must not die on it."""
    release = Release("1.7.29", files={ROOT: {ADAPTER: f"// done {chr(0x2713)}\n".encode()}})
    registry = build([*recorded_releases(), release], {**TAGS_RECORDED, "latest": "1.7.29"})
    terminal = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", terminal)

    code = script.main(["diff", "--baseline", str(baseline)], fetch=registry)

    terminal.flush()
    assert code == 0
    assert "+// done ?" in terminal.buffer.getvalue().decode("cp1252")


def test_the_script_as_ci_runs_it_refuses_diff_before_any_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A subprocess, `python .github/scripts/upstream_files.py diff`, with no `-I`: the script
    finds its siblings through its own directory, as it does in the workflow."""
    env = {**os.environ, "GITHUB_ACTIONS": "true"}
    for name in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "PYTHONSAFEPATH", "PYTHONPATH"):
        env.pop(name, None)

    finished = subprocess.run(
        [sys.executable, ".github/scripts/upstream_files.py", "diff"],
        cwd=SCRIPTS.parents[1],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert finished.returncode == 1
    assert finished.stdout == ""
    assert finished.stderr.startswith("::error::")
    assert "GITHUB_ACTIONS" in finished.stderr
    assert len(finished.stderr.splitlines()) == 1


def top_level_imports(path: pathlib.Path) -> set[str]:
    return {
        line.split()[1].split(".")[0]
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.startswith(("import ", "from "))
    }


def test_the_script_imports_nothing_outside_the_standard_library() -> None:
    """The canary runs it with the runner's python3 and installs nothing, as the watch does."""
    allowed = set(sys.stdlib_module_names) | {"__future__"}
    siblings = sibling_names()
    pending, seen = [SCRIPTS / "upstream_files.py"], set[pathlib.Path]()
    while pending:
        path = pending.pop()
        seen.add(path)
        imported = top_level_imports(path)
        assert imported <= allowed | siblings, (path.name, imported - allowed - siblings)
        pending.extend(
            sibling
            for sibling in (SCRIPTS / f"{name}.py" for name in imported & siblings)
            if sibling not in seen
        )
    assert {path.stem for path in seen} >= {"upstream_watch_list", "upstream_release_watch"}
