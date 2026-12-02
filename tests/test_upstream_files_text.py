"""`upstream_files.py`: what is done with the text of a changed file before it is shown.

A changed file's text is upstream's, and a crafted file must not hurt whoever reads the summary
or runs `diff`. `difflib` is far slower than linear on lines that each repeat a little under one
percent of the time, so the summary diffs no file that has more lines than a cap on either side.
A character that is not printable (an escape sequence, a bidirectional override) never reaches the
summary or a terminal raw. A change that has no text difference says so instead of showing an
empty diff.
"""

from __future__ import annotations

import hashlib
import json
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
    check,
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
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    old: bytes | str | None,
    new: bytes | str | None,
) -> tuple[pathlib.Path, FakeRegistry]:
    """A baseline recorded with `old` as the adapter (None: the file is absent), and the
    registry later with `new`."""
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


def test_the_cap_is_5000_lines_a_side(script: Any) -> None:
    """Three times the largest watched file (1,583 lines at 1.7.29), and low enough that the
    slowest input for difflib (each line repeated just under one percent of the time) takes
    under a second a file: at 20,000 lines a side it took close to a minute."""
    assert script.MAX_DIFF_INPUT_LINES == 5_000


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


# --- a character that is not printable never reaches the summary or a terminal raw -----------------

BACKSLASH = chr(92)
BIDI = chr(0x202E)
"""U+202E, the right-to-left override: it reorders what a reviewer sees."""
HOSTILE = (
    "// start\n"
    "export const erase = 1;\x1b[1A\x1b[2K\n"
    "export const bell = '\x07';\n"
    "export const nul = '\x00';\n"
    "export const flip = '" + BIDI + "';\n"
)
"""An escape sequence that erases the line above it, BEL, NUL, and a bidirectional override."""
RAW = ("\x1b", "\x07", "\x00", BIDI)
ESCAPED = (r"\x1b[1A", r"\x1b[2K", r"\x07", r"\x00", BACKSLASH + "u202e")


def test_unprintable_characters_never_reach_the_summary_raw(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
) -> None:
    baseline, registry = moved(script, tmp_path, workflow, lines(2), HOSTILE)

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs() == {"changed": "latest=1.7.29", "changed-prerelease": ""}
    summary = workflow.summary_text()
    for char in RAW:
        assert char not in summary
        assert char not in out
    for escaped in ESCAPED:
        assert escaped in summary


def test_unprintable_characters_never_reach_a_terminal_raw(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline, registry = moved(script, tmp_path, workflow, lines(2), HOSTILE)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")

    out = terminal_diff(script, baseline, registry, capsys)

    for char in RAW:
        assert char not in out
    for escaped in ESCAPED:
        assert escaped in out


def test_two_versions_that_differ_only_in_an_unprintable_character_show_a_diff(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
) -> None:
    baseline, registry = moved(script, tmp_path, workflow, "x\x1by\n", "x\x07y\n")

    code, _ = check(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs()["changed"] == "latest=1.7.29"
    summary = workflow.summary_text().splitlines()
    assert "-x" + r"\x1b" + "y" in summary
    assert "+x" + r"\x07" + "y" in summary


def test_the_hashes_are_of_the_raw_bytes(
    script: Any, tmp_path: pathlib.Path, workflow: Workflow
) -> None:
    """Escaping is for what is shown; the baseline still holds the sha256 of the bytes."""
    baseline, _ = moved(script, tmp_path, workflow, HOSTILE, HOSTILE)

    recorded = json.loads(baseline.read_text(encoding="utf-8"))
    digest = recorded["tags"]["latest"]["files"]["better-auth"][ADAPTER]
    assert digest == hashlib.sha256(HOSTILE.encode()).hexdigest()


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("a\tb", "a\tb"),
        ("a\tb\x1b", "a\tb" + r"\x1b"),
        ("caf" + chr(0xE9), "caf" + chr(0xE9)),
        ("\x1b", r"\x1b"),
        ("\x00", r"\x00"),
        ("\x7f", r"\x7f"),
        (BIDI, BACKSLASH + "u202e"),
        (chr(0xA0), r"\xa0"),
        ("\U000e0001", r"\U000e0001"),
    ],
    ids=[
        "tab",
        "tab-beside-esc",
        "accent",
        "esc",
        "nul",
        "del",
        "override",
        "no-break-space",
        "tag-character",
    ],
)
def test_each_character_that_is_not_a_tab_and_not_printable_is_escaped(
    script: Any, text: str, shown: str
) -> None:
    assert script.decoded(text.encode()) == [shown + "\n"]


# --- bytes that differ and a text that does not ----------------------------------------------------

SAME_TEXT = "the bytes differ, but the text is the same once decoded"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            b"export const a = 1;\nexport const b = 2;\n",
            b"export const a = 1;\r\nexport const b = 2;\r\n",
        ),
        (b"// bytes \xff\n", b"// bytes \xfe\n"),
    ],
    ids=["crlf-only", "bytes-that-decode-alike"],
)
def test_a_change_with_no_text_difference_says_so_instead_of_an_empty_diff(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    old: bytes,
    new: bytes,
) -> None:
    baseline, registry = moved(script, tmp_path, workflow, old, new)

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs()["changed"] == "latest=1.7.29"
    assert f"- changed: better-auth {ADAPTER}" in out
    summary = workflow.summary_text()
    assert SAME_TEXT.capitalize() in summary
    assert "line endings, or bytes that are not UTF-8" in summary
    assert "```" not in summary, "no empty fence"


def test_at_a_terminal_a_change_with_no_text_difference_says_so_too(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`diff` counts the file among those that differ; with no hunk to print for it, it names the
    file and says why, as the summary does."""
    old = b"export const a = 1;\nexport const b = 2;\n"
    baseline, registry = moved(script, tmp_path, workflow, old, old.replace(b"\n", b"\r\n"))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")

    out = terminal_diff(script, baseline, registry, capsys)

    assert "1 watched file differ" in out
    assert f"better-auth {ADAPTER}: {SAME_TEXT.capitalize()}" in out


def test_a_file_that_appears_empty_says_it_is_empty(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
) -> None:
    baseline, registry = moved(script, tmp_path, workflow, None, b"")

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert f"- appeared: better-auth {ADAPTER}" in out
    summary = workflow.summary_text()
    assert "The file appeared and is empty, so there is no line to show." in summary
    assert SAME_TEXT not in summary.lower()
    assert "```" not in summary


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"// ok\n", b"// bytes \xff\xfe that are not UTF-8\n"),
        (b"// bytes \xff\n", b"// ok\n"),
    ],
    ids=["became-binary", "was-binary"],
)
def test_a_file_with_bytes_that_are_not_utf_8_is_reported_as_changed(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    old: bytes,
    new: bytes,
) -> None:
    baseline, registry = moved(script, tmp_path, workflow, old, new)

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs() == {"changed": "latest=1.7.29", "changed-prerelease": ""}
    assert f"- changed: better-auth {ADAPTER}" in out
    summary = workflow.summary_text()
    assert "+// ok" in summary or "-// ok" in summary
    assert SAME_TEXT not in summary.lower()
