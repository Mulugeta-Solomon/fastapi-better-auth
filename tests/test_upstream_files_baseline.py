"""`upstream_files.py baseline`: the only writer of `.github/upstream-baseline.json`.

A maintainer runs it to say "seen": it records, per swept dist-tag, the version the tag points at,
the exact `better-call` version that release declares, and the sha256 of every watched file (null
where that version has none). The bytes are deterministic, so recording twice in a row changes
nothing, and the file means "last seen", never "last read".
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from typing import Any

import pytest

from tests.script_loader import load_script_module
from tests.upstream_files_support import (
    ADAPTER,
    CORE,
    ROOT,
    SCHEMA_CHECK,
    SCHEMA_DIFF,
    TAGS_RECORDED,
    Release,
    build,
    file_text,
    load,
    record,
    recorded_releases,
    watched,
)

REPOSITORY = pathlib.Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def script() -> Any:
    return load()


@pytest.fixture(autouse=True)
def outside_actions(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_ACTIONS"):
        monkeypatch.delenv(name, raising=False)


def test_the_default_baseline_is_the_committed_file_beside_the_scripts(script: Any) -> None:
    assert script.BASELINE == REPOSITORY / ".github" / "upstream-baseline.json"


def test_the_baseline_records_each_swept_tag(script: Any, tmp_path: pathlib.Path) -> None:
    path = tmp_path / "baseline.json"

    record(script, path, build(recorded_releases(), TAGS_RECORDED))

    data = json.loads(path.read_text(encoding="utf-8"))
    tags = load_script_module("canary_tags").DIST_TAGS
    assert set(data) == {"note", "tags"}
    assert set(data["tags"]) == set(tags)
    for tag, version in TAGS_RECORDED.items():
        entry = data["tags"][tag]
        assert set(entry) == {"version", "better-call", "files"}
        assert entry["version"] == version
        assert entry["better-call"] == "1.4.6"
        assert set(entry["files"]) == set(watched())
        for package, paths in watched().items():
            assert set(entry["files"][package]) == set(paths)
    latest = data["tags"]["latest"]["files"]
    assert latest[ROOT][ADAPTER] == hashlib.sha256(file_text(ROOT, ADAPTER)).hexdigest()
    old = data["tags"]["release-1.6"]["files"][CORE]
    assert old[SCHEMA_CHECK] is None
    assert old[SCHEMA_DIFF] is None


def test_the_note_says_last_seen_not_last_read(script: Any, tmp_path: pathlib.Path) -> None:
    path = tmp_path / "baseline.json"

    record(script, path, build(recorded_releases(), TAGS_RECORDED))

    note = json.loads(path.read_text(encoding="utf-8"))["note"]
    assert "last seen" in note
    assert "upstream_files.py baseline" in note
    assert "CONTRIBUTING.md" in note


def test_the_bytes_are_deterministic(script: Any, tmp_path: pathlib.Path) -> None:
    registry = build(recorded_releases(), TAGS_RECORDED)
    first, second = tmp_path / "first.json", tmp_path / "second.json"

    record(script, first, registry)
    record(script, second, build(recorded_releases(), TAGS_RECORDED))

    data = first.read_bytes()
    assert data == second.read_bytes()
    assert b"\r" not in data
    assert data.endswith(b"}\n")
    assert not data.endswith(b"\n\n")
    text = data.decode("utf-8")
    assert text == json.dumps(json.loads(text), indent=2, sort_keys=True) + "\n"


def test_recording_twice_in_a_row_changes_nothing(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "baseline.json"
    registry = build(recorded_releases(), TAGS_RECORDED)
    record(script, path, registry)
    before = path.read_bytes(), path.stat().st_mtime_ns
    capsys.readouterr()

    record(script, path, registry)

    assert (path.read_bytes(), path.stat().st_mtime_ns) == before
    assert "unchanged" in capsys.readouterr().out


def test_named_tags_are_rewritten_and_the_others_kept(script: Any, tmp_path: pathlib.Path) -> None:
    path = tmp_path / "baseline.json"
    record(script, path, build(recorded_releases(), TAGS_RECORDED))
    moved = build(
        [*recorded_releases(), Release("1.7.29"), Release("1.8.0-beta.12")],
        {**TAGS_RECORDED, "latest": "1.7.29", "beta": "1.8.0-beta.12"},
    )

    assert script.main(["baseline", "--baseline", str(path), "latest"], fetch=moved) == 0

    tags = json.loads(path.read_text(encoding="utf-8"))["tags"]
    assert tags["latest"]["version"] == "1.7.29"
    assert tags["beta"]["version"] == "1.8.0-beta.11"
    assert tags["release-1.6"]["version"] == "1.6.35"


@pytest.mark.parametrize("tag", ["next", "rc", "1.7.29", ""])
def test_a_tag_the_canary_does_not_sweep_is_refused(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], tag: str
) -> None:
    path = tmp_path / "baseline.json"
    record(script, path, build(recorded_releases(), TAGS_RECORDED))
    before = path.read_bytes()
    capsys.readouterr()

    with pytest.raises(SystemExit) as exited:
        script.main(["baseline", "--baseline", str(path), tag], fetch=build([], {}))

    assert exited.value.code == 1
    assert "not a tag the canary sweeps" in capsys.readouterr().err
    assert path.read_bytes() == before


def test_a_partial_rewrite_needs_a_readable_baseline(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "absent.json"

    with pytest.raises(SystemExit) as exited:
        script.main(
            ["baseline", "--baseline", str(path), "latest"],
            fetch=build(recorded_releases(), TAGS_RECORDED),
        )

    assert exited.value.code == 1
    assert "missing" in capsys.readouterr().err
    assert not path.exists()


def test_a_failed_read_leaves_the_baseline_as_it_was(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "baseline.json"
    record(script, path, build(recorded_releases(), TAGS_RECORDED))
    before = path.read_bytes()
    broken = build(
        [*recorded_releases(), Release("1.7.29")],
        {**TAGS_RECORDED, "latest": "1.7.29"},
        manifest_edits={"1.7.29": {"dependencies": {"better-call": "^1.4.6", CORE: "1.7.29"}}},
    )

    with pytest.raises(SystemExit):
        script.main(["baseline", "--baseline", str(path)], fetch=broken)

    assert path.read_bytes() == before


def test_a_whole_rewrite_replaces_a_baseline_it_cannot_read(
    script: Any, tmp_path: pathlib.Path
) -> None:
    """With every tag named, nothing of the old file is kept, so it need not be readable."""
    path = tmp_path / "baseline.json"
    path.write_text("{not json", encoding="utf-8")

    record(script, path, build(recorded_releases(), TAGS_RECORDED))

    assert json.loads(path.read_text(encoding="utf-8"))["tags"]["latest"]["version"] == "1.7.28"


# --- recording marks a release as seen, so it says which tags moved ------------------------------------

MARKER = "FILE-TEXT-55d"


def moved_registry() -> Any:
    return build(
        [*recorded_releases(), Release("1.7.29"), Release("1.8.0-beta.12")],
        {**TAGS_RECORDED, "latest": "1.7.29", "beta": "1.8.0-beta.12"},
    )


def recorded_lines(
    script: Any, path: pathlib.Path, registry: Any, capsys: pytest.CaptureFixture[str], *tags: str
) -> list[str]:
    capsys.readouterr()
    assert script.main(["baseline", "--baseline", str(path), *tags], fetch=registry) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    return [line for line in captured.out.splitlines() if line.startswith("better-auth@")]


def test_a_tag_that_did_not_move_is_recorded_as_recorded(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "baseline.json"
    registry = build(recorded_releases(), TAGS_RECORDED)
    record(script, path, registry)

    lines = recorded_lines(script, path, registry, capsys)

    assert lines == [
        "better-auth@latest = 1.7.28, better-call 1.4.6 (as recorded)",
        "better-auth@release-1.6 = 1.6.35, better-call 1.4.6 (as recorded)",
        "better-auth@beta = 1.8.0-beta.11, better-call 1.4.6 (as recorded)",
    ]


def test_a_tag_that_moved_says_what_it_was_and_how_to_read_what_moved(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "baseline.json"
    record(script, path, build(recorded_releases(), TAGS_RECORDED))

    lines = recorded_lines(script, path, moved_registry(), capsys)

    latest = (
        "better-auth@latest = 1.7.29, better-call 1.4.6 (was 1.7.28: read what moved before you"
        " commit this: diff --from 1.7.28 --to 1.7.29)"
    )
    beta = (
        "better-auth@beta = 1.8.0-beta.12, better-call 1.4.6 (was 1.8.0-beta.11: read what moved"
        " before you commit this: diff --from 1.8.0-beta.11 --to 1.8.0-beta.12)"
    )
    assert lines == [
        latest,
        "better-auth@release-1.6 = 1.6.35, better-call 1.4.6 (as recorded)",
        beta,
    ]


def test_naming_a_tag_prints_only_that_tag_and_whether_it_moved(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "baseline.json"
    record(script, path, build(recorded_releases(), TAGS_RECORDED))

    lines = recorded_lines(script, path, moved_registry(), capsys, "latest")

    assert len(lines) == 1
    assert lines[0].startswith("better-auth@latest = 1.7.29, better-call 1.4.6 (was 1.7.28: ")


def test_a_baseline_that_does_not_exist_has_no_earlier_record(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = recorded_lines(
        script, tmp_path / "baseline.json", build(recorded_releases(), TAGS_RECORDED), capsys
    )

    assert lines == [
        "better-auth@latest = 1.7.28, better-call 1.4.6 (no earlier record)",
        "better-auth@release-1.6 = 1.6.35, better-call 1.4.6 (no earlier record)",
        "better-auth@beta = 1.8.0-beta.11, better-call 1.4.6 (no earlier record)",
    ]


@pytest.mark.parametrize(
    "text",
    [
        "{not json " + MARKER,
        "[]",
        json.dumps({"tags": MARKER}),
        json.dumps({"tags": {"latest": MARKER, "beta": [MARKER]}}),
        json.dumps({"tags": {"latest": {"version": MARKER}}}),
        json.dumps({"tags": {"latest": {"version": "1.7.28\nforged " + MARKER}}}),
        json.dumps({"tags": {"latest": {"version": "1.7.x"}, "beta": {"version": 1}}}),
        pytest.param("[" * 100_000 + "]" * 100_000, marks=pytest.mark.reaches_recursion_limit),
    ],
    ids=[
        "not-json",
        "a-list",
        "tags-a-string",
        "entries-not-objects",
        "marker-version",
        "forged-line",
        "implausible-versions",
        "nests-too-deep",
    ],
)
def test_a_whole_rewrite_of_an_unreadable_file_works_and_prints_nothing_from_it(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    path = tmp_path / "baseline.json"
    path.write_text(text, encoding="utf-8")
    capsys.readouterr()

    assert (
        script.main(
            ["baseline", "--baseline", str(path)], fetch=build(recorded_releases(), TAGS_RECORDED)
        )
        == 0
    )

    captured = capsys.readouterr()
    assert captured.err == ""
    assert MARKER not in captured.out
    assert "forged" not in captured.out
    assert captured.out.count("(no earlier record)") == 3
    assert json.loads(path.read_text(encoding="utf-8"))["tags"]["latest"]["version"] == "1.7.28"


def test_only_the_tags_with_a_plausible_earlier_version_say_what_they_were(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "baseline.json"
    entries = {"latest": {"version": "1.7.27"}, "beta": {"version": MARKER}}
    path.write_text(json.dumps({"tags": entries}), encoding="utf-8")

    lines = recorded_lines(script, path, build(recorded_releases(), TAGS_RECORDED), capsys)

    assert (
        "(was 1.7.27: read what moved before you commit this: diff --from 1.7.27 --to 1.7.28)"
        in (lines[0])
    )
    assert lines[1].endswith("(no earlier record)")
    assert lines[2].endswith("(no earlier record)")
    assert MARKER not in "".join(lines)


def test_contributing_names_the_tag_the_issue_is_for_and_what_no_tag_names_does() -> None:
    text = (REPOSITORY / "CONTRIBUTING.md").read_text(encoding="utf-8")

    assert "python .github/scripts/upstream_files.py baseline latest" in text
    assert "prints each one that moved" in text
