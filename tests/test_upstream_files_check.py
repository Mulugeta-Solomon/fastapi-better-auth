"""`upstream_files.py check`: what the canary reports about the Better Auth files this library reads.

For each swept dist-tag the check hashes the watched files at the version the tag points at and
compares them with the baseline. A change is reported, never a failure: it is in the run's summary
with its diff, and in the `changed` (released tags) or `changed-prerelease` step output. The check
exits 1 only when it cannot answer, because a watch that fails quietly reads as "nothing changed"
forever. Nothing that came out of a tarball reaches stdout or a step output: in GitHub Actions a
line that begins `::` is a command to the runner.

The registry is a fake built in memory (`tests/upstream_files_support.py`); its tarballs and
integrity values are real, so verification runs for real.
"""

from __future__ import annotations

import json
import pathlib
import re
import urllib.error
from typing import Any

import pytest

from tests.upstream_files_support import (
    ADAPTER,
    CONSTANTS,
    CORE,
    ROOT,
    SCHEMA_CHECK,
    SCHEMA_DIFF,
    TAGS_RECORDED,
    FakeRegistry,
    Release,
    Workflow,
    build,
    document,
    load,
    record,
    recorded_releases,
    serve_document,
    tarball_url,
    watched,
)

MARKER = "UPSTREAM-BYTES-7f3a"
"""Planted in fake upstream files: it must never reach stdout, stderr or a step output."""


@pytest.fixture(scope="module")
def script() -> Any:
    return load()


@pytest.fixture
def workflow(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Workflow:
    output, summary = tmp_path / "output", tmp_path / "summary"
    output.touch()
    summary.touch()
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    return Workflow(output, summary)


@pytest.fixture
def baseline(script: Any, tmp_path: pathlib.Path, workflow: Workflow) -> pathlib.Path:
    path = tmp_path / "upstream-baseline.json"
    record(script, path, build(recorded_releases(), TAGS_RECORDED))
    workflow.summary.write_text("", encoding="utf-8")
    return path


def later(*releases: Release, **tags: str) -> FakeRegistry:
    """The registry later on: every recorded release and these, with some tags moved."""
    names = {"latest": "latest", "beta": "beta", "release_1_6": "release-1.6"}
    moved = {**TAGS_RECORDED, **{names[tag]: version for tag, version in tags.items()}}
    return build([*recorded_releases(), *releases], moved)


def check(
    script: Any, baseline: pathlib.Path, registry: Any, capsys: pytest.CaptureFixture[str]
) -> tuple[int, str]:
    capsys.readouterr()
    code = script.main(["check", "--baseline", str(baseline)], fetch=registry)
    captured = capsys.readouterr()
    assert captured.err == ""
    return code, captured.out


def refused(
    script: Any,
    baseline: pathlib.Path,
    registry: Any,
    capsys: pytest.CaptureFixture[str],
    workflow: Workflow,
) -> str:
    """The check could not answer: exit 1, an `::error::`, and no `changed` output at all."""
    capsys.readouterr()
    with pytest.raises(SystemExit) as exited:
        script.main(["check", "--baseline", str(baseline)], fetch=registry)
    captured = capsys.readouterr()
    assert exited.value.code == 1
    assert captured.err.startswith("::error::")
    assert len(captured.err.strip().splitlines()) == 1
    assert "changed" not in workflow.output.read_text(encoding="utf-8")
    return captured.err


def adapter_at(text: str) -> dict[str, dict[str, bytes | None]]:
    return {ROOT: {ADAPTER: text.encode()}}


# --- answers --------------------------------------------------------------------------------------


def test_nothing_moved_is_reported_as_unchanged(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = check(script, baseline, later(), capsys)

    assert code == 0
    assert workflow.outputs() == {"changed": "", "changed-prerelease": ""}
    for tag, version in TAGS_RECORDED.items():
        assert f"better-auth@{tag}: {version}, as recorded; unchanged" in out
    assert "-> no change on a released tag" in out
    assert "better-auth@latest" in workflow.summary_text()


def test_a_new_version_whose_watched_files_are_the_same_is_not_a_change(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = check(script, baseline, later(Release("1.7.29"), latest="1.7.29"), capsys)

    assert code == 0
    assert workflow.outputs()["changed"] == ""
    assert "better-auth@latest: recorded 1.7.28, now 1.7.29; no watched file changed" in out


def test_one_changed_file_is_reported_with_its_diff(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    edited = "// better-auth internal adapter\nexport const revoked = 'revoked-sessions-before-';\n"
    registry = later(Release("1.7.29", files=adapter_at(edited)), latest="1.7.29")

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs() == {"changed": "latest=1.7.29", "changed-prerelease": ""}
    assert "better-auth@latest: recorded 1.7.28, now 1.7.29; 1 watched file changed" in out
    assert f"- changed: better-auth {ADAPTER}" in out
    assert "-> changed on a released tag: latest=1.7.29" in out
    summary = workflow.summary_text()
    assert "-export const unchanged = true;" in summary
    assert "+export const revoked = 'revoked-sessions-before-';" in summary
    assert "revoked-sessions-before-" not in out


def test_a_file_that_appeared_is_reported(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """1.6.35 has no schema check; a 1.6 release that ships one is a change."""
    release = Release("1.6.36", files={CORE: {SCHEMA_DIFF: None}})

    code, out = check(script, baseline, later(release, release_1_6="1.6.36"), capsys)

    assert code == 0
    assert workflow.outputs()["changed"] == "release-1.6=1.6.36"
    assert f"- appeared: @better-auth/core {SCHEMA_CHECK}" in out
    assert SCHEMA_DIFF not in out
    assert "+export const unchanged = true;" in workflow.summary_text()


def test_a_file_that_disappeared_is_reported(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    release = Release("1.7.29", files={ROOT: {CONSTANTS: None}})

    code, out = check(script, baseline, later(release, latest="1.7.29"), capsys)

    assert code == 0
    assert workflow.outputs()["changed"] == "latest=1.7.29"
    assert f"- disappeared: better-auth {CONSTANTS}" in out


def test_a_new_declared_better_call_version_is_a_change(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """better-call signs the session cookie; it is never downloaded, its version is watched."""
    registry = later(Release("1.7.29", peer="1.4.7"), latest="1.7.29")

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs()["changed"] == "latest=1.7.29"
    assert "- better-call: 1.4.6 -> 1.4.7" in out


def test_both_released_tags_changing_are_both_named(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = later(
        Release("1.7.29", peer="1.4.7"),
        Release("1.6.36", peer="1.4.1"),
        latest="1.7.29",
        release_1_6="1.6.36",
    )

    code, _ = check(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs()["changed"] == "latest=1.7.29 release-1.6=1.6.36"


def test_a_pre_release_change_is_information_and_not_in_changed(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = later(
        Release("1.8.0-beta.12", files=adapter_at("// beta adapter\n")), beta="1.8.0-beta.12"
    )

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs() == {"changed": "", "changed-prerelease": "beta=1.8.0-beta.12"}
    assert "pre-release" in out
    assert "-> no change on a released tag" in out
    summary = workflow.summary_text()
    assert "better-auth@beta" in summary
    assert "+// beta adapter" in summary


def test_the_core_package_is_read_at_the_version_better_auth_declares(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = later(Release("1.7.29", core="1.7.28-patched"), latest="1.7.29")

    code, _ = check(script, baseline, registry, capsys)

    assert code == 0
    assert tarball_url(CORE, "1.7.28-patched") in registry.urls()
    assert tarball_url(CORE, "1.7.29") not in registry.urls()


def test_a_check_never_writes_the_baseline(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    before = baseline.read_bytes(), baseline.stat().st_mtime_ns
    registry = later(Release("1.7.29", files=adapter_at("// moved\n")), latest="1.7.29")

    check(script, baseline, registry, capsys)

    assert (baseline.read_bytes(), baseline.stat().st_mtime_ns) == before


def test_a_check_extracts_nothing_to_disk(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    here = tmp_path / "cwd"
    here.mkdir()
    monkeypatch.chdir(here)
    registry = later(Release("1.7.29", files=adapter_at("// moved\n")), latest="1.7.29")

    check(script, baseline, registry, capsys)

    assert list(here.iterdir()) == []
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "cwd",
        "output",
        "summary",
        "upstream-baseline.json",
    ]


# --- nothing of upstream on stdout, and the fence ---------------------------------------------------


def planted() -> str:
    lines = [
        f"// {MARKER} first line",
        f"::error::{MARKER} would be a runner command on stdout",
        f"::set-output name=changed::{MARKER}",
        "``````````",
        f"``````````diff {MARKER}",
        "~~~~~~~~~~",
        f"changed={MARKER}",
    ]
    return "\n".join(lines) + "\n"


def test_no_upstream_byte_reaches_stdout_stderr_or_a_step_output(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = later(Release("1.7.29", files=adapter_at(planted())), latest="1.7.29")

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert MARKER not in out
    assert not [line for line in out.splitlines() if line.startswith("::")]
    assert MARKER not in workflow.output.read_text(encoding="utf-8")
    assert workflow.outputs() == {"changed": "latest=1.7.29", "changed-prerelease": ""}
    summary = workflow.summary_text()
    assert f"+::error::{MARKER}" in summary
    for line in summary.splitlines():
        if MARKER in line:
            assert inside_a_fence(summary, line), line


def fences(summary: str) -> list[tuple[int, int, int]]:
    """(opening line, closing line, fence length) of each fenced block, as CommonMark reads it:
    a block closes only on a line of at least as many backticks as opened it, and nothing else."""
    lines = summary.splitlines()
    found: list[tuple[int, int, int]] = []
    index = 0
    while index < len(lines):
        opening = re.match(r"(`{3,})(?!.*`)", lines[index])
        if opening is None:
            index += 1
            continue
        length = len(opening.group(1))
        close = next(
            (
                at
                for at in range(index + 1, len(lines))
                if re.fullmatch(rf" {{0,3}}`{{{length},}}\s*", lines[at])
            ),
            len(lines),
        )
        found.append((index, close, length))
        index = close + 1
    return found


def inside_a_fence(summary: str, needle: str) -> bool:
    lines = summary.splitlines()
    at = lines.index(needle)
    return any(start < at < end for start, end, _ in fences(summary))


def test_content_with_long_backtick_runs_cannot_close_its_fence(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = later(Release("1.7.29", files=adapter_at(planted())), latest="1.7.29")

    check(script, baseline, registry, capsys)

    summary = workflow.summary_text()
    blocks = fences(summary)
    assert len(blocks) == 1
    start, end, length = blocks[0]
    lines = summary.splitlines()
    assert length == 11, "one longer than the longest run planted, ten"
    assert end < len(lines), "the block never closed"
    assert lines[end] == "`" * length
    inside = "\n".join(lines[start + 1 : end])
    assert "+``````````" in inside
    assert f"+changed={MARKER}" in inside


def test_an_unchanged_backtick_line_cannot_close_its_fence(
    script: Any,
    tmp_path: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A diff's context line starts with one space, and CommonMark lets a closing fence sit up to
    three spaces in: an unchanged line of backticks would end a fence no longer than it."""
    fenced = "// first\n" + "`" * 12 + "\n// last\n"
    recorded = [
        Release("1.7.28", files=adapter_at(fenced)),
        *recorded_releases()[1:],
    ]
    path = tmp_path / "fenced-baseline.json"
    record(script, path, build(recorded, TAGS_RECORDED))
    workflow.summary.write_text("", encoding="utf-8")
    moved = fenced.replace("// last", "// moved")
    registry = build(
        [*recorded, Release("1.7.29", files=adapter_at(moved))],
        {**TAGS_RECORDED, "latest": "1.7.29"},
    )

    check(script, path, registry, capsys)

    summary = workflow.summary_text()
    assert " " + "`" * 12 in summary.splitlines()
    ((start, end, length),) = fences(summary)
    assert length > 12
    assert "+// moved" in summary.splitlines()[start:end]


# --- the caps --------------------------------------------------------------------------------------


def test_a_diff_over_the_line_cap_is_cut_and_says_so(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(script, "MAX_DIFF_LINES", 10)
    long = "".join(f"export const line{n} = {n};\n" for n in range(200))
    registry = later(Release("1.7.29", files=adapter_at(long)), latest="1.7.29")

    check(script, baseline, registry, capsys)

    summary = workflow.summary_text()
    assert "line150" not in summary
    assert "cut" in summary
    assert (
        "python .github/scripts/upstream_files.py diff --tag latest --package better-auth "
        f"--path {ADAPTER}"
    ) in summary
    ((start, end, _),) = fences(summary)
    assert end - start - 1 <= 10


def test_one_enormous_line_is_cut_by_bytes(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(script, "MAX_DIFF_BYTES", 2000)
    huge = "export const blob = '" + "x" * 50_000 + "';\n"
    registry = later(Release("1.7.29", files=adapter_at(huge)), latest="1.7.29")

    check(script, baseline, registry, capsys)

    summary = workflow.summary_text()
    assert len(summary.encode()) < 6000
    assert "cut" in summary
    assert "diff --tag latest" in summary


def test_a_report_over_the_total_cap_is_cut_and_says_so(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(script, "MAX_SUMMARY_BYTES", 12_000)
    body = "".join(f"export const line{n} = {n};\n" for n in range(100))
    files = {
        package: {path: f"// {path}\n{body}".encode() for path in paths}
        for package, paths in watched().items()
    }
    registry = later(Release("1.7.29", files=files), latest="1.7.29")

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    summary = workflow.summary_text()
    assert len(summary.encode()) <= 12_000
    assert "not shown" in summary
    assert "python .github/scripts/upstream_files.py diff --tag latest" in summary
    assert f"{sum(len(p) for p in watched().values())} watched files changed" in out
    blocks = fences(summary)
    assert blocks
    for _, end, _ in blocks:
        assert end < len(summary.splitlines()), "a block was left open"


def test_the_caps_sit_well_under_the_documented_summary_limit(script: Any) -> None:
    """GitHub refuses a step's summary over 1 MiB (workflow-commands, "Step isolation and
    limits"); the check stays at half of that."""
    assert script.MAX_SUMMARY_BYTES <= 512 * 1024
    assert script.MAX_DIFF_BYTES < script.MAX_SUMMARY_BYTES
    assert 0 < script.MAX_DIFF_LINES <= 1000


# --- the check cannot answer ------------------------------------------------------------------------


def test_an_unreachable_registry_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class Down:
        def open(self, request: object, timeout: float) -> object:
            raise urllib.error.URLError("unreachable")

    def no_sleep(_: float) -> None:
        return None

    def fetch(url: str, cap: int) -> bytes:
        body: bytes = script.fetch_bytes(url, cap, opener=Down(), sleep=no_sleep)
        return body

    err = refused(script, baseline, fetch, capsys, workflow)

    assert "3 attempts" in err


@pytest.mark.parametrize(
    ("served", "cause"),
    [
        (b"<html>rate limited</html>", "not JSON"),
        (b"[]", "not a JSON object"),
        (json.dumps({"name": ROOT, "versions": {}}).encode(), "dist-tags"),
    ],
    ids=["not-json", "not-an-object", "no-dist-tags"],
)
def test_a_packument_that_is_not_what_it_must_be_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    served: bytes,
    cause: str,
) -> None:
    registry = later()
    registry.responses["https://registry.npmjs.org/better-auth"] = served

    assert cause in refused(script, baseline, registry, capsys, workflow)


@pytest.mark.parametrize(
    ("tags", "cause"),
    [
        ({"latest": "1.7.28", "release-1.6": "1.6.35"}, "no beta version"),
        ({**TAGS_RECORDED, "beta": "1.8.0\nchanged=latest=1"}, "not a plausible version"),
        ({**TAGS_RECORDED, "beta": "1.8.0 <b>"}, "not a plausible version"),
        ({**TAGS_RECORDED, "latest": "1.x"}, "not a plausible version"),
        ({**TAGS_RECORDED, "latest": "1.7.30"}, "no manifest"),
    ],
    ids=["tag-missing", "newline", "markup", "range", "unpublished"],
)
def test_a_tag_that_names_no_readable_version_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    tags: dict[str, str],
    cause: str,
) -> None:
    registry = later()
    root = document(registry, ROOT)
    root["dist-tags"] = tags
    serve_document(registry, ROOT, root)

    err = refused(script, baseline, registry, capsys, workflow)

    assert cause in err
    assert "<b>" not in err
    assert "\nchanged" not in err


@pytest.mark.parametrize(
    ("dependencies", "cause"),
    [
        ({"better-call": "^1.4.6", CORE: "1.7.29"}, "better-call"),
        ({"better-call": "1.4.6", CORE: "workspace:*"}, CORE),
        ({"better-call": "1.4.x", CORE: "1.7.29"}, "better-call"),
        ({CORE: "1.7.29"}, "better-call"),
        ({"better-call": "1.4.6"}, CORE),
        ("not an object", "dependencies"),
    ],
    ids=["caret", "workspace", "x-range", "no-better-call", "no-core", "not-an-object"],
)
def test_a_declared_version_that_is_not_exact_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    dependencies: object,
    cause: str,
) -> None:
    registry = build(
        [*recorded_releases(), Release("1.7.29")],
        {**TAGS_RECORDED, "latest": "1.7.29"},
        manifest_edits={"1.7.29": {"dependencies": dependencies}},
    )

    err = refused(script, baseline, registry, capsys, workflow)

    assert cause in err
    assert "exact version" in err or "dependencies" in err


TARBALL = "https://registry.npmjs.org/better-auth/-/better-auth-1.7.29.tgz"
"""The URL the registry really names for this release: each case below changes one thing in it,
so each refusal is the work of one check."""


@pytest.mark.parametrize(
    ("dist", "cause"),
    [
        ({"tarball": "https://example.com/better-auth-1.7.29.tgz"}, "registry"),
        ({"tarball": "http://registry.npmjs.org/better-auth/-/better-auth-1.7.29.tgz"}, "https"),
        ({"tarball": "https://[registry.npmjs.org/better-auth/-/better-auth-1.7.29.tgz"}, "https"),
        ({"tarball": f"{TARBALL}?y=1"}, "the tarball URL"),
        ({"tarball": f"{TARBALL}#y"}, "the tarball URL"),
        ({"tarball": "https://registry.npmjs.org/-/npm/v1/keys"}, "the tarball URL"),
        ({"tarball": "https://registry.npmjs.org/better-auth"}, "the tarball URL"),
        ({"integrity": None}, "integrity"),
        ({"integrity": "sha1-" + "A" * 27 + "="}, "integrity"),
        ({"integrity": "sha512-" + "A" * 86 + "=="}, "does not match its integrity"),
    ],
    ids=[
        "other-host",
        "http",
        "unparsable",
        "query",
        "fragment",
        "another-registry-path",
        "the-packument",
        "no-integrity",
        "sha1",
        "wrong-integrity",
    ],
)
def test_a_tarball_that_cannot_be_trusted_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    dist: dict[str, object],
    cause: str,
) -> None:
    registry = later(Release("1.7.29"), latest="1.7.29")
    root = document(registry, ROOT)
    root["versions"]["1.7.29"]["dist"] = {**root["versions"]["1.7.29"]["dist"], **dist}
    serve_document(registry, ROOT, root)

    assert cause in refused(script, baseline, registry, capsys, workflow)
    assert "https://example.com" not in registry.urls()


def test_a_tarball_over_the_cap_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(script, "MAX_TARBALL_BYTES", 200)

    assert "cap" in refused(script, baseline, later(), capsys, workflow)


def test_a_member_over_the_cap_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registry = later(Release("1.7.29", files=adapter_at("x" * 5000)), latest="1.7.29")
    monkeypatch.setattr(script, "MAX_MEMBER_BYTES", 4096)

    err = refused(script, baseline, registry, capsys, workflow)

    assert "cap" in err
    assert ADAPTER in err


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "dir"])
def test_a_watched_path_that_is_a_link_or_not_a_file_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    link: dict[str, dict[str, Any]] = {ROOT: {ADAPTER: (kind, "package/package.json")}}
    registry = later(Release("1.7.29", files=link), latest="1.7.29")

    err = refused(script, baseline, registry, capsys, workflow)

    assert "not a regular file" in err
    assert ADAPTER in err


# --- the baseline cannot be read ------------------------------------------------------------------


def edit_baseline(path: pathlib.Path, edit: Any) -> None:
    """A hand edit: exactly what the check must refuse."""
    data = json.loads(path.read_text(encoding="utf-8"))
    edit(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_a_missing_baseline_fails_loudly(
    script: Any, tmp_path: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    err = refused(script, tmp_path / "absent.json", later(), capsys, workflow)

    assert "baseline" in err
    assert "missing" in err


@pytest.mark.parametrize(
    ("text", "cause"),
    [("{not json", "not JSON"), ("[]", "not a JSON object"), ("{}", "tags")],
    ids=["not-json", "list", "empty-object"],
)
def test_a_malformed_baseline_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    text: str,
    cause: str,
) -> None:
    baseline.write_text(text, encoding="utf-8")

    assert cause in refused(script, baseline, later(), capsys, workflow)


def drop_tag(data: dict[str, Any]) -> None:
    del data["tags"]["beta"]


def add_tag(data: dict[str, Any]) -> None:
    data["tags"]["next"] = data["tags"]["beta"]


def drop_path(data: dict[str, Any]) -> None:
    del data["tags"]["latest"]["files"][ROOT][ADAPTER]


def add_path(data: dict[str, Any]) -> None:
    data["tags"]["latest"]["files"][ROOT]["dist/extra.js"] = None


def add_package(data: dict[str, Any]) -> None:
    data["tags"]["latest"]["files"]["better-call"] = {}


def bad_hash(data: dict[str, Any]) -> None:
    data["tags"]["latest"]["files"][ROOT][ADAPTER] = "ABC"


def bad_version(data: dict[str, Any]) -> None:
    data["tags"]["latest"]["version"] = "1.7.28\nchanged=x"


def bad_peer(data: dict[str, Any]) -> None:
    data["tags"]["latest"]["better-call"] = "^1.4.6"


def extra_key(data: dict[str, Any]) -> None:
    data["tags"]["latest"]["note"] = "hand-written"


@pytest.mark.parametrize(
    ("edit", "cause"),
    [
        (drop_tag, "tags"),
        (add_tag, "tags"),
        (drop_path, "paths"),
        (add_path, "paths"),
        (add_package, "packages"),
        (bad_hash, "hash"),
        (bad_version, "version"),
        (bad_peer, "better-call"),
        (extra_key, "keys"),
    ],
    ids=lambda value: getattr(value, "__name__", str(value)),
)
def test_a_baseline_that_does_not_match_the_watch_list_fails_loudly(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    edit: Any,
    cause: str,
) -> None:
    edit_baseline(baseline, edit)

    err = refused(script, baseline, later(), capsys, workflow)

    assert cause in err
    assert "\nchanged" not in err


def test_other_bytes_for_a_recorded_version_cannot_be_answered(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """The tag still points at the recorded version, yet a hash differs: the registry serves
    other bytes for a version already recorded, or the baseline was edited by hand."""

    def other(data: dict[str, Any]) -> None:
        data["tags"]["latest"]["files"][ROOT][ADAPTER] = "0" * 64

    edit_baseline(baseline, other)

    err = refused(script, baseline, later(), capsys, workflow)

    assert "1.7.28" in err
    assert ADAPTER in err


def test_another_declared_better_call_for_a_recorded_version_cannot_be_answered(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    def other(data: dict[str, Any]) -> None:
        data["tags"]["latest"]["better-call"] = "1.4.5"

    edit_baseline(baseline, other)

    assert "better-call" in refused(script, baseline, later(), capsys, workflow)


def test_a_recorded_version_that_no_longer_matches_its_baseline_cannot_be_answered(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    """The tag moved, so the diff needs the recorded version's tarball too: its hashes must
    match the baseline, or the diff would be from something nobody recorded."""

    def other(data: dict[str, Any]) -> None:
        data["tags"]["latest"]["files"][ROOT][ADAPTER] = "0" * 64

    edit_baseline(baseline, other)
    registry = later(Release("1.7.29", files=adapter_at("// moved\n")), latest="1.7.29")

    err = refused(script, baseline, registry, capsys, workflow)

    assert "1.7.28" in err
    assert "baseline" in err
