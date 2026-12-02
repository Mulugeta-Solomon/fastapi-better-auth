"""The upstream files the canary hashes, held to the files this repository cites.

`.github/scripts/upstream_watch_list.py` names every built Better Auth file the documents, `src/`,
`tests/` and the harness notes cite, and says for each why it is watched or why not. A citation
added without a line there fails here, so a file this library starts to depend on cannot be left
out of the watch by accident; a line whose citation was removed fails too. This test reads no
network.
"""

from __future__ import annotations

import json
import pathlib
import re
from collections.abc import Iterator, Mapping
from typing import Any

import pytest

from tests.script_loader import load_script_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
CITATION = re.compile(
    r"(?:(?P<package>@better-auth/[a-z0-9-]+|better-auth|better-call|auth)"
    r"(?:@[0-9A-Za-z.+-]+)?/)?"
    r"(?P<path>dist/[A-Za-z0-9_./-]+?\.(?:mjs|d\.mts))(?![A-Za-z0-9_-]|\.[A-Za-z0-9_])"
)
"""A path under `dist/` ending `.mjs` or `.d.mts`; the package when one is written onto it. A full
stop after it ends a sentence, unless a word character follows it (`.map`): then it is a longer
name."""
BARE_NAME = re.compile(r"`(?P<name>[A-Za-z0-9_-]+\.(?:mjs|d\.mts))`")
"""A file named on its own after a full path in the same sentence, as `user.mjs` is."""
MIN_CITED_PATHS = 25
"""28 distinct full paths were cited on 2026-12-02: a scan that finds far fewer is broken."""


def scanned_files() -> Iterator[pathlib.Path]:
    yield from (ROOT / name for name in ("README.md", "COMPATIBILITY.md", "CONTRIBUTING.md"))
    yield from sorted((ROOT / "docs").rglob("*.md"))
    yield from sorted((ROOT / "src").rglob("*.py"))
    yield from sorted((ROOT / "tests").rglob("*.py"))
    yield ROOT / "harness" / "README.md"
    yield from sorted((ROOT / "harness" / "auth-server" / "src").rglob("*.mjs"))


def watch_tests(path: pathlib.Path) -> bool:
    """This file and the upstream-files tests: they name watched paths because they are watched,
    so they never count as the citation that keeps a line on the list."""
    return path.parent == ROOT / "tests" and (
        path.name.startswith("test_upstream_") or path.name == "upstream_files_support.py"
    )


def citations(*, keeping: bool = False) -> list[tuple[str, str | None, str]]:
    """(path, the package written onto it or None, where), for every citation; with `keeping`,
    only the citations that can keep a line on the list."""
    found: list[tuple[str, str | None, str]] = []
    for path in scanned_files():
        if keeping and watch_tests(path):
            continue
        text = path.read_text(encoding="utf-8")
        for match in CITATION.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            where = f"{path.relative_to(ROOT).as_posix()}:{line}"
            found.append((match["path"], match["package"], where))
    return found


def listed() -> dict[str, dict[str, str]]:
    """package -> path -> reason, watched and excluded together."""
    module = load_script_module("upstream_watch_list")
    merged: dict[str, dict[str, str]] = {}
    for mapping in (module.WATCHED, module.EXCLUDED):
        for package, paths in mapping.items():
            merged.setdefault(package, {}).update(paths)
    return merged


def watched() -> Mapping[str, Mapping[str, str]]:
    return load_script_module("upstream_watch_list").WATCHED


def excluded() -> Mapping[str, Mapping[str, str]]:
    return load_script_module("upstream_watch_list").EXCLUDED


def test_the_scan_finds_the_citations() -> None:
    assert len({path for path, _, _ in citations()}) >= MIN_CITED_PATHS


DIST = "dist/"
"""Joined onto the names below, so this file holds no full upstream path for the scan to find."""


def cited_in(text: str) -> list[str]:
    return [match["path"] for match in CITATION.finditer(text)]


@pytest.mark.parametrize(
    "text",
    [
        f"see {DIST}a/b.mjs.",
        f"see {DIST}a/b.mjs.\n",
        f"in {DIST}a/b.mjs, and",
        f"(see {DIST}a/b.mjs).",
        f"{DIST}a/b.mjs.. And",
    ],
    ids=["full-stop", "full-stop-newline", "comma", "bracket-full-stop", "two-full-stops"],
)
def test_a_citation_that_ends_a_sentence_is_found(text: str) -> None:
    assert cited_in(text) == [f"{DIST}a/b.mjs"]


@pytest.mark.parametrize(
    "text",
    [f"{DIST}a/b.mjs.map", f"{DIST}a/b.mjs-old", f"{DIST}a/b.mjs_old", f"see {DIST}a/b.mjs.map."],
    ids=["source-map", "hyphen-suffix", "underscore-suffix", "source-map-full-stop"],
)
def test_a_longer_name_is_not_a_citation_of_its_prefix(text: str) -> None:
    assert cited_in(text) == []


def test_every_cited_upstream_path_is_watched_or_excluded() -> None:
    every = listed()
    anywhere = {path for paths in every.values() for path in paths}
    missing = [
        f"{where}: {package or '?'} {path}"
        for path, package, where in citations()
        if (path not in every.get(package, {}) if package else path not in anywhere)
    ]

    assert missing == []


def test_every_listed_path_is_cited() -> None:
    """A line left behind after its citation was removed watches a file nothing reads. A file
    cited by its bare name counts, as `user.mjs` is after `dist/db/schema/session.mjs`."""
    cited = {path for path, _, _ in citations(keeping=True)}
    bare = {
        match["name"]
        for path in scanned_files()
        if not watch_tests(path)
        for match in BARE_NAME.finditer(path.read_text(encoding="utf-8"))
    }

    stale = [
        f"{package} {path}"
        for package, paths in listed().items()
        for path in paths
        if path not in cited and path.rsplit("/", 1)[-1] not in bare
    ]

    assert stale == []


def test_watched_and_excluded_do_not_overlap() -> None:
    for package, paths in watched().items():
        assert set(paths).isdisjoint(excluded().get(package, {})), package


def test_the_two_bundled_entry_points_and_the_build_hashed_file_are_excluded() -> None:
    assert "dist/index.mjs" in excluded()["auth"]
    assert "dist/index.mjs" in excluded()["@better-auth/kysely-adapter"]
    assert "dist/sqlite-introspector-DSCAP82F.mjs" in excluded()["@better-auth/kysely-adapter"]


def test_better_call_is_never_downloaded() -> None:
    """Only the version better-auth declares for it is recorded."""
    module = load_script_module("upstream_watch_list")

    assert module.PINNED_PEER == "better-call"
    assert "better-call" not in watched()
    assert module.ROOT_PACKAGE == "better-auth"
    assert module.ROOT_PACKAGE in watched()


# --- the committed baseline -------------------------------------------------------------------

BASELINE = ROOT / ".github" / "upstream-baseline.json"
PLAUSIBLE = load_script_module("canary_results").VERSION
"""The pattern the script holds every recorded version to, so a real tag never fails here."""


def committed() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(BASELINE.read_text(encoding="utf-8"))
    return data


def test_the_committed_baseline_holds_exactly_the_swept_tags_and_the_watched_paths() -> None:
    tags = load_script_module("canary_tags").DIST_TAGS
    data = committed()

    assert set(data) == {"note", "tags"}
    assert set(data["tags"]) == set(tags)
    for tag, entry in data["tags"].items():
        assert set(entry) == {"version", "better-call", "files"}, tag
        assert {package: set(paths) for package, paths in entry["files"].items()} == {
            package: set(paths) for package, paths in watched().items()
        }, tag


def test_every_recorded_hash_is_a_sha256_or_null_and_every_version_plausible() -> None:
    for tag, entry in committed()["tags"].items():
        assert PLAUSIBLE.fullmatch(entry["version"]), tag
        assert PLAUSIBLE.fullmatch(entry["better-call"]), tag
        for package, paths in entry["files"].items():
            for path, value in paths.items():
                assert value is None or re.fullmatch(r"[0-9a-f]{64}", value), (tag, package, path)


def test_every_watched_path_was_seen_on_at_least_one_tag() -> None:
    """A path filed under the wrong package would be null everywhere, and so never watched."""
    entries = committed()["tags"].values()

    for package, paths in watched().items():
        for path in paths:
            assert any(entry["files"][package][path] for entry in entries), (package, path)


def test_the_committed_baseline_is_in_the_form_only_the_script_writes() -> None:
    """Read and rendered back by the script byte for byte: no hand edit, no CRLF, one newline."""
    script = load_script_module("upstream_files")
    data = BASELINE.read_bytes()

    assert script.render_baseline(script.load_baseline(BASELINE)) == data
    assert b"\r" not in data
    assert "last seen" in committed()["note"]


@pytest.mark.parametrize("mapping", ["WATCHED", "EXCLUDED"])
def test_every_line_is_a_dist_path_with_a_one_line_reason(mapping: str) -> None:
    entries: Mapping[str, Mapping[str, str]] = getattr(
        load_script_module("upstream_watch_list"), mapping
    )

    assert entries
    for package, paths in entries.items():
        assert re.fullmatch(r"(?:@better-auth/)?[a-z][a-z0-9-]*", package), package
        assert paths, package
        for path, reason in paths.items():
            assert re.fullmatch(r"dist/[A-Za-z0-9_./-]+\.(?:mjs|d\.mts)", path), path
            assert ".." not in path.split("/"), path
            assert reason.strip() and "\n" not in reason, (package, path)
            assert len(reason) <= 240, (package, path)
