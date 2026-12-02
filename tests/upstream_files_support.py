"""A fake npm registry, built in memory, for the tests of `.github/scripts/upstream_files.py`.

Every tarball is a real gzip'd tar made with `tarfile`, and every packument carries the
`dist.integrity` of the bytes it serves, so the script's verification runs for real. Nothing here
touches the network or the disk.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import json
import pathlib
import tarfile
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol, cast

import pytest

from tests.script_loader import load_script_module

REGISTRY = "https://registry.npmjs.org"
ROOT = "better-auth"
CORE = "@better-auth/core"
PEER = "better-call"

Link = tuple[str, str]
"""A tar member that is not a regular file: (`symlink` | `hardlink` | `dir` | `fifo`, target)."""
Member = bytes | Link
LINK_TYPES = {
    "symlink": tarfile.SYMTYPE,
    "hardlink": tarfile.LNKTYPE,
    "dir": tarfile.DIRTYPE,
    "fifo": tarfile.FIFOTYPE,
}


class Script(Protocol):
    """The parts of `upstream_files.py` the tests call."""

    def main(
        self,
        argv: Sequence[str] | None = None,
        fetch: Any = None,
        clock: Callable[[], dt.datetime] | None = None,
    ) -> int: ...


CHECKED = dt.datetime(2026, 12, 1, 9, 8, 7, tzinfo=dt.timezone.utc)
CHECKED_AT = "2026-12-01T09:08:07Z"
"""The clock every `check` here runs on, and the `at` output it must write."""


def check_outputs(changed: str = "", prerelease: str = "") -> dict[str, str]:
    """Every step output a `check` that answers writes, with the time of its answer."""
    return {"changed": changed, "changed-prerelease": prerelease, "at": CHECKED_AT}


def load() -> Any:
    return load_script_module("upstream_files")


def watched() -> Mapping[str, Mapping[str, str]]:
    return cast(
        "Mapping[str, Mapping[str, str]]", load_script_module("upstream_watch_list").WATCHED
    )


def tgz(members: Mapping[str, Member]) -> bytes:
    """A gzip'd tar holding exactly these members, in this order."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            if isinstance(content, bytes):
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
                continue
            kind, target = content
            info.type = LINK_TYPES[kind]
            info.linkname = target
            archive.addfile(info)
    return buffer.getvalue()


def integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


def packument_url(name: str) -> str:
    return f"{REGISTRY}/{name.replace('/', '%2f')}"


def tarball_url(name: str, version: str) -> str:
    return f"{REGISTRY}/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"


class FakeRegistry:
    """Serves bytes by exact URL and records every URL asked for."""

    def __init__(self) -> None:
        self.responses: dict[str, bytes] = {}
        self.calls: list[tuple[str, int]] = []

    def __call__(self, url: str, cap: int) -> bytes:
        self.calls.append((url, cap))
        if url not in self.responses:
            raise AssertionError(f"the script asked for a URL the fake does not serve: {url}")
        return self.responses[url]

    def urls(self) -> list[str]:
        return [url for url, _ in self.calls]


def file_text(package: str, path: str) -> bytes:
    """Default content: two lines naming the file, the same at every version."""
    return f"// {package} {path}\nexport const unchanged = true;\n".encode()


class Release:
    """One better-auth release and the packages it declares, as the fake registry serves them."""

    def __init__(
        self,
        version: str,
        *,
        peer: str = "1.4.6",
        core: str | None = None,
        files: Mapping[str, Mapping[str, Member | None]] | None = None,
        extra: Mapping[str, Member] | None = None,
    ) -> None:
        self.extra = dict(extra or {})
        """Members of better-auth's tarball under exactly these names, whatever they are."""
        self.version = version
        self.peer = peer
        self.core = version if core is None else core
        overrides = files or {}
        self.files: dict[str, dict[str, Member | None]] = {}
        for package, paths in watched().items():
            contents: dict[str, Member | None] = {path: file_text(package, path) for path in paths}
            contents.update(overrides.get(package, {}))
            self.files[package] = contents

    def package_version(self, package: str) -> str:
        return self.core if package == CORE else self.version

    def members(self, package: str) -> dict[str, Member]:
        return (
            {
                f"package/{path}": content
                for path, content in self.files[package].items()
                if content is not None
            }
            | {"package/package.json": b'{"name": "fake"}'}
            | (self.extra if package == ROOT else {})
        )


def build(
    releases: Sequence[Release],
    tags: Mapping[str, str],
    *,
    manifest_edits: Mapping[str, Mapping[str, Any]] | None = None,
) -> FakeRegistry:
    """A registry serving every release's tarballs, and one packument per package.

    `manifest_edits` replaces keys of one better-auth version's manifest, for the refusals."""
    registry = FakeRegistry()
    documents: dict[str, dict[str, Any]] = {
        package: {"name": package, "dist-tags": {}, "versions": {}} for package in watched()
    }
    documents[ROOT]["dist-tags"] = dict(tags)
    for release in releases:
        for package in watched():
            version = release.package_version(package)
            data = tgz(release.members(package))
            url = tarball_url(package, version)
            registry.responses[url] = data
            manifest: dict[str, Any] = {
                "name": package,
                "version": version,
                "dist": {"tarball": url, "integrity": integrity(data)},
            }
            if package == ROOT:
                manifest["dependencies"] = {PEER: release.peer, CORE: release.core}
                manifest.update((manifest_edits or {}).get(version, {}))
            documents[package]["versions"][version] = manifest
    for package, document in documents.items():
        registry.responses[packument_url(package)] = json.dumps(document).encode()
    return registry


ADAPTER = "dist/db/internal-adapter.mjs"
CONSTANTS = "dist/utils/constants.mjs"
SCHEMA_CHECK = "dist/db/schema-check.mjs"
SCHEMA_DIFF = "dist/db/schema-diff.mjs"
TAGS_RECORDED = {"latest": "1.7.28", "release-1.6": "1.6.35", "beta": "1.8.0-beta.11"}


def recorded_releases() -> list[Release]:
    """What the tags pointed at when the baseline was recorded. Like the real 1.6.35, the 1.6
    release has no schema check, so two of its watched paths are recorded as absent."""
    return [
        Release("1.7.28"),
        Release("1.6.35", files={CORE: {SCHEMA_CHECK: None, SCHEMA_DIFF: None}}),
        Release("1.8.0-beta.11"),
    ]


class Workflow:
    """The two files GitHub Actions hands a step, as plain files under a temporary directory."""

    def __init__(self, output: pathlib.Path, summary: pathlib.Path) -> None:
        self.output = output
        self.summary = summary

    def outputs(self) -> dict[str, str]:
        lines = self.output.read_text(encoding="utf-8").splitlines()
        return dict(line.split("=", 1) for line in lines)

    def summary_text(self) -> str:
        return self.summary.read_text(encoding="utf-8")


def workflow_files(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Workflow:
    """Empty `GITHUB_OUTPUT` and `GITHUB_STEP_SUMMARY` files, as a step in Actions has them."""
    output, summary = tmp_path / "output", tmp_path / "summary"
    output.touch()
    summary.touch()
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    return Workflow(output, summary)


def later(*releases: Release, **tags: str) -> FakeRegistry:
    """The registry later on: every recorded release and these, with some tags moved."""
    names = {"latest": "latest", "beta": "beta", "release_1_6": "release-1.6"}
    moved = {**TAGS_RECORDED, **{names[tag]: version for tag, version in tags.items()}}
    return build([*recorded_releases(), *releases], moved)


def adapter_at(text: str) -> dict[str, dict[str, bytes | None]]:
    return {ROOT: {ADAPTER: text.encode()}}


def check(
    script: Any, baseline: pathlib.Path, registry: Any, capsys: pytest.CaptureFixture[str]
) -> tuple[int, str]:
    """A check that answers: its exit code and stdout, with nothing on stderr."""
    capsys.readouterr()
    code = script.main(
        ["check", "--baseline", str(baseline)], fetch=registry, clock=lambda: CHECKED
    )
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


def record(script: Script, baseline: pathlib.Path, registry: FakeRegistry) -> None:
    """The baseline is only ever written by the script, in the tests as in the repository."""
    assert script.main(["baseline", "--baseline", str(baseline)], fetch=registry) == 0


def document(registry: FakeRegistry, package: str) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(registry.responses[packument_url(package)]))


def serve_document(registry: FakeRegistry, package: str, value: object) -> None:
    registry.responses[packument_url(package)] = json.dumps(value).encode()
