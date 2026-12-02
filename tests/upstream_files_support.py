"""A fake npm registry, built in memory, for the tests of `.github/scripts/upstream_files.py`.

Every tarball is a real gzip'd tar made with `tarfile`, and every packument carries the
`dist.integrity` of the bytes it serves, so the script's verification runs for real. Nothing here
touches the network or the disk.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
from collections.abc import Mapping, Sequence
from typing import Any, Protocol, cast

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

    def main(self, argv: Sequence[str] | None = None, fetch: Any = None) -> int: ...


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


def file_text(package: str, path: str, version: str) -> bytes:
    """Default content: one line naming the file, the same at every version."""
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
    ) -> None:
        self.version = version
        self.peer = peer
        self.core = version if core is None else core
        overrides = files or {}
        self.files: dict[str, dict[str, Member | None]] = {}
        for package, paths in watched().items():
            versions = self.core if package == CORE else version
            contents: dict[str, Member | None] = {
                path: file_text(package, path, versions) for path in paths
            }
            contents.update(overrides.get(package, {}))
            self.files[package] = contents

    def package_version(self, package: str) -> str:
        return self.core if package == CORE else self.version

    def members(self, package: str) -> dict[str, Member]:
        return {
            f"package/{path}": content
            for path, content in self.files[package].items()
            if content is not None
        } | {"package/package.json": b'{"name": "fake"}'}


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


def document(registry: FakeRegistry, package: str) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(registry.responses[packument_url(package)]))


def serve_document(registry: FakeRegistry, package: str, value: object) -> None:
    registry.responses[packument_url(package)] = json.dumps(value).encode()
