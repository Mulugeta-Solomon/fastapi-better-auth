"""Report what changed, since the recorded baseline, in the Better Auth files this library reads.

The library reads Better Auth's internals, and its documents cite the built files that behaviour
was read from. The canary's live tests catch a change that breaks a tested behaviour; this script
catches a change to one of those files, tested or not. For each dist-tag the canary sweeps
(`canary_tags.DIST_TAGS`) it hashes every watched file (`upstream_watch_list.WATCHED`) at the
version the tag points at, and compares the hashes with `.github/upstream-baseline.json`.

- `check` is what the canary runs. A change is reported, never a failure: the run's summary holds
  each changed file's diff, and the `changed` (released tags) and `changed-prerelease` step
  outputs name each tag that changed, as `tag=version`; `at`, written last, is when it answered
  (UTC), which the report job compares with an issue's last update before it closes one. It
  exits 1 only when it cannot answer: a watch that fails quietly reads as "nothing changed"
  forever.
- `baseline` rewrites the baseline at the versions the tags point at now: how a maintainer says
  "seen". It is the only writer of that file.
- `diff` prints whole diffs to a terminal, and refuses to run in GitHub Actions.

Tarballs are upstream's bytes. They are read into memory over https from the registry's own
host, within caps, checked against the registry's `dist.integrity` before they are opened, and
never written to disk; members are read only by exact name and only as regular files. No byte of
them reaches stdout or a step output, where a line that begins `::` is a command to the runner:
stdout carries tags, versions held to a pattern, paths from the watch list, counts and states.

Standard library only: the canary runs it with the runner's python3.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import datetime as dt
import difflib
import hashlib
import hmac
import http.client
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, TypeGuard, cast

from canary_results import VERSION as EXACT_VERSION
from canary_tags import DIST_TAGS, is_prerelease
from upstream_release_watch import VERSION, Clock, emit_answer_time, emit_output, fail
from upstream_watch_list import PINNED_PEER, ROOT_PACKAGE, WATCHED

REGISTRY_HOST = "registry.npmjs.org"
REGISTRY = f"https://{REGISTRY_HOST}"
USER_AGENT = "registry-file-hasher/1"
"""A generic client name: it names no project, person or address."""
TIMEOUT = 30.0
"""Seconds per attempt, as the upstream watch has."""
ATTEMPTS = 3
MAX_PACKUMENT_BYTES = 64 * 1024 * 1024
"""better-auth's whole packument was 10 MB on 2026-12-02."""
MAX_TARBALL_BYTES = 8 * 1024 * 1024
"""Compressed bytes read per tarball."""
MAX_UNPACKED_BYTES = 32 * 1024 * 1024
"""What one tarball may inflate to, in memory; better-auth 1.7.29 inflates to 2.5 MB."""
MAX_MEMBER_BYTES = 2 * 1024 * 1024
"""better-auth 1.7.29's largest member is 147 kB."""
MAX_DIFF_INPUT_LINES = 5_000
"""Per side. In the summary no file with more lines than this on either side is diffed: difflib is
far slower than linear on lines that each repeat a little under one percent of the time, and a
member may be 2 MiB. Measured on 2026-12-02 on such lines: under a second a file at 5,000 lines a
side, close to a minute at 20,000. The largest watched file had 1,583 lines at 1.7.29. `diff` at a
terminal is not capped."""
REFUSED_GLOBAL_PAX_KEYS = frozenset({"path", "linkpath", "size"})
"""In a pax global header Python's tarfile gives these to every member after it, the size after
it has worked out where the next header starts; npm does not."""
MAX_LENGTH_DIGITS = 20
"""A Content-Length longer than this is not a length; `int()` itself refuses very long strings."""
MAX_DIFF_LINES = 400
MAX_DIFF_BYTES = 48 * 1024
"""Per changed file in the summary. A line cap alone does not bound one enormous line."""
MAX_SUMMARY_BYTES = 512 * 1024
"""Everything this step writes to its summary. GitHub refuses a step's summary over 1 MiB."""
NOTICE_RESERVE = 4 * 1024
"""Kept free under the total cap for the notes that say which diffs were not shown."""
ROOT_DIRECTORY = "package/"
"""npm packs every file under `package/`; a watched path is read only under that exact name."""
INTEGRITY = re.compile(r"sha512-(?P<digest>[A-Za-z0-9+/]{86}==)")
PRINTABLE_ASCII = re.compile(r"[!-~]*")
"""Above a space and not above a tilde: no control character, no space, nothing non-ASCII."""
SHA256 = re.compile(r"[0-9a-f]{64}")
BASELINE = Path(__file__).resolve().parents[1] / "upstream-baseline.json"
COMMAND = "python .github/scripts/upstream_files.py"
NOTE = (
    f"Written only by `{COMMAND} baseline`; never edit it by hand. For each dist-tag the canary"
    " sweeps: the version the tag pointed at when this was recorded, the exact better-call"
    " version that release declares, and the sha256 of each watched file, null where that"
    " version has none. It means last seen, not last read: the documents cite lines read at the"
    " versions they name, and recording a version here claims nothing about anyone having read"
    " it. CONTRIBUTING.md says when to record it."
)

Fetch = Callable[[str, int], bytes]
"""(url, cap) -> the body, at most `cap` bytes, or a loud failure."""
Sleep = Callable[[float], None]
Hashes = dict[str, dict[str, "str | None"]]
"""package -> watched path -> sha256, or None where that version has no such file."""
Contents = dict[str, dict[str, "bytes | None"]]


class Opener(Protocol):
    def open(self, request: urllib.request.Request, timeout: float) -> Any: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib follows a 30x to any host; refusing it keeps every read on the registry."""

    def redirect_request(  # pyright: ignore[reportIncompatibleMethodOverride]
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


OPENER: Opener = urllib.request.build_opener(_NoRedirect)


# --- reading the registry ---------------------------------------------------------------------


def registry_url(url: str) -> str:
    """The URL itself, when it is https on the registry's own host; otherwise a loud failure.

    `urlsplit` drops tabs and newlines before it checks, while the string that is fetched and
    printed is the original, so a character outside the printable ASCII range is refused first."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        fail(f"refusing a URL that is not https on {REGISTRY_HOST}, the registry")
    if (
        not PRINTABLE_ASCII.fullmatch(url)
        or parts.scheme != "https"
        or parts.hostname != REGISTRY_HOST
        or parts.netloc != REGISTRY_HOST
        or port is not None
    ):
        fail(f"refusing a URL that is not https on {REGISTRY_HOST}, the registry")
    return url


def cut_short(response: object, received: int, cap: int) -> bool:
    """Whether the body ended before the length the response declared.

    `read(n)` gives back what arrived when the connection closes early and raises nothing, so a
    cut body would go on to fail its integrity check, which is not retried. The read stops one
    byte past the cap, so that is as much as a longer body can be expected to give."""
    headers: Any = getattr(response, "headers", None)
    declared: object = None if headers is None else headers.get("Content-Length")
    if not (
        isinstance(declared, str)
        and declared.isascii()
        and declared.isdigit()
        and len(declared) <= MAX_LENGTH_DIGITS
    ):
        return False
    return received < min(int(declared), cap + 1)


def fetch_bytes(
    url: str,
    cap: int,
    *,
    opener: Opener | None = None,
    sleep: Sleep = time.sleep,
    timeout: float = TIMEOUT,
    attempts: int = ATTEMPTS,
) -> bytes:
    """One registry read into memory: three attempts, a timeout each, and a cap on the size."""
    request = urllib.request.Request(registry_url(url), headers={"User-Agent": USER_AGENT})
    reader = OPENER if opener is None else opener
    last_error = "no attempt was made"
    for attempt in range(1, attempts + 1):
        try:
            with reader.open(request, timeout=timeout) as response:
                body: bytes = response.read(cap + 1)
                if cut_short(response, len(body), cap):
                    raise http.client.IncompleteRead(body)
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code}"
            exc.close()
        except (OSError, http.client.HTTPException) as exc:
            last_error = type(exc).__name__
        else:
            if len(body) > cap:
                fail(f"{url} is larger than the cap of {cap} bytes")
            return body
        if attempt < attempts:
            sleep(2.0 * attempt)
    fail(f"{url} could not be read in {attempts} attempts: {last_error}")


def expected_digest(value: object) -> bytes:
    """The sha512 digest a `dist.integrity` value names: one `sha512-<base64>` and nothing else."""
    if not isinstance(value, str):
        fail("the registry gives no dist.integrity value for a tarball")
    match = INTEGRITY.fullmatch(value)
    if match is None:
        fail("the registry's dist.integrity is not one sha512 value")
    try:
        digest = base64.b64decode(match["digest"], validate=True)
    except binascii.Error:
        fail("the registry's dist.integrity is not valid base64")
    if len(digest) != hashlib.sha512().digest_size:
        fail("the registry's dist.integrity is not a sha512 digest")
    return digest


def inflate(data: bytes, url: str) -> bytes:
    """One whole gzip stream, inflated in memory to no more than `MAX_UNPACKED_BYTES`."""
    inflater = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    try:
        raw = inflater.decompress(data, MAX_UNPACKED_BYTES + 1)
    except zlib.error:
        fail(f"{url} is not a gzip stream")
    if len(raw) > MAX_UNPACKED_BYTES or inflater.unconsumed_tail:
        fail(f"{url} inflates past the cap of {MAX_UNPACKED_BYTES} bytes")
    if not inflater.eof:
        fail(f"{url} is a truncated gzip stream")
    if inflater.unused_data:
        fail(f"{url} carries data after its gzip stream")
    return raw


def tarball(fetch: Fetch, url: str, integrity: object) -> bytes:
    """A package tarball, checked against the registry's integrity value, then inflated."""
    digest = expected_digest(integrity)
    data = fetch(registry_url(url), MAX_TARBALL_BYTES)
    if len(data) > MAX_TARBALL_BYTES:
        fail(f"{url} is larger than the cap of {MAX_TARBALL_BYTES} bytes")
    if not hmac.compare_digest(hashlib.sha512(data).digest(), digest):
        fail(f"{url} does not match its integrity value")
    return inflate(data, url)


def outside_root(name: str) -> bool:
    """A member npm would not install as `package/...`: another first component, or an empty, `.`
    or `..` one. npm drops the first component of every member, whatever it is called."""
    if name != ROOT_DIRECTORY.rstrip("/") and not name.startswith(ROOT_DIRECTORY):
        return True
    return any(part in {"", ".", ".."} for part in name.split("/"))


def archive_fault(raw: bytes, archive: tarfile.TarFile) -> str | None:
    """Why an archive that was read to where `tarfile` stopped still cannot be answered, or None.

    `tarfile` stops without an error at a damaged header after the first block, so a member
    behind it reads as absent while npm's reader may go on to it: the reading must have stopped
    at the end-of-archive blocks. And it gives some keys of a pax global header to every member
    after it, which npm does not."""
    rest = raw[archive.offset :]
    if not rest or len(rest) % tarfile.BLOCKSIZE or rest.count(0) != len(rest):
        return (
            "the tarball was not read to its end-of-archive blocks: the reading stopped early,"
            " at a damaged header or a cut, and npm may read past it"
        )
    if not REFUSED_GLOBAL_PAX_KEYS.isdisjoint(archive.pax_headers):
        return (
            "the tarball's global pax header holds a path, linkpath or size, which gives every"
            " member another name or length here than npm installs"
        )
    return None


def members(raw: bytes, paths: Iterable[str]) -> dict[str, bytes | None]:
    """Each path's bytes, read in memory by its exact name under `package/`; None when absent.

    A watched name that is a link, a directory or anything but a regular file, that appears more
    than once, or that is over the member cap is a loud failure, never a guess. So is a tarball
    holding any member outside `package/`, one not read to its end, or one whose global pax
    header changes its members: the file hashed may not be the file npm installs."""
    wanted = {f"{ROOT_DIRECTORY}{path}": path for path in paths}
    found: dict[str, bytes | None] = dict.fromkeys(wanted.values())
    seen: set[str] = set()
    strays = 0
    fault: str | None = None
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                strays += outside_root(member.name)
                path = wanted.get(member.name)
                if path is None:
                    continue
                if path in seen:
                    fail(f"the tarball holds {path} more than once")
                seen.add(path)
                if not member.isreg():
                    fail(f"the tarball's {path} is not a regular file")
                if member.size > MAX_MEMBER_BYTES:
                    fail(f"the tarball's {path} is over the cap of {MAX_MEMBER_BYTES} bytes")
                handle = archive.extractfile(member)
                if handle is None:
                    fail(f"the tarball's {path} cannot be read")
                found[path] = handle.read(MAX_MEMBER_BYTES + 1)
            fault = archive_fault(raw, archive)
    except (tarfile.TarError, EOFError, OSError, ValueError):
        # ValueError: CPython 3.10 raises it, not a TarError, on a malformed sparse map.
        fail("the tarball is not a readable tar archive")
    if fault is not None:
        fail(fault)
    if strays:
        fail(
            f"the tarball holds {strays} member{'' if strays == 1 else 's'} outside package/ or"
            " under an empty, . or .. path component, so the file hashed may not be the file npm"
            " installs"
        )
    return found


def is_version(value: object) -> TypeGuard[str]:
    """A version that may go into a URL, an output or a summary: both patterns must match. The
    watch's (`VERSION`) gives the character set and the bound of 64 characters; the canary's
    (`EXACT_VERSION`) gives the exact shape, three numbers and an optional pre-release part."""
    return (
        isinstance(value, str)
        and VERSION.fullmatch(value) is not None
        and EXACT_VERSION.fullmatch(value) is not None
    )


def plausible(version: object, what: str) -> str:
    """A version that may go into a URL, an output or a summary: see `is_version`.

    The value is never echoed: it came from the registry."""
    if not is_version(version):
        fail(f"{what} is not a plausible version")
    return version


def packument_url(package: str) -> str:
    return f"{REGISTRY}/{package.replace('/', '%2f')}"


def tarball_url(package: str, version: str) -> str:
    """The one URL the registry names for a package's tarball at a version."""
    return f"{REGISTRY}/{package}/-/{package.rsplit('/', 1)[-1]}-{version}.tgz"


@dataclass(frozen=True)
class Release:
    """One better-auth release as read: the declared better-call, and each watched file."""

    version: str
    peer: str
    versions: dict[str, str]
    """package -> the version of it that was read."""
    contents: Contents

    def hashes(self) -> Hashes:
        return {
            package: {
                path: None if content is None else hashlib.sha256(content).hexdigest()
                for path, content in paths.items()
            }
            for package, paths in self.contents.items()
        }


class Registry:
    """The registry as this run sees it: each packument and release read once."""

    def __init__(self, fetch: Fetch) -> None:
        self.fetch = fetch
        self.documents: dict[str, dict[str, object]] = {}
        self.releases: dict[str, Release] = {}

    def document(self, package: str) -> dict[str, object]:
        if package not in self.documents:
            data = self.fetch(registry_url(packument_url(package)), MAX_PACKUMENT_BYTES)
            if len(data) > MAX_PACKUMENT_BYTES:
                fail(f"the {package} packument is larger than the cap of {MAX_PACKUMENT_BYTES}")
            try:
                parsed: object = json.loads(data)
            except (ValueError, RecursionError):
                fail(f"the {package} packument is not JSON")
            if not isinstance(parsed, dict):
                fail(f"the {package} packument is not a JSON object")
            self.documents[package] = cast("dict[str, object]", parsed)
        return self.documents[package]

    def tagged(self, tag: str) -> str:
        tags = self.document(ROOT_PACKAGE).get("dist-tags")
        if not isinstance(tags, dict):
            fail(f"the {ROOT_PACKAGE} packument carries no dist-tags object")
        version = cast("dict[str, object]", tags).get(tag)
        if not isinstance(version, str) or not version:
            fail(f"the {ROOT_PACKAGE} packument's dist-tags carries no {tag} version")
        return plausible(version, f"{ROOT_PACKAGE}'s dist-tags.{tag}")

    def manifest(self, package: str, version: str) -> dict[str, object]:
        versions = self.document(package).get("versions")
        if not isinstance(versions, dict):
            fail(f"the {package} packument carries no versions object")
        manifest = cast("dict[str, object]", versions).get(version)
        if not isinstance(manifest, dict):
            fail(f"the {package} packument has no manifest for {version}")
        return cast("dict[str, object]", manifest)

    def release(self, version: str) -> Release:
        if version not in self.releases:
            self.releases[version] = self.read(version)
        return self.releases[version]

    def read(self, version: str) -> Release:
        dependencies = self.manifest(ROOT_PACKAGE, version).get("dependencies")
        if not isinstance(dependencies, dict):
            fail(f"{ROOT_PACKAGE} {version} has no dependencies object")
        declared = cast("dict[str, object]", dependencies)
        peer = exact(declared, PINNED_PEER, version)
        versions: dict[str, str] = {}
        contents: Contents = {}
        for package, paths in WATCHED.items():
            at = version if package == ROOT_PACKAGE else exact(declared, package, version)
            versions[package] = at
            raw = tarball(self.fetch, *self.dist(package, at))
            contents[package] = members(raw, sorted(paths))
        return Release(version, peer, versions, contents)

    def dist(self, package: str, version: str) -> tuple[str, object]:
        dist = self.manifest(package, version).get("dist")
        if not isinstance(dist, dict):
            fail(f"the {package} {version} manifest has no dist object")
        fields = cast("dict[str, object]", dist)
        url = fields.get("tarball")
        if not isinstance(url, str):
            fail(f"the {package} {version} manifest names no tarball")
        if url != tarball_url(package, version):
            fail(
                f"the tarball URL of {package} {version} is not the registry's own https URL"
                " for that package and version"
            )
        return url, fields.get("integrity")


def exact(declared: Mapping[str, object], package: str, version: str) -> str:
    value = declared.get(package)
    if not is_version(value):
        fail(f"{ROOT_PACKAGE} {version} does not declare an exact version of {package}")
    return value


# --- the baseline -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    """One swept tag as last seen."""

    version: str
    peer: str
    files: Hashes


def load_baseline(path: Path) -> dict[str, Entry]:
    try:
        text = path.read_bytes()
    except FileNotFoundError:
        fail(f"the baseline {path.name} is missing: record it with `{COMMAND} baseline`")
    except OSError as exc:
        fail(f"the baseline {path.name} cannot be read: {type(exc).__name__}")
    try:
        data: object = json.loads(text)
    except (ValueError, RecursionError):
        fail(f"the baseline {path.name} is not JSON")
    if not isinstance(data, dict):
        fail(f"the baseline {path.name} is not a JSON object")
    document = cast("dict[str, object]", data)
    if set(document) != {"note", "tags"} or not isinstance(document["note"], str):
        fail(f"the baseline holds the keys {sorted(document)!r}, not a note and tags")
    tags = document["tags"]
    if not isinstance(tags, dict) or set(cast("dict[str, object]", tags)) != set(DIST_TAGS):
        named = sorted(cast("dict[str, object]", tags)) if isinstance(tags, dict) else []
        fail(f"the baseline names the tags {named!r}, not the swept tags {sorted(DIST_TAGS)!r}")
    entries = cast("dict[str, object]", tags)
    return {tag: entry(tag, entries[tag]) for tag in DIST_TAGS}


def entry(tag: str, raw: object) -> Entry:
    if not isinstance(raw, dict):
        fail(f"the baseline's {tag} entry is not an object")
    fields = cast("dict[str, object]", raw)
    if set(fields) != {"version", "better-call", "files"}:
        fail(f"the baseline's {tag} entry holds other keys than version, better-call and files")
    version = plausible(fields["version"], f"the baseline's {tag} version")
    peer = fields["better-call"]
    if not is_version(peer):
        fail(f"the baseline's {tag} better-call is not an exact version")
    return Entry(version, peer, baseline_files(tag, fields["files"]))


def baseline_files(tag: str, raw: object) -> Hashes:
    if not isinstance(raw, dict) or set(cast("dict[str, object]", raw)) != set(WATCHED):
        fail(f"the baseline's {tag} entry names other packages than the watch list")
    files: Hashes = {}
    for package, listed in cast("dict[str, object]", raw).items():
        if not isinstance(listed, dict):
            fail(f"the baseline's {tag} entry names other paths of {package} than the watch list")
        hashes = cast("dict[str, object]", listed)
        if set(hashes) != set(WATCHED[package]):
            fail(f"the baseline's {tag} entry names other paths of {package} than the watch list")
        for path, value in hashes.items():
            if value is not None and not (isinstance(value, str) and SHA256.fullmatch(value)):
                fail(f"the baseline's {tag} hash of {package} {path} is not a sha256 or null")
        files[package] = cast("dict[str, str | None]", hashes)
    return files


def render_baseline(entries: Mapping[str, Entry]) -> bytes:
    """Sorted keys, two-space indent, LF, one trailing newline: the same input, the same bytes."""
    document = {
        "note": NOTE,
        "tags": {
            tag: {"better-call": item.peer, "files": item.files, "version": item.version}
            for tag, item in entries.items()
        },
    }
    return (json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def earlier_versions(path: Path) -> dict[str, str]:
    """The version each tag was recorded at, read leniently from the file about to be replaced.

    It never fails and never gives back anything but a plausible version: the file may be the
    very thing a whole rewrite replaces because it cannot be read."""
    try:
        data: object = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return {}
    tags = cast("dict[str, object]", data).get("tags") if isinstance(data, dict) else None
    if not isinstance(tags, dict):
        return {}
    found: dict[str, str] = {}
    for tag, item in cast("dict[str, object]", tags).items():
        version = cast("dict[str, object]", item).get("version") if isinstance(item, dict) else None
        if tag in DIST_TAGS and is_version(version):
            found[tag] = version
    return found


def recorded_line(tag: str, release: Release, earlier: str | None) -> str:
    """What `baseline` prints for a tag it records: recording marks a release as seen, so a tag
    that moved since the last record says so, with the command that reads what moved."""
    line = f"better-auth@{tag} = {release.version}, better-call {release.peer}"
    if earlier is None:
        return f"{line} (no earlier record)"
    if earlier == release.version:
        return f"{line} (as recorded)"
    return (
        f"{line} (was {earlier}: read what moved before you commit this:"
        f" diff --from {earlier} --to {release.version})"
    )


def record_baseline(registry: Registry, path: Path, tags: Sequence[str]) -> int:
    named = list(tags) or list(DIST_TAGS)
    for tag in named:
        if tag not in DIST_TAGS:
            fail(f"{tag!r} is not a tag the canary sweeps: {', '.join(DIST_TAGS)}")
    entries = {} if set(named) == set(DIST_TAGS) else load_baseline(path)
    earlier = earlier_versions(path)
    for tag in named:
        release = registry.release(registry.tagged(tag))
        entries[tag] = Entry(release.version, release.peer, release.hashes())
        print(recorded_line(tag, release, earlier.get(tag)))
    data = render_baseline({tag: entries[tag] for tag in sorted(entries)})
    if path.is_file() and path.read_bytes() == data:
        print(f"{path.name} unchanged")
        return 0
    path.write_bytes(data)
    print(f"{path.name} written")
    return 0


# --- comparing ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Change:
    kind: str
    """changed, appeared or disappeared."""
    package: str
    path: str


@dataclass(frozen=True)
class Outcome:
    """One tag compared with its baseline entry."""

    tag: str
    recorded: Entry
    before: Release
    after: Release
    changes: tuple[Change, ...]

    @property
    def moved(self) -> bool:
        return self.after.version != self.recorded.version

    @property
    def peer_changed(self) -> bool:
        return self.after.peer != self.recorded.peer

    @property
    def changed(self) -> bool:
        return bool(self.changes) or self.peer_changed


def differences(before: Hashes, after: Hashes) -> list[Change]:
    found: list[Change] = []
    for package, paths in WATCHED.items():
        for path in sorted(paths):
            old, new = before[package][path], after[package][path]
            if old == new:
                continue
            kind = "appeared" if old is None else "disappeared" if new is None else "changed"
            found.append(Change(kind, package, path))
    return found


def unmatched(recorded: Entry, release: Release) -> str:
    """What of a release differs from its baseline entry, named from the watch list only."""
    named = [f"{c.package} {c.path}" for c in differences(recorded.files, release.hashes())]
    if release.peer != recorded.peer:
        named.append(f"the declared better-call, recorded as {recorded.peer}")
    return ", ".join(named)


def compare(registry: Registry, tag: str, recorded: Entry) -> Outcome:
    after = registry.release(registry.tagged(tag))
    if after.version == recorded.version:
        if mismatch := unmatched(recorded, after):
            fail(
                f"better-auth@{tag} is still {after.version}, yet differs from the baseline in"
                f" {mismatch}: the registry serves other bytes for a recorded version, or the"
                " baseline was edited by hand"
            )
        return Outcome(tag, recorded, after, after, ())
    before = registry.release(recorded.version)
    if mismatch := unmatched(recorded, before):
        fail(
            f"better-auth@{tag} moved from {recorded.version}, but {recorded.version} no longer"
            f" matches the baseline in {mismatch}, so there is nothing recorded to diff from"
        )
    changes = differences(before.hashes(), after.hashes())
    return Outcome(tag, recorded, before, after, tuple(changes))


# --- reporting ----------------------------------------------------------------------------------


def tag_lines(outcome: Outcome) -> list[str]:
    """What stdout and the summary say of one tag: our strings only."""
    label = f"better-auth@{outcome.tag}"
    note = " (pre-release: information only)" if is_prerelease(outcome.tag) else ""
    old, new = outcome.recorded.version, outcome.after.version
    if not outcome.moved:
        return [f"{label}: {new}, as recorded; unchanged{note}"]
    moved = f"{label}: recorded {old}, now {new};"
    if not outcome.changed:
        peer = outcome.after.peer
        return [f"{moved} no watched file changed, better-call {peer} as recorded{note}"]
    count = len(outcome.changes)
    files = "file" if count == 1 else "files"
    lines = [f"{moved} {count} watched {files} changed{note}"]
    lines += [f"- {c.kind}: {c.package} {c.path}" for c in outcome.changes]
    if outcome.peer_changed:
        lines.append(f"- better-call: {outcome.recorded.peer} -> {outcome.after.peer}")
    return lines


def printable(line: str) -> str:
    """The line with each character that is neither a tab nor printable written as its escape
    (`\\x1b`, `\\u202e`): an escape sequence would erase the line above it on a terminal, and a
    bidirectional override reorders what a reviewer reads in the summary."""
    if line.replace("\t", "").isprintable():
        return line
    return "".join(
        char if char == "\t" or char.isprintable() else char.encode("unicode_escape").decode()
        for char in line
    )


def decoded(content: bytes | None) -> list[str]:
    """Upstream text as diff input, one entry per line, with no carriage return left in it and
    nothing in it a terminal or a reader could act on. The hashes are of the raw bytes."""
    if content is None:
        return []
    text = content.decode("utf-8", errors="replace")
    return [printable(line.rstrip("\r\n")) + "\n" for line in text.splitlines()]


Sides = tuple[list[str], list[str]]
"""A changed file's decoded lines: before, then after."""


def sides(change: Change, before: Release, after: Release) -> Sides:
    return (
        decoded(before.contents[change.package][change.path]),
        decoded(after.contents[change.package][change.path]),
    )


def unified(
    change: Change, before: Release, after: Release, text: Sides | None = None
) -> list[str]:
    def label(release: Release) -> str:
        if release.contents[change.package][change.path] is None:
            return "/dev/null"
        return f"{change.package}@{release.versions[change.package]}/{change.path}"

    old, new = sides(change, before, after) if text is None else text
    lines = difflib.unified_diff(old, new, fromfile=label(before), tofile=label(after))
    return list(lines)


def fenced(text: str) -> str:
    """A fence longer than any backtick run in the text, so the text cannot close it."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}diff\n{text}{fence}\n"


def no_text_difference(change: Change) -> str:
    """In place of an empty fence: the hashes differ, yet the decoded lines are the same."""
    if change.kind == "changed":
        return (
            "The bytes differ, but the text is the same once decoded (line endings, or bytes"
            " that are not UTF-8), so there is no line to show."
        )
    return f"The file {change.kind} and is empty, so there is no line to show."


def diff_block(outcome: Outcome, change: Change) -> str:
    heading = (
        f"### better-auth@{outcome.tag}: {change.kind} {change.package} {change.path},"
        f" {outcome.before.version} to {outcome.after.version}"
    )
    command = f"{COMMAND} diff --tag {outcome.tag} --package {change.package} --path {change.path}"
    text = sides(change, outcome.before, outcome.after)
    if max(len(side) for side in text) > MAX_DIFF_INPUT_LINES:
        return (
            f"{heading}\n\nThis file is too large to diff here: {len(text[0])} lines before and"
            f" {len(text[1])} lines after, over the cap of {MAX_DIFF_INPUT_LINES} lines a side."
            f" The whole diff: `{command}`\n\n"
        )
    lines = unified(change, outcome.before, outcome.after, text)
    if not lines:
        return f"{heading}\n\n{no_text_difference(change)}\n\n"
    body = "".join(lines[:MAX_DIFF_LINES])
    cut = len(lines) > MAX_DIFF_LINES
    data = body.encode()
    if len(data) > MAX_DIFF_BYTES:
        body = data[:MAX_DIFF_BYTES].decode("utf-8", errors="ignore").rstrip("\n") + "\n"
        cut = True
    block = f"{heading}\n\n{fenced(body)}\n"
    if cut:
        block += (
            f"This diff was cut to at most {MAX_DIFF_LINES} lines and {MAX_DIFF_BYTES} bytes;"
            f" it has {len(lines)} lines. All of it: `{command}`\n\n"
        )
    return block


def summary_text(outcomes: Sequence[Outcome], head: Sequence[str]) -> str:
    """The head, then each diff while the total stays under the cap, then what was not shown."""
    parts = ["## Upstream files this library reads\n\n", *(f"{line}\n" for line in head), "\n"]
    used = sum(len(part.encode()) for part in parts)
    budget = MAX_SUMMARY_BYTES - NOTICE_RESERVE
    skipped: dict[str, int] = {}
    for outcome in outcomes:
        for change in outcome.changes:
            block = diff_block(outcome, change)
            size = len(block.encode())
            if used + size > budget:
                skipped[outcome.tag] = skipped.get(outcome.tag, 0) + 1
                continue
            parts.append(block)
            used += size
    for tag, count in skipped.items():
        parts.append(
            f"{count} diff{'' if count == 1 else 's'} of better-auth@{tag} not shown: this summary"
            f" reached its cap of {MAX_SUMMARY_BYTES} bytes. All of them:"
            f" `{COMMAND} diff --tag {tag}`\n\n"
        )
    return "".join(parts)


def write_summary(text: str) -> None:
    destination = os.environ.get("GITHUB_STEP_SUMMARY")
    if not destination:
        return
    with open(destination, "a", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def answer(registry: Registry, tag: str, recorded: Entry) -> Outcome | None:
    """The tag compared with its baseline entry. A pre-release tag that cannot be answered is
    information, as its conformance lane is: one warning with the reason, and None."""
    if not is_prerelease(tag):
        return compare(registry, tag, recorded)
    captured = io.StringIO()
    try:
        with contextlib.redirect_stderr(captured):
            return compare(registry, tag, recorded)
    except SystemExit:
        reason = " ".join(captured.getvalue().removeprefix("::error::").split())
    print(f"::warning::better-auth@{tag} could not be compared: {reason}", file=sys.stderr)
    return None


def run_check(registry: Registry, path: Path, clock: Clock) -> int:
    recorded = load_baseline(path)
    outcomes: list[Outcome] = []
    head: list[str] = []
    for tag in DIST_TAGS:
        outcome = answer(registry, tag, recorded[tag])
        if outcome is None:
            head.append(f"better-auth@{tag}: could not be compared (pre-release: information only)")
            continue
        outcomes.append(outcome)
        head += tag_lines(outcome)
    changed = [o for o in outcomes if o.changed]
    released = [f"{o.tag}={o.after.version}" for o in changed if not is_prerelease(o.tag)]
    upcoming = [f"{o.tag}={o.after.version}" for o in changed if is_prerelease(o.tag)]
    head.append(
        f"-> changed on a released tag: {' '.join(released)}"
        if released
        else "-> no change on a released tag"
    )
    for line in head:
        print(line)
    write_summary(summary_text(outcomes, head))
    emit_output("changed", " ".join(released))
    emit_output("changed-prerelease", " ".join(upcoming))
    emit_answer_time(clock)
    return 0


# --- whole diffs, at a terminal -----------------------------------------------------------------


def selection(package: str | None, path: str | None) -> set[tuple[str, str]]:
    if package is not None and package not in WATCHED:
        fail(f"{package!r} is not a watched package: {', '.join(WATCHED)}")
    chosen = {
        (name, watched)
        for name, paths in WATCHED.items()
        if package in {None, name}
        for watched in paths
        if path in {None, watched}
    }
    if not chosen:
        fail(f"{path!r} is not a watched path of {package or 'any watched package'}")
    return chosen


def endpoints(registry: Registry, args: argparse.Namespace) -> tuple[str, Release, Release]:
    """What to diff: two versions given by hand, or a tag's baseline and its version now."""
    if (args.from_version is None) != (args.to_version is None):
        fail("--from and --to go together")
    if args.from_version is not None:
        if args.tag is not None:
            fail("--tag diffs from its baseline: give --tag, or --from and --to, not both")
        before = registry.release(plausible(args.from_version, "--from"))
        after = registry.release(plausible(args.to_version, "--to"))
        return f"better-auth {before.version} to {after.version}", before, after
    tag = "latest" if args.tag is None else args.tag
    if tag not in DIST_TAGS:
        fail(f"{tag!r} is not a tag the canary sweeps: {', '.join(DIST_TAGS)}")
    outcome = compare(registry, tag, load_baseline(args.baseline)[tag])
    title = f"better-auth@{tag}: {outcome.before.version} to {outcome.after.version}"
    return title, outcome.before, outcome.after


def run_diff(registry: Registry, args: argparse.Namespace) -> int:
    """Every differing watched file, in full. Upstream text goes to stdout, so never in CI."""
    if "GITHUB_ACTIONS" in os.environ:
        fail("diff prints upstream text to stdout and refuses to run while GITHUB_ACTIONS is set")
    chosen = selection(args.package, args.path)
    title, before, after = endpoints(registry, args)
    changes = [
        change
        for change in differences(before.hashes(), after.hashes())
        if (change.package, change.path) in chosen
    ]
    if before.peer != after.peer:
        print(f"{title}: better-call {before.peer} -> {after.peer}")
    if not changes:
        print(f"{title}: no watched file differs")
        return 0
    print(f"{title}: {len(changes)} watched file{'' if len(changes) == 1 else 's'} differ")
    encoding = sys.stdout.encoding or "utf-8"
    for change in changes:
        text = "".join(unified(change, before, after))
        if not text:
            text = f"{change.package} {change.path}: {no_text_difference(change)}\n"
        sys.stdout.write(text.encode(encoding, errors="replace").decode(encoding))
    return 0


# --- the command line ---------------------------------------------------------------------------


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Compare Better Auth's files with the baseline.")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="compare every swept tag with the baseline")
    record = commands.add_parser("baseline", help="record the tags' current versions as seen")
    record.add_argument("tags", nargs="*", help="the tags to record (default: every swept tag)")
    whole = commands.add_parser("diff", help="print whole diffs (never in CI)")
    whole.add_argument("--tag", help="diff this tag's baseline against its version now (latest)")
    whole.add_argument("--from", dest="from_version", help="a better-auth version to diff from")
    whole.add_argument("--to", dest="to_version", help="a better-auth version to diff to")
    whole.add_argument("--package", help="only this watched package")
    whole.add_argument("--path", help="only this watched path")
    for command in (check, record, whole):
        command.add_argument("--baseline", type=Path, default=BASELINE, help="the baseline file")
    return parser.parse_args(argv)


def main(
    argv: Sequence[str] | None = None, fetch: Fetch | None = None, clock: Clock | None = None
) -> int:
    args = parse(argv)
    registry = Registry(fetch_bytes if fetch is None else fetch)
    if args.command == "baseline":
        return record_baseline(registry, args.baseline, args.tags)
    if args.command == "diff":
        return run_diff(registry, args)
    return run_check(registry, args.baseline, clock or (lambda: dt.datetime.now(dt.timezone.utc)))


if __name__ == "__main__":
    sys.exit(main())
