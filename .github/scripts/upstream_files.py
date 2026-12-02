"""Report what changed, since the recorded baseline, in the Better Auth files this library reads.

The library reads Better Auth's internals, and its documents cite the built files that behaviour
was read from. The canary's live tests catch a change that breaks a tested behaviour; this script
catches a change to one of those files, tested or not. It hashes each watched file
(`upstream_watch_list.WATCHED`) at the version each swept dist-tag points at, and compares the
hashes with `.github/upstream-baseline.json`.

Standard library only: the canary runs it with the runner's python3.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import http.client
import io
import re
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections.abc import Callable, Iterable
from typing import Any, Protocol

from upstream_release_watch import fail

REGISTRY_HOST = "registry.npmjs.org"
REGISTRY = f"https://{REGISTRY_HOST}"
USER_AGENT = "registry-file-hasher/1"
"""A generic client name: it names no project, person or address."""
TIMEOUT = 30.0
"""Seconds per attempt, as the upstream watch has."""
ATTEMPTS = 3
MAX_PACKUMENT_BYTES = 64 * 1024 * 1024
MAX_TARBALL_BYTES = 16 * 1024 * 1024
"""Compressed bytes read per tarball."""
MAX_UNPACKED_BYTES = 128 * 1024 * 1024
"""What one tarball may inflate to, in memory."""
MAX_MEMBER_BYTES = 4 * 1024 * 1024
ROOT_DIRECTORY = "package/"
"""npm packs every file under `package/`; a watched path is read only under that exact name."""
INTEGRITY = re.compile(r"sha512-(?P<digest>[A-Za-z0-9+/]{86}==)")

Fetch = Callable[[str, int], bytes]
"""(url, cap) -> the body, at most `cap` bytes, or a loud failure."""
Sleep = Callable[[float], None]


class Opener(Protocol):
    def open(self, request: urllib.request.Request, timeout: float) -> Any: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib follows a 30x to any host; refusing it keeps every read on the registry."""

    def redirect_request(  # pyright: ignore[reportIncompatibleMethodOverride]
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


OPENER: Opener = urllib.request.build_opener(_NoRedirect)


def registry_url(url: str) -> str:
    """The URL itself, when it is https on the registry's own host; otherwise a loud failure."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        fail(f"not a registry URL: {url[:200]!r}")
    if (
        parts.scheme != "https"
        or parts.hostname != REGISTRY_HOST
        or parts.netloc != REGISTRY_HOST
        or port is not None
    ):
        fail(f"refusing a URL that is not https on {REGISTRY_HOST}, the registry: {url[:200]!r}")
    return url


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
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code}"
        except (OSError, http.client.HTTPException) as exc:
            last_error = type(exc).__name__
        else:
            if len(body) > cap:
                fail(f"{url[:200]!r} is larger than the cap of {cap} bytes")
            return body
        if attempt < attempts:
            sleep(2.0 * attempt)
    fail(f"{url[:200]!r} could not be read in {attempts} attempts: {last_error}")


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
        fail(f"{url[:200]!r} is not a gzip stream")
    if len(raw) > MAX_UNPACKED_BYTES or inflater.unconsumed_tail:
        fail(f"{url[:200]!r} inflates past the cap of {MAX_UNPACKED_BYTES} bytes")
    if not inflater.eof:
        fail(f"{url[:200]!r} is a truncated gzip stream")
    if inflater.unused_data:
        fail(f"{url[:200]!r} carries data after its gzip stream")
    return raw


def tarball(fetch: Fetch, url: str, integrity: object) -> bytes:
    """A package tarball, checked against the registry's integrity value, then inflated."""
    digest = expected_digest(integrity)
    data = fetch(registry_url(url), MAX_TARBALL_BYTES)
    if len(data) > MAX_TARBALL_BYTES:
        fail(f"{url[:200]!r} is larger than the cap of {MAX_TARBALL_BYTES} bytes")
    if not hmac.compare_digest(hashlib.sha512(data).digest(), digest):
        fail(f"{url[:200]!r} does not match its integrity value")
    return inflate(data, url)


def members(raw: bytes, paths: Iterable[str]) -> dict[str, bytes | None]:
    """Each path's bytes, read in memory by its exact name under `package/`; None when absent.

    A watched name that is a link, a directory or anything but a regular file, that appears more
    than once, or that is over the member cap is a loud failure, never a guess."""
    wanted = {f"{ROOT_DIRECTORY}{path}": path for path in paths}
    found: dict[str, bytes | None] = dict.fromkeys(wanted.values())
    seen: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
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
    except (tarfile.TarError, EOFError, OSError):
        fail("the tarball is not a readable tar archive")
    return found
