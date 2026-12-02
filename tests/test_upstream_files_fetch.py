"""The upstream-files script's limits: what it reads from the registry, and how.

`.github/scripts/upstream_files.py` reads npm tarballs into memory and hashes a few members. A
tarball is upstream's bytes, so every way in is bounded: https on the registry's own host only, no
redirect followed, a timeout and three attempts per request, a cap on the compressed bytes and on
what they inflate to, the registry's `dist.integrity` checked before anything is opened, members
read only by exact name and only as regular files, a cap on a member's size, and nothing ever
written to disk. Each limit has a test here; the `check` tests use the same functions through a
fake registry.
"""

from __future__ import annotations

import gzip
import http.client
import io
import tarfile
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any

import pytest

from tests.upstream_files_support import integrity, load, tgz

URL = "https://registry.npmjs.org/better-auth/-/better-auth-1.7.29.tgz"
PATH = "dist/cookies/index.mjs"


@pytest.fixture(scope="module")
def script() -> Any:
    return load()


def refused(capsys: pytest.CaptureFixture[str], exited: pytest.ExceptionInfo[SystemExit]) -> str:
    assert exited.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("::error::")
    return captured.err


def no_sleep(_: float) -> None:
    return None


# --- https on the registry's own host --------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://registry.npmjs.org/better-auth",
        "https://registry.npmjs.org.example.com/better-auth",
        "https://example.com/better-auth/-/better-auth-1.7.29.tgz",
        "https://user@registry.npmjs.org/better-auth",
        "https://registry.npmjs.org:8443/better-auth",
        "file:///etc/passwd",
        "registry.npmjs.org/better-auth",
    ],
    ids=["http", "suffix-host", "other-host", "userinfo", "other-port", "file", "no-scheme"],
)
def test_only_https_on_the_registry_host_is_read(
    script: Any, capsys: pytest.CaptureFixture[str], url: str
) -> None:
    with pytest.raises(SystemExit) as exited:
        script.registry_url(url)

    assert "registry" in refused(capsys, exited)


@pytest.mark.parametrize(
    "url",
    [
        f"{URL}\n",
        f"{URL}\r\n",
        URL.replace("better-auth-1", "better-auth\t-1"),
        URL.replace("better-auth-1", "better-auth -1"),
        f"{URL}\x7f",
        f"{URL}\x00",
        URL.replace("better-auth-1", "better-auth\xe8-1"),
    ],
    ids=["newline", "crlf", "tab", "space", "del", "nul", "non-ascii"],
)
def test_a_url_with_a_character_below_a_space_or_above_a_tilde_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str], url: str
) -> None:
    """`urlsplit` drops tabs and newlines before it checks, so the string that was checked and the
    string that would be fetched and printed could differ: every other check passes here."""
    with pytest.raises(SystemExit) as exited:
        script.registry_url(url)

    err = refused(capsys, exited)
    assert "registry" in err
    assert len(err.splitlines()) == 1
    assert "/-/" not in err


def test_the_registry_itself_is_accepted(script: Any) -> None:
    assert script.registry_url(URL) == URL
    assert script.REGISTRY_HOST == "registry.npmjs.org"


# --- requests: client name, timeout, attempts, size, redirects ---------------------------------


class Opener:
    """Stands in for urllib's opener: each `open` takes the next outcome."""

    def __init__(self, outcomes: Sequence[bytes | BaseException | io.BytesIO]) -> None:
        self.outcomes = list(outcomes)
        self.seen: list[tuple[urllib.request.Request, float]] = []

    def open(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        self.seen.append((request, timeout))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome if isinstance(outcome, io.BytesIO) else io.BytesIO(outcome)


class Declared(io.BytesIO):
    """A response body that arrives with a Content-Length header."""

    def __init__(self, body: bytes, length: str) -> None:
        super().__init__(body)
        self.headers = {"Content-Length": length}


def test_a_request_names_a_generic_client_and_carries_a_timeout(script: Any) -> None:
    opener = Opener([b"payload"])

    assert script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep) == b"payload"

    ((request, timeout),) = opener.seen
    agent = request.get_header("User-agent")
    assert agent is not None
    assert agent == script.USER_AGENT
    for named in ("fastapi", "bridge", "better", "sora", "@", "mulugeta"):
        assert named not in agent.lower(), named
    assert timeout == script.TIMEOUT
    assert 0 < script.TIMEOUT <= 60


def test_a_request_is_attempted_three_times_then_fails_loudly(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    opener = Opener([urllib.error.URLError("down")] * 3)
    slept: list[float] = []

    with pytest.raises(SystemExit) as exited:
        script.fetch_bytes(URL, 100, opener=opener, sleep=slept.append)

    assert script.ATTEMPTS == 3
    assert len(opener.seen) == 3
    assert len(slept) == 2
    assert "3 attempts" in refused(capsys, exited)


def test_a_timeout_is_retried_like_any_other_failure(script: Any) -> None:
    opener = Opener([TimeoutError("slow"), b"payload"])

    assert script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep) == b"payload"
    assert len(opener.seen) == 2


def test_an_incomplete_read_is_retried(script: Any) -> None:
    opener = Opener([http.client.IncompleteRead(b"par", 10), b"payload"])

    assert script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep) == b"payload"
    assert len(opener.seen) == 2


def test_an_http_503_is_retried(script: Any) -> None:
    unavailable = urllib.error.HTTPError(
        URL, 503, "Service Unavailable", http.client.HTTPMessage(), None
    )
    opener = Opener([unavailable, b"payload"])

    assert script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep) == b"payload"
    assert len(opener.seen) == 2


def test_three_404s_fail_and_name_the_status(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = urllib.error.HTTPError(URL, 404, "Not Found", http.client.HTTPMessage(), None)
    opener = Opener([missing] * 3)

    with pytest.raises(SystemExit) as exited:
        script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep)

    err = refused(capsys, exited)
    assert "HTTP 404" in err
    assert "3 attempts" in err
    assert len(opener.seen) == 3


def test_an_http_error_is_closed_once_its_status_is_read(script: Any) -> None:
    """The error holds the response. Left open it is only released when collected, which Python
    3.15 reports as a ResourceWarning."""
    held = io.BytesIO(b"busy")
    unavailable = urllib.error.HTTPError(
        URL, 503, "Service Unavailable", http.client.HTTPMessage(), held
    )
    opener = Opener([unavailable, b"payload"])

    assert script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep) == b"payload"
    assert held.closed


def test_a_body_cut_short_of_its_declared_length_is_retried(script: Any) -> None:
    """`read(n)` gives back what arrived when the connection closes early, and raises nothing:
    without this the cut body fails its integrity check, and that is never retried."""
    opener = Opener([Declared(b"payl", "7"), Declared(b"payload", "7")])

    assert script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep) == b"payload"
    assert len(opener.seen) == 2


def test_three_short_bodies_fail_loudly(script: Any, capsys: pytest.CaptureFixture[str]) -> None:
    opener = Opener([Declared(b"payl", "7"), Declared(b"", "7"), Declared(b"paylo", "7")])

    with pytest.raises(SystemExit) as exited:
        script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep)

    err = refused(capsys, exited)
    assert "IncompleteRead" in err
    assert "3 attempts" in err


def test_a_body_over_the_cap_is_refused_whatever_length_it_declares(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """The read stops one byte past the cap, so a longer declared length is not a short body."""
    opener = Opener([Declared(b"x" * 500, "5000"), Declared(b"x" * 500, "5000")])

    with pytest.raises(SystemExit) as exited:
        script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep)

    assert "cap of 100 bytes" in refused(capsys, exited)
    assert len(opener.seen) == 1


@pytest.mark.parametrize(
    "length",
    ["", "abc", "-1", "7 ", "9" * 30, chr(0x0661) + chr(0x0662)],
    ids=["empty", "letters", "negative", "trailing-space", "thirty-digits", "non-ascii-digits"],
)
def test_a_declared_length_that_is_not_a_plain_number_is_not_acted_on(
    script: Any, length: str
) -> None:
    opener = Opener([Declared(b"payload", length), b"never asked for"])

    assert script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep) == b"payload"
    assert len(opener.seen) == 1


def test_a_body_of_exactly_the_cap_is_read(script: Any) -> None:
    opener = Opener([b"x" * 100])

    assert script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep) == b"x" * 100


def test_a_body_over_the_cap_is_refused_and_not_retried(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    opener = Opener([b"x" * 101, b"x" * 101, b"x" * 101])

    with pytest.raises(SystemExit) as exited:
        script.fetch_bytes(URL, 100, opener=opener, sleep=no_sleep)

    assert "cap of 100 bytes" in refused(capsys, exited)
    assert len(opener.seen) == 1


def test_a_request_off_the_registry_is_never_made(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    opener = Opener([b"payload"])

    with pytest.raises(SystemExit) as exited:
        script.fetch_bytes("https://example.com/x.tgz", 100, opener=opener, sleep=no_sleep)

    refused(capsys, exited)
    assert opener.seen == []


def test_the_default_opener_follows_no_redirect(script: Any) -> None:
    """urllib follows a 30x to any host by default; the script's opener refuses every one, so a
    redirect is a failed attempt rather than a read from another host."""
    handlers = [
        h for h in script.OPENER.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)
    ]
    assert len(handlers) == 1
    request = urllib.request.Request(URL)

    assert (
        handlers[0].redirect_request(
            request, io.BytesIO(), 302, "Found", http.client.HTTPMessage(), "https://example.com/"
        )
        is None
    )


# --- the tarball: integrity, compressed and inflated size --------------------------------------


def serve(data: bytes) -> Callable[[str, int], bytes]:
    def fetch(url: str, cap: int) -> bytes:
        return data

    return fetch


def test_a_tarball_that_matches_its_integrity_is_inflated(script: Any) -> None:
    data = tgz({f"package/{PATH}": b"cookie"})

    raw = script.tarball(serve(data), URL, integrity(data))

    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        assert archive.getnames() == [f"package/{PATH}"]


@pytest.mark.parametrize(
    "value",
    [
        "",
        None,
        "sha1-" + "A" * 27 + "=",
        "sha512-not base64!",
        "sha512-" + "A" * 24,
        "sha256-" + "A" * 43 + "=",
    ],
    ids=["empty", "missing", "sha1", "not-base64", "short-digest", "sha256"],
)
def test_an_integrity_value_that_is_not_one_sha512_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str], value: object
) -> None:
    data = tgz({f"package/{PATH}": b"cookie"})

    with pytest.raises(SystemExit) as exited:
        script.tarball(serve(data), URL, value)

    assert "integrity" in refused(capsys, exited)


def test_a_tarball_whose_bytes_differ_from_its_integrity_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    data = tgz({f"package/{PATH}": b"cookie"})
    other = tgz({f"package/{PATH}": b"another cookie"})

    with pytest.raises(SystemExit) as exited:
        script.tarball(serve(other), URL, integrity(data))

    assert "does not match its integrity" in refused(capsys, exited)


def test_a_tarball_over_the_compressed_cap_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Checked again after the fetch, so a fetch that ignored its cap is still caught."""
    data = tgz({f"package/{PATH}": b"cookie" * 100})
    monkeypatch.setattr(script, "MAX_TARBALL_BYTES", len(data) - 1)

    with pytest.raises(SystemExit) as exited:
        script.tarball(serve(data), URL, integrity(data))

    assert "cap" in refused(capsys, exited)


def test_a_tarball_of_exactly_the_compressed_cap_is_read(
    script: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = tgz({f"package/{PATH}": b"cookie" * 100})
    monkeypatch.setattr(script, "MAX_TARBALL_BYTES", len(data))

    raw = script.tarball(serve(data), URL, integrity(data))

    assert script.members(raw, [PATH]) == {PATH: b"cookie" * 100}


def test_an_inflate_of_exactly_the_unpacked_cap_is_read(
    script: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(script, "MAX_UNPACKED_BYTES", 100_000)

    assert script.inflate(gzip.compress(b"\0" * 100_000), URL) == b"\0" * 100_000


def test_the_fetch_is_asked_for_no_more_than_the_compressed_cap(script: Any) -> None:
    data = tgz({f"package/{PATH}": b"cookie"})
    asked: list[int] = []

    def fetch(url: str, cap: int) -> bytes:
        asked.append(cap)
        return data

    script.tarball(fetch, URL, integrity(data))

    assert asked == [script.MAX_TARBALL_BYTES]


def test_a_tarball_that_inflates_past_the_cap_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    data = tgz({f"package/{PATH}": b"\0" * 200_000})
    monkeypatch.setattr(script, "MAX_UNPACKED_BYTES", 100_000)

    with pytest.raises(SystemExit) as exited:
        script.tarball(serve(data), URL, integrity(data))

    assert "inflates past" in refused(capsys, exited)


@pytest.mark.parametrize(
    "data",
    [
        gzip.compress(b"not a tar at all")[:-6],
        b"plain bytes, not gzip",
        gzip.compress(b"a") + gzip.compress(b"b"),
    ],
    ids=["truncated", "not-gzip", "two-members"],
)
def test_a_tarball_that_is_not_one_whole_gzip_stream_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str], data: bytes
) -> None:
    with pytest.raises(SystemExit) as exited:
        script.tarball(serve(data), URL, integrity(data))

    assert "gzip" in refused(capsys, exited)


# --- members: exact names, regular files, a size cap ---------------------------------------------


def raw_tar(members: dict[str, Any]) -> bytes:
    return gzip.decompress(tgz(members))


def test_a_watched_member_is_read_by_its_exact_name(script: Any) -> None:
    raw = raw_tar({f"package/{PATH}": b"cookie", "package/dist/other.js": b"other"})

    assert script.members(raw, [PATH, "dist/absent.js"]) == {
        PATH: b"cookie",
        "dist/absent.js": None,
    }


@pytest.mark.parametrize(
    "name",
    [f"./package/{PATH}", f"package//{PATH}", f"Package/{PATH}", f"other/{PATH}", PATH],
    ids=["dot-slash", "double-slash", "case", "other-root", "no-root"],
)
def test_a_member_outside_package_cannot_be_answered(
    script: Any, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    """npm drops the first path component of every member, whatever it is called, so a tarball
    holding `package/<path>` and `other/<path>` hashes one file while npm installs the other."""
    raw = raw_tar({name: b"cookie"})

    with pytest.raises(SystemExit) as exited:
        script.members(raw, [PATH])

    err = refused(capsys, exited)
    assert "1 member" in err
    assert name not in err
    assert len(err.splitlines()) == 1


def test_a_tarball_holding_the_same_path_under_two_roots_cannot_be_answered(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = raw_tar({f"package/{PATH}": b"hashed", f"other/{PATH}": b"installed"})

    with pytest.raises(SystemExit) as exited:
        script.members(raw, [PATH])

    assert "1 member" in refused(capsys, exited)


@pytest.mark.parametrize(
    "name",
    [f"package/../{PATH}", f"package/./{PATH}", "package/dist//a.js"],
    ids=["dot-dot", "dot", "empty-component"],
)
def test_a_member_with_an_empty_dot_or_dot_dot_component_cannot_be_answered(
    script: Any, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    raw = raw_tar({f"package/{PATH}": b"cookie", name: b"other"})

    with pytest.raises(SystemExit) as exited:
        script.members(raw, [PATH])

    err = refused(capsys, exited)
    assert "1 member" in err
    assert name not in err


def pax_tar(global_header: dict[str, str], members: dict[str, bytes]) -> bytes:
    """A pax tar that opens with a global header holding these keys."""
    buffer = io.BytesIO()
    with tarfile.open(
        fileobj=buffer, mode="w:", format=tarfile.PAX_FORMAT, pax_headers=global_header
    ) as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


@pytest.mark.parametrize(
    "header",
    [{"path": f"package/{PATH}"}, {"linkpath": f"package/{PATH}"}, {"size": "1"}],
    ids=["path", "linkpath", "size"],
)
def test_a_global_pax_header_that_changes_members_cannot_be_answered(
    script: Any, capsys: pytest.CaptureFixture[str], header: dict[str, str]
) -> None:
    """Python's tarfile gives a global header's `path`, `linkpath` and `size` to every member after
    it, the size after it has already worked out where the next header starts. npm's reader does
    not, so the name or the bytes read here would not be what npm installs."""
    raw = pax_tar(header, {"package/dist/other.js": b"installed elsewhere"})

    with pytest.raises(SystemExit) as exited:
        script.members(raw, [PATH])

    err = refused(capsys, exited)
    assert "global pax header" in err
    assert len(err.splitlines()) == 1


def test_a_tar_that_stops_at_a_damaged_header_cannot_be_answered(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """`tarfile` ends its reading without an error at a damaged header after the first block, so
    a member behind it reads as absent; npm's reader may go on past the damage."""
    whole = raw_tar({"package/dist/first.js": b"first", f"package/{PATH}": b"cookie"})
    damaged = whole[:1024] + b"\x01" * 512 + whole[1024:]

    with pytest.raises(SystemExit) as exited:
        script.members(damaged, [PATH])

    err = refused(capsys, exited)
    assert "end-of-archive" in err
    assert len(err.splitlines()) == 1


def test_a_tar_cut_before_its_end_blocks_cannot_be_answered(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    whole = raw_tar({f"package/{PATH}": b"cookie"})

    with pytest.raises(SystemExit) as exited:
        script.members(whole[:1024], [PATH])

    assert "end-of-archive" in refused(capsys, exited)


def test_a_tar_whose_reader_raises_a_value_error_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """CPython 3.10 raises ValueError, not TarError, on a malformed sparse map in a pax header."""

    def malformed(*_: object, **__: object) -> None:
        raise ValueError("invalid literal for int() with base 10")

    monkeypatch.setattr(tarfile, "open", malformed)

    with pytest.raises(SystemExit) as exited:
        script.members(b"", [PATH])

    assert "not a readable tar archive" in refused(capsys, exited)


def test_a_global_pax_header_that_renames_nothing_is_read(script: Any) -> None:
    raw = pax_tar({"comment": "packed by a tool"}, {f"package/{PATH}": b"cookie"})

    assert script.members(raw, [PATH]) == {PATH: b"cookie"}


def test_the_message_counts_the_members_and_names_none(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "UPSTREAM-NAME-91c"
    raw = raw_tar(
        {
            f"package/{PATH}": b"cookie",
            f"{marker}-one/x.mjs": b"1",
            f"{marker}-two/x.mjs": b"2",
            f"package/{marker}/../x.mjs": b"3",
        }
    )

    with pytest.raises(SystemExit) as exited:
        script.members(raw, [PATH])

    err = refused(capsys, exited)
    assert "3 members" in err
    assert marker not in err


def test_a_member_named_package_and_everything_under_it_is_accepted(script: Any) -> None:
    raw = raw_tar(
        {
            "package": ("dir", ""),
            f"package/{PATH}": b"cookie",
            "package/dist/other.js": b"other",
            "package/package.json": b"{}",
        }
    )

    assert script.members(raw, [PATH]) == {PATH: b"cookie"}


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "dir", "fifo"])
def test_a_watched_name_that_is_not_a_regular_file_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    raw = raw_tar({"package/dist/real.js": b"real", f"package/{PATH}": (kind, "dist/real.js")})

    with pytest.raises(SystemExit) as exited:
        script.members(raw, [PATH])

    err = refused(capsys, exited)
    assert "not a regular file" in err
    assert PATH in err


def test_a_watched_name_that_appears_twice_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as archive:
        for content in (b"first", b"second"):
            info = tarfile.TarInfo(f"package/{PATH}")
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))

    with pytest.raises(SystemExit) as exited:
        script.members(buffer.getvalue(), [PATH])

    assert "more than once" in refused(capsys, exited)


def test_a_member_of_exactly_the_size_cap_is_read(
    script: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = raw_tar({f"package/{PATH}": b"x" * 1000})
    monkeypatch.setattr(script, "MAX_MEMBER_BYTES", 1000)

    assert script.members(raw, [PATH]) == {PATH: b"x" * 1000}


def test_a_member_over_the_size_cap_is_refused_before_it_is_read(
    script: Any, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = raw_tar({f"package/{PATH}": b"x" * 1001})
    monkeypatch.setattr(script, "MAX_MEMBER_BYTES", 1000)

    with pytest.raises(SystemExit) as exited:
        script.members(raw, [PATH])

    err = refused(capsys, exited)
    assert "cap of 1000 bytes" in err
    assert PATH in err


def test_a_tar_that_cannot_be_read_is_refused(
    script: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exited:
        script.members(b"\x01" * 1024, [PATH])

    assert "tar" in refused(capsys, exited)


def test_members_never_extract_to_disk(
    script: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """Reading goes through `extractfile` into memory; every call that writes a file fails."""

    def refuse(*_: object, **__: object) -> None:
        raise AssertionError("a tar member was extracted to disk")

    for name in ("extract", "extractall", "makefile", "makelink", "makedir"):
        monkeypatch.setattr(tarfile.TarFile, name, refuse)
    monkeypatch.chdir(tmp_path)

    assert script.members(raw_tar({f"package/{PATH}": b"cookie"}), [PATH]) == {PATH: b"cookie"}
    assert list(tmp_path.iterdir()) == []
