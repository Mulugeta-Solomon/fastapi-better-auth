"""How the daily watch reads the npm registry: through the same reading layer as the file check.

`.github/scripts/upstream_release_watch.py` reads the `better-auth` packument with
`upstream_files.Registry(fetch).document`, where `fetch` is `upstream_files.fetch_bytes` carrying
the watch's own `--timeout` and `--attempts`. So the watch inherits every limit that layer holds:
https on the registry's host only, no redirect followed, a cap on the body, an HTTP error closed
once its status is read, a body that is not a JSON object refused, and a generic client name.

The network is an `Opener` handed to `main`, as in `test_upstream_files_fetch.py`; the tests that
leave it out replace `upstream_files.OPENER`. Nothing here reaches the network: `urlopen`, which
follows redirects and is what the watch used to call, fails the test that reaches it.
"""

from __future__ import annotations

import datetime as dt
import http.client
import io
import json
import pathlib
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any, Protocol, cast

import pytest

from tests.script_loader import load_script_module

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 11, 30, 0, 43, 26, tzinfo=UTC)
SCHEDULE = "37 18 * * *"
URL = "https://registry.npmjs.org/better-auth"
PACKUMENT: dict[str, Any] = {
    "dist-tags": {"latest": "1.7.29", "release-1.6": "1.6.35", "beta": "1.8.0-beta.12"},
    "time": {
        "1.7.29": "2026-11-28T16:30:57.817Z",
        "1.6.35": "2026-11-19T11:01:35.550Z",
        "1.8.0-beta.12": "2026-11-28T18:14:23.944Z",
    },
}


ANSWER = "should-run=true\nreleased=beta=1.8.0-beta.12\nat=2026-11-30T00:43:26Z\n"
"""What the watch emits for PACKUMENT at NOW: beta was published inside the window, and the
answer is stamped with NOW, last."""


class Watch(Protocol):
    def main(
        self,
        argv: Sequence[str] | None = None,
        clock: Callable[[], dt.datetime] | None = None,
        opener: Any = None,
        sleep: Callable[[float], None] = ...,
    ) -> int: ...

    def parse(self, argv: Sequence[str] | None) -> Any: ...


class Opener:
    """Stands in for urllib's opener: each `open` takes the next outcome."""

    def __init__(self, outcomes: Sequence[bytes | BaseException]) -> None:
        self.outcomes = list(outcomes)
        self.seen: list[tuple[urllib.request.Request, float]] = []

    def open(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        self.seen.append((request, timeout))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return io.BytesIO(outcome)


@pytest.fixture(scope="module")
def watch() -> Watch:
    load_script_module("upstream_files")  # imported by the watch's `main`, by bare name
    return cast(Watch, load_script_module("upstream_release_watch"))


@pytest.fixture(scope="module")
def files() -> Any:
    return load_script_module("upstream_files")


@pytest.fixture(autouse=True)
def no_ambient_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: object, **__: object) -> None:
        raise AssertionError(
            "the watch read through urllib.request.urlopen, which follows redirects"
        )

    monkeypatch.setattr(urllib.request, "urlopen", refuse)


@pytest.fixture
def output(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    destination = tmp_path / "output"
    destination.touch()
    monkeypatch.setenv("GITHUB_OUTPUT", str(destination))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    return destination


def no_sleep(_: float) -> None:
    return None


def body(document: object = PACKUMENT) -> bytes:
    return json.dumps(document).encode("utf-8")


def run(watch: Watch, opener: Opener, *extra: str) -> int:
    argv = ["--schedule", SCHEDULE, "--attempts", "1", "--timeout", "5", *extra]
    return watch.main(argv, clock=lambda: NOW, opener=opener, sleep=no_sleep)


def refusal(capsys: pytest.CaptureFixture[str], exited: pytest.ExceptionInfo[SystemExit]) -> str:
    """The one `::error::` line a refusal prints, and nothing on stdout."""
    assert exited.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("::error::")
    assert len(captured.err.splitlines()) == 1
    return captured.err


# --- the reading layer is the file check's ----------------------------------------------------


def test_the_watch_reads_through_the_registry_opener_that_follows_no_redirect(
    watch: Watch, files: Any, output: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no opener given, the read goes through `upstream_files.OPENER`, whose redirect handler
    refuses every 30x (held by `test_the_default_opener_follows_no_redirect`)."""
    registry = Opener([body()])
    monkeypatch.setattr(files, "OPENER", registry)
    argv = ["--schedule", SCHEDULE, "--attempts", "1"]

    assert watch.main(argv, clock=lambda: NOW) == 0

    ((request, _),) = registry.seen
    assert request.full_url == URL
    assert output.read_text(encoding="utf-8") == ANSWER


def test_a_redirect_is_a_failed_read_retried_like_any_http_error(
    watch: Watch, output: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    found = urllib.error.HTTPError(URL, 302, "Found", http.client.HTTPMessage(), None)
    registry = Opener([found, found, found])

    with pytest.raises(SystemExit) as exited:
        watch.main(
            ["--schedule", SCHEDULE, "--attempts", "3"],
            clock=lambda: NOW,
            opener=registry,
            sleep=no_sleep,
        )

    err = refusal(capsys, exited)
    assert "HTTP 302" in err
    assert "3 attempts" in err
    assert len(registry.seen) == 3
    assert output.read_text(encoding="utf-8") == ""


def test_a_body_over_the_packument_cap_fails_loudly_and_is_not_retried(
    watch: Watch,
    files: Any,
    output: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(files, "MAX_PACKUMENT_BYTES", 100)
    registry = Opener([b" " * 101 + body()] * 3)

    with pytest.raises(SystemExit) as exited:
        watch.main(
            ["--schedule", SCHEDULE, "--attempts", "3"],
            clock=lambda: NOW,
            opener=registry,
            sleep=no_sleep,
        )

    assert "cap of 100 bytes" in refusal(capsys, exited)
    assert len(registry.seen) == 1
    assert output.read_text(encoding="utf-8") == ""


def test_a_body_of_exactly_the_cap_is_read(
    watch: Watch, files: Any, output: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = body()
    monkeypatch.setattr(files, "MAX_PACKUMENT_BYTES", len(text))

    assert run(watch, Opener([text])) == 0

    assert output.read_text(encoding="utf-8") == ANSWER


def test_the_request_names_the_generic_client_and_the_project_nowhere(
    watch: Watch, files: Any, output: pathlib.Path
) -> None:
    registry = Opener([body()])

    assert run(watch, registry) == 0

    ((request, _),) = registry.seen
    agent = request.get_header("User-agent")
    assert agent == files.USER_AGENT
    for header, value in request.header_items():
        for named in ("fastapi", "bridge", "canary", "sora", "mulugeta"):
            assert named not in value.lower(), (header, named)
    assert not hasattr(watch, "USER_AGENT"), "the watch has no client name of its own"


def test_an_http_error_is_closed_once_its_status_is_read(
    watch: Watch, output: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The error holds the response; left open it is released only when collected, which Python
    3.15 reports as a ResourceWarning and this repository's tests treat as an error."""
    held = io.BytesIO(b"busy")
    unavailable = urllib.error.HTTPError(
        URL, 503, "Service Unavailable", http.client.HTTPMessage(), held
    )

    with pytest.raises(SystemExit) as exited:
        run(watch, Opener([unavailable]))

    assert "HTTP 503" in refusal(capsys, exited)
    assert held.closed


def test_the_watchs_timeout_and_attempts_reach_the_read(
    watch: Watch, output: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = Opener([urllib.error.URLError("down")] * 2)
    slept: list[float] = []

    with pytest.raises(SystemExit) as exited:
        watch.main(
            ["--schedule", SCHEDULE, "--attempts", "2", "--timeout", "7"],
            clock=lambda: NOW,
            opener=registry,
            sleep=slept.append,
        )

    assert "2 attempts" in refusal(capsys, exited)
    assert [timeout for _, timeout in registry.seen] == [7.0, 7.0]
    assert len(slept) == 1


@pytest.mark.parametrize(
    "payload",
    [b"[]", b'"text"', b"null", b"42", b"<html>rate limited</html>", b""],
    ids=["list", "string", "null", "number", "html", "empty"],
)
def test_a_body_that_is_not_a_json_object_is_refused_in_one_line(
    watch: Watch, output: pathlib.Path, capsys: pytest.CaptureFixture[str], payload: bytes
) -> None:
    with pytest.raises(SystemExit) as exited:
        run(watch, Opener([payload]))

    refusal(capsys, exited)
    assert output.read_text(encoding="utf-8") == ""


@pytest.mark.reaches_recursion_limit
def test_a_deeply_nested_body_is_refused_in_one_line(
    watch: Watch, output: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The refusal is held, not its wording: Python 3.14 and later parse the nested body without
    a `RecursionError`, so the message is "not a JSON object" there and "not JSON" before. The
    marker pauses the collector while the parser is at the limit (`tests/recursion_limit.py`)."""
    with pytest.raises(SystemExit) as exited:
        run(watch, Opener([b"[" * 100_000]))

    refusal(capsys, exited)
    assert output.read_text(encoding="utf-8") == ""


# --- the packument's address is not an argument ------------------------------------------------


def test_the_registry_address_is_not_an_argument(
    watch: Watch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only `registry.npmjs.org` is read; `canary.yml` passes `--schedule` and nothing else."""
    with pytest.raises(SystemExit) as exited:
        watch.parse(["--url", "https://registry.npmjs.org/better-auth", "--schedule", SCHEDULE])

    assert exited.value.code == 2
    assert "--url" in capsys.readouterr().err
    assert not hasattr(watch, "REGISTRY_URL")
