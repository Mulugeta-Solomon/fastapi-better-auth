"""The signed cookie the readiness probe makes up is held like a real one: in no frame, no line.

It names no session, but it is signed with the deployment's own secret, so it follows the rules of
a cookie a request carried (D-094). Each row makes the third request end in another way and walks
what leaves: every frame of the exception, its text and every line that was logged. The token is
planted through `_made_up_token`, so the value is known.

The recording transport is handed the cookie, and a row's error is raised in the transport's own
frame, so both are ignored: what is looked at is this library's.
"""

from __future__ import annotations

import contextlib
import logging
import urllib.parse
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import anyio
import pytest

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    ConfigurationError,
    CsrfDisabled,
    RemoteVerifier,
)
from fastapi_better_auth._internal import remote_probe, signing
from tests.deadlines import until
from tests.emit_frames import library_frames
from tests.fakes import resolver_of
from tests.log_hygiene import capturing, interrupted_log
from tests.refusal_frames import holding
from tests.remote_fixtures import COOKIE_NAME, ORIGIN, SECRET, SECRET_VALUE, sign, with_cookie
from tests.test_refusal_clock_contained import leaked_into, rendered
from tests.transports import Reply

pytestmark = pytest.mark.anyio

PLANTED = "Pk7Wq2Zt9Lm4Xc6Vb1Nd8Hs3Jf5Rg0Ty"
SIGNED = sign(PLANTED)
NEEDLES = {
    "token": PLANTED,
    "signature": SIGNED.rpartition(".")[2],
    "encoded": urllib.parse.quote(SIGNED, safe=""),
    "secret": SECRET_VALUE,
}
CONTROL = "remote_probe.py:_prove_the_control"
NULL = Reply(b"null")
ECHOED = Reply(
    SIGNED.encode(),
    status=401,
    headers=(("set-cookie", f"{COOKIE_NAME}={SIGNED}, {PLANTED}=1"),),
)
"""An answer that sends the cookie back, in its body, as a value and as a name."""


class Interrupted(BaseException):
    """No `Exception`: what a cancellation or `Ctrl-C` is to the code that it passes through."""


class Upstream:
    """Answers `200 null` until the signed cookie comes, and that as the row says."""

    def __init__(self, control: Reply | BaseException | None) -> None:
        self._control = control
        self.controls = 0

    async def get(self, url: str, *, headers: Any = None, max_bytes: int) -> Any:
        if "cookie" not in headers:
            return NULL.response()
        self.controls += 1
        del headers
        if self._control is None:
            await anyio.sleep_forever()
        if isinstance(self._control, BaseException):
            raise self._control
        assert isinstance(self._control, Reply)
        return self._control.response()

    async def post(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("get-session is a GET")  # pragma: no cover


@dataclass(frozen=True)
class Row:
    control: Callable[[], Reply | BaseException]
    leaves: type[BaseException]
    interrupted: bool = False


ROWS: dict[str, Row] = {
    "not cleared": Row(lambda: NULL, ConfigurationError),
    "a 401 that sends it back": Row(lambda: ECHOED, ConfigurationError),
    "a 503 that sends it back": Row(
        lambda: Reply(SIGNED.encode(), status=503, headers=ECHOED.headers), AuthServiceUnavailable
    ),
    "a timeout": Row(TimeoutError, AuthServiceUnavailable),
    "an error of the client": Row(lambda: OSError("no route"), AuthServiceUnavailable),
    "an error that quotes it": Row(lambda: OSError(f"cookie: {SIGNED}"), AuthServiceUnavailable),
    "a memory failure": Row(MemoryError, AuthServiceUnavailable),
    "an interrupt": Row(Interrupted, Interrupted),
    "an interrupt at the line of a 503": Row(
        lambda: Reply(b"", status=503), KeyboardInterrupt, interrupted=True
    ),
}


@pytest.fixture(autouse=True)
def planted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remote_probe, "_made_up_token", lambda: PLANTED)


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def built(upstream: Upstream) -> RemoteVerifier:
    return RemoteVerifier(
        base_url=ORIGIN,
        transport=upstream,
        csrf=CsrfDisabled(reason="these rows are about the probe's own request"),
        secret=SECRET,
        secure_cookies=False,
        refuse_unsigned_bearer=True,
    )


async def asked(entry: str, verifier: RemoteVerifier) -> None:
    if entry == "a request":
        await resolver_of(BetterAuth(verifiers=[verifier]).current_session())(with_cookie())
    else:
        await getattr(verifier, entry)()


def held(exc: BaseException, ignore: list[object]) -> dict[str, list[str]]:
    """Each needle's holders by name, never a value. This library's frames and errors only."""
    found = {name: holding(exc, needle, ignore=ignore) for name, needle in NEEDLES.items()}
    return {name: where for name, where in found.items() if where}


@pytest.mark.parametrize(
    ("label", "entry"),
    [
        (label, entry)
        for label, row in ROWS.items()
        for entry in ("a request", "prepare", "probe")
        # `probe()` hands its caller the refusal and writes no line to interrupt.
        if not (row.interrupted and entry == "probe")
    ],
)
async def test_the_signed_cookie_is_in_no_frame_and_no_line(
    label: str, entry: str, records: list[logging.LogRecord]
) -> None:
    row = ROWS[label]
    upstream = Upstream(row.control())
    leaves = row.leaves
    if entry == "prepare" and leaves is AuthServiceUnavailable:
        leaves = ConfigurationError
    interrupting = interrupted_log() if row.interrupted else contextlib.nullcontext()

    with interrupting, pytest.raises(BaseException) as caught:
        await asked(entry, built(upstream))

    assert type(caught.value) is leaves
    assert upstream.controls == 1, "the row did not reach the signed cookie"
    # `SECRET` is the test's own, and hands its value out through one door only.
    assert held(caught.value, [upstream, SECRET]) == {}
    assert leaked_into(rendered(records), NEEDLES) == []


async def test_a_cancelled_request_leaves_it_in_no_frame() -> None:
    upstream = Upstream(None)
    verifier = built(upstream)
    left: list[BaseException] = []

    async def ask() -> None:
        try:
            await verifier.probe()
        except BaseException as exc:
            left.append(exc)
            raise

    async with anyio.create_task_group() as group:
        group.start_soon(ask)
        await until(lambda: upstream.controls == 1)
        group.cancel_scope.cancel()

    [cancelled] = left
    assert CONTROL in library_frames(cancelled), "the cancellation did not pass the control"
    assert held(cancelled, [upstream, SECRET]) == {}


async def test_a_failure_to_sign_leaves_it_in_no_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    """No `MemoryError`: `probe()` cuts the traceback of one, and there would be no frame to walk."""

    def broken(*_args: object) -> bytes:
        del _args
        raise RuntimeError("broke")

    monkeypatch.setattr(signing, "base64", type("Base64", (), {"b64encode": staticmethod(broken)}))
    upstream = Upstream(NULL)

    with pytest.raises(RuntimeError) as caught:
        await built(upstream).probe()

    assert upstream.controls == 0
    assert {"signing.py:signed_cookie_value", CONTROL} <= set(library_frames(caught.value))
    assert held(caught.value, [upstream, SECRET]) == {}


@pytest.mark.parametrize("reading", ["the bare answer", "the answer to the signed cookie"])
async def test_a_failure_to_read_an_answer_leaves_it_in_no_frame(
    reading: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each answer is held by one function while its cookies are read. No `MemoryError`, as above."""
    passes = {"the bare answer": 0, "the answer to the signed cookie": 2}[reading]
    asked_of: list[object] = []

    def broken(header: object) -> frozenset[bytes]:
        asked_of.append(None)
        del header
        if len(asked_of) > passes:
            raise RuntimeError("broke")
        return frozenset()

    monkeypatch.setattr(remote_probe, "set_cookie_marks", broken)
    upstream = EchoesAlways(ECHOED if passes else None)

    with pytest.raises(RuntimeError) as caught:
        await built(upstream).probe()

    assert "remote_probe.py:_read" in library_frames(caught.value)
    assert held(caught.value, [upstream, SECRET]) == {}


class EchoesAlways(Upstream):
    """Sets a cookie that names the token on its bare answer too."""

    async def get(self, url: str, *, headers: Any = None, max_bytes: int) -> Any:
        if "cookie" in headers:
            return await super().get(url, headers=headers, max_bytes=max_bytes)
        return Reply(b"null", headers=ECHOED.headers).response()
