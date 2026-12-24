"""A failed key-set fetch is said in the log whether or not a key set is left to serve.

While the set on hand still serves, the line says so. With none left (the first fetch failed, or
the set is past `max_stale`) every token is refused, and the line says that instead. Neither is
latched: one fetch is made at most every ten seconds, which is what bounds them, and a cancelled
fetch, which gives its ten seconds back, logs nothing.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager
from typing import Any

import anyio
import pytest
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    JwtVerifier,
    Session,
    SessionError,
    TransportResponse,
)
from fastapi_better_auth._internal.transport import (
    ContentEncodingRejected,
    ResponseTooLarge,
    TransportFailure,
)
from tests.emit_frames import function_of, is_library, traceback_frames
from tests.fakes import connection, resolver_of
from tests.jwks_fixtures import wind_jwks_clock
from tests.jwt_fixtures import KEY_SET, SIGNER
from tests.log_hygiene import (
    HOSTILE_NAMES,
    broken_log_filter,
    broken_log_handler,
    capturing,
    errors_in_flight,
    needles,
    rendered,
)
from tests.refusal_frames import holding
from tests.remote_outage import lines
from tests.tokens import ORIGIN, Clock, claims
from tests.transports import Answer, Reply, ScriptedTransport, json_reply

pytestmark = pytest.mark.anyio

ADDRESS = f"{ORIGIN}/api/auth/jwks"
NONE_LEFT = (
    f"jwks fetch failed for {ADDRESS} (%s) and no usable key set is on hand; every token is"
    " refused until a fetch succeeds"
)
SERVING = f"jwks refresh failed for {ADDRESS}; serving the key set on hand (%s)"
GOOD = json_reply(KEY_SET)
WINDOW = 10.0
STALE = 301.0
PAST_THE_BOUND = 86_401.0
PLANTED = "s3cret-text-of-a-custom-transport"


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return wind_jwks_clock(monkeypatch)


class Deployment:
    """A `JwtVerifier` behind a `BetterAuth`, asked with a token its key set verifies."""

    def __init__(self, transport: Any) -> None:
        self.transport = transport
        self.token = SIGNER.sign(claims())
        verifier = JwtVerifier(base_url=ORIGIN, transport=transport)
        self._resolve = resolver_of(BetterAuth(verifiers=[verifier]).current_session())

    def presented(self) -> HTTPConnection:
        return connection(authorization=f"Bearer {self.token}")

    async def ask(self, asking: HTTPConnection | None = None) -> Session[Any]:
        session = await self._resolve(self.presented() if asking is None else asking)
        assert session is not None
        return session

    async def refused(self, asking: HTTPConnection | None = None) -> SessionError:
        try:
            await self.ask(asking)
        except SessionError as refusal:
            return refusal
        raise AssertionError("the token was not refused")


def keys(*entries: dict[str, Any]) -> Reply:
    return json_reply({"keys": list(entries)})


JWK = dict(SIGNER.jwk)
CAUSES: dict[str, tuple[Answer, str, str]] = {
    "a client error": (OSError("gone"), "OSError", f"jwks fetch failed [OSError] {ADDRESS}"),
    "a timeout": (TimeoutError(), "TimeoutError", f"jwks fetch failed [TimeoutError] {ADDRESS}"),
    "over the cap": (
        ResponseTooLarge(max_bytes=9),
        "ResponseTooLarge",
        f"jwks fetch failed [ResponseTooLarge] {ADDRESS}",
    ),
    "an encoding": (
        ContentEncodingRejected(encoding=PLANTED),
        "ContentEncodingRejected",
        f"jwks fetch failed [ContentEncodingRejected] {ADDRESS}",
    ),
    "a custom transport's text": (
        TransportFailure(reason=f"[{PLANTED}] x"),
        "TransportFailure",
        f"jwks fetch failed [TransportFailure] {ADDRESS}",
    ),
    "a custom transport's refusal": (
        AuthServiceUnavailable(reason=PLANTED),
        "AuthServiceUnavailable",
        PLANTED,
    ),
    "a 404": (Reply(b"", status=404), "it answered 404", f"jwks answered 404 from {ADDRESS}"),
    "a page": (
        Reply(b"x", content_type=PLANTED),
        "it is not served as JSON",
        f"jwks at {ADDRESS} is unusable: it is served as {PLANTED}, not JSON",
    ),
    "a broken body": (
        Reply(b"{"),
        "it is not JSON",
        f"jwks at {ADDRESS} is unusable: it is not JSON",
    ),
    "a list": (
        Reply(b"[]"),
        "it is not a JSON object",
        f"jwks at {ADDRESS} is unusable: it is not a JSON object",
    ),
    "no list of keys": (
        json_reply({}),
        "its 'keys' member is not a list",
        f"jwks at {ADDRESS} is unusable: its 'keys' member is not a list",
    ),
    "too many keys": (
        keys(*[JWK] * 33),
        "it carries 33 keys, over the 32 cap",
        f"jwks at {ADDRESS} is unusable: it carries 33 keys, over the 32 cap",
    ),
    "a key that is no object": (
        json_reply({"keys": [1]}),
        "one of its keys is not an object",
        f"jwks at {ADDRESS} is unusable: one of its keys is not an object",
    ),
    "a key with no kid": (
        keys({**JWK, "kid": ""}),
        "one of its keys has no usable 'kid'",
        f"jwks at {ADDRESS} is unusable: one of its keys has no usable 'kid'",
    ),
    "a key with no alg": (
        keys({**JWK, "kid": PLANTED, "alg": None}),
        "one of its keys declares no 'alg'",
        f"jwks at {ADDRESS} is unusable: key {PLANTED} declares no 'alg'",
    ),
    "no key that loads": (
        keys({**JWK, "x": "AA"}),
        "no key loaded; 1 did not load",
        f"jwks at {ADDRESS} is unusable: no key loaded; 1 did not load",
    ),
}
"""Every way a fetch fails: the answer, the cause the line names, the refusal's reason."""


def about_the_fetch(records: list[logging.LogRecord]) -> list[str]:
    """Without the line a key that will not load has of its own."""
    return [line for line in lines(records) if not line.startswith("jwks key ")]


@pytest.mark.parametrize("label", list(CAUSES))
async def test_a_first_fetch_that_fails_says_that_every_token_is_refused(
    label: str, clock: Clock, records: list[logging.LogRecord]
) -> None:
    answer, cause, reason = CAUSES[label]
    deployment = Deployment(ScriptedTransport(answer))

    refusal = await deployment.refused()

    assert (type(refusal), refusal.reason) == (AuthServiceUnavailable, reason)
    assert about_the_fetch(records) == [NONE_LEFT % cause]
    assert PLANTED not in rendered(records)


@pytest.mark.parametrize("label", list(CAUSES))
async def test_a_refresh_that_fails_names_its_cause_and_serves(
    label: str, clock: Clock, records: list[logging.LogRecord]
) -> None:
    answer, cause, _ = CAUSES[label]
    deployment = Deployment(ScriptedTransport(GOOD, answer))

    await deployment.ask()
    clock.advance(STALE)
    await deployment.ask()

    assert about_the_fetch(records) == [SERVING % cause]
    assert PLANTED not in rendered(records)


@pytest.mark.parametrize("name", HOSTILE_NAMES.values(), ids=HOSTILE_NAMES)
async def test_a_class_name_that_is_no_plain_label_is_not_printed(
    name: str, clock: Clock, records: list[logging.LogRecord]
) -> None:
    broken = type(name, (Exception,), {})()
    without, serving = (
        Deployment(ScriptedTransport(broken)),
        Deployment(ScriptedTransport(GOOD, broken)),
    )

    refusal = await without.refused()
    await serving.ask()
    clock.advance(STALE)
    await serving.ask()

    assert refusal.reason == f"jwks fetch failed [<redacted>] {ADDRESS}"
    assert lines(records) == [NONE_LEFT % "<redacted>", SERVING % "<redacted>"]


@pytest.mark.parametrize("held", [False, True], ids=["with no set", "with a set on hand"])
@pytest.mark.parametrize("label", ["a client error", "a custom transport's refusal", "a 404"])
async def test_no_error_is_in_flight_while_the_line_is_logged(
    label: str, held: bool, clock: Clock
) -> None:
    """A custom transport's own refusal can lead to whatever its author linked to it, so the line
    waits until it has been let go."""
    answer = CAUSES[label][0]
    deployment = Deployment(ScriptedTransport(GOOD, answer) if held else ScriptedTransport(answer))
    if held:
        await deployment.ask()
        clock.advance(STALE)

    with errors_in_flight() as seen:
        if held:
            await deployment.ask()
        else:
            await deployment.refused()

    assert seen == [None]


async def test_a_custom_transports_own_refusal_leaves_as_it_was_made(clock: Clock) -> None:
    """The same object, with the links its author gave it, and no frame of this package keeps it
    or the token once it has left."""
    own = AuthServiceUnavailable(reason="the relay is down")
    cause, context = OSError("the cause"), OSError("the context")
    own.__cause__, own.__context__ = cause, context
    transport = ScriptedTransport(own)
    deployment = Deployment(transport)
    asking = deployment.presented()

    refusal = await deployment.refused(asking)

    assert refusal is own
    assert (refusal.__cause__, refusal.__context__) == (cause, context)
    assert own_locals_naming(refusal) == []
    ignore = [deployment, asking]
    assert [holding(refusal, each, ignore=ignore) for each in needles(deployment.token)] == [
        [] for _ in needles(deployment.token)
    ]


def own_locals_naming(error: BaseException) -> list[str]:
    """Every local of a frame of this package on `error`'s traceback that is `error` itself."""
    return [
        f"{function_of(frame)}.{local}"
        for frame in traceback_frames(error)
        if is_library(frame)
        for local, value in frame.f_locals.items()
        if value is error
    ]


async def test_a_refusal_keeps_the_window_and_a_cancelled_fetch_gives_it_back(
    clock: Clock,
) -> None:
    refusing = Deployment(ScriptedTransport(AuthServiceUnavailable(reason="down")))
    for _ in range(3):
        await refusing.refused()
    assert refusing.transport.calls == 1, "a refusal did not keep its window"

    hanging = Deployment(Hanging())
    for _ in range(3):
        async with anyio.create_task_group() as group:
            group.start_soon(hanging.ask)
            await anyio.wait_all_tasks_blocked()
            group.cancel_scope.cancel()
    assert hanging.transport.calls == 3, "a cancelled fetch kept its window"


async def test_the_line_goes_on_past_the_bound(
    clock: Clock, records: list[logging.LogRecord]
) -> None:
    """The set on hand serves for a day and then no longer. The line changes and does not stop."""
    deployment = Deployment(ScriptedTransport(GOOD, OSError()))
    await deployment.ask()

    clock.advance(STALE)
    await deployment.ask()
    clock.advance(PAST_THE_BOUND)
    for _ in range(3):
        await deployment.refused()
        await deployment.refused()
        clock.advance(WINDOW)

    assert lines(records) == [SERVING % "OSError"] + [NONE_LEFT % "OSError"] * 3


async def test_a_hundred_tokens_in_one_window_are_one_line(
    clock: Clock, records: list[logging.LogRecord]
) -> None:
    deployment = Deployment(ScriptedTransport(OSError()))

    refusals = [await deployment.refused() for _ in range(100)]

    assert deployment.transport.calls == 1
    assert refusals[-1].reason.startswith("no fresh key set for")
    assert lines(records) == [NONE_LEFT % "OSError"]


async def test_a_cause_is_never_the_one_of_the_fetch_before(
    clock: Clock, records: list[logging.LogRecord]
) -> None:
    refusing = AuthServiceUnavailable(reason=PLANTED)
    deployment = Deployment(ScriptedTransport(Reply(b"", status=500), refusing))

    await deployment.refused()
    clock.advance(WINDOW)
    await deployment.refused()

    assert lines(records) == [
        NONE_LEFT % "it answered 500",
        NONE_LEFT % "AuthServiceUnavailable",
    ]


class Hanging:
    """Never answers: the request that asked is cancelled while it waits."""

    def __init__(self) -> None:
        self.calls = 0

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int
    ) -> TransportResponse:
        self.calls += 1
        await anyio.sleep_forever()
        raise AssertionError  # pragma: no cover

    async def post(self, *args: Any, **kwargs: Any) -> TransportResponse:
        raise AssertionError("a key set is fetched with GET")  # pragma: no cover


async def test_a_hundred_cancelled_fetches_log_nothing(
    clock: Clock, records: list[logging.LogRecord]
) -> None:
    """Each gives its window back, so each is followed by another at once: a line for each would
    be a line for each request."""
    deployment = Deployment(Hanging())

    for _ in range(100):
        async with anyio.create_task_group() as group:
            group.start_soon(deployment.ask)
            await anyio.wait_all_tasks_blocked()
            group.cancel_scope.cancel()

    assert deployment.transport.calls == 100
    assert lines(records) == []


async def test_a_fetch_that_works_logs_nothing(
    clock: Clock, records: list[logging.LogRecord]
) -> None:
    await Deployment(ScriptedTransport(GOOD)).ask()

    assert lines(records) == []


class TextForAStatus(ScriptedTransport):
    """A custom transport whose response has text where the status number belongs."""

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int
    ) -> TransportResponse:
        status: Any = PLANTED
        return TransportResponse(status_code=status, headers={}, content=b"")


async def test_a_status_that_is_no_number_is_not_printed(
    clock: Clock, records: list[logging.LogRecord]
) -> None:
    await Deployment(TextForAStatus(GOOD)).refused()

    assert lines(records) == [NONE_LEFT % "it answered <redacted>"]


BROKEN_LOGS: dict[str, Callable[[], AbstractContextManager[None]]] = {
    "filter": broken_log_filter,
    "handler": broken_log_handler,
}


@pytest.mark.parametrize("broken", list(BROKEN_LOGS))
async def test_a_log_that_raises_leaves_the_same_refusal(broken: str, clock: Clock) -> None:
    deployment = Deployment(ScriptedTransport(OSError("gone")))
    asking = deployment.presented()

    with BROKEN_LOGS[broken]():
        refusal = await deployment.refused(asking)

    assert type(refusal) is AuthServiceUnavailable
    assert refusal.reason == f"jwks fetch failed [OSError] {ADDRESS}"
    assert (refusal.__cause__, refusal.__context__) == (None, None)
    held = {
        where
        for needle in needles(deployment.token)
        for where in holding(refusal, needle, ignore=[deployment, asking])
    }
    assert held == set()


@pytest.mark.parametrize("broken", list(BROKEN_LOGS))
async def test_a_log_that_raises_does_not_stop_the_set_on_hand_from_serving(
    broken: str, clock: Clock
) -> None:
    deployment = Deployment(ScriptedTransport(GOOD, OSError()))
    await deployment.ask()
    clock.advance(STALE)

    with BROKEN_LOGS[broken]():
        session = await deployment.ask()

    assert session.user.id == claims()["sub"]
