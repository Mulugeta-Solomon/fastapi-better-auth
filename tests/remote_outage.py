"""Shared by the suites about the line `RemoteVerifier` logs when get-session cannot be used.

`Upstream` answers the three requests a verifier makes, each from its own field, so one test can
move the readiness probe, the bearer rung and the real call apart. `Deployment` puts a verifier
built through its public constructor behind a `BetterAuth`, and asks through the resolver FastAPI
awaits. `KINDS` is every way a call fails that is logged, with the words the line has for it and
the `reason` of the refusal beside it.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncGenerator, Mapping
from dataclasses import dataclass
from typing import Any

import anyio
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    BetterAuth,
    CsrfDisabled,
    RemoteVerifier,
    Session,
    SessionError,
    TransportResponse,
)
from fastapi_better_auth._internal.transport import ContentEncodingRejected, ResponseTooLarge
from tests.fakes import resolver_of
from tests.log_hygiene import LIBRARY_LOGGER
from tests.remote_fixtures import (
    COOKIE_NAME,
    COOKIE_VALUE,
    ORIGIN,
    TOKEN,
    URI,
    document,
    request,
    with_cookie,
)
from tests.tokens import Clock
from tests.transports import Answer, Reply, json_reply

NULL = Reply(b"null")
SESSION = json_reply(document())
BROKEN = Reply(b"", status=500)

LINE = (
    f"get-session at {URI} could not be used: %s. Every request that meets this is refused as"
    " AuthServiceUnavailable. The same cause is logged again only after a call has completed, and"
    " no more than once in 60 seconds."
)
MORE = (
    f"get-session at {URI} could not be used in more than 8 distinct ways. Further causes are not"
    " logged until a call has completed and 60 seconds have passed."
)
NEEDLES = (TOKEN, COOKIE_VALUE, COOKIE_VALUE.rpartition(".")[2])


@dataclass(frozen=True)
class Kind:
    """One way a call fails: what upstream does, what the line calls it, what the refusal says."""

    answer: Answer
    said: str
    reason: str


KINDS: dict[str, Kind] = {
    "a timeout": Kind(TimeoutError("slow"), "it timed out", f"get-session timed out [{URI}]"),
    "over the cap": Kind(
        ResponseTooLarge(max_bytes=65536),
        "its answer is over the byte cap",
        "get-session body exceeded the 65536-byte cap",
    ),
    "an encoding": Kind(
        ContentEncodingRejected(encoding="gzip"),
        "its answer has a content encoding",
        "get-session applied a content encoding after identity was requested",
    ),
    "a client error": Kind(
        OSError("no route"),
        "the fetch failed (OSError)",
        f"get-session fetch failed [OSError] {URI}",
    ),
    "a 500": Kind(BROKEN, "it answered 500", f"get-session answered 500 from {URI}"),
    "a 401": Kind(
        Reply(b"", status=401), "it answered 401", f"get-session answered 401 from {URI}"
    ),
    "a 404": Kind(
        Reply(b"", status=404),
        "it answered 404",
        f"get-session answered 404 at {URI}; check base_path=",
    ),
    "a redirect": Kind(
        Reply(b"", status=302),
        "it answered 302",
        f"get-session answered 302 from {URI}; redirects are never followed",
    ),
    "a page": Kind(
        Reply(b"<html/>", content_type="text/html"),
        "its answer is not served as JSON",
        f"get-session at {URI} is served as <redacted>, not JSON",
    ),
    "a broken body": Kind(
        Reply(b"{"),
        "its answer is not JSON",
        f"get-session at {URI} is unusable: it is not JSON",
    ),
    "a list": Kind(
        Reply(b"[]"),
        "its answer is not a JSON object",
        f"get-session at {URI} is unusable: it is not a JSON object",
    ),
    "another document": Kind(
        json_reply({"session": {}, "user": 3}),
        "its answer is not a session this library can read",
        f"get-session at {URI} answered a document this bridge cannot read",
    ),
}
"""Every failure of the real call but the full queue, which no answer makes."""

PROBE_KINDS: dict[str, Kind] = {
    "a timeout": Kind(
        TimeoutError("slow"),
        "the readiness probe timed out",
        f"get-session readiness probe timed out [{URI}]",
    ),
    "over the cap": Kind(
        ResponseTooLarge(max_bytes=65536),
        "the readiness probe's answer is over the byte cap",
        "get-session readiness probe answered a body over the 65536-byte cap",
    ),
    "an encoding": Kind(
        ContentEncodingRejected(encoding="gzip"),
        "the readiness probe's answer has a content encoding",
        "get-session readiness probe answered a content encoding after identity",
    ),
    "a client error": Kind(
        OSError("no route"),
        "the readiness probe could not reach it (OSError)",
        f"get-session readiness probe could not reach [OSError] {URI}",
    ),
}


class Upstream:
    """An auth server whose answer to the bare probe, the bearer rung and the call are separate."""

    def __init__(self, answer: Answer = SESSION, *, probe: Answer = NULL) -> None:
        self.answer = answer
        self.probe = probe
        self.bearer: Answer = NULL
        self.probes = 0
        self.calls = 0

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int
    ) -> TransportResponse:
        sent = headers or {}
        if "cookie" in sent:
            self.calls += 1
            answer = self.answer
        elif "authorization" in sent:
            answer = self.bearer
        else:
            self.probes += 1
            answer = self.probe
        if isinstance(answer, BaseException):
            raise answer
        return answer.response()

    async def post(self, *args: Any, **kwargs: Any) -> TransportResponse:
        raise AssertionError("get-session is a GET")  # pragma: no cover


class Deployment:
    """One `RemoteVerifier` over `upstream`, asked the way FastAPI asks it."""

    def __init__(self, upstream: Any, **settings: Any) -> None:
        self.clock = Clock()
        settings.setdefault("clock", self.clock)
        settings.setdefault("csrf", CsrfDisabled(reason="these rows are about what is logged"))
        self.upstream = upstream
        self.verifier = RemoteVerifier(
            base_url=ORIGIN, transport=upstream, secure_cookies=False, **settings
        )
        self._resolve = resolver_of(BetterAuth(verifiers=[self.verifier]).current_session())

    async def ask(self, connection: HTTPConnection | None = None) -> Session[Any]:
        session = await self._resolve(with_cookie() if connection is None else connection)
        assert session is not None
        return session

    async def refused(self, connection: HTTPConnection | None = None) -> SessionError:
        try:
            await self.ask(connection)
        except SessionError as refusal:
            return refusal
        raise AssertionError("the request was not refused")

    async def completes(self) -> None:
        """One call that completes, whatever upstream was told to answer the others."""
        held, self.upstream.answer = self.upstream.answer, SESSION
        try:
            await self.ask()
        finally:
            self.upstream.answer = held


QUEUE_REASON = "get-session outbound queue saturated after 0.1s"


class Slow(Upstream):
    """An auth server that has the request and does not answer it until `gate` opens."""

    def __init__(self) -> None:
        super().__init__()
        self.gate = anyio.Event()

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int
    ) -> TransportResponse:
        answer = await super().get(url, headers=headers, max_bytes=max_bytes)
        if self.calls:
            await self.gate.wait()
        return answer


@contextlib.asynccontextmanager
async def a_full_queue(queue_timeout: float = 0.1) -> AsyncGenerator[Deployment, None]:
    """A deployment whose one outbound slot is taken, by a request that waits for upstream."""
    upstream = Slow()
    deployment = Deployment(upstream, concurrency=1, queue_timeout=queue_timeout)
    async with anyio.create_task_group() as group:
        group.start_soon(deployment.ask)
        await anyio.wait_all_tasks_blocked()
        yield deployment
        upstream.gate.set()


def other_cookie(token: str) -> HTTPConnection:
    """A well-formed cookie for another token, which no signature check stands in the way of."""
    return request(cookies=(f"{COOKIE_NAME}={token}.c2lnbmF0dXJl",))


def lines(records: list[logging.LogRecord]) -> list[str]:
    """Every line of this library's logger, rendered; each must be a `WARNING`."""
    ours = [record for record in records if record.name == LIBRARY_LOGGER]
    assert [record.levelname for record in ours] == ["WARNING"] * len(ours)
    return [record.getMessage() for record in ours]
