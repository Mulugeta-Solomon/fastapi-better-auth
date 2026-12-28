"""A stand-in for Better Auth's `get-session`, for what a request with no session sets.

Written from upstream's source (`api/routes/session.ts` and `plugins/bearer/index.ts` at 1.7.32)
and held to real servers by `tests/e2e/test_unknown_session_live.py`: a signed token of no session
under the server's own cookie name is cleared, and nothing else sets a cookie. A dot-less bearer
token is signed by the server itself unless `strict`. Every answer it gives is `200 null`.

`hides` is a server, or a proxy, whose cleared cookie does not arrive. `adds` is what a proxy sets on
every answer. `instead` answers one kind of request in the server's place, with a status, a
`Reply` or an error.

`reached_by` puts it behind a transport of the operator's own or a shipped adapter over the client
library's `MockTransport`, where the repeated header is joined by the real client.
"""

from __future__ import annotations

import urllib.parse
from collections.abc import AsyncGenerator, AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import httpx
import httpx2

from fastapi_better_auth import Httpx2Transport, HttpxTransport, Transport, TransportResponse
from tests.remote_fixtures import COOKIE_NAME, SECRET_VALUE, sign
from tests.transports import JSON, Reply

BARE = "bare"
BEARER = "bearer"
COOKIE = "cookie"
STICKY = "AWSALB=x/y+z=; Expires=Thu, 01 Jan 2032 00:00:00 GMT; Path=/"
"""What a load balancer adds to every answer: a value with an equals sign, a date with a comma."""
WAYS = ("a transport of one's own", "httpx", "httpx2")


@dataclass
class StandIn:
    strict: bool = True
    secret: str = SECRET_VALUE
    name: str = COOKIE_NAME
    hides: bool = False
    adds: tuple[str, ...] = ()
    instead: Mapping[str, int | Reply | BaseException] = field(
        default_factory=dict[str, "int | Reply | BaseException"]
    )
    asked: list[str] = field(default_factory=list[str])
    """The kind of each request, in order."""
    cookies: list[str] = field(default_factory=list[str])
    """Every `cookie` header it was sent."""

    def answer(self, headers: Mapping[str, str]) -> tuple[int, list[tuple[str, str]], bytes]:
        kind = COOKIE if "cookie" in headers else BEARER if "authorization" in headers else BARE
        self.asked.append(kind)
        if kind == COOKIE:
            self.cookies.append(headers["cookie"])
        instead = self.instead.get(kind)
        if isinstance(instead, BaseException):
            raise instead
        added = [("set-cookie", each) for each in self.adds]
        if isinstance(instead, Reply):
            own = [] if instead.content_type is None else [("content-type", instead.content_type)]
            return instead.status, [*own, *added, *instead.headers], instead.content
        json = ("content-type", JSON)
        if instead is not None:
            return instead, [json, *added], b"{}"
        cleared = [] if self.hides or not self._finds_a_token(headers) else self._cleared()
        return 200, [json, *added, *cleared], b"null"

    def _finds_a_token(self, headers: Mapping[str, str]) -> bool:
        bearer = headers.get("authorization", "").removeprefix("Bearer ")
        if bearer:
            return not self.strict and "." not in bearer
        name, _, value = headers.get("cookie", "").partition("=")
        decoded = urllib.parse.unquote(value)
        token = decoded.rpartition(".")[0]
        encoded = urllib.parse.quote(decoded, safe="") == value
        return name == self.name and encoded and decoded == sign(token, self.secret)

    def _cleared(self) -> list[tuple[str, str]]:
        data = self.name.replace("session_token", "session_data")
        rest = "Max-Age=0; Path=/; HttpOnly; SameSite=Lax"
        return [("set-cookie", f"{name}=; {rest}") for name in (self.name, data)]


class _OnesOwn:
    def __init__(self, server: StandIn) -> None:
        self._server = server

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int
    ) -> TransportResponse:
        status, pairs, body = self._server.answer(headers or {})
        joined: dict[str, str] = {}
        for name, value in pairs:
            joined[name] = f"{joined[name]}, {value}" if name in joined else value
        return TransportResponse(status_code=status, headers=joined, content=body)

    async def post(self, *args: Any, **kwargs: Any) -> TransportResponse:
        raise AssertionError("get-session is a GET")  # pragma: no cover


async def _streamed(body: bytes) -> AsyncIterator[bytes]:
    """The adapters read the raw stream, which a response given its bytes whole has none of."""
    yield body


@asynccontextmanager
async def reached_by(way: str, server: StandIn) -> AsyncGenerator[Transport, None]:
    if way == WAYS[0]:
        yield _OnesOwn(server)
        return
    module: Any = {"httpx": httpx, "httpx2": httpx2}[way]
    adapter: Any = {"httpx": HttpxTransport, "httpx2": Httpx2Transport}[way]

    def handler(request: Any) -> Any:
        status, pairs, body = server.answer(request.headers)
        return module.Response(status, headers=pairs, content=_streamed(body))

    async with module.AsyncClient(transport=module.MockTransport(handler)) as client:
        yield adapter(client=client)
