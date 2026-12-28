"""The bridge end to end on a real MySQL: a sign-in, an application, and each way a session ends.

A user signs in at Better Auth, and a FastAPI route reads the same cookie through `CookieVerifier`
and `SqlAlchemySessionStore`. Every refusal is the same answer to the client, byte for byte.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import cast

import httpx
import pytest
from fastapi import Depends, FastAPI, Request, Response
from fastapi.exception_handlers import http_exception_handler
from sqlalchemy import Engine

from fastapi_better_auth import BetterAuth, Session, SessionError, User
from tests.skips import unimportable

from .conftest import HARNESS_SECRET, SESSION_COOKIE, MysqlServer, sign_out

try:
    from fastapi_better_auth import CookieVerifier, CsrfDisabled, SharedSecret
    from tests.cookies import sign

    from .mysql_harness import Store, fresh_session, run, store_on, sync_engine
    from .mysql_server_side import session_table_locked
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no cookie mode",
    )

pytestmark = pytest.mark.mysql

LOOKUP_TIMEOUT = 2.0
FORGED = sign("n" * 32, HARNESS_SECRET.encode())
"""Signed with the harness's secret, and names no session."""
SET_BANNED = "update `user` set `banned` = {flag} where `id` = %(user_id)s"
"""In the row, because the admin route also deletes the user's sessions."""


@pytest.fixture
def anyio_backend() -> str:
    """asyncmy is an asyncio library."""
    return "asyncio"


@pytest.fixture
def observer(mysql_server: MysqlServer) -> Iterator[Engine]:
    with sync_engine(mysql_server.database) as engine:
        yield engine


@pytest.fixture
async def store(mysql_server: MysqlServer) -> AsyncIterator[Store]:
    async with store_on("asyncmy", mysql_server.database) as built:
        yield built


def application(store: Store, refusals: list[str]) -> FastAPI:
    """One route behind the bridge, and a handler that only notes which refusal it answers."""
    verifier = CookieVerifier(
        secret=SharedSecret(HARNESS_SECRET),
        store=store,
        csrf=CsrfDisabled(reason="a GET changes nothing"),
        secure_cookies=False,
        lookup_timeout=LOOKUP_TIMEOUT,
    )
    current = BetterAuth(verifiers=[verifier]).current_session()

    async def me(session: Session[User] = Depends(current)) -> dict[str, str]:
        return {"id": session.user.id}

    async def noted(request: Request, exc: Exception) -> Response:
        refusals.append(type(exc).__name__)
        return await http_exception_handler(request, cast("SessionError", exc))

    app = FastAPI()
    app.add_api_route("/me", me, methods=["GET"])
    app.add_exception_handler(SessionError, noted)
    return app


def wire(response: httpx.Response) -> tuple[int, bytes, list[tuple[str, str]]]:
    return response.status_code, response.content, sorted(response.headers.items())


@pytest.mark.anyio
async def test_a_route_admits_a_live_session_and_refuses_every_other_state_alike(
    mysql_server: MysqlServer, observer: Engine, store: Store
) -> None:
    user_id, _email, cookie = fresh_session(mysql_server.base)
    refusals: list[str] = []
    await store.connect()
    transport = httpx.ASGITransport(app=application(store, refusals))

    async with httpx.AsyncClient(transport=transport, base_url="http://bridge") as client:

        async def ask_with(value: str) -> httpx.Response:
            return await client.get("/me", headers={"cookie": f"{SESSION_COOKIE}={value}"})

        admitted = [await ask_with(cookie)]
        forged = await ask_with(FORGED)
        with session_table_locked(mysql_server.database):
            locked = await ask_with(cookie)
        admitted.append(await ask_with(cookie))
        run(observer, SET_BANNED.format(flag=1), user_id=user_id)
        banned = await ask_with(cookie)
        run(observer, SET_BANNED.format(flag=0), user_id=user_id)
        admitted.append(await ask_with(cookie))
        sign_out(mysql_server.base, cookie)
        signed_out = await ask_with(cookie)

    answers = [(response.status_code, response.json()) for response in admitted]
    assert answers == [(200, {"id": user_id})] * 3
    assert forged.status_code == 401
    assert [wire(each) for each in (locked, banned, signed_out)] == [wire(forged)] * 3
    assert refusals == [
        "SessionRevoked",
        "AuthServiceUnavailable",
        "SessionRevoked",
        "SessionRevoked",
    ]
