"""An ordinary error planted beneath a verifier, a rule or a lookup, and what the record then holds.

`plant` makes one name a library module uses raise: the module's own helper, or a module it
imports. The error is raised at the line that uses it, as a bug or a recursion limit would, so the
frames of this library that are on its traceback are the ones a real one would leave there.
`deployment` builds one of the arrangements an application can make, live values and all, and
drives it through the dependency FastAPI calls. `held_by_the_library` reads what the logged
traceback held at `emit`, by the suite's own walk (`tests/emit_frames.py`).
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import pathlib
import sys
from collections.abc import AsyncGenerator, Awaitable, Callable, Coroutine, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import anyio
import httpx2
import pytest
from sqlalchemy import Engine, text
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    BetterAuth,
    CookieVerifier,
    Httpx2Transport,
    RedisSessionStore,
    Session,
    SignedDoubleSubmit,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
    User,
)
from tests import cookies, remote_fixtures, stores
from tests.emit_frames import Emitted, function_of, is_library, traceback_frames, watching
from tests.fakes import resolver_of
from tests.memory_sites import reachable
from tests.refusal_frames import KEY_SET, SIGNER, jwt_verifier
from tests.tokens import claims
from tests.transports import json_reply
from tests.user_half import USER_EMAIL, USER_FIELDS, USER_NAME, needled_user

Asked = Callable[[], Awaitable[Any]]
Arrange = Callable[[pytest.MonkeyPatch], None]

SIGNED = cookies.sign(cookies.CAPTURED_TOKEN)
REMOTE = remote_fixtures.COOKIE_VALUE
CSRF = SignedDoubleSubmit(secret=cookies.CSRF_SECRET, allowed_origins=[cookies.APP])
REASON = "a rule of the application's"
VERIFIED: Session[User] = Session(user=User(id="u1"), expires_at=None, raw={})
"""What a gate is given: a session that carries nothing the rows look for."""


class Planted(Exception):
    """The error a row plants. It carries nothing: no message, no argument."""


class Breaks:
    """Stands in for `real`, and raises `Planted` where `function` uses it (everywhere, if `None`)."""

    def __init__(self, real: Any, function: str | None) -> None:
        self._real = real
        self._function = function

    def _judge(self) -> None:
        user = sys._getframe(2)  # pyright: ignore[reportPrivateUsage]
        if self._function in (None, user.f_code.co_name):
            raise Planted

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self._judge()
        return self._real(*args, **kwargs)

    def __ne__(self, other: object) -> bool:
        self._judge()
        return bool(self._real != other)

    def __getattr__(self, name: str) -> Any:
        self._judge()
        return getattr(self._real, name)


def plant(owner: object, name: str, function: str | None = None) -> Arrange:
    """`owner.name` raises `Planted` where `function` uses it, and works everywhere else."""

    def arrange(patch: pytest.MonkeyPatch) -> None:
        patch.setattr(owner, name, Breaks(getattr(owner, name), function))

    return arrange


class PairThatBreaks:
    """A `(name, value)` pair, or an `(index, value)` one, that unpacks `times` times and then raises."""

    def __init__(self, first: object, times: int) -> None:
        self._first = first
        self._left = times

    def __iter__(self) -> Any:
        if not self._left:
            raise Planted
        self._left -= 1
        return iter((self._first, "made-up"))


# ---------------------------------------------------------------- what the record held


def held_by_the_library(seen: Emitted) -> list[str]:
    """Every `file:function.local` of this library that held a needle at `emit`, on the logged
    error, on the errors linked to it and on a group's members and theirs."""
    if seen.logged is None:
        return []
    ours = {
        function_of(frame)
        for error in reachable(seen.logged)
        for frame in traceback_frames(error)
        if is_library(frame)
    }
    return [name for name in seen.held if name.rpartition(".")[0] in ours]


def library_functions(error: BaseException) -> set[str]:
    """Every library `file:function` on `error`, what it links to and a group's members."""
    return {
        function_of(frame)
        for each in reachable(error)
        for frame in traceback_frames(each)
        if is_library(frame)
    }


# ---------------------------------------------------------------- an application's own objects


class Asks:
    """An application's verifier that asks a shipped object itself. It keeps no credential."""

    credential_source = "header:x-made-up"

    def __init__(self, ask: Asked) -> None:
        self.ask = ask

    def extract(self, connection: HTTPConnection) -> str | None:
        return "present"

    async def verify(self, credential: str, user_model: type[Any]) -> Any:
        return await self.ask()


def on_a_loop_of_its_own(ask: Asked) -> Any:
    """How a synchronous rule asks an asynchronous store: on another thread's event loop."""

    async def asked() -> Any:
        return await ask()

    backend = "asyncio" if asyncio_loop_is_running() else "trio"
    with ThreadPoolExecutor(max_workers=1) as threads:
        running = threads.submit(anyio.run, asked, backend=backend)
        # `result()` leaves by one line if the answer is there and by another if it had to wait, and
        # a rendered traceback names the line: waiting here first leaves one way out.
        wait([running])
        return running.result()


def asyncio_loop_is_running() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


# ---------------------------------------------------------------- the deployments


@dataclass(frozen=True)
class Deployment:
    """One arrangement of an application, ready to be asked."""

    ask: Asked = field(repr=False)
    needles: tuple[str, ...] = field(repr=False)
    ignore: tuple[object, ...] = field(repr=False)
    message: str
    status: int = 401


def through_the_dispatcher(verifier: Any, connection: HTTPConnection) -> Asked:
    resolve = resolver_of(BetterAuth(verifiers=[verifier]).current_session())
    return lambda: resolve(connection)


def through_a_rule(ask: Asked, run: Callable[[Asked], Any] = on_a_loop_of_its_own) -> Asked:
    def rule(session: Session[User]) -> bool:
        return run(ask) is not None

    auth = BetterAuth(verifiers=[Asks(ask)])
    return lambda: auth.require(rule, reason=REASON)(session=VERIFIED)


def through_a_lookup(ask: Asked) -> Asked:
    async def lookup(resource_id: str, session: Session[User]) -> Any:
        return await ask()

    auth = BetterAuth(verifiers=[Asks(ask)])
    gate = auth.require_membership("org_id", lookup, reason=REASON)
    return lambda: gate(org_id="org_a", session=VERIFIED)


ROUTES: Mapping[str, tuple[Callable[[Asked], Asked], str, int]] = {
    "verifier": (
        lambda ask: through_the_dispatcher(Asks(ask), cookies.http()),
        "Asks.verify raised",
        401,
    ),
    "rule": (through_a_rule, "the authorization predicate raised", 403),
    "lookup": (through_a_lookup, "the membership lookup raised", 403),
}
"""The three places an application's own code can ask a shipped object, and what each logs."""


def routed(route: str, ask: Asked, needles: Sequence[str], ignore: Sequence[object]) -> Deployment:
    through, message, status = ROUTES[route]
    return Deployment(through(ask), tuple(needles), tuple(ignore), message, status)


def cookie(connection: HTTPConnection, **options: Any) -> Deployment:
    token = cookies.CAPTURED_TOKEN
    record = cookies.stored_session(token, user=needled_user(id=cookies.USER_ID))
    store = cookies.FakeStore(sessions={token: record})
    built: CookieVerifier = cookies.verifier(store=store, **options)
    parts = (token, SIGNED, SIGNED.rpartition(".")[2], USER_EMAIL, USER_NAME)
    return Deployment(
        through_the_dispatcher(built, connection),
        parts,
        (store, connection),
        "CookieVerifier.verify raised",
    )


def bearer() -> Deployment:
    issued = datetime.now(timezone.utc) - timedelta(minutes=1)
    user: dict[str, Any] = dict(USER_FIELDS)
    token = SIGNER.sign(claims(issued_at=int(issued.timestamp()), **user))
    connection = cookies.http(authorization=f"Bearer {token}")
    return Deployment(
        through_the_dispatcher(jwt_verifier(json_reply(KEY_SET)), connection),
        (token, token.rpartition(".")[2], USER_EMAIL, USER_NAME),
        (connection,),
        "JwtVerifier.verify raised",
    )


def remote() -> Deployment:
    upstream = remote_fixtures.RecordingTransport(
        json_reply(remote_fixtures.document(**USER_FIELDS))
    )
    connection = remote_fixtures.with_cookie()
    parts = (remote_fixtures.TOKEN, REMOTE, REMOTE.rpartition(".")[2], USER_EMAIL, USER_NAME)
    return Deployment(
        through_the_dispatcher(remote_fixtures.verifier(upstream), connection),
        parts,
        (upstream, connection),
        "RemoteVerifier.verify raised",
    )


async def streamed(body: bytes) -> AsyncGenerator[bytes]:
    """A body the shipped adapter has to read itself, as it reads one off a connection."""
    yield body


def adapter() -> tuple[Asked, tuple[str, ...]]:
    def answered(sent: httpx2.Request) -> httpx2.Response:
        document = json.dumps(remote_fixtures.document()).encode()
        typed = {"content-type": "application/json"}
        return httpx2.Response(200, headers=typed, content=streamed(document))

    async def ask() -> Any:
        client = httpx2.AsyncClient(transport=httpx2.MockTransport(answered))
        try:
            sent = {"cookie": REMOTE}
            shipped = Httpx2Transport(client=client)
            return await shipped.get(remote_fixtures.URI, headers=sent, max_bytes=9999)
        finally:
            await client.aclose()

    return ask, (remote_fixtures.TOKEN, REMOTE)


def redis() -> tuple[RedisSessionStore, tuple[str, ...]]:
    kept = stores.stored(user=stores.wire_user(**USER_FIELDS))
    watermark = f"revoked-sessions-before-{stores.USER_ID}"
    client = stores.RecordingRedis({stores.TOKEN: kept, watermark: "1"})
    return RedisSessionStore(client=cast("Any", client)), (stores.TOKEN, USER_EMAIL, USER_NAME)


@contextlib.asynccontextmanager
async def sql(
    folder: pathlib.Path, flavour: str, *, broken: bool = False
) -> AsyncGenerator[SqlAlchemySessionStore | SyncStoreAdapter]:
    """A shipped SQL store that has read its schema; `broken`, its session table is then gone."""
    fixture = stores.StoreFixture(folder, flavour)
    store, _ = fixture(users=[{**stores.USER_ROW, **USER_FIELDS}])
    try:
        await store.connect()
        engine = fixture.engines[-1]
        if broken and isinstance(engine, AsyncEngine):
            async with engine.begin() as connection:
                await connection.execute(text('DROP TABLE "session"'))
        elif broken:
            assert isinstance(engine, Engine)
            with engine.begin() as held:
                held.execute(text('DROP TABLE "session"'))
        yield store
    finally:
        await fixture.aclose()


@contextlib.asynccontextmanager
async def deployment(
    mode: str, folder: pathlib.Path, route: str = "verifier"
) -> AsyncGenerator[Deployment]:
    pair = f"{cookies.COOKIE}={SIGNED}"
    if mode == "cookie":
        yield cookie(cookies.http(cookie=pair))
    elif mode == "cookie in chunks":
        chunks = f"{cookies.COOKIE}.0={SIGNED[:30]}; {cookies.COOKIE}.1={SIGNED[30:]}"
        made = cookie(cookies.http(cookie=chunks))
        needles = (*made.needles, SIGNED[:30], SIGNED[30:])
        yield Deployment(made.ask, needles, made.ignore, made.message)
    elif mode == "cookie with a CSRF token":
        sent = {"origin": cookies.APP, "x_csrf_token": CSRF.token_for(cookies.CAPTURED_TOKEN)}
        yield cookie(cookies.http("POST", cookie=pair, **sent), csrf=CSRF)
    elif mode == "bearer":
        yield bearer()
    elif mode == "remote":
        yield remote()
    elif mode == "adapter":
        ask, needles = adapter()
        yield routed(route, ask, needles, ())
    elif mode == "redis":
        kept, needles = redis()
        ask = asks_for(kept, stores.TOKEN)
        yield routed(route, ask, needles, (kept,))
    else:
        flavour, _, state = mode.partition(", ")
        async with sql(folder, flavour, broken=state == "table gone") as store:
            needles = (stores.TOKEN, USER_EMAIL, USER_NAME)
            yield routed(route, asks_for(store, stores.TOKEN), needles, (store,))


def asks_for(store: Any, token: str) -> Asked:
    """The token is in the closure alone, which no frame's locals show."""

    async def ask() -> Any:
        return await store.fetch_session_by_token(token)

    return ask


async def left_by(ask: Asked) -> BaseException | None:
    """What leaves `ask()`, or `None` when it answers."""
    try:
        await ask()
    except Exception as error:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return error
    return None


def left_by_hand(ask: Asked) -> BaseException | None:
    """What leaves `ask()` when no event loop runs it: its coroutine takes one step."""
    coroutine = cast("Coroutine[Any, Any, Any]", ask())
    assert inspect.iscoroutine(coroutine)
    try:
        coroutine.send(None)
    except StopIteration:
        return None
    except Exception as error:  # noqa: BLE001 - as above
        return error
    finally:
        coroutine.close()
    raise AssertionError("the coroutine is waiting for an event loop")


@dataclass(frozen=True)
class Contained:
    """One contained accident: what left, and the one record it was logged as."""

    left: BaseException
    seen: Emitted

    @property
    def status(self) -> object:
        return getattr(self.left, "status_code", None)


async def contained(made: Deployment) -> Contained:
    with watching(made.needles, ignore=made.ignore) as emitted:
        left = await left_by(made.ask)
    return _contained(made, left, emitted)


def contained_by_hand(made: Deployment) -> Contained:
    with watching(made.needles, ignore=made.ignore) as emitted:
        left = left_by_hand(made.ask)
    return _contained(made, left, emitted)


def _contained(made: Deployment, left: BaseException | None, emitted: list[Emitted]) -> Contained:
    accidents = [seen for seen in emitted if seen.logged is not None]
    assert [seen.message for seen in accidents] == [made.message]
    assert left is not None
    assert getattr(left, "status_code", None) == made.status
    return Contained(left, accidents[0])


# ---------------------------------------------------------------- an error put into a frame


def entered(function: Callable[..., Any]) -> Callable[[], None]:
    """Make the next entry of `function` raise `Planted` before its first line; undone by a call.

    `sys.monitoring` reports a function's start from inside its frame, and what the callback raises
    is raised there: the same place an exception delivered from another thread can arrive at, and
    here at the first instruction every time.
    """
    monitoring: Any = getattr(sys, "monitoring")  # noqa: B009 - not in the 3.10 stubs
    tool = next(number for number in (3, 4) if monitoring.get_tool(number) is None)
    code = function.__code__
    start = monitoring.events.PY_START

    def arrives(code: object, offset: int) -> None:
        del code, offset
        raise Planted

    monitoring.use_tool_id(tool, "tests.planted")
    monitoring.register_callback(tool, start, arrives)
    monitoring.set_local_events(tool, code, start)

    def undo() -> None:
        monitoring.set_local_events(tool, code, 0)
        monitoring.register_callback(tool, start, None)
        monitoring.free_tool_id(tool)

    return undo
