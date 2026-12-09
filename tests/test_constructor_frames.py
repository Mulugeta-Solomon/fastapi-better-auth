"""A constructor that fails while it holds a credential leaves none of its frames on the error.

Every function of this library scrubs its credential locals in a `finally`; a constructor's own
frames cannot. So each of the ten places that builds an object from a credential, the stored
row or the user (`tests/constructor_sites.py`) catches whatever the construction raised, clears
its traceback outside the handler and raises the same object from its own frame.

Each row here puts a stand-in in place of the real class in the building module. The stand-in
takes the same arguments, keeps them and `HELD` in a frame local, and raises a `MemoryError`, a
`ValueError` or an error that is no `Exception`. Then, through the site's real entry point:

* on a request, where the dispatcher logs the failure, a handler reads the logged traceback at
  `emit` (`tests/emit_frames.py`): no frame holds `HELD` or the credential; the client gets the
  uniform refusal and the log line its usual text, as before. An error that is no `Exception`
  passes the dispatcher's `except Exception` and leaves the request as itself;
* on a direct call to a shipped store, or to `RemoteVerifier.prepare()` and `probe()`, the error
  that leaves is the object the stand-in raised, with no frame holding either, and nothing is
  logged;
* called directly, the stand-in's frame is gone while the error is still held, and once the
  error is dropped nothing keeps it alive: no frame of the site holds it in a cycle.

The tripwire at the end walks `src/` for every construction of these classes.
"""

from __future__ import annotations

import ast
import logging
import pathlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import field_validator
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    BetterAuth,
    CookieVerifier,
    InvalidCredential,
    RedisSessionStore,
    RemoteVerifier,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
    User,
)
from tests import remote_fixtures
from tests.constructor_sites import (
    BUILT,
    DISABLED,
    GUARDED,
    HELD,
    SITE_CALLS,
    SITES,
    Interrupted,
    PlantedMemoryError,
    PlantedValueError,
    Planting,
)
from tests.emit_frames import Looking, traceback_frames, walked, watching
from tests.fakes import resolver_of
from tests.recursion_limit import collector_paused
from tests.refusal_frames import (
    COOKIE_NAME,
    COOKIE_VALUE,
    KEY_SET,
    SECRET,
    SIGNER,
    TOKEN,
    Store,
    jwt_verifier,
    request,
    stored_session,
)
from tests.stores import TOKEN as STORED_TOKEN
from tests.stores import USER_ID as STORED_USER_ID
from tests.stores import RecordingRedis, StoreFixture, stored
from tests.tokens import claims
from tests.transports import ScriptedTransport, json_reply

SRC = pathlib.Path(__file__).resolve().parent.parent / "src"

ERRORS: dict[str, Callable[[], BaseException]] = {
    "MemoryError": MemoryError,
    "ValueError": lambda: ValueError("the constructor refused a value"),
    "no Exception": Interrupted,
}
WEAK_ERRORS: dict[str, Callable[[], BaseException]] = {
    "MemoryError": PlantedMemoryError,
    "ValueError": lambda: PlantedValueError("the constructor refused a value"),
    "no Exception": Interrupted,
}


def plant(monkeypatch: pytest.MonkeyPatch, site: str, planting: Planting) -> None:
    where = SITES[site]
    monkeypatch.setattr(where.module, where.name, planting.stand_in())


def unchained(error: BaseException) -> tuple[object, object]:
    return error.__cause__, error.__context__


# ---------------------------------------------------------------- on a request


@dataclass
class Deployed:
    """One verifier on a request that reaches a site, and what its frames may hold by design."""

    verifier: Any
    connection: HTTPConnection
    owner: str
    method: str
    credential: str
    ignore: list[object] = field(default_factory=list[object])


def cookie_mode(method: str) -> Deployed:
    store = Store(session=stored_session())
    verifier = CookieVerifier(secret=SECRET, store=store, csrf=DISABLED, secure_cookies=False)
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    return Deployed(verifier, connection, "CookieVerifier", method, TOKEN, [store])


def remote_mode(method: str) -> Deployed:
    transport = ScriptedTransport(json_reply(remote_fixtures.document()))
    verifier = remote_fixtures.verifier(transport, secret=remote_fixtures.SECRET)
    connection = remote_fixtures.with_cookie()
    return Deployed(
        verifier, connection, "RemoteVerifier", method, remote_fixtures.TOKEN, [transport]
    )


def bearer_mode(method: str) -> Deployed:
    issued = int((datetime.now(timezone.utc) - timedelta(minutes=1)).timestamp())
    token = SIGNER.sign(claims(issued_at=issued))
    verifier = jwt_verifier(json_reply(KEY_SET))
    connection = request(authorization=f"Bearer {token}")
    return Deployed(verifier, connection, "JwtVerifier", method, token)


REQUEST_ROWS: dict[str, tuple[str, Callable[[str], Deployed], str]] = {
    "S1 in cookie mode": ("S1", cookie_mode, "verify"),
    "S1 in remote mode": ("S1", remote_mode, "verify"),
    "S2": ("S2", cookie_mode, "extract"),
    "S3": ("S3", remote_mode, "extract"),
    "S6 in remote mode": ("S6", remote_mode, "verify"),
    "S7 in remote mode": ("S7", remote_mode, "verify"),
    "S8": ("S8", cookie_mode, "verify"),
    "S9": ("S9", remote_mode, "verify"),
    "S10": ("S10", bearer_mode, "verify"),
}


async def outcome(verifier: Any, connection: HTTPConnection) -> BaseException:
    """What leaves the resolver FastAPI awaits: a refusal, or an error the dispatcher passed."""
    resolve = resolver_of(BetterAuth(verifiers=[verifier]).current_session(user_model=User))
    try:
        await resolve(connection)
    except BaseException as error:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return error
    raise AssertionError("the request was let in")


@pytest.mark.anyio
@pytest.mark.parametrize("error", list(ERRORS))
@pytest.mark.parametrize("row", list(REQUEST_ROWS))
async def test_a_failure_logged_on_a_request_carries_no_constructor_frame(
    row: str, error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    site, mode, method = REQUEST_ROWS[row]
    planting = Planting(ERRORS[error])
    plant(monkeypatch, site, planting)
    deployed = mode(method)

    with watching(
        [HELD, deployed.credential], ignore=deployed.ignore, ignore_types=(HTTPConnection,)
    ) as emitted:
        left = await outcome(deployed.verifier, deployed.connection)

    raised = planting.only
    assert unchained(raised) == (None, None)
    if isinstance(raised, Exception):
        name = f"{deployed.owner}.{deployed.method}"
        assert type(left) is InvalidCredential
        assert getattr(left, "reason", None) == f"{type(raised).__name__} escaped {name}"
        assert [(seen.message, seen.level) for seen in emitted] == [
            (f"{name} raised", logging.ERROR)
        ]
        assert emitted[0].logged is raised
        assert emitted[0].held == ()
        assert emitted[0].again().held == ()
    else:
        assert left is raised
        assert emitted == []
        looking = Looking((HELD, deployed.credential), (*deployed.ignore, deployed.connection))
        assert walked(left, looking).held == ()


# ---------------------------------------------------------------- the user model stays outside


class Refuses(User):
    """A user model whose own validator breaks: the application's error, with its own frames."""

    @field_validator("id")
    @classmethod
    def breaks(cls, value: str) -> str:
        raise RuntimeError("the application's validator broke")


@pytest.mark.anyio
@pytest.mark.parametrize("row", ["S8", "S9", "S10"])
async def test_a_user_models_own_failure_keeps_its_frames_on_the_logged_traceback(
    row: str,
) -> None:
    """`parse_user` runs before the guarded construction, so a user model's validator fails
    exactly as it did: its frame is still on the logged traceback, as an operator needs it."""
    _, mode, method = REQUEST_ROWS[row]
    deployed = mode(method)
    resolve = resolver_of(
        BetterAuth(verifiers=[deployed.verifier]).current_session(user_model=Refuses)
    )

    with watching([deployed.credential]) as emitted, pytest.raises(InvalidCredential):
        await resolve(deployed.connection)

    assert [seen.message for seen in emitted] == [f"{deployed.owner}.verify raised"]
    logged = emitted[0].logged
    assert type(logged) is RuntimeError
    assert "breaks" in [frame.f_code.co_name for frame in traceback_frames(logged)]


# ---------------------------------------------------------------- a direct call


def direct_outcome(planting: Planting, left: BaseException) -> None:
    raised = planting.only
    assert left is raised
    assert unchained(left) == (None, None)
    assert walked(left, Looking((HELD,))).held == ()


async def left_by(call: Callable[[], Awaitable[object]]) -> BaseException:
    try:
        await call()
    except BaseException as error:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return error
    raise AssertionError("the call returned")


SQL_ROWS: dict[str, tuple[str, str]] = {
    "S4, fetch_session_by_token": ("S4", "session"),
    "S5, fetch_session_by_token": ("S5", "session"),
    "S5, fetch_user_by_id": ("S5", "user"),
}


class TestTheSqlStores:
    @pytest.fixture
    def anyio_backend(self) -> str:
        """aiosqlite is an asyncio driver; there is no trio leg of these rows to run."""
        return "asyncio"

    @pytest.fixture(params=["async", "sync"])
    async def store(
        self, request: pytest.FixtureRequest, tmp_path: pathlib.Path
    ) -> AsyncIterator[SqlAlchemySessionStore | SyncStoreAdapter]:
        build = StoreFixture(tmp_path, str(request.param))
        store, _ = build()
        yield store
        await build.aclose()

    @pytest.mark.anyio
    @pytest.mark.parametrize("error", list(ERRORS))
    @pytest.mark.parametrize("row", list(SQL_ROWS))
    async def test_the_error_that_leaves_is_the_constructors_own_without_its_frames(
        self,
        store: SqlAlchemySessionStore | SyncStoreAdapter,
        row: str,
        error: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        site, lookup = SQL_ROWS[row]
        planting = Planting(ERRORS[error])
        plant(monkeypatch, site, planting)

        with watching([HELD, STORED_TOKEN]) as emitted:
            if lookup == "session":
                left = await left_by(lambda: store.fetch_session_by_token(STORED_TOKEN))
            else:
                left = await left_by(lambda: store.fetch_user_by_id(STORED_USER_ID))

        direct_outcome(planting, left)
        assert walked(left, Looking((STORED_TOKEN,))).held_in_library == ()
        assert emitted == []


def redis_store() -> tuple[RedisSessionStore, RecordingRedis]:
    client = RecordingRedis({STORED_TOKEN: stored()})
    return RedisSessionStore(client=client), client


def unprobed() -> tuple[RemoteVerifier, ScriptedTransport]:
    """Upstream answering a bare request with a live document: the dead jar the probe reads."""
    transport = ScriptedTransport(json_reply(remote_fixtures.document()))
    verifier = RemoteVerifier(
        base_url=remote_fixtures.ORIGIN, transport=transport, csrf=DISABLED, secure_cookies=False
    )
    return verifier, transport


@pytest.mark.anyio
@pytest.mark.parametrize("error", list(ERRORS))
@pytest.mark.parametrize("site", ["S6", "S7"])
async def test_a_redis_lookup_leaves_the_constructors_error_without_its_frames(
    site: str, error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    planting = Planting(ERRORS[error])
    plant(monkeypatch, site, planting)
    store, client = redis_store()

    with watching([HELD, STORED_TOKEN], ignore=[client]) as emitted:
        left = await left_by(lambda: store.fetch_session_by_token(STORED_TOKEN))

    direct_outcome(planting, left)
    assert walked(left, Looking((STORED_TOKEN,), (client,))).held_in_library == ()
    assert emitted == []


@pytest.mark.anyio
@pytest.mark.parametrize("error", list(ERRORS))
@pytest.mark.parametrize("call", ["prepare", "probe", "startup"])
@pytest.mark.parametrize("site", ["S6", "S7"])
async def test_the_boot_probe_leaves_the_constructors_error_without_its_frames(
    site: str, call: str, error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    planting = Planting(ERRORS[error])
    plant(monkeypatch, site, planting)
    verifier, transport = unprobed()
    owner: object = BetterAuth(verifiers=[verifier]) if call == "startup" else verifier

    with watching([HELD, remote_fixtures.TOKEN], ignore=[transport]) as emitted:
        left = await left_by(getattr(owner, call))

    direct_outcome(planting, left)
    looking = Looking((remote_fixtures.TOKEN,), (transport,))
    assert walked(left, looking).held_in_library == ()
    assert emitted == []


# ---------------------------------------------------------------- the frames are freed


@pytest.mark.parametrize("error", list(WEAK_ERRORS))
@pytest.mark.parametrize("site", list(SITE_CALLS))
def test_the_constructors_frame_dies_with_the_traceback_and_no_cycle_keeps_the_error(
    site: str, error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the collector paused, so only reference counts free anything: the stand-in's frame
    is gone while the error is still held, and the error dies when it is dropped. The second
    is the site's `failure = None`: without it the error's traceback holds the site's frame,
    and the frame holds the error."""
    planting = Planting(WEAK_ERRORS[error], weak=True)
    plant(monkeypatch, site, planting)
    frame_alive = True

    with collector_paused():
        try:
            SITE_CALLS[site]()
        except BaseException:  # noqa: BLE001 - every kind the stand-in raises is the row's
            frame_alive = planting.kept[0]() is not None
        assert len(planting.raised_weakly) == 1, "the site was not reached"
        assert not frame_alive, "the constructor's frame outlived its traceback"
        assert planting.raised_weakly[0]() is None, "a cycle keeps the error alive"


# ---------------------------------------------------------------- the tripwire


@dataclass(frozen=True)
class Construction:
    file: str
    function: str
    built: str
    line: int
    guarded: bool


def constructions(tree: ast.Module, file: str) -> Iterator[Construction]:
    """Every call that builds one of `BUILT`, with the function it is in and whether the
    innermost `try` around it catches `BaseException` into a name."""
    yield from _walk(tree, file, "<module>", None)


def _walk(node: ast.AST, file: str, function: str, guard: ast.Try | None) -> Iterator[Construction]:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield from _walk(child, file, child.name, None)
            continue
        if isinstance(child, ast.Try):
            for statement in child.body:
                yield from _walk_statement(statement, file, function, child)
            for part in (*child.handlers, *child.orelse, *child.finalbody):
                yield from _walk(part, file, function, None)
            continue
        if isinstance(child, ast.Call):
            yield from _built(child, file, function, guard)
        yield from _walk(child, file, function, guard)


def _walk_statement(
    statement: ast.stmt, file: str, function: str, guard: ast.Try
) -> Iterator[Construction]:
    yield from _walk(ast.Module(body=[statement], type_ignores=[]), file, function, guard)


def _built(
    call: ast.Call, file: str, function: str, guard: ast.Try | None
) -> Iterator[Construction]:
    func = call.func
    name = (
        func.id
        if isinstance(func, ast.Name)
        else func.attr
        if isinstance(func, ast.Attribute)
        else None
    )
    if name in BUILT:
        yield Construction(file, function, name, call.lineno, _catches_everything(guard))


def _catches_everything(guard: ast.Try | None) -> bool:
    return guard is not None and any(
        isinstance(handler.type, ast.Name)
        and handler.type.id == "BaseException"
        and handler.name is not None
        for handler in guard.handlers
    )


def src_constructions() -> list[Construction]:
    return [
        found
        for path in sorted(SRC.rglob("*.py"))
        for found in constructions(ast.parse(path.read_text(encoding="utf-8")), path.name)
    ]


GUIDE = (
    "guard it as `parse_signed_value` does, then add it to `GUARDED` in tests/constructor_sites.py"
)


def test_every_place_src_builds_these_classes_is_a_guarded_site() -> None:
    found = src_constructions()
    sites = {(each.file, each.function, each.built) for each in found}

    new = sorted(sites - GUARDED)
    assert not new, "\n".join(
        f"a new place builds {built} ({file}:{function}): {GUIDE}" for file, function, built in new
    )
    gone = sorted(GUARDED - sites)
    assert not gone, f"GUARDED names sites src/ no longer has: {gone}"
    unguarded = sorted(
        f"{each.file}:{each.line} builds {each.built}" for each in found if not each.guarded
    )
    assert not unguarded, f"not inside a try that catches BaseException: {unguarded}; {GUIDE}"


def test_the_tripwire_sees_a_new_site_and_an_unguarded_one() -> None:
    """The instrument, both directions: a planted construction is found, named and judged."""
    source = (
        "def guarded(token):\n"
        "    try:\n"
        "        built = StoredSession(token=token)\n"
        "    except BaseException as exc:\n"
        "        failure = exc\n"
        "def bare(token):\n"
        "    return models.Session(raw=token)\n"
        "def other(token):\n"
        "    return Unrelated(token)\n"
    )

    found = list(constructions(ast.parse(source), "planted.py"))

    assert [(each.function, each.built, each.guarded) for each in found] == [
        ("guarded", "StoredSession", True),
        ("bare", "Session", False),
    ]
