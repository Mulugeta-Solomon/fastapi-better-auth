"""Whatever a session lookup on a real store raises, no frame of this library holds the token.

`SECURITY.md` promises that every frame of this library that holds a raw credential drops it
before a refusal propagates, so an error reporter that captures frame locals finds nothing. The
refusal-frame suites prove it with a fake store, which they put out of scope; these rows walk the
shipped stores themselves - `SqlAlchemySessionStore` and `SyncStoreAdapter` over a real SQLite
database, and `RedisSessionStore` - with the instrument `tests/emit_frames.py` provides.

Each row first pins what it is about (the exception's type and reason, and that the store frame
it means was walked), so a row cannot pass because the failure happened somewhere else. Then it
asserts that no library frame on the traceback, or on anything it chains to, holds the token or
shows it by `repr`. Frames that are not this library's (SQLAlchemy's, the driver's, the test's
own) are out of scope: nothing the library does can reach into them.

Where the refusal that reaches the application is a new object (the 503 opt-in, the lookup
deadline), the store frames are not on it at all; those rows pin that, so a change that put them
back would be seen. The async store runs on asyncio alone (aiosqlite drives the event loop
directly, as `test_store_lookup_warning.py` explains); the sync adapter runs on both backends.
"""

from __future__ import annotations

import functools
import inspect
import pathlib
import types
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
)
from typing import Any, cast

import anyio
import pytest
from sqlalchemy import Engine
from sqlalchemy.engine import MappingResult
from sqlalchemy.ext.asyncio import AsyncEngine

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    ConfigurationError,
    CookieVerifier,
    CsrfDisabled,
    RedisSessionStore,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
)
from fastapi_better_auth._internal.stores import thread_handoff
from fastapi_better_auth._internal.unavailable import AuthServiceUnavailable503
from tests.deadlines import (
    DEADLINE,
    GUARD,
    LONG,
    OVERRUN_REASON,
    AsyncDriverGate,
    DriverGate,
    abandoned_once_inside,
    every_slot_returned,
)
from tests.emit_frames import (
    Emitted,
    Looking,
    chained,
    is_library,
    traceback_frames,
    walked,
    where,
)
from tests.fakes import resolver_of
from tests.refusal_frames import COOKIE_NAME, MAX_DEPTH, SECRET, holding, request, signed
from tests.stores import TOKEN, DeniedError, DriverFault, StoreFixture

COOKIE_VALUE = signed(TOKEN)
"""The seeded store's token, signed as a browser presents it to `CookieVerifier`."""

LOOKUP_REASON = "session store lookup could not complete"
UNEXPECTED = "the driver layer broke in a way nobody planned for"
"""Carries no token on purpose: an exception whose own text echoes the credential is outside what
any frame can scrub, so these rows hold the frames to account and nothing else."""

OPT_IN: dict[str, Any] = {"unavailable_status": 503, "unavailable_retry_after": 7}
"""The 503 opt-in, as `tests/test_unavailable_frames.py` configures it."""

STORE_FRAMES = (
    "sqlalchemy_store.py:",
    "sync_store.py:",
    "sqlalchemy_core.py:",
    "task_handoff.py:",
    "thread_handoff.py:",
)
CLEAN = {"held": (), "shown": ()}

Store = SqlAlchemySessionStore | SyncStoreAdapter

CASES = {
    "async-asyncio": ("async", "asyncio"),
    "sync-asyncio": ("sync", "asyncio"),
    "sync-trio": ("sync", "trio"),
}


@pytest.fixture(params=list(CASES))
def case(request: pytest.FixtureRequest) -> str:
    value = request.param
    assert isinstance(value, str)
    return value


@pytest.fixture
def anyio_backend(case: str) -> str:
    return CASES[case][1]


@pytest.fixture
def flavour(case: str) -> str:
    return CASES[case][0]


@pytest.fixture
async def build(tmp_path: pathlib.Path, flavour: str) -> AsyncIterator[StoreFixture]:
    fixture = StoreFixture(tmp_path, flavour)
    yield fixture
    await fixture.aclose()


def in_library(seen: Emitted) -> dict[str, tuple[str, ...]]:
    return {"held": seen.held_in_library, "shown": seen.shown.in_library}


def _hidden_parts(value: object) -> tuple[object, ...]:
    """A `partial` keeps its parts and a bound method its instance outside `__dict__` and slots."""
    if isinstance(value, functools.partial):
        bound = cast("functools.partial[object]", value)
        return (bound.func, bound.args, bound.keywords)
    if isinstance(value, types.MethodType):
        return (value.__self__,)
    return ()


def _attributes(value: object) -> Iterator[object]:
    yield from _hidden_parts(value)
    names: list[str] = list(vars(value)) if hasattr(value, "__dict__") else []
    for klass in type(value).__mro__:
        slots: object = vars(klass).get("__slots__", ())
        names += [slots] if isinstance(slots, str) else list(cast("Iterable[str]", slots))
    for name in dict.fromkeys(names):
        try:
            yield getattr(value, name)
        except Exception:  # noqa: BLE001, S112 - an unset slot or a raising property holds nothing
            continue


def reaches(value: object, needle: str, seen: set[int], depth: int = 0) -> bool:
    """`holding`'s rule, reading an object's slots as well as its `__dict__`.

    `tests/refusal_frames.py` reads the slots only of an object with no `__dict__`. SQLAlchemy's
    `CursorResult` has both, and keeps the statement it ran, parameters and all, in a slot.
    """
    if depth > MAX_DEPTH or id(value) in seen or inspect.isclass(value) or inspect.ismodule(value):
        return False
    seen.add(id(value))
    if isinstance(value, str):
        return needle in value
    if isinstance(value, (bytes, bytearray)):
        return needle.encode() in value
    if isinstance(value, Mapping):
        mapping = cast("Mapping[object, object]", value)
        children: list[object] = [*mapping.keys(), *mapping.values()]
    elif isinstance(value, (list, tuple, set, frozenset)):
        children = list(cast("Collection[object]", value))
    else:
        children = list(_attributes(value))
    return any(reaches(child, needle, seen, depth + 1) for child in children)


def reached_in_library(exc: BaseException, needle: str) -> tuple[str, ...]:
    """Every `file:function.local` of a library frame that `reaches` the needle; names only.

    `self` is a local like any other: a reporter that captures locals serializes it.
    """
    return tuple(
        sorted(
            {
                where(frame, local)
                for current in chained(exc)
                for frame in traceback_frames(current)
                if is_library(frame)
                for local, value in list(frame.f_locals.items())
                if reaches(value, needle, set())
            }
        )
    )


def nothing_anywhere(seen: Emitted, exc: BaseException) -> dict[str, tuple[str, ...]]:
    return {**in_library(seen), "reached": reached_in_library(exc, TOKEN)}


CLEAN_EVERYWHERE = {**CLEAN, "reached": ()}


def store_frames(seen: Emitted) -> tuple[str, ...]:
    return tuple(frame for frame in seen.library_frames if frame.startswith(STORE_FRAMES))


def deepest(flavour: str) -> str:
    """The store frame a failing statement is raised from, on each flavour."""
    return "sqlalchemy_store.py:_queried" if flavour == "async" else "sync_store.py:_queried"


async def connected(build: StoreFixture, options: dict[str, Any] | None = None) -> Store:
    store, _ = build(options)
    await store.connect()
    return store


def resolver(store: Store, **settings: Any) -> Callable[[Any], Awaitable[object]]:
    options = settings.pop("verifier", {})
    verifier = CookieVerifier(
        secret=SECRET,
        store=store,
        csrf=CsrfDisabled(reason="these rows are not about cross-site request forgery"),
        secure_cookies=False,
        **options,
    )
    return resolver_of(BetterAuth(verifiers=[verifier], **settings).current_session())


def presented() -> Any:
    return request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])


class UnexpectedFault:
    """Makes an engine's driver raise something that is no database error at all.

    SQLAlchemy wraps only the DBAPI's own errors, so this one leaves the driver layer as itself and
    propagates out of the store untranslated: the shape of a bug in a driver or a plugin.
    """

    def __init__(self, engine: Engine | AsyncEngine, monkeypatch: pytest.MonkeyPatch) -> None:
        dialect = (engine.sync_engine if isinstance(engine, AsyncEngine) else engine).dialect

        def do_execute(cursor: Any, statement: str, parameters: Any, context: Any = None) -> None:
            raise RuntimeError(UNEXPECTED)

        monkeypatch.setattr(dialect, "do_execute", do_execute)


# ---------------------------------------------------------------- a driver failure


@pytest.mark.anyio
async def test_a_driver_failure_leaves_the_token_in_no_store_frame(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await connected(build)
    DriverFault(build.engines[-1], monkeypatch).error = DeniedError

    with pytest.raises(AuthServiceUnavailable) as caught:
        await store.fetch_session_by_token(TOKEN)

    seen = walked(caught.value, Looking((TOKEN,)))
    assert type(caught.value) is AuthServiceUnavailable
    assert caught.value.reason.startswith(LOOKUP_REASON)
    assert "sqlalchemy_store.py:fetch_session_by_token" in seen.library_frames
    assert nothing_anywhere(seen, caught.value) == CLEAN_EVERYWHERE


@pytest.mark.anyio
async def test_the_refusal_fastapi_gets_by_default_carries_no_token_in_a_store_frame(
    build: StoreFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The store's own refusal, re-raised as itself through the verifier and the dispatcher."""
    store = await connected(build)
    DriverFault(build.engines[-1], monkeypatch).error = DeniedError
    connection = presented()

    with pytest.raises(AuthServiceUnavailable) as caught:
        await resolver(store)(connection)

    seen = walked(caught.value, Looking((TOKEN, COOKIE_VALUE), (connection,)))
    assert type(caught.value) is AuthServiceUnavailable
    assert caught.value.reason.startswith(LOOKUP_REASON)
    assert "sqlalchemy_store.py:fetch_session_by_token" in seen.library_frames
    assert in_library(seen) == CLEAN


@pytest.mark.anyio
async def test_the_503_opt_in_replaces_the_refusal_and_no_store_frame_is_on_it(
    build: StoreFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Measured on the unfixed code: the dispatcher raises a new 503 from None, so the store's
    frames are not on what FastAPI gets under the opt-in, and the walk finds nothing there."""
    store = await connected(build)
    DriverFault(build.engines[-1], monkeypatch).error = DeniedError
    connection = presented()

    with pytest.raises(AuthServiceUnavailable) as caught:
        await resolver(store, **OPT_IN)(connection)

    seen = walked(caught.value, Looking((TOKEN, COOKIE_VALUE), (connection,)))
    assert type(caught.value) is AuthServiceUnavailable503
    assert "core.py:_verified" in seen.library_frames
    assert store_frames(seen) == ()
    assert in_library(seen) == CLEAN


# ---------------------------------------------------------------- a cancellation, a deadline


def held_driver(
    build: StoreFixture, store: Store, monkeypatch: pytest.MonkeyPatch
) -> tuple[Callable[[], Awaitable[object]], Callable[[], Awaitable[None]]]:
    """Hold every statement in the driver: how to know one arrived, and how to let them all go."""
    engine = build.engines[-1]
    if isinstance(engine, AsyncEngine):
        gate = AsyncDriverGate(engine, monkeypatch)

        async def opened() -> None:
            gate.open()

        return gate.arrived.wait, opened

    assert isinstance(store, SyncStoreAdapter)
    threaded = DriverGate(engine, monkeypatch)

    async def released() -> None:
        threaded.release.set()
        await every_slot_returned(store)

    return lambda: threaded.entered(1), released


class Caught:
    """The cancellation a lookup saw, kept so its traceback can be walked after the scope."""

    def __init__(self) -> None:
        self.error: BaseException | None = None

    def around(self, call: Callable[[], Awaitable[object]]) -> Callable[[], Awaitable[None]]:
        async def watched() -> None:
            try:
                await call()
            except anyio.get_cancelled_exc_class() as exc:
                self.error = exc
                raise

        return watched


@pytest.mark.anyio
async def test_a_cancelled_lookup_leaves_the_token_in_no_store_frame(
    build: StoreFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client went away while the database held the statement: the cancellation reaches the
    caller through the store's frames, and those frames hold nothing by then."""
    store = await connected(build)
    arrived, release = held_driver(build, store, monkeypatch)
    connection = presented()
    caught = Caught()
    resolve = resolver(store, verifier={"lookup_timeout": LONG})

    try:
        await abandoned_once_inside(arrived, caught.around(lambda: resolve(connection)))
    finally:
        await release()

    assert caught.error is not None
    seen = walked(caught.error, Looking((TOKEN, COOKIE_VALUE), (connection,)))
    assert "sqlalchemy_store.py:fetch_session_by_token" in seen.library_frames
    assert in_library(seen) == CLEAN


class TestSyncAdapterQueue:
    """The sync adapter alone: only it queues a lookup for a worker slot."""

    @pytest.fixture(params=["asyncio", "trio"])
    def anyio_backend(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    @pytest.fixture
    def flavour(self) -> str:
        return "sync"

    @pytest.mark.anyio
    async def test_a_lookup_cancelled_while_queued_for_a_worker_leaves_the_token_in_no_frame(
        self, build: StoreFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The second lookup waits for the one slot the first holds; cancelled there, it never
        started a thread, and its frames hold nothing."""
        store = await connected(build, {"max_concurrency": 1})
        assert isinstance(store, SyncStoreAdapter)
        engine = build.engines[-1]
        assert isinstance(engine, Engine)
        gate = DriverGate(engine, monkeypatch)
        caught = Caught()
        limiter = store._get_limiter()  # pyright: ignore[reportPrivateUsage]

        async def queued() -> None:
            await anyio.wait_all_tasks_blocked()
            assert limiter.statistics().tasks_waiting == 1, "the second lookup is not queued"

        try:
            with anyio.fail_after(GUARD):
                async with anyio.create_task_group() as group:
                    group.start_soon(store.fetch_session_by_token, TOKEN)
                    await gate.entered(1)
                    await abandoned_once_inside(
                        queued, caught.around(lambda: store.fetch_session_by_token(TOKEN))
                    )
                    gate.release.set()
        finally:
            gate.release.set()
            await every_slot_returned(store)

        assert caught.error is not None
        seen = walked(caught.error, Looking((TOKEN,)))
        assert "thread_handoff.py:run_in_worker" in seen.library_frames
        assert in_library(seen) == CLEAN

    @pytest.mark.anyio
    async def test_a_call_withdrawn_before_its_worker_starts_is_dropped_by_the_slot(self) -> None:
        """Held for the worker, then withdrawn by its caller before the worker began (`settle`
        while pending): from then on nothing the slot, or the `start` the thread runner was
        handed, reaches still reaches the token, and `start` refuses to run it."""
        limiter = anyio.CapacityLimiter(1)
        post = thread_handoff._post_to_this_loop()  # pyright: ignore[reportPrivateUsage]
        slot = thread_handoff._Slot(limiter, post)  # pyright: ignore[reportPrivateUsage]
        await limiter.acquire_on_behalf_of(slot)
        ran: list[str] = []
        slot.hold(functools.partial(ran.append, TOKEN))
        assert reaches(slot, TOKEN, set()), "the walk does not see the call the slot holds"

        slot.settle()

        assert {
            "slot": reaches(slot, TOKEN, set()),
            "start": reaches(slot.start, TOKEN, set()),
        } == {"slot": False, "start": False}
        with pytest.raises(thread_handoff.AbandonedBeforeStartError):
            slot.start()
        assert ran == []
        assert limiter.borrowed_tokens == 0


@pytest.mark.anyio
async def test_the_lookup_deadline_refusal_carries_no_store_frame(
    build: StoreFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Measured on the unfixed code: the verifier's overrun refusal is a new object raised from
    None, so whatever the store's frames held, none of them is on it."""
    store = await connected(build)
    _arrived, release = held_driver(build, store, monkeypatch)
    connection = presented()

    try:
        with anyio.fail_after(GUARD), pytest.raises(AuthServiceUnavailable) as caught:
            await resolver(store, verifier={"lookup_timeout": DEADLINE})(connection)
    finally:
        await release()

    seen = walked(caught.value, Looking((TOKEN, COOKIE_VALUE), (connection,)))
    assert OVERRUN_REASON in caught.value.reason
    assert "cookie_verifier.py:_looked_up" in seen.library_frames
    assert store_frames(seen) == ()
    assert in_library(seen) == CLEAN


# ---------------------------------------------------------------- a ConfigurationError on the way


@pytest.mark.anyio
async def test_a_configuration_error_at_first_use_discovery_leaves_no_token(
    build: StoreFixture,
) -> None:
    """No `connect()`, and a table the database does not have: the first lookup's discovery
    refuses, with the token already bound."""
    store, _ = build({"session_table": "sessions"})

    with pytest.raises(ConfigurationError) as caught:
        await store.fetch_session_by_token(TOKEN)

    seen = walked(caught.value, Looking((TOKEN,)))
    assert "sqlalchemy_store.py:_ready" in seen.library_frames
    assert nothing_anywhere(seen, caught.value) == CLEAN_EVERYWHERE


@pytest.mark.anyio
async def test_the_autocommit_refusal_at_lookup_time_leaves_no_token(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An engine switched to AUTOCOMMIT after `connect()` is refused before the lookup's first
    statement. `statement_timeout=` is Postgres-only at construction, so the bound is set on the
    store afterwards: the refusal itself, and every frame it passes, are the shipped ones."""
    store = await connected(build)
    monkeypatch.setattr(store, "_timeout", 1000)
    build.engines[-1].update_execution_options(isolation_level="AUTOCOMMIT")

    with pytest.raises(ConfigurationError) as caught:
        await store.fetch_session_by_token(TOKEN)

    seen = walked(caught.value, Looking((TOKEN,)))
    assert "AUTOCOMMIT" in str(caught.value)
    assert deepest(flavour) in seen.library_frames
    assert nothing_anywhere(seen, caught.value) == CLEAN_EVERYWHERE


# ---------------------------------------------------------------- an exception nobody expected


@pytest.mark.anyio
async def test_an_unexpected_driver_exception_leaves_the_token_in_no_store_frame(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await connected(build)
    UnexpectedFault(build.engines[-1], monkeypatch)

    with pytest.raises(RuntimeError) as caught:
        await store.fetch_session_by_token(TOKEN)

    seen = walked(caught.value, Looking((TOKEN,)))
    assert str(caught.value) == UNEXPECTED
    assert deepest(flavour) in seen.library_frames
    assert nothing_anywhere(seen, caught.value) == CLEAN_EVERYWHERE


@pytest.mark.anyio
async def test_an_unexpected_exception_while_rows_are_read_leaves_no_token(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The statement ran; reading its rows fails. The result being read keeps the statement it
    ran, parameters and all, in a slot only `reaches` reads (`holding` does not)."""
    store = await connected(build)

    def broken(self: MappingResult, size: int | None = None) -> Any:
        raise RuntimeError(UNEXPECTED)

    monkeypatch.setattr(MappingResult, "fetchmany", broken)

    with pytest.raises(RuntimeError) as caught:
        await store.fetch_session_by_token(TOKEN)

    seen = walked(caught.value, Looking((TOKEN,)))
    assert str(caught.value) == UNEXPECTED
    assert "sqlalchemy_core.py:rows" in seen.library_frames
    assert deepest(flavour) in seen.library_frames
    assert nothing_anywhere(seen, caught.value) == CLEAN_EVERYWHERE


# ---------------------------------------------------------------- the slot-reading walk itself


class _Slotted:
    __slots__ = ("kept",)


class _SlottedWithDict(_Slotted):
    """No `__slots__` of its own, so it has a `__dict__` beside its parent's slot."""


def test_the_slot_reading_walk_sees_a_slot_that_holding_does_not() -> None:
    carrier = _SlottedWithDict()
    carrier.kept = {"token": TOKEN}
    empty = _SlottedWithDict()
    empty.kept = {"token": "nothing here"}
    try:
        raise RuntimeError("planted beside the carrier")
    except RuntimeError as exc:
        error = exc

    assert holding(error, TOKEN) == []
    assert reaches(carrier, TOKEN, set())
    assert not reaches(empty, TOKEN, set())


class _Holder:
    __slots__ = ("kept",)

    def __init__(self, kept: object) -> None:
        self.kept = kept

    def run(self) -> None:
        return None


def test_the_walk_follows_a_partial_and_a_bound_method_into_what_they_keep() -> None:
    """What a thread runner is handed: a `partial`'s arguments, and a bound method's instance."""
    assert reaches(functools.partial(print, {"token": TOKEN}), TOKEN, set())
    assert reaches(_Holder({"token": TOKEN}).run, TOKEN, set())
    assert not reaches(functools.partial(print, {"token": "nothing"}), TOKEN, set())
    assert not reaches(_Holder(None).run, TOKEN, set())


# ---------------------------------------------------------------- RedisSessionStore


class FailingRedis:
    """Answers nothing, and raises on every read: Redis gone away mid-lookup."""

    async def get(self, name: str) -> Any:
        raise ConnectionError("redis went away mid-read")


class KeepingRedis:
    """Keeps the key it was asked for, then raises: a client that holds it by construction."""

    def __init__(self) -> None:
        self.asked = ""

    async def get(self, name: str) -> Any:
        self.asked = name
        raise ConnectionError("redis went away mid-read")


class TestRedisStore:
    """Already clean before this change (`tests/test_redis_store_hygiene.py`); the same walk as
    the SQL rows, so the three stores are held to one instrument."""

    @pytest.fixture(params=["asyncio", "trio"])
    def anyio_backend(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    @pytest.mark.anyio
    async def test_a_redis_failure_leaves_the_token_in_no_store_frame(self) -> None:
        store = RedisSessionStore(client=FailingRedis())

        with pytest.raises(ConnectionError) as caught:
            await store.fetch_session_by_token(TOKEN)

        seen = walked(caught.value, Looking((TOKEN,)))
        assert "redis_store.py:fetch_session_by_token" in seen.library_frames
        assert in_library(seen) == CLEAN

    @pytest.mark.anyio
    async def test_the_walk_checks_a_store_frame_s_self(self) -> None:
        """`reached_in_library`, proved on `self`: a client that keeps the key it was asked for is
        reached through the store the frame runs on, so a store that kept it would be too."""
        store = RedisSessionStore(client=KeepingRedis())

        with pytest.raises(ConnectionError) as caught:
            await store.fetch_session_by_token(TOKEN)

        assert reached_in_library(caught.value, TOKEN) == (
            "redis_store.py:fetch_session_by_token.self",
        )
