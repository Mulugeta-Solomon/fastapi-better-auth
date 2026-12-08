"""What a SQL store raises shows the session token in no frame at all, the thread runner's included.

`test_store_refusal_frames.py` holds this library's frames to account. The refusal the sync adapter
raises is raised on a worker thread and travels back through anyio (and trio), whose frames are on
the same traceback an error reporter reads, and keep what the library handed them. So these rows
walk every frame on what propagates, and on what it chains to, and look at each local's `repr`;
only the test's own frames (every file under `tests/`) are left out.

Each row first pins the frame it is about, so a traceback that stopped passing through it cannot
pass silently. For the sync adapter's cancellation, a frame of the thread runner (or of the
limiter, for a lookup still queued for a slot); and once the call has ended, nothing the thread
runner holds as `func` or `args` reaches the parameters through attributes either (`reaches`).
For what the sync adapter raises, the worker thread's own `_Slot.start`, which keeps the call's
error for the caller to raise again, and no thread runner frame at all: a call's outcome never
travels through the runner (F88).

Where a third party's frame holds the token and the library cannot help it, the row says which
package that is instead of asserting nothing: the driver layer's own frames keep the parameters a
statement was given.
"""

from __future__ import annotations

import pathlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from types import FrameType
from typing import Any

import anyio
import pytest
from sqlalchemy import Engine
from sqlalchemy.engine import MappingResult

from fastapi_better_auth import (
    AuthServiceUnavailable,
    ConfigurationError,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
)
from fastapi_better_auth._internal.stores import thread_handoff
from tests.deadlines import (
    GUARD,
    LONG,
    DriverGate,
    abandoned_once_inside,
    every_call_ended,
    every_slot_returned,
)
from tests.emit_frames import chained, traceback_frames
from tests.refusal_frames import reaches
from tests.stores import TOKEN, DeniedError, DriverFault, StoreFixture
from tests.test_store_refusal_frames import (
    CASES,
    COOKIE_VALUE,
    UNEXPECTED,
    USER,
    Caught,
    UnexpectedFault,
    connected,
    held_driver,
    presented,
    resolver,
)

TESTS = pathlib.Path(__file__).resolve().parent
THREAD_RUNNER = "anyio.to_thread"
RUNNERS = ("anyio.", "trio.")
"""The packages a sync adapter's call passes through on its way to a worker thread and back."""
STORE = "fastapi_better_auth._internal.stores.sqlalchemy_store"
DRIVER_LAYER = "sqlalchemy."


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


# ---------------------------------------------------------------- the walk


def _module(frame: FrameType) -> str:
    name: object = frame.f_globals.get("__name__")
    return name if isinstance(name, str) else "<unknown>"


_TEST_FILES: dict[str, bool] = {}


def _the_tests_own(frame: FrameType) -> bool:
    file = frame.f_code.co_filename
    if file not in _TEST_FILES:
        _TEST_FILES[file] = TESTS in pathlib.Path(file).resolve().parents
    return _TEST_FILES[file]


def _frames(exc: BaseException) -> Iterator[FrameType]:
    for current in chained(exc):
        yield from traceback_frames(current)


def _label(frame: FrameType, local: str) -> str:
    return f"{_module(frame)}:{frame.f_code.co_name}.{local}"


def _shows(value: object, needles: tuple[str, ...]) -> bool:
    try:
        text = repr(value)
    except Exception:  # noqa: BLE001 - a reporter writes a placeholder; nothing shown
        return False
    return any(needle in text for needle in needles)


def shown_anywhere(
    exc: BaseException, needles: tuple[str, ...], ignore: tuple[object, ...] = ()
) -> tuple[str, ...]:
    """Every `module:function.local` outside `tests/` whose `repr` shows a needle; names only."""
    excluded = {id(item) for item in ignore}
    return tuple(
        sorted(
            {
                _label(frame, local)
                for frame in _frames(exc)
                if not _the_tests_own(frame)
                for local, value in list(frame.f_locals.items())
                if id(value) not in excluded and _shows(value, needles)
            }
        )
    )


def walked_modules(exc: BaseException) -> frozenset[str]:
    return frozenset(_module(frame) for frame in _frames(exc))


def runner_reach(exc: BaseException) -> tuple[str, ...]:
    """The thread runner's `func` and `args` locals that still reach the token by attribute."""
    return tuple(
        sorted(
            {
                _label(frame, local)
                for frame in _frames(exc)
                if _module(frame).startswith(RUNNERS)
                for local in ("func", "args")
                if local in frame.f_locals and reaches(frame.f_locals[local], TOKEN)
            }
        )
    )


def anywhere(
    exc: BaseException, needles: tuple[str, ...] = (TOKEN, *USER), ignore: tuple[object, ...] = ()
) -> dict[str, tuple[str, ...]]:
    return {"shown": shown_anywhere(exc, needles, ignore), "runner reaches": runner_reach(exc)}


NOTHING = {"shown": (), "runner reaches": ()}


def passed_through(flavour: str, exc: BaseException) -> str:
    """The frame each flavour's row is about: the thread runner, or the async store itself."""
    wanted = THREAD_RUNNER if flavour == "sync" else STORE
    return wanted if wanted in walked_modules(exc) else f"no {wanted} frame was walked"


def expected(flavour: str) -> str:
    return THREAD_RUNNER if flavour == "sync" else STORE


WORKER = "fastapi_better_auth._internal.stores.thread_handoff:start"
"""Where a sync adapter's call raises from: the worker thread's `_Slot.start`, which keeps the error
for the caller (`module:function`)."""


def raised_through(flavour: str, exc: BaseException) -> str:
    """The frame each flavour's raised row is about: the worker thread's own, with no thread runner
    frame anywhere on the way, or the async store itself."""
    if flavour != "sync":
        return passed_through(flavour, exc)
    if any(module.startswith(RUNNERS) for module in walked_modules(exc)):
        return "a thread runner frame was walked"
    walked = {f"{_module(frame)}:{frame.f_code.co_name}" for frame in _frames(exc)}
    return WORKER if WORKER in walked else f"no {WORKER} frame was walked"


def raised_expected(flavour: str) -> str:
    return WORKER if flavour == "sync" else STORE


# ---------------------------------------------------------------- the rows


@pytest.mark.anyio
async def test_a_driver_failure_shows_the_token_in_no_frame(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await connected(build)
    DriverFault(build.engines[-1], monkeypatch).error = DeniedError

    with pytest.raises(AuthServiceUnavailable) as caught:
        await store.fetch_session_by_token(TOKEN)

    assert raised_through(flavour, caught.value) == raised_expected(flavour)
    assert anywhere(caught.value) == NOTHING


@pytest.mark.anyio
async def test_the_refusal_fastapi_gets_by_default_shows_the_token_in_no_frame(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await connected(build)
    DriverFault(build.engines[-1], monkeypatch).error = DeniedError
    connection = presented()

    with pytest.raises(AuthServiceUnavailable) as caught:
        await resolver(store)(connection)

    assert type(caught.value) is AuthServiceUnavailable
    assert raised_through(flavour, caught.value) == raised_expected(flavour)
    assert anywhere(caught.value, (TOKEN, COOKIE_VALUE, *USER), (connection,)) == NOTHING


class WalkedWhenCaught:
    """`Caught`, which also walks the cancellation at the moment the lookup catches it."""

    def __init__(self, walk: Callable[[BaseException], dict[str, object]]) -> None:
        self.error: BaseException | None = None
        self.verdict: dict[str, object] | None = None
        self._walk = walk

    def around(self, call: Callable[[], Awaitable[object]]) -> Callable[[], Awaitable[None]]:
        async def watched() -> None:
            try:
                await call()
            except anyio.get_cancelled_exc_class() as exc:
                self.error = exc
                self.verdict = self._walk(exc)
                raise

        return watched


def outcomes_taken_in(monkeypatch: pytest.MonkeyPatch) -> Callable[[], Awaitable[int]]:
    """How to wait until the loop has taken in what every abandoned worker returned.

    On trio a worker posts its outcome only after it has given its slot back, so a slot that is
    back says nothing about it; the loop releases the call's own thread limiter as it takes the
    outcome in, and that is what is waited for. On asyncio that limiter is back as soon as the
    caller leaves, so there the wait is the drain alone.
    """
    limiters: list[anyio.CapacityLimiter] = []
    handed = thread_handoff.run_sync

    async def recorded(
        func: Callable[[], object], *, abandon_on_cancel: bool, limiter: anyio.CapacityLimiter
    ) -> object:
        limiters.append(limiter)
        return await handed(func, abandon_on_cancel=abandon_on_cancel, limiter=limiter)

    monkeypatch.setattr(thread_handoff, "run_sync", recorded)

    async def taken_in() -> int:
        """Wait, and say how many worker calls were waited for."""
        probe = object()
        with anyio.fail_after(GUARD):
            for limiter in limiters:
                await limiter.acquire_on_behalf_of(probe)
                limiter.release_on_behalf_of(probe)
        await anyio.wait_all_tasks_blocked()
        return len(limiters)

    return taken_in


@pytest.mark.anyio
async def test_a_cancelled_lookup_shows_the_token_in_no_frame(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Walked twice: when the lookup catches the cancellation, while its call is still held in
    the driver, and again once that abandoned call has ended and the loop has taken in what it
    returned."""
    store = await connected(build)
    arrived, release = held_driver(build, store, monkeypatch)
    taken_in = outcomes_taken_in(monkeypatch)
    connection = presented()
    needles, ignore = (TOKEN, COOKIE_VALUE, *USER), (connection,)

    def verdict(exc: BaseException) -> dict[str, object]:
        return {"through": passed_through(flavour, exc), **anywhere(exc, needles, ignore)}

    caught = WalkedWhenCaught(verdict)
    resolve = resolver(store, verifier={"lookup_timeout": LONG})

    try:
        await abandoned_once_inside(arrived, caught.around(lambda: resolve(connection)))
    finally:
        await release()
    if isinstance(store, SqlAlchemySessionStore):
        await every_call_ended(store)
    # trio holds the abandoned outcome, token included, in a frame's `TrioToken` until taken in.
    waited = await taken_in()

    assert caught.error is not None
    assert waited == (1 if flavour == "sync" else 0), "the worker call was not seen to be taken in"
    clean = {"through": expected(flavour), **NOTHING}
    assert {"when caught": caught.verdict, "taken in": verdict(caught.error)} == {
        "when caught": clean,
        "taken in": clean,
    }


@pytest.mark.anyio
async def test_the_autocommit_refusal_shows_the_token_in_no_frame(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await connected(build)
    monkeypatch.setattr(store, "_timeout", 1000)
    build.engines[-1].update_execution_options(isolation_level="AUTOCOMMIT")

    with pytest.raises(ConfigurationError) as caught:
        await store.fetch_session_by_token(TOKEN)

    assert raised_through(flavour, caught.value) == raised_expected(flavour)
    assert anywhere(caught.value) == NOTHING


@pytest.mark.anyio
async def test_an_unexpected_error_while_rows_are_read_shows_the_token_in_no_frame(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await connected(build)

    def broken(self: MappingResult, size: int | None = None) -> Any:
        raise RuntimeError(UNEXPECTED)

    monkeypatch.setattr(MappingResult, "fetchmany", broken)

    with pytest.raises(RuntimeError) as caught:
        await store.fetch_session_by_token(TOKEN)

    assert raised_through(flavour, caught.value) == raised_expected(flavour)
    assert anywhere(caught.value) == NOTHING


@pytest.mark.anyio
async def test_an_unexpected_driver_error_shows_the_token_only_in_the_driver_layer(
    build: StoreFixture, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not "nothing": the exception is raised inside the driver layer and leaves as itself, so
    SQLAlchemy's own frames, which keep the parameters the statement was given, are on it. Pinned
    by package rather than by frame name, which moves between SQLAlchemy releases."""
    store = await connected(build)
    UnexpectedFault(build.engines[-1], monkeypatch)

    with pytest.raises(RuntimeError) as caught:
        await store.fetch_session_by_token(TOKEN)

    walk = anywhere(caught.value)
    outside = tuple(name for name in walk["shown"] if not name.startswith(DRIVER_LAYER))
    assert raised_through(flavour, caught.value) == raised_expected(flavour)
    assert walk["shown"] != (), "the driver layer no longer keeps the parameters: pin nothing"
    assert {"outside the driver layer": outside, "runner reaches": walk["runner reaches"]} == {
        "outside the driver layer": (),
        "runner reaches": (),
    }


class TestSyncAdapterQueue:
    @pytest.fixture(params=["asyncio", "trio"])
    def anyio_backend(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    @pytest.fixture
    def flavour(self) -> str:
        return "sync"

    @pytest.mark.anyio
    async def test_a_lookup_cancelled_while_queued_shows_the_token_in_no_frame(
        self, build: StoreFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Cancelled while it waits for the one slot: it never reached the thread runner, so the
        frame pinned is the limiter's own."""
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
        modules = walked_modules(caught.error)
        assert any(module.startswith(RUNNERS) for module in modules), "no anyio frame was walked"
        assert anywhere(caught.error) == NOTHING
