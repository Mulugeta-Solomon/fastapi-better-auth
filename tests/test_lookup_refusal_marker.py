"""Which lookup a database error's refusal names, wherever in the lookup the error came from.

The refusal's `reason` and the outage warning carry one fingerprint: of the session token, or of
the user id. The fingerprint of nothing at all looks like any other, so these rows compare both
with the one computed from the subject itself, for an error out of each step of a lookup: opening
the connection, setting the bound, running the statement, reading the rows, and closing the
connection, after a read that succeeded or while another error is on its way.

Beside them, what a lookup does with an error that is no database error, with a `MemoryError`, and
with a caller that has left. A `sqlite3.Error` out of the driver is wrapped by SQLAlchemy as a live
one is; an error out of a step that is the library's own is SQLAlchemy's already.
"""

from __future__ import annotations

import logging
import pathlib
import threading
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from sqlalchemy import Connection, Engine
from sqlalchemy.engine import MappingResult
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from fastapi_better_auth import AuthServiceUnavailable, SqlAlchemySessionStore, SyncStoreAdapter
from fastapi_better_auth._internal.reasons import fingerprint
from fastapi_better_auth._internal.stores import sqlalchemy_core, sqlalchemy_store
from fastapi_better_auth._internal.stores.outage import OutageLatch
from tests.deadlines import (
    AsyncDriverGate,
    DriverGate,
    abandoned_once_inside,
    every_call_ended,
    every_slot_returned,
    kinds,
    outage_lines,
)
from tests.emit_frames import Looking, library_frames, walked
from tests.log_hygiene import capturing
from tests.stores import TOKEN, USER_ID, DeniedError, DriverFault, StoreFixture
from tests.test_store_refusal_frames import Caught

Store = SqlAlchemySessionStore | SyncStoreAdapter
Lookup = Callable[[Store], Awaitable[object]]
Plant = Callable[["Broken"], None]

CASES = {
    "async-asyncio": ("async", "asyncio"),
    "sync-asyncio": ("sync", "asyncio"),
    "sync-trio": ("sync", "trio"),
}
LOOKUPS: dict[str, tuple[Lookup, str]] = {
    "session": (lambda store: store.fetch_session_by_token(TOKEN), TOKEN),
    "user": (lambda store: store.fetch_user_by_id(USER_ID), USER_ID),
}
EITHER_LOOKUP = pytest.mark.parametrize("lookup", list(LOOKUPS))
DEEPEST = {"async": "sqlalchemy_store.py:_queried", "sync": "sync_store.py:_queried"}
TRANSLATES = {"async": "sqlalchemy_store.py:_select", "sync": "sync_store.py:_queried"}


class Interrupted(BaseException):
    """An error that is no `Exception`."""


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
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


@dataclass
class Broken:
    """A store whose schema is read, ready for a row to break one step of its next lookup."""

    store: Store
    engine: Engine | AsyncEngine
    patch: pytest.MonkeyPatch
    reported: list[tuple[str, int]] = field(default_factory=list[tuple[str, int]])
    """Each marker `report_once` was given, and the thread it was given on."""
    held_at_the_report: list[tuple[str, ...]] = field(default_factory=list[tuple[str, ...]])
    """What the library's frames on the error held of either subject when it was called."""
    fired: list[str] = field(default_factory=list[str])
    """Every planted error that was raised, by its step."""

    @property
    def dialect(self) -> Any:
        engine = self.engine
        return (engine.sync_engine if isinstance(engine, AsyncEngine) else engine).dialect


@pytest.fixture
async def broken(
    tmp_path: pathlib.Path, flavour: str, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[Broken]:
    fixture = StoreFixture(tmp_path, flavour)
    store, _ = fixture()
    await store.connect()
    made = Broken(store, fixture.engines[-1], monkeypatch)
    really_report = sqlalchemy_store.report_once

    def report_once(latch: OutageLatch, error: BaseException, marker: str) -> None:
        made.reported.append((marker, threading.get_ident()))
        seen = walked(error, Looking((TOKEN, USER_ID), (store,)))
        made.held_at_the_report.append(seen.held_in_library)
        really_report(latch, error, marker)

    monkeypatch.setattr(sqlalchemy_store, "report_once", report_once)
    yield made
    monkeypatch.undo()
    await fixture.aclose()


# ---------------------------------------------------------------- the steps of a lookup


def database_error(params: dict[str, str] | None = None) -> OperationalError:
    """As SQLAlchemy raises it: with the parameters where a statement had some."""
    return OperationalError("SELECT 1", params, DeniedError("the server went away"))


def out_of_connect(broken: Broken) -> None:
    def connect(self: Engine) -> Connection:
        broken.fired.append("connect")
        raise database_error()

    broken.patch.setattr(Engine, "connect", connect)


def out_of_the_bound(broken: Broken) -> None:
    def refused(connection: object) -> None:
        broken.fired.append("the bound")
        raise database_error()

    async def refused_later(connection: object) -> None:
        refused(connection)

    is_async = isinstance(broken.store, SqlAlchemySessionStore)
    broken.patch.setattr(broken.store, "_bounded", refused_later if is_async else refused)


def out_of_execute(error: BaseException) -> Plant:
    def plant(broken: Broken) -> None:
        def do_execute(cursor: Any, statement: str, parameters: Any, context: Any = None) -> None:
            broken.fired.append("execute")
            raise error

        broken.patch.setattr(broken.dialect, "do_execute", do_execute)

    return plant


def out_of_the_rows(broken: Broken) -> None:
    def fetchmany(self: MappingResult, size: int | None = None) -> Any:
        broken.fired.append("the rows")
        raise database_error({"token": TOKEN, "user_id": USER_ID})

    broken.patch.setattr(MappingResult, "fetchmany", fetchmany)


def out_of_the_close(broken: Broken) -> None:
    """The first close raises once the connection is back in its pool; a second one succeeds."""
    really_close = Connection.close

    def close(self: Connection) -> None:
        really_close(self)
        if "the close" not in broken.fired:
            broken.fired.append("the close")
            raise database_error()

    broken.patch.setattr(Connection, "close", close)


STEPS: dict[str, dict[str, Plant]] = {
    "connect": {"connect": out_of_connect},
    "the bound": {"the bound": out_of_the_bound},
    "execute": {"execute": out_of_execute(DeniedError(TOKEN))},
    "the rows": {"the rows": out_of_the_rows},
    "the close, after a good read": {"the close": out_of_the_close},
    "the close, after execute failed": {
        "execute": out_of_execute(DeniedError(TOKEN)),
        "the close": out_of_the_close,
    },
    "the close, after an error of another kind": {
        "execute": out_of_execute(RuntimeError("no database error")),
        "the close": out_of_the_close,
    },
    "the close, after a MemoryError": {
        "execute": out_of_execute(MemoryError()),
        "the close": out_of_the_close,
    },
}
"""Each step a lookup can fail at: the errors planted there, in the order they are raised."""


@pytest.mark.anyio
@EITHER_LOOKUP
@pytest.mark.parametrize("step", list(STEPS))
async def test_the_refusal_and_the_report_name_the_lookup_s_own_subject(
    step: str, lookup: str, broken: Broken, flavour: str, records: list[logging.LogRecord]
) -> None:
    ask, subject = LOOKUPS[lookup]
    for plant in STEPS[step].values():
        plant(broken)

    with pytest.raises(AuthServiceUnavailable) as caught:
        await ask(broken.store)

    assert broken.fired == list(STEPS[step]), "a planted error was never raised"
    marker = fingerprint(subject)
    assert caught.value.reason == f"session store lookup could not complete [{marker}]"
    assert (caught.value.__cause__, caught.value.__context__) == (None, None)
    assert [given for given, _ in broken.reported] == [marker]
    assert [line.args for line in outage_lines(records)] == [("DeniedError", "42501", marker)]
    on_the_callers_thread = broken.reported[0][1] == threading.get_ident()
    assert on_the_callers_thread is (flavour == "async")
    assert TRANSLATES[flavour] in library_frames(caught.value)
    assert walked(caught.value, Looking((subject,))).held_in_library == ()


# ---------------------------------------------------------------- what is not translated


@pytest.mark.anyio
@EITHER_LOOKUP
async def test_a_lookup_that_succeeds_computes_no_marker(lookup: str, broken: Broken) -> None:
    ask, _ = LOOKUPS[lookup]
    asked: list[object] = []
    broken.patch.setattr(sqlalchemy_core, "lookup_marker", asked.append)

    assert await ask(broken.store) is not None

    assert (asked, broken.reported) == ([], [])


@pytest.mark.anyio
@EITHER_LOOKUP
async def test_an_error_of_another_kind_leaves_as_itself_and_is_not_reported(
    lookup: str, broken: Broken, flavour: str
) -> None:
    ask, subject = LOOKUPS[lookup]
    error = RuntimeError("no database error")
    out_of_execute(error)(broken)

    with pytest.raises(RuntimeError) as caught:
        await ask(broken.store)

    assert caught.value is error
    assert (error.__cause__, error.__context__) == (None, None)
    assert broken.reported == []
    assert library_frames(error).count(DEEPEST[flavour]) == 1
    assert walked(error, Looking((subject,))).held_in_library == ()


@pytest.mark.anyio
@EITHER_LOOKUP
async def test_a_memory_error_out_of_the_statement_leaves_as_itself_with_nothing_beneath_it(
    lookup: str, broken: Broken
) -> None:
    ask, _ = LOOKUPS[lookup]
    error = MemoryError()
    out_of_execute(error)(broken)

    with pytest.raises(MemoryError) as caught:
        await ask(broken.store)

    entry = "fetch_session_by_token" if lookup == "session" else "fetch_user_by_id"
    assert caught.value is error
    assert (error.__cause__, error.__context__) == (None, None)
    assert library_frames(error) == (f"sqlalchemy_store.py:{entry}",)
    assert broken.reported == []


# ---------------------------------------------------------------- while the connection is closed


@pytest.mark.anyio
@EITHER_LOOKUP
@pytest.mark.parametrize("kind", [RuntimeError, Interrupted])
async def test_the_frame_holds_no_parameter_by_the_time_the_connection_is_closed(
    kind: type[BaseException], lookup: str, broken: Broken, flavour: str
) -> None:
    ask, subject = LOOKUPS[lookup]
    error = kind()
    out_of_execute(error)(broken)
    really_close = Connection.close
    at_the_close: list[tuple[bool, tuple[str, ...]]] = []

    def close(self: Connection) -> None:
        seen = walked(error, Looking((subject,), (broken.store,)))
        at_the_close.append((DEEPEST[flavour] in seen.library_frames, seen.held_in_library))
        really_close(self)

    broken.patch.setattr(Connection, "close", close)

    with pytest.raises(kind) as caught:
        await ask(broken.store)

    assert caught.value is error
    assert at_the_close == [(True, ())]


# ---------------------------------------------------------------- one flavour at a time


class TestTheSyncAdapter:
    @pytest.fixture(params=["sync-asyncio", "sync-trio"])
    def case(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    @pytest.mark.anyio
    @EITHER_LOOKUP
    async def test_a_lookup_its_caller_abandoned_is_still_reported_from_its_own_thread(
        self, lookup: str, broken: Broken, records: list[logging.LogRecord]
    ) -> None:
        store, engine = broken.store, broken.engine
        assert isinstance(store, SyncStoreAdapter) and isinstance(engine, Engine)
        ask, subject = LOOKUPS[lookup]
        DriverFault(engine, broken.patch).error = DeniedError
        gate = DriverGate(engine, broken.patch)
        try:
            await abandoned_once_inside(lambda: gate.entered(1), lambda: ask(store))
            assert broken.reported == []
        finally:
            gate.release.set()
            await every_slot_returned(store)

        assert [given for given, _ in broken.reported] == [fingerprint(subject)]
        assert broken.reported[0][1] != threading.get_ident()
        assert kinds(records) == ["DeniedError"]

    @pytest.mark.anyio
    @EITHER_LOOKUP
    @pytest.mark.parametrize("step", ["connect", "the close, after a good read"])
    async def test_its_frame_holds_no_parameter_by_the_time_the_failure_is_reported(
        self, step: str, lookup: str, broken: Broken
    ) -> None:
        """The warning goes to the application's log handlers, on the worker thread."""
        ask, _ = LOOKUPS[lookup]
        for plant in STEPS[step].values():
            plant(broken)

        with pytest.raises(AuthServiceUnavailable):
            await ask(broken.store)

        assert broken.held_at_the_report == [()]


class TestTheAsynchronousStore:
    @pytest.fixture
    def case(self) -> str:
        return "async-asyncio"

    @pytest.mark.anyio
    @EITHER_LOOKUP
    @pytest.mark.parametrize("failed", [False, True], ids=["a good read", "a failed statement"])
    async def test_a_cancellation_that_lands_in_the_close_is_what_leaves(
        self, lookup: str, failed: bool, broken: Broken, records: list[logging.LogRecord]
    ) -> None:
        store, engine = broken.store, broken.engine
        assert isinstance(store, SqlAlchemySessionStore) and isinstance(engine, AsyncEngine)
        ask, subject = LOOKUPS[lookup]
        if failed:
            DriverFault(engine, broken.patch).error = DeniedError
        gate = AsyncDriverGate(engine, broken.patch, method="do_rollback")
        caught = Caught()
        try:
            await abandoned_once_inside(gate.arrived.wait, caught.around(lambda: ask(store)))
        finally:
            gate.open()
            await every_call_ended(store)

        assert caught.error is not None
        assert walked(caught.error, Looking((subject,), (store,))).held_in_library == ()
        assert gate.cancellations == 1
        assert broken.reported == []
        assert kinds(records) == []
