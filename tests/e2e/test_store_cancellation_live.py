"""Lookups abandoned at their deadline leave nothing running on the live Postgres (F20).

The unit lane proves, against a driver that only behaves like SQLAlchemy's, that an abandoned
lookup's database call is cancelled exactly once. This proves what that is for, on asyncpg and a
real server: the cancel request reaches Postgres, so the abandoned statement stops there and its
backend goes away, rather than waiting on the server - holding a connection slot and whatever lock
it queued for - while the client-side pool looks perfectly healthy.

The statement is made to hang the honest way: a second connection holds an `ACCESS EXCLUSIVE`
lock on the session table, so every lookup queues behind it. The tables are copies in a schema of
this module's own, so the auth server and every other lane keep reading theirs. Each wave sends
more lookups than the pool has connections; after each one, the store's backends waiting on that
lock must go back to none and the store's connections must stay within the pool. The waits poll
for the condition with a generous backstop instead of sleeping for a guess.

The other cases are a server that stops answering altogether, which no cancel request
reaches: a relay between the store and Postgres stops forwarding both ways (`relay.py`). At the
shipped bound, every abandoned call must have ended within it; on the lockfile's asyncpg the
driver's own two-second close timeout ends them, so that case claims the bound and no more. The
backstop case makes the driver's close unbounded, as asyncpg 0.30.0's is against a silent peer,
and proves by order that the backstop is what ends the calls. Both then require a clean pool and
a store that answers as soon as the relay forwards again.

Every case runs twice where the build has `statement_timeout=`: without it, and with a bound no
case reaches, because each transaction then opens with one more statement (two at discovery,
the probe and the bound) for a stall or a cancellation to land in. One more case lands the stall
exactly there.

Asyncio only: `asyncpg` drives the event loop directly, as in every other store-backed lane.
"""

from __future__ import annotations

import asyncio
import gc
import importlib.metadata
import inspect
import secrets
import time
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any, NamedTuple

import anyio
import pytest
from sqlalchemy import QueuePool, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from fastapi_better_auth import AuthServiceUnavailable, SessionError
from tests.skips import build_predates, build_predates_if, unimportable

from .conftest import POSTGRES_URL
from .relay import StallingRelay

try:
    # The test helpers import post-0.1.0 names too, so they belong under the guard as well: the
    # canary's published-wheel leg installs the last release, and must skip here, not raise.
    from fastapi_better_auth import CookieVerifier, SqlAlchemySessionStore
    from fastapi_better_auth._internal.stores.task_handoff import WIND_DOWN_SECONDS, TaskHandoff
    from tests.cookies import COOKIE, http, run, sign
    from tests.deadlines import GUARD, LONG, LeapingClock, every_call_ended, verifier
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no session stores",
    )

if "lookup_timeout" not in inspect.signature(CookieVerifier.__init__).parameters:
    build_predates(
        "this build of fastapi-better-auth-bridge predates CookieVerifier(lookup_timeout=...)"
    )

pytestmark = pytest.mark.e2e

BOUNDED = "statement_timeout" in inspect.signature(SqlAlchemySessionStore.__init__).parameters
WELL_PAST_THE_TEST = 120.0
"""The `statement_timeout` the bounded cases give the store: one no case runs long enough to
reach. They prove that the settings statement each transaction now opens with changes nothing
about how an abandoned call winds down; `test_store_statement_timeout_live.py` proves the bound."""

POOL_SIZE = 2
MAX_OVERFLOW = 1
CEILING = POOL_SIZE + MAX_OVERFLOW
POOL_TIMEOUT = 2 * LONG
"""Above the clock's leap past the lookups' deadline: a lookup queued on the pool must be refused
by that deadline, not by the pool's own checkout timeout (30 s by default) firing first."""
WAVES = 5
PER_WAVE = 2 * CEILING
"""More lookups than the pool has connections: the rest wait for one and are refused too."""
SETTLE_BACKSTOP = 10.0
"""How long a wave's backends may take to queue on the lock, or to go away again, before the wave
counts as stuck or leaked. Healthy runs take tens of milliseconds; this only ever runs out red."""
POLL = 0.05
# Lookups outside the waves - before them, and to prove recovery - run under `LONG`. Every
# connection a wave touched was closed, so recovery opens new ones inside the lookup's deadline,
# and on a starved machine a 2 s deadline cancelled each attempt before it connected (the
# constraint the store's docstring warns operators about). Recovery is the property, not speed.

FORGED_TOKEN = "a-token-that-names-no-session"
FORGED = f"{COOKIE}={sign(FORGED_TOKEN)}"

DRIVER_REPORT = "Future exception was never retrieved"
DRIVER_LOST = "unexpected connection_lost() call"
"""The one loop report asyncpg makes of its own: a future of its protocol, failed with
`ConnectionError(DRIVER_LOST)` when a connection is torn down while its close is pending, and
dropped unread by asyncpg itself. Seen every run at SQLAlchemy 2.0.38 with asyncpg 0.30.0 in
the return-cut-short case, and now and then at the lockfile versions. It names no statement."""

WAITING_ON_THE_LOCK = """
select count(*) from pg_stat_activity
where application_name = :name and wait_event_type = 'Lock'
"""
CONNECTED = "select count(*) from pg_stat_activity where application_name = :name"


class Backends(NamedTuple):
    """What the server holds for the store: backends queued on the lock, and all of them."""

    waiting: int
    connected: int


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(
    params=[
        pytest.param({}, id="unbounded"),
        pytest.param(
            {"statement_timeout": WELL_PAST_THE_TEST},
            id="bounded",
            marks=build_predates_if(
                not BOUNDED,
                reason="this build predates SqlAlchemySessionStore(statement_timeout=...)",
            ),
        ),
    ]
)
def store_options(request: pytest.FixtureRequest) -> dict[str, Any]:
    """Each case runs on a store without the option and, where the build has it, with it."""
    options: dict[str, Any] = request.param
    return options


@pytest.fixture
async def observer() -> AsyncIterator[AsyncEngine]:
    built = create_async_engine(POSTGRES_URL)
    yield built
    await built.dispose()


@pytest.fixture
async def schema(harness: str, observer: AsyncEngine) -> AsyncIterator[str]:
    """Empty copies of the two tables in a schema nobody else reads, dropped however it ends."""
    name = f"f20_{secrets.token_hex(6)}"
    async with observer.begin() as connection:
        await connection.execute(text(f"CREATE SCHEMA {name}"))
        for table in ('"user"', "session"):
            await connection.execute(
                text(f"CREATE TABLE {name}.{table} (LIKE public.{table} INCLUDING ALL)")
            )
    try:
        yield name
    finally:
        async with observer.begin() as connection:
            await connection.execute(text(f"DROP SCHEMA {name} CASCADE"))


@pytest.fixture
def application_name() -> str:
    """How this test's store connections are told apart from everyone else's on the server."""
    return f"f20-store-{secrets.token_hex(4)}"


@pytest.fixture
async def engine(application_name: str) -> AsyncIterator[AsyncEngine]:
    built = create_async_engine(
        POSTGRES_URL,
        pool_size=POOL_SIZE,
        max_overflow=MAX_OVERFLOW,
        pool_timeout=POOL_TIMEOUT,
        connect_args={"server_settings": {"application_name": application_name}},
    )
    yield built
    await built.dispose()


@pytest.fixture
async def loop_reports() -> AsyncIterator[list[dict[str, Any]]]:
    """Everything that reaches the running loop's exception handler during the test."""
    loop = asyncio.get_running_loop()
    previous = loop.get_exception_handler()
    reports: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, context: reports.append(context))
    try:
        yield reports
    finally:
        loop.set_exception_handler(previous)


@pytest.fixture
async def blocker() -> AsyncIterator[AsyncEngine]:
    """The second client, which holds the lock every lookup queues behind."""
    built = create_async_engine(POSTGRES_URL)
    yield built
    await built.dispose()


def unexpected(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The loop reports a test must not have: every one but asyncpg's own `DRIVER_REPORT`.

    Whatever is allowed, no report may carry the lookup's token - asyncpg's included, so a
    driver that one day put the statement in that text would fail here, not pass as "known"."""
    for report in reports:
        exception = report.get("exception")
        text = f"{report!r} {exception!s} {getattr(exception, 'args', ())!r}"
        assert FORGED_TOKEN not in text, "a loop report carries the lookup's token"
    return [report for report in reports if not _the_drivers_own(report)]


def _the_drivers_own(report: dict[str, Any]) -> bool:
    exception = report.get("exception")
    return (
        report.get("message") == DRIVER_REPORT
        and type(exception) is ConnectionError
        and str(exception) == DRIVER_LOST
    )


async def backends(observer: AsyncEngine, name: str) -> Backends:
    async with observer.connect() as connection:
        waiting = await connection.scalar(text(WAITING_ON_THE_LOCK), {"name": name})
        connected = await connection.scalar(text(CONNECTED), {"name": name})
    return Backends(int(waiting or 0), int(connected or 0))


async def settled(observer: AsyncEngine, name: str) -> Backends:
    """Poll until no store backend waits on the lock and the rest fit the pool, or the backstop
    runs out; either way, the last reading."""
    give_up = time.monotonic() + SETTLE_BACKSTOP
    while True:
        seen = await backends(observer, name)
        if (seen.waiting == 0 and seen.connected <= CEILING) or time.monotonic() > give_up:
            return seen
        await asyncio.sleep(POLL)


async def queued(observer: AsyncEngine, name: str, before: Backends) -> int:
    """Poll until `CEILING` more of the store's backends wait on the lock than `before`, or the
    backstop runs out; the count of new waiters either way."""
    give_up = time.monotonic() + SETTLE_BACKSTOP
    while True:
        fresh = (await backends(observer, name)).waiting - before.waiting
        if fresh >= CEILING or time.monotonic() > give_up:
            return fresh
        await asyncio.sleep(POLL)


async def one_lookup(built: Any) -> str:
    try:
        await run(built, http(cookie=FORGED))
    except AuthServiceUnavailable as exc:
        return "deadline" if "did not answer within" in exc.reason else "store-error"
    except SessionError as exc:
        return type(exc).__name__
    return "accepted"


@pytest.mark.anyio
async def test_lookups_abandoned_at_their_deadline_leave_no_backend_behind(
    engine: AsyncEngine,
    observer: AsyncEngine,
    blocker: AsyncEngine,
    schema: str,
    application_name: str,
    monkeypatch: pytest.MonkeyPatch,
    loop_reports: list[dict[str, Any]],
    store_options: dict[str, Any],
) -> None:
    """Each wave's deadline lands by order, not by a short timer: the lookups run under `LONG`,
    the test waits until every connection the pool has holds a statement queued on the lock, and
    only then moves the loop's clock past the deadline. A wave whose lookups never reached the
    lock - connection setup eating a short deadline on a slow runner - fails, not passes."""
    clock = LeapingClock(monkeypatch)
    store = SqlAlchemySessionStore(engine=engine, schema=schema, **store_options)
    await store.connect()
    steady = verifier(store, lookup_timeout=LONG)
    assert await one_lookup(steady) == "SessionRevoked"
    waves: list[Backends] = []
    reached: list[int] = []

    async with blocker.connect() as lock:
        await lock.execute(text(f"LOCK TABLE {schema}.session IN ACCESS EXCLUSIVE MODE"))
        for _ in range(WAVES):
            before = await backends(observer, application_name)
            wave = [asyncio.ensure_future(one_lookup(steady)) for _ in range(PER_WAVE)]
            try:
                reached.append(await queued(observer, application_name, before))
                clock.leap(LONG)
                with anyio.fail_after(GUARD):
                    outcomes = await asyncio.gather(*wave)
            finally:
                for lookup in wave:
                    lookup.cancel()
            assert outcomes == ["deadline"] * PER_WAVE
            waves.append(await settled(observer, application_name))
        await lock.rollback()
    started = time.monotonic()
    answer = await one_lookup(steady)
    recovered_in = time.monotonic() - started

    assert reached == [CEILING] * WAVES, f"statements queued on the lock per wave: {reached}"
    assert [wave.waiting for wave in waves] == [0] * WAVES, f"backends left behind: {waves}"
    assert max(wave.connected for wave in waves) <= CEILING, f"connections leaked: {waves}"
    assert answer == "SessionRevoked", "the store did not answer once the lock was released"
    assert recovered_in < SETTLE_BACKSTOP
    await every_call_ended(store)
    gc.collect()  # a driver future dropped unread is reported when it is collected
    assert unexpected(loop_reports) == []


# ---------------------------------------------------------------- a server that stopped answering

STALL_LOOKUP_TIMEOUT = 0.5
"""Long enough for a lookup through the forwarding relay; every stalled one runs into it."""
STALL_WAVES = 3
RECOVERY_LOOKUPS = 3


@pytest.fixture
async def relay(harness: str) -> AsyncIterator[StallingRelay]:
    target = make_url(POSTGRES_URL)
    built = StallingRelay(target.host or "127.0.0.1", target.port or 5432)
    await built.start()
    try:
        yield built
    finally:
        built.resume()
        await built.close()


@pytest.fixture
async def relayed_engine(relay: StallingRelay, application_name: str) -> AsyncIterator[AsyncEngine]:
    built = create_async_engine(
        make_url(POSTGRES_URL).set(host="127.0.0.1", port=relay.port),
        pool_size=POOL_SIZE,
        max_overflow=MAX_OVERFLOW,
        connect_args={"server_settings": {"application_name": application_name}},
    )
    yield built
    await built.dispose()


def checked_out(engine: AsyncEngine) -> int:
    pool = engine.sync_engine.pool
    assert isinstance(pool, QueuePool)
    return pool.checkedout()


def pooled(engine: AsyncEngine) -> int:
    """Every connection the engine's pool holds: checked in and checked out."""
    pool = engine.sync_engine.pool
    assert isinstance(pool, QueuePool)
    return pool.checkedin() + pool.checkedout()


SERVER_BACKENDS = """
select pid, state, coalesce(query, '') from pg_stat_activity where application_name = :name
"""
IDLE_IN_TRANSACTION = "idle in transaction"


async def server_backends(observer: AsyncEngine, name: str) -> list[tuple[Any, ...]]:
    """The store's backends as the server sees them, read straight from Postgres (not the relay)."""
    async with observer.connect() as connection:
        rows = (await connection.execute(text(SERVER_BACKENDS), {"name": name})).all()
    return [tuple(row) for row in rows]


async def left_on_the_server(observer: AsyncEngine, name: str, engine: AsyncEngine) -> str:
    """Poll until the server holds exactly the backends the pool holds and none of them is idle in
    a transaction, or the backstop runs out; on a timeout, what the server holds, else nothing.

    `checked_out() == 0` cannot see a backend the client has let go of while the server kept it:
    a connection SQLAlchemy dropped without the driver ever closing its socket stays on the server,
    `idle in transaction`, until the process exits. Only the server can say so, and "no more than
    the ceiling" would not: one pooled connection and one orphan are two, under a ceiling of three.
    """
    give_up = time.monotonic() + SETTLE_BACKSTOP
    while True:
        rows = await server_backends(observer, name)
        holds = pooled(engine)
        orphaned = [row for row in rows if row[1] == IDLE_IN_TRANSACTION]
        if len(rows) == holds and not orphaned:
            return ""
        if time.monotonic() > give_up:
            return f"the pool holds {holds}, the server holds {len(rows)}: {rows}"
        await asyncio.sleep(POLL)


def unbounded_close(monkeypatch: pytest.MonkeyPatch) -> asyncio.Event:
    """Make asyncpg's graceful close wait for as long as the server is silent.

    SQLAlchemy asks for `close(timeout=2)`, and asyncpg 0.32 honours it on a loop timer. asyncpg
    0.30.0 does not, against a stalled peer: measured on the harness, its close waited for exactly
    as long as the server was paused. This gives the lockfile's driver that behaviour through its
    public API, so that nothing but the store's backstop can end the clean-up. The event it
    returns is set when a close is entered, so a test knows the clean-up has begun.
    """
    import asyncpg  # pyright: ignore[reportMissingTypeStubs] - asyncpg ships no stubs

    # Read off the class's namespace: asyncpg ships no annotation for `timeout`.
    original: Callable[..., Awaitable[None]] = vars(asyncpg.Connection)["close"]

    entered = asyncio.Event()

    async def close(self: Any, *, timeout: float | None = None) -> None:
        entered.set()
        await original(self, timeout=None)

    monkeypatch.setattr(asyncpg.Connection, "close", close)
    return entered


async def stalled_waves(relay: StallingRelay, built: CookieVerifier) -> None:
    """Stall the relay and run every wave into its deadline. The caller resumes the relay."""
    relay.stall()
    for _ in range(STALL_WAVES):
        outcomes = await asyncio.gather(*(one_lookup(built) for _ in range(PER_WAVE)))
        assert outcomes == ["deadline"] * PER_WAVE


async def recovered(
    store: SqlAlchemySessionStore, engine: AsyncEngine, observer: AsyncEngine, name: str
) -> None:
    """The store answers once the relay forwards again, leaves nothing checked out, and leaves
    nothing on the server beyond the connections its pool holds."""
    steady = verifier(store, lookup_timeout=LONG)
    answers = [await one_lookup(steady) for _ in range(RECOVERY_LOOKUPS)]
    await every_call_ended(store)
    # Strict on every supported release: from SQLAlchemy 2.0.36 no lookup is refused after a
    # stall (below it the pool handed out a force-closed connection once), and the floor is 2.0.38.
    assert answers == ["SessionRevoked"] * RECOVERY_LOOKUPS, answers
    assert checked_out(engine) == 0
    leftover = await left_on_the_server(observer, name, engine)
    assert not leftover, f"a backend of the store was left on the server: {leftover}"


@pytest.mark.anyio
async def test_at_the_shipped_bound_calls_abandoned_against_a_stalled_server_end_within_it(
    relay: StallingRelay,
    relayed_engine: AsyncEngine,
    observer: AsyncEngine,
    application_name: str,
    loop_reports: list[dict[str, Any]],
    store_options: dict[str, Any],
) -> None:
    """The store as shipped: every abandoned call has ended within one wind-down bound (plus a
    guard) of the last wave. On the lockfile's asyncpg the driver's own two-second close timeout
    is what ends them; this case claims only the bound, which holds whoever ends them."""
    store = SqlAlchemySessionStore(engine=relayed_engine, **store_options)
    await store.connect()
    assert await one_lookup(verifier(store, lookup_timeout=LONG)) == "SessionRevoked"
    try:
        await stalled_waves(relay, verifier(store, lookup_timeout=STALL_LOOKUP_TIMEOUT))
        with anyio.fail_after(WIND_DOWN_SECONDS + GUARD):
            await store._handoff.settled()  # pyright: ignore[reportPrivateUsage]
    finally:
        relay.resume()

    await recovered(store, relayed_engine, observer, application_name)
    gc.collect()  # a driver future dropped unread is reported when it is collected
    assert unexpected(loop_reports) == []


@pytest.mark.anyio
async def test_the_backstop_ends_a_clean_up_the_driver_would_never_end(
    relay: StallingRelay,
    relayed_engine: AsyncEngine,
    observer: AsyncEngine,
    application_name: str,
    monkeypatch: pytest.MonkeyPatch,
    loop_reports: list[dict[str, Any]],
    store_options: dict[str, Any],
) -> None:
    """By order, not by speed. The driver's close is unbounded (`unbounded_close`) and the
    store's bound is one nobody waits out, so after the waves the abandoned calls are still
    winding down - cancelled once, waiting on a server that will not answer. Only when the loop's
    clock passes the bound (`LeapingClock`) does the backstop cancel them again, and then they end
    within a guard; without the backstop they never would. The leap waits until a close has been
    entered, so the driver's clean-up has begun before the backstop is given its turn. The pool is
    clean and the store answers once the relay forwards again."""
    closing = unbounded_close(monkeypatch)
    clock = LeapingClock(monkeypatch)
    store = SqlAlchemySessionStore(engine=relayed_engine, **store_options)
    store._handoff = TaskHandoff(wind_down=LONG)  # pyright: ignore[reportPrivateUsage]
    await store.connect()
    assert await one_lookup(verifier(store, lookup_timeout=LONG)) == "SessionRevoked"
    try:
        await stalled_waves(relay, verifier(store, lookup_timeout=STALL_LOOKUP_TIMEOUT))
        # The clean-up has begun - an abandoned call is inside the driver's unbounded close - and
        # a run that never gets there fails here instead of proving nothing.
        with anyio.fail_after(GUARD):
            await closing.wait()
        assert store._handoff.winding_down >= 1  # pyright: ignore[reportPrivateUsage]
        clock.leap(LONG)
        with anyio.fail_after(GUARD):
            await store._handoff.settled()  # pyright: ignore[reportPrivateUsage]
    finally:
        relay.resume()

    await recovered(store, relayed_engine, observer, application_name)
    gc.collect()  # a driver future dropped unread is reported when it is collected
    assert unexpected(loop_reports) == []


@pytest.mark.anyio
async def test_a_call_abandoned_while_its_rollback_is_unanswered_ends_within_the_bound(
    relay: StallingRelay,
    relayed_engine: AsyncEngine,
    observer: AsyncEngine,
    application_name: str,
    monkeypatch: pytest.MonkeyPatch,
    loop_reports: list[dict[str, Any]],
    store_options: dict[str, Any],
) -> None:
    """The statement has answered; the server stops answering at the ROLLBACK the connection
    sends on its way back to the pool. The relay is stalled from SQLAlchemy's `rollback` event,
    dispatched just before that ROLLBACK goes out, and the lookup's deadline is passed only then
    (`LeapingClock`). With the relay still stalled, the abandoned call must end within the bound
    and its connection must come back - the one cancellation, or the backstop, has to reach the
    return - and the store must answer once the relay forwards again."""
    clock = LeapingClock(monkeypatch)
    store = SqlAlchemySessionStore(engine=relayed_engine, **store_options)
    await store.connect()
    steady = verifier(store, lookup_timeout=LONG)
    assert await one_lookup(steady) == "SessionRevoked"
    rolling_back = asyncio.Event()

    def stall_the_rollback(_connection: Any) -> None:
        if not rolling_back.is_set():
            relay.stall()
            rolling_back.set()

    event.listen(relayed_engine.sync_engine, "rollback", stall_the_rollback)
    lookup = asyncio.ensure_future(one_lookup(steady))
    try:
        with anyio.fail_after(GUARD):
            await rolling_back.wait()
        clock.leap(LONG)
        with anyio.fail_after(GUARD):
            refused = await lookup
        with anyio.fail_after(WIND_DOWN_SECONDS + GUARD):
            await store._handoff.settled()  # pyright: ignore[reportPrivateUsage]
        held_while_stalled = checked_out(relayed_engine)
    finally:
        event.remove(relayed_engine.sync_engine, "rollback", stall_the_rollback)
        relay.resume()
        lookup.cancel()

    assert refused == "deadline"
    assert held_while_stalled == 0, "the connection stayed checked out while the server was silent"
    await recovered(store, relayed_engine, observer, application_name)
    gc.collect()  # a driver future dropped unread is reported when it is collected
    assert unexpected(loop_reports) == []


@pytest.mark.anyio
async def test_a_return_cut_short_by_the_backstop_still_gives_the_connection_back(
    relay: StallingRelay,
    relayed_engine: AsyncEngine,
    observer: AsyncEngine,
    application_name: str,
    monkeypatch: pytest.MonkeyPatch,
    loop_reports: list[dict[str, Any]],
    store_options: dict[str, Any],
) -> None:
    """The floor's shape on the lockfile's driver: the ROLLBACK goes unanswered, the caller's
    cancellation lands in it, and SQLAlchemy's graceful close of the connection then waits on the
    silent server for good (`unbounded_close`, asyncpg 0.30.0's behaviour). The backstop's second
    cancellation cuts that close short; below SQLAlchemy 2.0.38 that left the pool slot taken for
    good (measured at 2.0.24), and a backend on the server. Each step waits on an event, then the
    clock is moved (`LeapingClock`): the ROLLBACK, then the close, then the bound. With the relay
    still stalled the call must end and nothing may be checked out; then the store answers once
    the relay forwards again, and the server holds only the pool's connections."""
    closing = unbounded_close(monkeypatch)
    clock = LeapingClock(monkeypatch)
    store = SqlAlchemySessionStore(engine=relayed_engine, **store_options)
    await store.connect()
    steady = verifier(store, lookup_timeout=LONG)
    assert await one_lookup(steady) == "SessionRevoked"
    rolling_back = asyncio.Event()

    def stall_the_rollback(_connection: Any) -> None:
        if not rolling_back.is_set():
            relay.stall()
            rolling_back.set()

    event.listen(relayed_engine.sync_engine, "rollback", stall_the_rollback)
    lookup = asyncio.ensure_future(one_lookup(steady))
    try:
        with anyio.fail_after(GUARD):
            await rolling_back.wait()
        clock.leap(LONG)
        with anyio.fail_after(GUARD):
            refused = await lookup
            await closing.wait()
        clock.leap(LONG)
        with anyio.fail_after(GUARD):
            await store._handoff.settled()  # pyright: ignore[reportPrivateUsage]
        held_while_stalled = checked_out(relayed_engine)
    finally:
        event.remove(relayed_engine.sync_engine, "rollback", stall_the_rollback)
        relay.resume()
        lookup.cancel()

    assert refused == "deadline"
    assert held_while_stalled == 0, "a return cut short by the backstop kept its pool slot"
    await recovered(store, relayed_engine, observer, application_name)
    gc.collect()  # a driver future dropped unread is reported when it is collected
    assert unexpected(loop_reports) == []


SETTINGS_PARAMETER = b"statement_timeout"
"""The settings statement's first parameter, as the driver sends it: the setting's name. The SQL
text carries only `$1`, and on a warmed connection asyncpg sends no text at all, only the
prepared statement's parameters, so this is what marks that statement on the wire."""
BEGIN = b"BEGIN"


class Phase(NamedTuple):
    """Where a transaction stood when the relay stalled: what the server and the relay say."""

    in_transaction: list[str]
    """The command of the last query of each store backend idle in a transaction."""
    active: int
    """The store backends running a statement."""
    settings_held: bool
    begin_held: bool


async def stall_phase(observer: AsyncEngine, name: str, relay: StallingRelay) -> Phase:
    rows = await server_backends(observer, name)
    return Phase(
        in_transaction=[_command(str(row[2])) for row in rows if row[1] == IDLE_IN_TRANSACTION],
        active=sum(1 for row in rows if row[1] == "active"),
        settings_held=relay.holds(SETTINGS_PARAMETER),
        begin_held=relay.holds(BEGIN),
    )


def _command(query: str) -> str:
    """The command a query starts with, as asyncpg sends it (`BEGIN;`): `BEGIN`."""
    words = query.split()
    return words[0].rstrip(";").upper() if words else ""


ANSWERED_BEGIN_HELD_SETTINGS = Phase(["BEGIN"], 0, settings_held=True, begin_held=False)
"""`BEGIN` answered, the server idle in that transaction, and the settings statement held."""


@pytest.mark.anyio
@build_predates_if(
    not BOUNDED, reason="this build predates SqlAlchemySessionStore(statement_timeout=...)"
)
async def test_a_call_abandoned_while_its_settings_statement_is_unanswered_ends_within_the_bound(
    relay: StallingRelay,
    relayed_engine: AsyncEngine,
    observer: AsyncEngine,
    application_name: str,
    monkeypatch: pytest.MonkeyPatch,
    loop_reports: list[dict[str, Any]],
) -> None:
    """With `statement_timeout=` set, each transaction opens with the settings statement, and the
    server can stop answering right there: after `BEGIN` was answered, with the settings statement
    in flight. That is where the relay stalls: on the bytes that carry the statement's first
    parameter (`stall_before`). Not from SQLAlchemy's `before_cursor_execute`: it fires before the
    asyncpg adapter sends `BEGIN`, so a stall from there holds `BEGIN` instead. The phase is
    asserted, from the server and the relay, before the lookup's deadline is passed
    (`LeapingClock`). The abandoned call must end within the bound and give its connection back
    while the relay is still stalled, and the store must answer once the relay forwards again."""
    clock = LeapingClock(monkeypatch)
    store = SqlAlchemySessionStore(engine=relayed_engine, statement_timeout=WELL_PAST_THE_TEST)
    await store.connect()
    steady = verifier(store, lookup_timeout=LONG)
    assert await one_lookup(steady) == "SessionRevoked"
    setting = relay.stall_before(SETTINGS_PARAMETER)
    lookup = asyncio.ensure_future(one_lookup(steady))
    try:
        with anyio.fail_after(GUARD):
            await setting.wait()
        phase = await stall_phase(observer, application_name, relay)
        assert phase == ANSWERED_BEGIN_HELD_SETTINGS, f"the stall landed elsewhere: {phase}"
        clock.leap(LONG)
        with anyio.fail_after(GUARD):
            refused = await lookup
        with anyio.fail_after(WIND_DOWN_SECONDS + GUARD):
            await store._handoff.settled()  # pyright: ignore[reportPrivateUsage]
        held_while_stalled = checked_out(relayed_engine)
    finally:
        relay.resume()
        lookup.cancel()

    assert refused == "deadline"
    assert held_while_stalled == 0, "the connection stayed checked out while the server was silent"
    await recovered(store, relayed_engine, observer, application_name)
    gc.collect()  # a driver future dropped unread is reported when it is collected
    assert unexpected(loop_reports) == []


# ---------------------------------------------------- WP-69 DISCOVERY: the final commit removes it

LOOKUP_NEEDLE = FORGED_TOKEN.encode()
"""Candidate marker of the lookup statement: the store binds the raw token as its parameter."""
ROLLBACK = b"ROLLBACK"
SSL_REQUEST = (8).to_bytes(4, "big") + (80877103).to_bytes(4, "big")
STARTUP = b"application_name"
CANCEL_REQUEST = (16).to_bytes(4, "big") + (80877102).to_bytes(4, "big")
NEEDLES = {
    "BEGIN": BEGIN,
    "settings": SETTINGS_PARAMETER,
    "lookup": LOOKUP_NEEDLE,
    "ROLLBACK": ROLLBACK,
    "ssl-request": SSL_REQUEST,
    "startup": STARTUP,
    "cancel-request": CANCEL_REQUEST,
}
DISCOVERY_BACKENDS = """
select coalesce(state, ''), coalesce(query, ''), xact_start is not null, coalesce(wait_event, '')
from pg_stat_activity where application_name = :name order by 1, 2
"""
QUERY_SHOWN = 64
DISCOVERY_BEGINS = "WP-69 DISCOVERY"
DISCOVERY_ENDS = "WP-69 DISCOVERY END"


def told(exc: BaseException) -> str:
    """An exception as a line of the report; withheld whole if it carried the token."""
    said = " ".join(f"{type(exc).__name__}: {exc}".split())
    return "[withheld: it carried the token]" if FORGED_TOKEN in said else said[:400]


def _kind(query: str) -> str:
    lowered = query.lower()
    if "set_config(" in lowered:
        return "settings"
    if "current_setting(" in lowered:
        return "readback"
    if "token" in lowered and "join" in lowered:
        return "lookup"
    return _command(query)


def _shown(query: str) -> str:
    flat = " ".join(query.split())
    return f"{_kind(query)} :: {flat[:QUERY_SHOWN]}"


async def waited(seconds: float, awaitable: Awaitable[object]) -> tuple[str, object]:
    try:
        with anyio.fail_after(seconds):
            return "in time", await awaitable
    except TimeoutError:
        return f"NOT within {seconds:g}s", None


async def until_held(relay: StallingRelay, needle: bytes) -> str:
    started = time.monotonic()
    while not relay.holds(needle):
        if time.monotonic() - started > SETTLE_BACKSTOP:
            return f"NOT held within {SETTLE_BACKSTOP:g}s"
        await asyncio.sleep(POLL)
    return f"held after {time.monotonic() - started:.2f}s"


class Discovery:
    """What one stall showed, as lines of text: answers only, never bytes the relay holds."""

    def __init__(
        self,
        relay: StallingRelay,
        engine: AsyncEngine,
        observer: AsyncEngine,
        name: str,
        loop_reports: list[dict[str, Any]],
    ) -> None:
        self.relay = relay
        self.engine = engine
        self.observer = observer
        self.name = name
        self.loop_reports = loop_reports
        self.lines: list[str] = []

    def note(self, label: str, value: object) -> None:
        self.lines.append(f"  {label}: {value}")

    async def look(self, moment: str) -> None:
        async with self.observer.connect() as connection:
            found = await connection.execute(text(DISCOVERY_BACKENDS), {"name": self.name})
            rows = [tuple(row) for row in found.all()]
        self.lines.append(f"  [{moment}] server backends: {len(rows)}")
        for row in rows:
            state, query, open_transaction, wait = str(row[0]), str(row[1]), row[2], str(row[3])
            self.lines.append(
                f"    {state} | xact={open_transaction} | wait={wait} | {_shown(query)}"
            )
        held = ", ".join(f"{label}={self.relay.holds(needle)}" for label, needle in NEEDLES.items())
        self.lines.append(f"    relay holds: {held}")
        self.lines.append(
            f"    relay chunks held={self.relay.held} ends held={self.relay.ended};"
            f" pool checked_out={checked_out(self.engine)} pooled={pooled(self.engine)}"
        )
        phase = await stall_phase(self.observer, self.name, self.relay)
        matches = phase == ANSWERED_BEGIN_HELD_SETTINGS
        self.lines.append(f"    stall_phase: {phase}; == ANSWERED_BEGIN_HELD_SETTINGS: {matches}")

    async def warmed(
        self, options: dict[str, Any], wind_down: float | None = None
    ) -> SqlAlchemySessionStore:
        store = SqlAlchemySessionStore(engine=self.engine, **options)
        if wind_down is not None:
            store._handoff = TaskHandoff(wind_down=wind_down)  # pyright: ignore[reportPrivateUsage]
        await store.connect()
        self.note("warm lookup", await one_lookup(verifier(store, lookup_timeout=LONG)))
        return store

    async def waves(self, built: CookieVerifier) -> None:
        for wave in range(1, STALL_WAVES + 1):
            outcomes = await asyncio.gather(*(one_lookup(built) for _ in range(PER_WAVE)))
            self.note(f"wave {wave} outcomes", sorted(Counter(outcomes).items()))
            await self.look(f"after wave {wave}, still stalled")

    async def held(self, tripped: asyncio.Event, what: str) -> None:
        status, _ = await waited(GUARD, tripped.wait())
        self.note(f"{what} within GUARD", status)
        await self.look("at the stall, before the leap")

    async def abandoned(
        self,
        store: SqlAlchemySessionStore,
        clock: LeapingClock,
        lookup: asyncio.Future[str],
        closing: asyncio.Event | None = None,
    ) -> None:
        handoff = store._handoff  # pyright: ignore[reportPrivateUsage]
        clock.leap(LONG)
        status, refused = await waited(GUARD, lookup)
        self.note("lookup after the leap", f"{status}, {refused}")
        await self.look("refused, still stalled")
        bound = WIND_DOWN_SECONDS + GUARD
        if closing is not None:
            status, _ = await waited(GUARD, closing.wait())
            self.note("a close entered within GUARD", status)
            clock.leap(LONG)
            bound = GUARD
        status, _ = await waited(bound, handoff.settled())
        self.note(f"settled within {bound:g}s", status)
        self.note("checked out while still stalled", checked_out(self.engine))
        await self.look("settled, still stalled")

    async def recovery(self, store: SqlAlchemySessionStore) -> None:
        try:
            await recovered(store, self.engine, self.observer, self.name)
            self.note("recovered", "yes")
        except (AssertionError, pytest.fail.Exception) as exc:
            self.note("recovered", f"NO, {told(exc)}")
        gc.collect()
        others = unexpected(self.loop_reports)
        self.note("asyncpg's own loop reports", len(self.loop_reports) - len(others))
        described = [f"{r.get('message')} / {type(r.get('exception')).__name__}" for r in others]
        self.note("unexpected loop reports", described)

    async def report(self, stall: str, options: dict[str, Any]) -> str:
        variant = "bounded" if options else "unbounded"
        drivers = ", ".join(
            f"{name} {importlib.metadata.version(name)}"
            for name in ("sqlalchemy", "asyncpg", "fastapi-better-auth-bridge")
        )
        try:
            async with self.observer.connect() as connection:
                server = await connection.scalar(text("show server_version"))
        except Exception as exc:  # noqa: BLE001 - the report must reach the log regardless
            server = f"unknown ({type(exc).__name__})"
        head = f"{DISCOVERY_BEGINS} stall={stall} variant={variant}"
        whole = "\n".join([head, f"  {drivers}, postgres {server}", *self.lines, DISCOVERY_ENDS])
        if FORGED_TOKEN in whole:
            return f"{head}\n  [report withheld: it carried the token]\n{DISCOVERY_ENDS}"
        return whole


async def silent_from_the_start(
    d: Discovery, options: dict[str, Any], _monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await d.warmed(options)
    stalled = verifier(store, lookup_timeout=STALL_LOOKUP_TIMEOUT)
    d.relay.stall()
    try:
        await d.look("stalled, no lookup sent yet")
        await d.waves(stalled)
        handoff = store._handoff  # pyright: ignore[reportPrivateUsage]
        status, _ = await waited(WIND_DOWN_SECONDS + GUARD, handoff.settled())
        d.note("settled within WIND_DOWN_SECONDS + GUARD", status)
        await d.look("settled, still stalled")
    finally:
        d.relay.resume()
    await d.recovery(store)


async def silent_from_the_start_backstop(
    d: Discovery, options: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    closing = unbounded_close(monkeypatch)
    clock = LeapingClock(monkeypatch)
    store = await d.warmed(options, wind_down=LONG)
    handoff = store._handoff  # pyright: ignore[reportPrivateUsage]
    stalled = verifier(store, lookup_timeout=STALL_LOOKUP_TIMEOUT)
    d.relay.stall()
    try:
        await d.waves(stalled)
        status, _ = await waited(GUARD, closing.wait())
        d.note("a close entered within GUARD", status)
        d.note("winding down", handoff.winding_down)
        await d.look("close entered, still stalled")
        clock.leap(LONG)
        status, _ = await waited(GUARD, handoff.settled())
        d.note("settled within GUARD of the leap", status)
        await d.look("settled after the leap, still stalled")
    finally:
        d.relay.resume()
    await d.recovery(store)


async def needle_held(
    d: Discovery,
    options: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    label: str,
    cut_short: bool = False,
) -> None:
    closing = unbounded_close(monkeypatch) if cut_short else None
    clock = LeapingClock(monkeypatch)
    store = await d.warmed(options)
    steady = verifier(store, lookup_timeout=LONG)
    tripped = d.relay.stall_before(NEEDLES[label])
    lookup = asyncio.ensure_future(one_lookup(steady))
    try:
        await d.held(tripped, f"stall_before({label}) tripped")
        await d.abandoned(store, clock, lookup, closing)
    finally:
        d.relay.resume()
        lookup.cancel()
    await d.recovery(store)


async def rollback_event(
    d: Discovery, options: dict[str, Any], monkeypatch: pytest.MonkeyPatch, cut_short: bool
) -> None:
    closing = unbounded_close(monkeypatch) if cut_short else None
    clock = LeapingClock(monkeypatch)
    store = await d.warmed(options)
    steady = verifier(store, lookup_timeout=LONG)
    rolling_back = asyncio.Event()

    def stall_the_rollback(_connection: Any) -> None:
        if not rolling_back.is_set():
            d.relay.stall()
            rolling_back.set()

    event.listen(d.engine.sync_engine, "rollback", stall_the_rollback)
    lookup = asyncio.ensure_future(one_lookup(steady))
    try:
        await d.held(rolling_back, "the rollback event fired")
        d.note("ROLLBACK", await until_held(d.relay, ROLLBACK))
        await d.look("after polling for ROLLBACK held, before the leap")
        await d.abandoned(store, clock, lookup, closing)
    finally:
        event.remove(d.engine.sync_engine, "rollback", stall_the_rollback)
        d.relay.resume()
        lookup.cancel()
    await d.recovery(store)


async def lookup_held(d: Discovery, options: dict[str, Any], mp: pytest.MonkeyPatch) -> None:
    await needle_held(d, options, mp, "lookup")


async def settings_held(d: Discovery, options: dict[str, Any], mp: pytest.MonkeyPatch) -> None:
    await needle_held(d, options, mp, "settings")


async def rollback_held(d: Discovery, options: dict[str, Any], mp: pytest.MonkeyPatch) -> None:
    await rollback_event(d, options, mp, cut_short=False)


async def rollback_cut_short(d: Discovery, options: dict[str, Any], mp: pytest.MonkeyPatch) -> None:
    await rollback_event(d, options, mp, cut_short=True)


async def rollback_needle(d: Discovery, options: dict[str, Any], mp: pytest.MonkeyPatch) -> None:
    await needle_held(d, options, mp, "ROLLBACK")


async def rollback_needle_cut_short(
    d: Discovery, options: dict[str, Any], mp: pytest.MonkeyPatch
) -> None:
    await needle_held(d, options, mp, "ROLLBACK", cut_short=True)


Run = Callable[[Discovery, dict[str, Any], pytest.MonkeyPatch], Awaitable[None]]
DISCOVERY_RUNS: dict[str, Run] = {
    "silent-from-the-start": silent_from_the_start,
    "silent-from-the-start-backstop": silent_from_the_start_backstop,
    "lookup-held": lookup_held,
    "settings-held": settings_held,
    "rollback-event": rollback_held,
    "rollback-event-cut-short": rollback_cut_short,
    "rollback-needle": rollback_needle,
    "rollback-needle-cut-short": rollback_needle_cut_short,
}


@pytest.mark.anyio
@pytest.mark.parametrize("stall", list(DISCOVERY_RUNS))
async def test_wp69_discovery_where_each_stall_lands(
    stall: str,
    relay: StallingRelay,
    relayed_engine: AsyncEngine,
    observer: AsyncEngine,
    application_name: str,
    monkeypatch: pytest.MonkeyPatch,
    loop_reports: list[dict[str, Any]],
    store_options: dict[str, Any],
) -> None:
    """WP-69 discovery, red on purpose so `-q` prints the report. The final commit removes it."""
    d = Discovery(relay, relayed_engine, observer, application_name, loop_reports)
    try:
        await DISCOVERY_RUNS[stall](d, store_options, monkeypatch)
    except (Exception, pytest.fail.Exception) as exc:  # noqa: BLE001 - recorded in the report
        d.note("RAISED", told(exc))
    pytest.fail(await d.report(stall, store_options), pytrace=False)
