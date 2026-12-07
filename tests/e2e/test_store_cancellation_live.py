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
reaches: a relay between the store and Postgres stops forwarding both ways (`relay.py`). Each
names the moment the server went silent and asserts it, from the server and the relay, while the
relay is still stalled (`Phase`):

- silent from the start: stalled before any lookup, so the pool's warmed connection has its
  `BEGIN` held and no lookup statement is ever sent (where the pool's other connections are
  held is not asserted). At the shipped bound every abandoned call must have ended within it;
  on the lockfile's asyncpg the driver's own two-second close timeout ends them, so that case
  claims the bound and no more. The backstop case makes the driver's close unbounded, as
  asyncpg 0.30.0's is against a silent peer, and proves by order that the backstop is what ends
  the calls;
- the settings statement held, `BEGIN` answered (with `statement_timeout=` only);
- the lookup statement held, everything before it in its transaction answered;
- the `ROLLBACK` held, the lookup answered, in two cases: one where the call's one cancellation
  has to reach the return, one where the driver's close is cut short by the backstop. The phase
  proves where the server went silent; the order of the events after it proves the rest.

Every one then requires a clean pool and a store that answers as soon as the relay forwards
again. Every case but the settings one runs twice where the build has `statement_timeout=`:
without it, and with a bound no case reaches, because each transaction then opens with one more
statement (two at discovery, the probe and the bound) for a stall or a cancellation to land in.

Asyncio only: `asyncpg` drives the event loop directly, as in every other store-backed lane.
"""

from __future__ import annotations

import asyncio
import gc
import inspect
import secrets
import time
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


# ------------------------------------------------------------------ where the server went silent

SETTINGS_PARAMETER = b"statement_timeout"
"""The settings statement's first parameter, as the driver sends it: the setting's name. The SQL
text carries only `$1`, and on a warmed connection asyncpg sends no text at all, only the
prepared statement's parameters, so this is what marks that statement on the wire."""
LOOKUP_PARAMETER = FORGED_TOKEN.encode()
"""The lookup statement's one parameter as the driver sends it: the token, bound as it is. It
marks that statement on the wire as `SETTINGS_PARAMETER` marks the settings statement."""
BEGIN = b"BEGIN"
ROLLBACK = b"ROLLBACK"


class Phase(NamedTuple):
    """Where a transaction stood when the relay stalled: what the server and the relay say."""

    in_transaction: list[str]
    """The last query of each store backend idle in a transaction (`_last_query`)."""
    active: int
    """The store backends running a statement."""
    settings_held: bool
    begin_held: bool
    lookup_held: bool
    rollback_held: bool


async def stall_phase(observer: AsyncEngine, name: str, relay: StallingRelay) -> Phase:
    rows = await server_backends(observer, name)
    return Phase(
        in_transaction=[_last_query(str(row[2])) for row in rows if row[1] == IDLE_IN_TRANSACTION],
        active=sum(1 for row in rows if row[1] == "active"),
        settings_held=relay.holds(SETTINGS_PARAMETER),
        begin_held=relay.holds(BEGIN),
        lookup_held=relay.holds(LOOKUP_PARAMETER),
        rollback_held=relay.holds(ROLLBACK),
    )


async def phase_once_held(
    observer: AsyncEngine, name: str, relay: StallingRelay, needle: bytes
) -> Phase:
    """Poll until the relay holds `needle`, or the backstop runs out; the phase either way."""
    give_up = time.monotonic() + SETTLE_BACKSTOP
    while not relay.holds(needle) and time.monotonic() <= give_up:
        await asyncio.sleep(POLL)
    return await stall_phase(observer, name, relay)


def _last_query(query: str) -> str:
    """`settings` or `lookup` for the store's two SELECTs; else the command a query starts with,
    as asyncpg sends it (`BEGIN;`): `BEGIN`. The lookup is told by the token column early in its
    select list, since Postgres may cut a long query's text short."""
    words = query.split()
    command = words[0].rstrip(";").upper() if words else ""
    if "set_config(" in query.lower():
        return "settings"
    if command == "SELECT" and "token" in query.lower():
        return "lookup"
    return command


# Each phase below was measured on 2026-12-07 by a discovery run of the three `e2e (<line>)` jobs
# (test workflow run 47734322493): Postgres 19.0, 18.7 and 17.12, all at SQLAlchemy 2.1.9 and
# asyncpg 0.32.0, the same on every line and in both `store_options` variants. The values are
# what SQLAlchemy 2.1.9 and asyncpg 0.32.0 put on the wire, not a contract of either library:
# `BEGIN` goes out alone and is answered before the transaction's first statement, and with
# `statement_timeout=` the settings statement is sent in every transaction. Where another version
# differs, a phase fails: measure again before changing one. The job `e2e (declared floors,
# postgres-18-redis-8.10)` runs this module at the declared floors on the default backend line;
# its first run (test workflow run 47759399652, 2026-12-07) held every phase at SQLAlchemy 2.0.38
# and asyncpg 0.30.0 on Postgres 18.7.

SILENT_FROM_THE_START = Phase(
    [], 0, settings_held=False, begin_held=True, lookup_held=False, rollback_held=False
)
"""The warmed connection's `BEGIN` held, nothing of the store's running or in a transaction on
the server, and neither the settings nor the lookup statement ever sent."""
ANSWERED_BEGIN_HELD_SETTINGS = Phase(
    ["BEGIN"], 0, settings_held=True, begin_held=False, lookup_held=False, rollback_held=False
)
"""`BEGIN` answered, the server idle in that transaction, and the settings statement held."""
ANSWERED_BEGIN_HELD_LOOKUP = Phase(
    ["BEGIN"], 0, settings_held=False, begin_held=False, lookup_held=True, rollback_held=False
)
"""Without `statement_timeout=`: `BEGIN` answered, the server idle in that transaction, and the
lookup statement held."""
ANSWERED_SETTINGS_HELD_LOOKUP = Phase(
    ["settings"], 0, settings_held=False, begin_held=False, lookup_held=True, rollback_held=False
)
"""With `statement_timeout=`: the settings statement answered, the server idle in that
transaction, and the lookup statement held."""
ANSWERED_LOOKUP_HELD_ROLLBACK = Phase(
    ["lookup"], 0, settings_held=False, begin_held=False, lookup_held=False, rollback_held=True
)
"""The lookup answered, the server idle in its transaction with the lookup as its last query,
and the `ROLLBACK` held."""


async def stalled_waves(
    relay: StallingRelay, built: CookieVerifier, observer: AsyncEngine, name: str
) -> Phase:
    """Stall the relay, run every wave into its deadline, and say where the stall landed while
    the relay is still stalled. The caller resumes the relay."""
    relay.stall()
    for _ in range(STALL_WAVES):
        outcomes = await asyncio.gather(*(one_lookup(built) for _ in range(PER_WAVE)))
        assert outcomes == ["deadline"] * PER_WAVE
    return await stall_phase(observer, name, relay)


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
async def test_calls_abandoned_against_a_server_silent_from_the_start_end_within_the_shipped_bound(
    relay: StallingRelay,
    relayed_engine: AsyncEngine,
    observer: AsyncEngine,
    application_name: str,
    loop_reports: list[dict[str, Any]],
    store_options: dict[str, Any],
) -> None:
    """The server is silent before any lookup: the waves exhaust the pool, the warmed connection
    has its `BEGIN` held and no lookup statement is ever sent (`SILENT_FROM_THE_START`, asserted
    while the relay is still stalled). The store as shipped: every abandoned call has ended within
    one wind-down bound (plus a guard) of the last wave. On the lockfile's asyncpg the driver's
    own two-second close timeout is what ends them; this case claims only the bound, which holds
    whoever ends them."""
    store = SqlAlchemySessionStore(engine=relayed_engine, **store_options)
    await store.connect()
    assert await one_lookup(verifier(store, lookup_timeout=LONG)) == "SessionRevoked"
    stalled = verifier(store, lookup_timeout=STALL_LOOKUP_TIMEOUT)
    try:
        phase = await stalled_waves(relay, stalled, observer, application_name)
        assert phase == SILENT_FROM_THE_START, f"the stall landed elsewhere: {phase}"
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
    """By order, not by speed, against a server silent from the start (`SILENT_FROM_THE_START`,
    asserted after the waves with the relay still stalled). The driver's close is unbounded
    (`unbounded_close`) and the store's bound is one nobody waits out, so after the waves the
    abandoned calls are still winding down - cancelled once, waiting on a server that will not
    answer. Only when the loop's clock passes the bound (`LeapingClock`) does the backstop cancel
    them again, and then they end within a guard; without the backstop they never would. The leap
    waits until a close has been entered, so the driver's clean-up has begun before the backstop
    is given its turn. The pool is clean and the store answers once the relay forwards again."""
    closing = unbounded_close(monkeypatch)
    clock = LeapingClock(monkeypatch)
    store = SqlAlchemySessionStore(engine=relayed_engine, **store_options)
    store._handoff = TaskHandoff(wind_down=LONG)  # pyright: ignore[reportPrivateUsage]
    await store.connect()
    assert await one_lookup(verifier(store, lookup_timeout=LONG)) == "SessionRevoked"
    stalled = verifier(store, lookup_timeout=STALL_LOOKUP_TIMEOUT)
    try:
        phase = await stalled_waves(relay, stalled, observer, application_name)
        assert phase == SILENT_FROM_THE_START, f"the stall landed elsewhere: {phase}"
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
    dispatched just before that ROLLBACK goes out. The event fires before the bytes leave, so the
    phase is asserted once the relay holds them (`ANSWERED_LOOKUP_HELD_ROLLBACK`), and the
    lookup's deadline is passed only then (`LeapingClock`). With the relay still stalled, the
    abandoned call must end within the bound and its connection must come back - the one
    cancellation, or the backstop, has to reach the return - and the store must answer once the
    relay forwards again."""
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
        phase = await phase_once_held(observer, application_name, relay, ROLLBACK)
        assert phase == ANSWERED_LOOKUP_HELD_ROLLBACK, f"the stall landed elsewhere: {phase}"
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
    good (measured at 2.0.24), and a backend on the server. Each step waits on an event or a
    condition, then the clock is moved (`LeapingClock`): the ROLLBACK held by the relay
    (`ANSWERED_LOOKUP_HELD_ROLLBACK`), then the close, then the bound. With the relay still
    stalled the call must end and nothing may be checked out; then the store answers once the
    relay forwards again, and the server holds only the pool's connections."""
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
        phase = await phase_once_held(observer, application_name, relay, ROLLBACK)
        assert phase == ANSWERED_LOOKUP_HELD_ROLLBACK, f"the stall landed elsewhere: {phase}"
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


@pytest.mark.anyio
async def test_a_call_abandoned_while_its_lookup_statement_is_unanswered_ends_within_the_bound(
    relay: StallingRelay,
    relayed_engine: AsyncEngine,
    observer: AsyncEngine,
    application_name: str,
    monkeypatch: pytest.MonkeyPatch,
    loop_reports: list[dict[str, Any]],
    store_options: dict[str, Any],
) -> None:
    """The moment a silent server most often catches a lookup in: everything before the lookup
    statement answered, the statement sent and never answered. The relay stalls on the bytes that
    carry its parameter, the token (`stall_before`), and the phase is asserted before the lookup's
    deadline is passed (`LeapingClock`): `BEGIN` answered and the lookup held, or, with
    `statement_timeout=`, the settings statement answered too. The abandoned call must end within
    the bound and give its connection back while the relay is still stalled, and the store must
    answer once the relay forwards again."""
    clock = LeapingClock(monkeypatch)
    store = SqlAlchemySessionStore(engine=relayed_engine, **store_options)
    await store.connect()
    steady = verifier(store, lookup_timeout=LONG)
    assert await one_lookup(steady) == "SessionRevoked"
    expected = ANSWERED_SETTINGS_HELD_LOOKUP if store_options else ANSWERED_BEGIN_HELD_LOOKUP
    sent = relay.stall_before(LOOKUP_PARAMETER)
    lookup = asyncio.ensure_future(one_lookup(steady))
    try:
        with anyio.fail_after(GUARD):
            await sent.wait()
        phase = await stall_phase(observer, application_name, relay)
        assert phase == expected, f"the stall landed elsewhere: {phase}"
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
