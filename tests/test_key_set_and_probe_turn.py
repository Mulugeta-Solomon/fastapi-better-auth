"""Who goes next behind a key-set fetch and behind the readiness probe, when callers are cut short.

Each of the two makes one request upstream at a time, inside a caller's own request, and the rest
queue. An application that cancels a request after a fixed time cancels the upstream request with
it, and the next caller in line starts again from nothing. The turn goes to the newest waiter and to
the oldest by turns, so an attempt gets most of a deadline to finish in, and a waiter that nobody
cuts short gets its turn too. These rows hold both, with what the queue has always promised beside
them: one request at a time, one per window, a refusal for everyone who waited on a failure.

Through the real entry points, `JwtVerifier.verify` and `RemoteVerifier.verify`, on asyncio and trio.
Nothing here is timed: upstream holds every request until the test answers it, a caller is cut when
the test cancels it, and both refetch windows run on a clock that stands still.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

import anyio
import anyio.abc
import anyio.lowlevel
import pytest

from fastapi_better_auth import AuthServiceUnavailable, InvalidCredential, TransportResponse, User
from fastapi_better_auth._internal.jwks import CACHE_TTL
from fastapi_better_auth._internal.jwt_verifier import JwtVerifier
from fastapi_better_auth._internal.remote_verifier import RemoteVerifier
from tests import remote_fixtures
from tests.deadlines import GUARD
from tests.jwks_fixtures import wind_jwks_clock
from tests.jwt_fixtures import KEY_SET, SIGNER
from tests.test_newest_then_oldest_lock import starve_once
from tests.tokens import ORIGIN, Clock, claims, ed25519_signer, key_set
from tests.transports import json_reply

ROTATED = ed25519_signer("rotated")
INVENTED = ed25519_signer("invented")
PLACES = ("keys", "probe")
ROUNDS = 6
"""How often a caller arrives and another is cut before a row gives up on the queue."""
PASSES = 50
"""Passes of the event loop during which one more caller arrives on each."""

SETTLED = 50
"""Passes after which every caller has run as far as it can: no thread and no timer is involved, and
nobody here needs more than a few."""

Ask = Callable[[], Awaitable[object]]


async def settled() -> None:
    for _ in range(SETTLED):
        await anyio.lowlevel.checkpoint()


class Exchange:
    """One request upstream: held until the test answers it, or gone with the caller who made it."""

    def __init__(self, caller: str | None) -> None:
        self.caller = caller
        self.abandoned = False
        self.error: Exception | None = None
        self.ended = anyio.Event()

    def answer(self) -> None:
        self.ended.set()

    def fail(self) -> None:
        self.error = TimeoutError("upstream did not answer")
        self.ended.set()


class Upstream:
    """Holds each key-set fetch and each bare probe request; everything else is answered at once."""

    def __init__(self, document: object) -> None:
        self.document = document
        self.exchanges: list[Exchange] = []
        self.at_once = 0
        self.peak = 0
        self.asks_again: Ask | None = None

    async def get(self, url: str, *, headers: Any = None, max_bytes: int) -> TransportResponse:
        if headers and "cookie" in headers:
            return json_reply(remote_fixtures.document()).response()
        if headers and "authorization" in headers:
            return json_reply(None).response()
        exchange = Exchange(anyio.get_current_task().name)
        self.exchanges.append(exchange)
        self.at_once += 1
        self.peak = max(self.peak, self.at_once)
        try:
            if self.asks_again is not None:
                await self.asks_again()
            await exchange.ended.wait()
        except anyio.get_cancelled_exc_class():
            exchange.abandoned = True
            raise
        finally:
            self.at_once -= 1
        if exchange.error is not None:
            raise exchange.error
        return json_reply(self.document).response()

    async def post(self, *args: Any, **kwargs: Any) -> TransportResponse:
        raise AssertionError("both are GETs")  # pragma: no cover


class Callers:
    """Requests that arrive one after another, and that the test can cut one by one."""

    def __init__(self, group: anyio.abc.TaskGroup, ask: Ask) -> None:
        self._group, self._ask = group, ask
        self._scopes: list[anyio.CancelScope] = []
        self.outcomes: dict[int, object] = {}
        """What each request came to, in the order they ended."""

    def start(self, ask: Ask | None = None) -> int:
        index = len(self._scopes)
        self._scopes.append(anyio.CancelScope())
        self._group.start_soon(self._call, index, ask or self._ask, name=str(index))
        return index

    async def arrive(self) -> int:
        index = self.start()
        await settled()
        return index

    async def cut(self, index: int) -> None:
        self._scopes[index].cancel()
        await settled()

    async def cut_the_oldest(self) -> None:
        await self.cut(min(set(range(len(self._scopes))) - self.outcomes.keys()))

    async def _call(self, index: int, ask: Ask) -> None:
        outcome: object = "cut"
        with self._scopes[index]:
            outcome = await outcome_of(ask)
        self.outcomes[index] = outcome


async def outcome_of(ask: Ask) -> object:
    try:
        await ask()
    except (AuthServiceUnavailable, InvalidCredential) as refusal:
        return refusal
    return "answered"


def jwt_verifier(upstream: Upstream) -> JwtVerifier:
    return JwtVerifier(base_url=ORIGIN, transport=upstream)


def remote_verifier(upstream: Upstream) -> RemoteVerifier:
    built = remote_fixtures.verifier(upstream, clock=Clock())  # type: ignore[arg-type]
    built._probed_ok = False  # pyright: ignore[reportPrivateUsage]
    return built


def asking(verifier: JwtVerifier | RemoteVerifier, signer: Any = SIGNER) -> Ask:
    if isinstance(verifier, RemoteVerifier):
        return lambda: remote_fixtures.run(verifier, remote_fixtures.with_cookie())
    token = signer.sign(claims())
    return lambda: verifier.verify(token, User)


@pytest.fixture(params=PLACES)
def place(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    wind_jwks_clock(monkeypatch)
    return str(request.param)


@pytest.fixture
def upstream(place: str) -> Upstream:
    return Upstream(KEY_SET if place == "keys" else None)


@pytest.fixture
def verifier(place: str, upstream: Upstream) -> JwtVerifier | RemoteVerifier:
    return jwt_verifier(upstream) if place == "keys" else remote_verifier(upstream)


@asynccontextmanager
async def callers(ask: Ask) -> AsyncGenerator[Callers, None]:
    """The callers of one row. Whoever is still waiting at its end is cancelled, so a row that
    fails says why instead of hanging."""
    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            yield Callers(group, ask)
            group.cancel_scope.cancel()


@pytest.mark.anyio
async def test_requests_are_answered_again_while_each_is_cut_after_the_same_time(
    verifier: JwtVerifier | RemoteVerifier, upstream: Upstream
) -> None:
    """One request upstream overran. From then on upstream answers, but an answer takes longer than
    the gap between two arrivals: in that time one more caller arrives and the oldest is cut."""
    async with callers(asking(verifier)) as crowd:
        for _ in range(4):
            await crowd.arrive()
        await crowd.cut_the_oldest()
        for _ in range(ROUNDS):
            running = upstream.exchanges[-1]
            await crowd.arrive()
            await crowd.cut_the_oldest()
            if not running.abandoned:
                running.answer()
                await settled()
                break

    started = len(upstream.exchanges)
    assert started == 2, f"{started} upstream requests were started, not 2"
    assert upstream.peak == 1
    assert [crowd.outcomes[index] for index in range(5)] == ["cut", "cut", *["answered"] * 3]


@pytest.mark.anyio
async def test_a_request_nobody_cuts_gets_its_turn_while_newer_ones_keep_arriving(
    verifier: JwtVerifier | RemoteVerifier, upstream: Upstream
) -> None:
    """Upstream hangs, and every other caller is cut while it holds the turn. The one with no
    deadline has nobody older ahead, so it is handed the turn by the second hand-over. Its own
    request then fails in full, which refuses everyone who waits and starts no other."""
    async with callers(asking(verifier)) as crowd:
        await crowd.arrive()
        patient = await crowd.arrive()
        for _ in range(ROUNDS):
            await crowd.arrive()
            holder = int(upstream.exchanges[-1].caller or 0)
            if holder == patient:
                break
            await crowd.cut(holder)
        turns = [int(each.caller or 0) for each in upstream.exchanges]
        assert patient in turns, f"passed over in {len(turns)} turns: {turns}"
        assert turns.index(patient) <= 2, turns

        upstream.exchanges[-1].fail()
        await settled()
        assert len(upstream.exchanges) == len(turns)
        ended = [each for each in crowd.outcomes.values() if each != "cut"]
        assert len(ended) >= 2
        assert all(isinstance(each, AuthServiceUnavailable) for each in ended), ended


@pytest.mark.anyio
@pytest.mark.parametrize("ends", ["answered", "failed"])
async def test_the_oldest_waiter_is_served_while_one_more_arrives_on_every_pass(
    place: str, verifier: JwtVerifier | RemoteVerifier, upstream: Upstream, ends: str
) -> None:
    """Once the request upstream has ended, every turn is short: the waiter reads the answer and
    leaves. Callers that arrive on every pass of the loop must not keep the oldest from it. The
    key set's are invented key ids, which a fresh set does not answer without the turn. Once a probe
    has passed, who arrives takes no turn at all, so there only those in line are counted."""
    async with callers(asking(verifier, INVENTED)) as crowd:
        await crowd.arrive()
        oldest = await crowd.arrive()
        in_line = [await crowd.arrive() for _ in range(3)]
        if ends == "answered":
            upstream.exchanges[0].answer()
        else:
            upstream.exchanges[0].fail()
        for _ in range(PASSES):
            crowd.start()
            await anyio.lowlevel.checkpoint()
        joins = (place, ends) != ("probe", "answered")
        served = [index for index in crowd.outcomes if joins or index <= in_line[-1]]
        assert oldest in served, f"{len(served)} others were served, not the oldest"
        # The holder, then at most one newer waiter: the second hand-over is the oldest's.
        assert served.index(oldest) <= 2, served

    assert len(upstream.exchanges) == 1


@pytest.mark.anyio
async def test_a_failed_request_refuses_everyone_who_waited_on_it(
    place: str, verifier: JwtVerifier | RemoteVerifier, upstream: Upstream
) -> None:
    async with callers(asking(verifier)) as crowd:
        for _ in range(4):
            await crowd.arrive()
        upstream.exchanges[0].fail()
        await settled()

    waited = {
        "keys": f"no fresh key set for {ORIGIN}/api/auth/jwks; kid=",
        "probe": "get-session readiness has not been confirmed; the boot probe is retrying",
    }[place]
    refusals = [crowd.outcomes[index] for index in range(4)]
    assert len(upstream.exchanges) == 1
    assert all(type(each) is AuthServiceUnavailable for each in refusals), refusals
    reasons = [str(getattr(each, "reason", "")) for each in refusals]
    assert "TimeoutError" in reasons[0] or "timed out" in reasons[0], reasons[0]
    assert all(each.startswith(waited) for each in reasons[1:]), reasons


@pytest.mark.anyio
async def test_a_request_already_cancelled_is_not_answered_inside_a_shut_window(
    verifier: JwtVerifier | RemoteVerifier, upstream: Upstream
) -> None:
    """With the window shut nothing is sent, so taking the turn is the one place where a
    cancellation that came before it can land."""
    ask = asking(verifier, INVENTED)
    async with callers(ask) as crowd:
        await crowd.arrive()
        upstream.exchanges[0].fail()
        await settled()
        with anyio.CancelScope() as gone:
            gone.cancel()
            await outcome_of(ask)
        assert gone.cancelled_caught
        assert isinstance(await outcome_of(ask), AuthServiceUnavailable), "the turn is still held"

    assert len(upstream.exchanges) == 1


@pytest.mark.anyio
async def test_a_transport_that_asks_the_verifier_again_is_refused_and_does_not_hang(
    verifier: JwtVerifier | RemoteVerifier, upstream: Upstream
) -> None:
    ask = asking(verifier)
    upstream.asks_again = ask
    with anyio.fail_after(GUARD):
        outcome = await outcome_of(ask)
    assert isinstance(outcome, AuthServiceUnavailable)
    assert "RuntimeError" in outcome.reason, outcome.reason
    assert len(upstream.exchanges) == 1


def test_one_built_outside_a_loop_queues_inside_one(
    place: str, verifier: JwtVerifier | RemoteVerifier, upstream: Upstream, anyio_backend_name: str
) -> None:
    async def scenario() -> list[object]:
        async with callers(asking(verifier)) as crowd:
            for _ in range(3):
                await crowd.arrive()
            upstream.exchanges[0].answer()
            await settled()
        return list(crowd.outcomes.values())

    assert anyio.run(scenario, backend=anyio_backend_name) == ["answered"] * 3
    assert len(upstream.exchanges) == 1


@pytest.mark.anyio
async def test_a_stale_hit_does_not_take_a_turn_that_was_just_handed_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caller cut mid-fetch hands the turn to the next one. In the same step, before that one has
    run, a key id the stale set carries asks: it is answered from that set, and starts nothing."""
    clock = wind_jwks_clock(monkeypatch)
    upstream = Upstream(KEY_SET)
    verifier = jwt_verifier(upstream)
    held, rotated = asking(verifier), asking(verifier, ROTATED)
    straight_after: list[object] = []
    async with callers(rotated) as crowd:
        crowd.start(held)
        await settled()
        upstream.exchanges[0].answer()
        await settled()
        clock.advance(CACHE_TTL + 1)
        upstream.document = key_set(SIGNER, ROTATED)
        leaving = anyio.CancelScope()

        async def cut_then_held() -> None:
            with leaving:
                await rotated()
            before = len(upstream.exchanges)
            straight_after.append(await outcome_of(held))
            straight_after.append(len(upstream.exchanges) - before)

        crowd.start(cut_then_held)
        await settled()
        waiting = await crowd.arrive()
        leaving.cancel()
        await settled()
        assert straight_after == ["answered", 0]
        assert len(upstream.exchanges) == 3
        upstream.exchanges[-1].answer()
        await settled()
        assert crowd.outcomes[waiting] == "answered"

    assert upstream.peak == 1


@pytest.mark.anyio
async def test_a_stale_set_is_refreshed_after_a_request_that_ran_out_of_memory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The request that would have refreshed it fails to allocate as it takes the turn. It leaves
    with its own error, and the turn is still there for the next one."""
    clock = wind_jwks_clock(monkeypatch)
    upstream = Upstream(KEY_SET)
    held = asking(jwt_verifier(upstream))
    async with callers(held) as crowd:
        await crowd.arrive()
        upstream.exchanges[0].answer()
        await settled()
        clock.advance(CACHE_TTL + 1)
        starve_once(monkeypatch)
        with pytest.raises(MemoryError):
            await held()
        assert len(upstream.exchanges) == 1

        refresher = await crowd.arrive()
        assert len(upstream.exchanges) == 2, "nobody refreshes the stale set any more"
        upstream.exchanges[1].answer()
        await settled()
        assert crowd.outcomes[refresher] == "answered"
