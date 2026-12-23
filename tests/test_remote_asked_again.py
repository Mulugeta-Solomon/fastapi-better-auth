"""What was learned while a request waited for its slot counts for that request too.

`verify` asks the negative cache and the 429 latch twice: before the request waits for one of the
`concurrency` slots, and again once it has one. So of the requests that arrive together with one
dead cookie, only those already in a slot when the first null comes back have called upstream, and
the ones that were waiting are refused without a call. The same holds for a 429.

Every order here is held by an event: the upstream answers nobody until the limiter itself says
that every other request is waiting. The one-request-at-a-time side of both gates is
`test_remote_verifier_gates.py`, and what a remembered answer is about is
`test_remote_remembered_value.py`.
"""

from __future__ import annotations

from typing import Any

import anyio
import httpx
import pytest

from fastapi_better_auth import AuthServiceUnavailable, BetterAuth, SharedSecret, User
from fastapi_better_auth._internal import negative_cache
from fastapi_better_auth._internal.reasons import fingerprint
from fastapi_better_auth._internal.remote_verifier import RemoteVerifier
from tests.deadlines import LONG, until
from tests.fakes import session_app
from tests.refusal_frames import holding, refused
from tests.remote_fixtures import (
    COOKIE_NAME,
    COOKIE_VALUE,
    SECRET_VALUE,
    TOKEN,
    run,
    sign,
    verifier,
    with_cookie,
)
from tests.test_remote_remembered_value import BetterAuthServer, spellings
from tests.transports import Reply

DEAD_TOKEN = "Kq3TnV8yRb5XwZ1cLd7Gf0HsJm2PaE9u"
DEAD = sign(DEAD_TOKEN)
CROWD = 12
RATE_LIMITED = Reply(b"", status=429)

both_ways = pytest.mark.parametrize(
    "configured", [{"secret": SharedSecret(SECRET_VALUE)}, {}], ids=["with a secret", "without"]
)


class HeldServer(BetterAuthServer):
    """A `BetterAuthServer` that answers nobody until `gate` is set, then each by its own cookie,
    or everybody with `always`."""

    calls: int

    def __init__(self, *live: str, always: Reply | None = None) -> None:
        super().__init__(*live)
        self.held = anyio.Event()
        self.always = always

    async def get(self, url: str, *, headers: Any = None, max_bytes: int) -> Any:
        self.calls += 1
        answer = self.always or self.reading(headers["cookie"])
        await self.held.wait()
        return answer.response()


def queue(made: RemoteVerifier) -> tuple[int, int]:
    """How many requests are in a slot, and how many wait for one."""
    limiter = made._limiter_instance  # pyright: ignore[reportPrivateUsage]
    assert limiter is not None
    seen = limiter.statistics()
    return seen.borrowed_tokens, seen.tasks_waiting


async def crowd(
    made: RemoteVerifier, upstream: HeldServer, first: list[str], then: list[str]
) -> list[tuple[str, int]]:
    """The status each cookie got, through the application. `first` fills the slots, `then` is
    sent while they are full, and upstream answers once all of `then` are waiting."""
    app = session_app(BetterAuth(verifiers=[made]))
    answers: list[tuple[str, int]] = []

    async def ask(value: str) -> None:
        response = await browser.get("/required", headers={"cookie": f"{COOKIE_NAME}={value}"})
        answers.append((value, response.status_code))

    async with (
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://bridge"
        ) as browser,
        anyio.create_task_group() as group,
    ):
        for value in first:
            group.start_soon(ask, value)
        await until(lambda: upstream.calls == len(first), within=LONG)
        for value in then:
            group.start_soon(ask, value)
        await until(lambda: queue(made) == (len(first), len(then)), within=LONG)
        upstream.held.set()
    return answers


# ---------------------------------------------------------------- the null


@pytest.mark.anyio
@both_ways
@pytest.mark.parametrize("slots", [1, 3])
@pytest.mark.parametrize("encoded", [False, True], ids=["the same bytes", "each encoded anew"])
async def test_a_crowd_with_one_dead_cookie_calls_once_for_each_slot(
    configured: dict[str, Any], slots: int, encoded: bool
) -> None:
    upstream = HeldServer()
    made = verifier(upstream, concurrency=slots, queue_timeout=LONG, **configured)
    values = spellings(DEAD, CROWD) if encoded else [DEAD] * CROWD

    answers = await crowd(made, upstream, values[:slots], values[slots:])

    assert [status for _, status in answers] == [401] * CROWD
    assert upstream.calls == slots
    assert made.remembered == 1
    assert queue(made) == (0, 0)


@pytest.mark.anyio
@both_ways
async def test_a_live_cookie_that_waited_among_dead_ones_is_asked_about(
    configured: dict[str, Any],
) -> None:
    upstream = HeldServer(TOKEN)
    made = verifier(upstream, concurrency=2, queue_timeout=LONG, **configured)

    answers = await crowd(
        made, upstream, [DEAD] * 2, [*[DEAD] * CROWD, COOKIE_VALUE, *[DEAD] * CROWD]
    )

    assert sorted(set(answers)) == sorted({(DEAD, 401), (COOKIE_VALUE, 200)})
    assert upstream.calls == 3
    assert queue(made) == (0, 0)


@pytest.mark.anyio
@both_ways
async def test_a_remembered_cookie_is_refused_while_every_slot_is_taken(
    configured: dict[str, Any],
) -> None:
    """The question before the wait: an answer that is already known needs no slot."""
    upstream = HeldServer(TOKEN)
    upstream.held.set()
    made = verifier(upstream, concurrency=1, queue_timeout=LONG, **configured)
    await refused(made, with_cookie(DEAD))
    upstream.held = anyio.Event()

    async with anyio.create_task_group() as group:
        group.start_soon(run, made, with_cookie(COOKIE_VALUE))
        await until(lambda: upstream.calls == 2, within=LONG)
        with anyio.fail_after(LONG / 2):
            await refused(made, with_cookie(DEAD))
        assert queue(made) == (1, 0)
        upstream.held.set()

    assert upstream.calls == 2


# ---------------------------------------------------------------- the 429


@pytest.mark.anyio
@both_ways
async def test_a_request_that_waited_while_a_429_came_in_makes_no_call(
    configured: dict[str, Any],
) -> None:
    upstream = HeldServer(TOKEN, always=RATE_LIMITED)
    made = verifier(upstream, concurrency=2, queue_timeout=LONG, **configured)

    answers = await crowd(made, upstream, [COOKIE_VALUE] * 2, [COOKIE_VALUE] * CROWD)

    assert [status for _, status in answers] == [401] * (CROWD + 2)
    assert upstream.calls == 2
    assert made.remembered == 0
    assert queue(made) == (0, 0)


# ---------------------------------------------------------------- the refusal itself


@pytest.mark.anyio
@both_ways
@pytest.mark.parametrize("always", [None, RATE_LIMITED], ids=["the null", "the 429"])
async def test_a_refusal_after_the_wait_is_the_one_from_before_it(
    configured: dict[str, Any], always: Reply | None
) -> None:
    """The same type and reason as a request that never waited, the credential in no frame of it,
    and the slot free again."""
    upstream = HeldServer(always=always)
    made = verifier(upstream, concurrency=1, queue_timeout=LONG, **configured)
    waited: list[BaseException] = []
    connection = with_cookie(DEAD)

    async def wait_for_the_slot() -> None:
        waited.append(await refused(made, connection))

    async with anyio.create_task_group() as group:
        group.start_soon(refused, made, with_cookie(DEAD))
        await until(lambda: upstream.calls == 1, within=LONG)
        group.start_soon(wait_for_the_slot)
        await until(lambda: queue(made) == (1, 1), within=LONG)
        upstream.held.set()
    at_once = await refused(made, with_cookie(DEAD))

    [late] = waited
    assert upstream.calls == 1
    assert type(late) is type(at_once)
    assert getattr(late, "reason", None) == getattr(at_once, "reason", "")
    assert fingerprint(DEAD_TOKEN) in str(getattr(late, "reason", ""))
    assert isinstance(late, AuthServiceUnavailable) == (always is not None)
    assert queue(made) == (0, 0)
    assert holding(late, DEAD_TOKEN, ignore=[connection, upstream]) == []


@pytest.mark.anyio
@both_ways
@pytest.mark.parametrize("error", [MemoryError, RuntimeError])
async def test_an_error_while_asking_again_frees_the_slot_and_holds_no_credential(
    configured: dict[str, Any], error: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[None] = []
    real = negative_cache._key  # pyright: ignore[reportPrivateUsage]

    def breaking_the_second_time(material: str) -> bytes:
        asked.append(None)
        if len(asked) == 2:
            material = ""
            raise error
        return real(material)

    monkeypatch.setattr(negative_cache, "_key", breaking_the_second_time)
    upstream = HeldServer()
    upstream.held.set()
    made = verifier(upstream, **configured)
    credential = made.extract(with_cookie(DEAD))

    with pytest.raises(error) as caught:  # a direct caller, not the dispatcher
        await made.verify(credential, User)

    assert upstream.calls == 0
    assert queue(made) == (0, 0)
    assert holding(caught.value, DEAD_TOKEN, ignore=[credential, upstream]) == []
