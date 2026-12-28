"""A get-session call that fails is said in the log: one `WARNING` for each kind of failure.

An auth server that is down refuses every request, and the client sees only the uniform `401`. So
the verifier says it once for each kind of failure. Two rules keep the line from the request rate:
a kind comes again only after a call completed, and not within 60 seconds of its last line. The
second matters because a client can choose a cookie the auth server chokes on and send it between
requests that work.

Everything here goes through the public API: a `RemoteVerifier` from its constructor, behind a
`BetterAuth`, asked through the resolver FastAPI awaits. What the line may carry is held by
`test_remote_outage_hygiene.py`.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping

import anyio
import pytest

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    ConfigurationError,
    InvalidCredential,
    SessionError,
    SessionExpired,
    SessionRevoked,
    TransportResponse,
)
from tests.fakes import client, session_app
from tests.log_hygiene import capturing
from tests.remote_fixtures import COOKIE_NAME, COOKIE_VALUE, FAR_PAST, SECRET, document
from tests.remote_outage import (
    BROKEN,
    KINDS,
    LINE,
    MORE,
    NULL,
    PROBE_KINDS,
    QUEUE_REASON,
    SESSION,
    Deployment,
    Kind,
    Upstream,
    a_full_queue,
    lines,
    other_cookie,
)
from tests.transports import Answer, Reply, ScriptedTransport, json_reply

pytestmark = pytest.mark.anyio

MINUTE = 60.0
WINDOW = 10.0
"""The readiness probe's retry window."""


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


# ---------------------------------------------------------------- one line for each kind


@pytest.mark.parametrize("label", list(KINDS))
async def test_a_hundred_failures_of_one_kind_are_one_line(
    label: str, records: list[logging.LogRecord]
) -> None:
    kind = KINDS[label]
    deployment = Deployment(Upstream(kind.answer))

    refusals = [await deployment.refused() for _ in range(100)]

    assert {type(refusal) for refusal in refusals} == {AuthServiceUnavailable}
    assert all(refusal.reason.startswith(kind.reason) for refusal in refusals)
    said = [line for line in lines(records) if line.startswith("get-session")]
    assert said == [LINE % kind.said]


async def test_a_full_outbound_queue_is_one_line(records: list[logging.LogRecord]) -> None:
    async with a_full_queue() as deployment:
        for _ in range(3):
            refusal = await deployment.refused()
            deployment.clock.advance(10 * MINUTE)
            assert type(refusal) is AuthServiceUnavailable
            assert refusal.reason == QUEUE_REASON

    assert lines(records) == [LINE % "no outbound slot came free within queue_timeout"]


@pytest.mark.parametrize("label", list(PROBE_KINDS))
async def test_a_lazy_probe_that_fails_is_one_line_however_long_it_lasts(
    label: str, records: list[logging.LogRecord]
) -> None:
    """The requests refused between two probes add no line of their own: this one has said it."""
    kind = PROBE_KINDS[label]
    deployment = Deployment(Upstream(probe=kind.answer))

    for _ in range(20):
        assert (await deployment.refused()).reason == kind.reason
        waiting = await deployment.refused()
        assert waiting.reason.startswith("get-session readiness has not been confirmed")
        deployment.clock.advance(WINDOW)

    assert deployment.upstream.probes == 20
    assert lines(records) == [LINE % kind.said]


async def test_two_kinds_are_two_lines(records: list[logging.LogRecord]) -> None:
    deployment = Deployment(Upstream())

    for answer in (BROKEN, TimeoutError(), BROKEN, TimeoutError()):
        deployment.upstream.answer = answer
        await deployment.refused()

    assert lines(records) == [LINE % "it answered 500", LINE % "it timed out"]


async def test_two_verifiers_each_say_their_own(records: list[logging.LogRecord]) -> None:
    for _ in range(2):
        await Deployment(Upstream(BROKEN)).refused()

    assert lines(records) == [LINE % "it answered 500"] * 2


def test_three_requests_answered_503_are_one_line(
    client_backend: str, records: list[logging.LogRecord]
) -> None:
    """The opt-in makes a new refusal for the client. It does not make the line again."""
    deployment = Deployment(Upstream(BROKEN))
    app = session_app(BetterAuth(verifiers=[deployment.verifier], unavailable_status=503))

    with client(app, client_backend) as http:
        answers = [
            http.get("/required", headers={"cookie": f"{COOKIE_NAME}={COOKIE_VALUE}"})
            for _ in range(3)
        ]

    assert [answer.status_code for answer in answers] == [503] * 3
    assert lines(records) == [LINE % "it answered 500"]


# ---------------------------------------------------------------- when it comes again


@pytest.mark.parametrize(
    ("kind", "probing"),
    [(kind, False) for kind in KINDS.values()] + [(kind, True) for kind in PROBE_KINDS.values()],
    ids=[f"the call, {label}" for label in KINDS]
    + [f"the probe, {label}" for label in PROBE_KINDS],
)
async def test_an_outage_that_never_ends_is_one_line(
    kind: Kind, probing: bool, records: list[logging.LogRecord]
) -> None:
    """Whatever the failure is, it is no completed call, so time alone never brings it back."""
    deployment = Deployment(Upstream(probe=kind.answer) if probing else Upstream(kind.answer))

    for _ in range(10):
        await deployment.refused()
        deployment.clock.advance(10 * MINUTE)

    said = [line for line in lines(records) if line.startswith("get-session")]
    assert said == [LINE % kind.said]


@pytest.mark.parametrize(
    ("passed", "count"), [(0.0, 1), (MINUTE - 1, 1), (MINUTE, 2), (100 * MINUTE, 2)]
)
async def test_after_a_completed_call_a_kind_waits_out_the_minute(
    passed: float, count: int, records: list[logging.LogRecord]
) -> None:
    deployment = Deployment(Upstream(BROKEN))

    await deployment.refused()
    await deployment.completes()
    deployment.clock.advance(passed)
    await deployment.refused()
    await deployment.refused()

    assert lines(records) == [LINE % "it answered 500"] * count


async def test_the_minute_counts_from_the_line_and_not_from_the_last_failure(
    records: list[logging.LogRecord],
) -> None:
    deployment = Deployment(Upstream(BROKEN))

    for _ in range(5):
        await deployment.refused()
        await deployment.completes()
        deployment.clock.advance(MINUTE / 2)

    assert len(lines(records)) == 3, "at 0, 60 and 120 seconds"


async def test_a_cookie_that_breaks_the_auth_server_is_not_a_line_for_each_request(
    records: list[logging.LogRecord],
) -> None:
    """The reason for the minute: failures that alternate with calls that complete."""
    deployment = Deployment(Upstream(BROKEN))

    for _ in range(100):
        await deployment.refused()
        await deployment.completes()

    assert lines(records) == [LINE % "it answered 500"]


# ---------------------------------------------------------------- what counts as completed


@pytest.mark.parametrize(
    ("answer", "refusal"),
    [
        (NULL, InvalidCredential),
        (json_reply(document(token="another-token")), InvalidCredential),
        (json_reply(document(expires=FAR_PAST)), SessionExpired),
        (json_reply(document(banned=True)), SessionRevoked),
    ],
    ids=["null", "another-token", "expired", "banned"],
)
async def test_an_answer_about_the_credential_completed_and_is_not_logged(
    answer: Answer, refusal: type[SessionError], records: list[logging.LogRecord]
) -> None:
    upstream = Upstream(BROKEN)
    deployment = Deployment(upstream)

    await deployment.refused()
    upstream.answer = answer
    assert type(await deployment.refused(other_cookie("SBYZ1bzGdkhXcLuqsW70JjhvmIY4PU3B"))) is (
        refusal
    )
    assert len(lines(records)) == 1
    upstream.answer = BROKEN
    deployment.clock.advance(MINUTE)
    await deployment.refused(other_cookie("a-third-cookie"))

    assert lines(records) == [LINE % "it answered 500"] * 2


async def test_a_remembered_null_is_not_a_completed_call(
    records: list[logging.LogRecord],
) -> None:
    """Nothing was asked, so nothing says that the auth server is back."""
    upstream = Upstream(NULL)
    deployment = Deployment(upstream, negative_ttl=300.0)
    dead = other_cookie("a-dead-cookie")
    await deployment.refused(dead)

    upstream.answer = BROKEN
    await deployment.refused()
    calls = upstream.calls
    assert type(await deployment.refused(dead)) is InvalidCredential
    assert upstream.calls == calls, "the dead cookie was asked about again"
    deployment.clock.advance(MINUTE)
    await deployment.refused()

    assert lines(records) == [LINE % "it answered 500"]


async def test_a_429_has_its_own_line_and_is_no_completed_call(
    records: list[logging.LogRecord],
) -> None:
    upstream = Upstream(BROKEN)
    deployment = Deployment(upstream)
    await deployment.refused()

    upstream.answer = Reply(b"", status=429, headers=(("x-retry-after", "60"),))
    assert "backing off 60s" in (await deployment.refused()).reason
    for _ in range(5):
        assert "backing off after" in (await deployment.refused()).reason
    upstream.answer = BROKEN
    deployment.clock.advance(MINUTE)
    await deployment.refused()

    assert lines(records) == [
        LINE % "it answered 500",
        "get-session is rate-limited upstream (429); backing off 60s before the next call",
    ]


# ---------------------------------------------------------------- the cap


class Shifting(Upstream):
    """Fails in a way nobody has seen before, on every request but the ones that complete."""

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int
    ) -> TransportResponse:
        if self.answer is BROKEN and "cookie" in (headers or {}):
            self.calls += 1
            raise type(f"Fault{self.calls}", (OSError,), {})()
        return await super().get(url, headers=headers, max_bytes=max_bytes)


async def test_a_new_kind_for_each_request_stops_at_the_cap(
    records: list[logging.LogRecord],
) -> None:
    deployment = Deployment(Shifting(BROKEN))

    for _ in range(100):
        await deployment.refused()

    said = lines(records)
    assert said[:8] == [LINE % f"the fetch failed (Fault{n})" for n in range(1, 9)]
    assert said[8:] == [MORE]


async def test_calls_that_complete_between_new_kinds_do_not_lift_the_cap(
    records: list[logging.LogRecord],
) -> None:
    """Eight kinds and one notice a minute, whatever completes in between."""
    deployment = Deployment(Shifting(BROKEN))

    for _ in range(2):
        for _ in range(50):
            await deployment.refused()
            await deployment.completes()
        deployment.clock.advance(MINUTE)

    assert len(lines(records)) == 18
    assert lines(records).count(MORE) == 2


async def test_a_ninth_kind_long_after_the_first_eight_is_still_said(
    records: list[logging.LogRecord],
) -> None:
    deployment = Deployment(Shifting(BROKEN))

    for _ in range(12):
        await deployment.refused()
        await deployment.completes()
        deployment.clock.advance(MINUTE)

    assert len(lines(records)) == 12
    assert MORE not in lines(records)


# ---------------------------------------------------------------- what is not logged


async def test_a_cancelled_request_logs_nothing(records: list[logging.LogRecord]) -> None:
    transport = ScriptedTransport(SESSION, gate=anyio.Event())
    deployment = Deployment(transport)
    asked = 0

    for probed in (False, True):
        deployment.verifier._probed_ok = probed  # pyright: ignore[reportPrivateUsage]
        for _ in range(20):
            async with anyio.create_task_group() as group:
                group.start_soon(deployment.ask)
                await anyio.wait_all_tasks_blocked()
                group.cancel_scope.cancel()
            asked += 1
            assert transport.calls == asked, "the request was cancelled before it asked"

    assert lines(records) == []


async def test_a_request_cancelled_while_it_waits_for_a_slot_logs_nothing(
    records: list[logging.LogRecord],
) -> None:
    async with a_full_queue(queue_timeout=60.0) as deployment:
        for _ in range(5):
            async with anyio.create_task_group() as group:
                group.start_soon(deployment.ask)
                await anyio.wait_all_tasks_blocked()
                limiter = deployment.verifier._limiter_instance  # pyright: ignore[reportPrivateUsage]
                assert limiter is not None
                assert limiter.statistics().tasks_waiting == 1, "it was not in the queue"
                group.cancel_scope.cancel()

        assert lines(records) == []


async def test_a_request_that_works_logs_nothing(records: list[logging.LogRecord]) -> None:
    await Deployment(Upstream()).ask()

    assert lines(records) == []


@pytest.mark.parametrize("label", list(PROBE_KINDS))
async def test_the_advisory_bearer_rung_failing_serves_and_logs_nothing(
    label: str, records: list[logging.LogRecord]
) -> None:
    """Nobody is refused for it, so a line about refused requests would be false."""
    upstream = Upstream()
    upstream.bearer = PROBE_KINDS[label].answer

    await Deployment(upstream).ask()

    assert lines(records) == []


async def test_the_bearer_rung_that_refuses_is_one_line_over_a_long_outage(
    records: list[logging.LogRecord],
) -> None:
    """The bare half of the probe passes each time. The probe did not, so nothing completed."""
    upstream = Upstream()
    upstream.bearer = TimeoutError()
    deployment = Deployment(upstream, refuse_unsigned_bearer=True, secret=SECRET)

    for _ in range(20):
        await deployment.refused()
        deployment.clock.advance(WINDOW)

    assert lines(records) == [LINE % "the readiness probe timed out"]


async def test_a_probe_that_passes_is_a_completed_call(records: list[logging.LogRecord]) -> None:
    """Shown at the cap: nine kinds of probe failure fill it, and the pass frees it again."""
    upstream = Upstream(BROKEN)
    deployment = Deployment(upstream)
    for number in range(9):
        upstream.probe = type(f"Fault{number}", (OSError,), {})()
        await deployment.refused()
        deployment.clock.advance(WINDOW)
    assert lines(records)[-1] == MORE

    upstream.probe = NULL
    deployment.clock.advance(MINUTE)
    await deployment.refused()

    assert lines(records)[-1] == LINE % "it answered 500"


async def test_a_temporary_probe_status_keeps_its_own_line_and_gets_no_second(
    records: list[logging.LogRecord],
) -> None:
    deployment = Deployment(Upstream(probe=Reply(b"", status=503)))

    for _ in range(3):
        await deployment.refused()
        deployment.clock.advance(WINDOW)

    [line] = lines(records)
    assert line.startswith("get-session readiness probe answered 503 (server error)")


# ---------------------------------------------------------------- probe() and prepare()


@pytest.mark.parametrize("label", list(PROBE_KINDS))
async def test_probe_raises_and_logs_nothing(label: str, records: list[logging.LogRecord]) -> None:
    kind = PROBE_KINDS[label]

    with pytest.raises(AuthServiceUnavailable) as caught:
        await Deployment(Upstream(probe=kind.answer)).verifier.probe()

    assert caught.value.reason == kind.reason
    assert lines(records) == []


async def test_probe_logs_nothing_for_a_temporary_status(records: list[logging.LogRecord]) -> None:
    with pytest.raises(AuthServiceUnavailable):
        await Deployment(Upstream(probe=Reply(b"", status=503))).verifier.probe()

    assert lines(records) == []


@pytest.mark.parametrize("label", list(PROBE_KINDS))
async def test_prepare_raises_and_a_later_request_still_says_it(
    label: str, records: list[logging.LogRecord]
) -> None:
    """At startup the error is the message. An application that carries on without it gets its
    line from the first probe a request runs."""
    kind = PROBE_KINDS[label]
    deployment = Deployment(Upstream(probe=kind.answer))

    with pytest.raises(ConfigurationError) as caught:
        await deployment.verifier.prepare()
    assert kind.reason in str(caught.value)
    assert lines(records) == []

    deployment.clock.advance(WINDOW)
    await deployment.refused()
    assert lines(records) == [LINE % kind.said]


async def test_prepare_keeps_its_line_for_a_temporary_status(
    records: list[logging.LogRecord],
) -> None:
    with pytest.raises(ConfigurationError):
        await Deployment(Upstream(probe=Reply(b"", status=503))).verifier.prepare()

    [line] = lines(records)
    assert line.startswith("get-session readiness probe answered 503 (server error)")
