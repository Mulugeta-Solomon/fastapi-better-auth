"""`JwtVerifier.prepare()`: the key set is fetched once at start-up, and a wrong answer stops it.

A wrong answer is a fact about the deployment and raises `ConfigurationError`. A server that cannot
answer now is not: Mode B outlives the auth server, so the application starts, with the `WARNING`
the first request would have caused. The fetch is the one a token causes: the same lock, the same
ten seconds between two, and the set it brings is the one the first token finds.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Iterator
from typing import Any

import anyio
import pytest
from fastapi import FastAPI

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    ConfigurationError,
    InvalidCredential,
    JwtVerifier,
    PreparedVerifier,
    TransportResponse,
    User,
)
from fastapi_better_auth._internal import jwks
from fastapi_better_auth._internal.transport import (
    ContentEncodingRejected,
    ResponseTooLarge,
    TransportFailure,
)
from tests.deadlines import GUARD, until
from tests.jwks_fixtures import wind_jwks_clock
from tests.jwt_fixtures import KEY_SET, SIGNER
from tests.log_hygiene import LIBRARY_LOGGER, capturing
from tests.test_status_that_is_no_number import NO_NUMBER
from tests.tokens import ORIGIN, Clock, claims, ec_signer, weak_rsa_signer
from tests.transports import Answer, Reply, ScriptedTransport, json_reply

pytestmark = pytest.mark.anyio

ADDRESS = f"{ORIGIN}/api/auth/jwks"
GOOD = json_reply(KEY_SET)
WINDOW = 10.0
STALE = 301.0
ELSEWHERE = ec_signer("made-with-es256")


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return wind_jwks_clock(monkeypatch)


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def lines(records: list[logging.LogRecord]) -> list[str]:
    return [each.getMessage() for each in records if each.name == LIBRARY_LOGGER]


def deployment(*answers: Answer, **options: Any) -> tuple[JwtVerifier, ScriptedTransport]:
    transport = ScriptedTransport(*answers)
    return JwtVerifier(base_url=ORIGIN, transport=transport, **options), transport


def none_left(cause: str) -> str:
    return (
        f"jwks fetch failed for {ADDRESS} ({cause}) and no usable key set is on hand; every token"
        " is refused until a fetch succeeds"
    )


async def verified(verifier: JwtVerifier) -> str:
    return (await verifier.verify(SIGNER.sign(claims()), User)).user.id


async def refused(verifier: JwtVerifier) -> str:
    with pytest.raises(ConfigurationError) as caught:
        await verifier.prepare()
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    return str(caught.value)


def test_a_jwt_verifier_is_a_prepared_verifier() -> None:
    assert isinstance(deployment(GOOD)[0], PreparedVerifier)


async def test_the_first_token_finds_the_set_that_start_up_fetched(
    records: list[logging.LogRecord],
) -> None:
    verifier, transport = deployment(GOOD)

    await BetterAuth(verifiers=[verifier]).startup()

    assert transport.targets == [ADDRESS]
    assert await verified(verifier)
    assert transport.calls == 1
    assert lines(records) == []


WRONG: dict[str, tuple[Reply, str]] = {
    "a 404": (Reply(b"", status=404), f"jwks answered 404 from {ADDRESS}"),
    "a 401": (Reply(b"", status=401), f"jwks answered 401 from {ADDRESS}"),
    "a redirect": (
        Reply(b"", status=302, headers=(("location", "https://elsewhere.example.com/planted"),)),
        f"jwks answered 302 from {ADDRESS}",
    ),
    "an empty success": (Reply(b"", status=204), f"jwks answered 204 from {ADDRESS}"),
    "a page": (Reply(b"<html>", content_type="text/html"), "it is served as <redacted>, not JSON"),
    "no content type": (Reply(b"{}", content_type=None), "it is served as <redacted>, not JSON"),
    "a broken body": (Reply(b"{"), "it is not JSON"),
    "a list": (json_reply([]), "it is not a JSON object"),
    "another document": (json_reply({"ok": True}), "its 'keys' member is not a list"),
    "an entry that is no key": (json_reply({"keys": ["x"]}), "one of its keys is not an object"),
    "a set in which no key loads": (
        json_reply({"keys": [{**SIGNER.jwk, "x": "!!"}]}),
        "no key loaded; 1 did not load",
    ),
}


@pytest.mark.parametrize(("answer", "said"), WRONG.values(), ids=list(WRONG))
async def test_a_wrong_answer_stops_the_application(
    answer: Reply, said: str, records: list[logging.LogRecord]
) -> None:
    verifier, transport = deployment(answer)

    message = await refused(verifier)

    assert "no usable key set is on hand" in lines(records)[-1], (
        "a fetch that fails is said here too"
    )

    assert said in message
    assert ADDRESS in message
    assert "planted" not in message
    assert transport.calls == 1


@pytest.mark.parametrize("label", list(NO_NUMBER))
async def test_a_status_that_is_no_number_is_a_wrong_answer(label: str) -> None:
    """Only a transport of one's own can give one, a mock's say, and it will not mend."""

    class Odd(ScriptedTransport):
        async def get(self, url: str, **options: Any) -> TransportResponse:
            answer = await super().get(url, **options)
            object.__setattr__(answer, "status_code", NO_NUMBER[label]())
            return answer

    message = await refused(JwtVerifier(base_url=ORIGIN, transport=Odd(GOOD)))

    assert f"jwks answered <redacted> from {ADDRESS}" in message


async def test_a_wrong_answer_leaves_the_lifespan_as_itself() -> None:
    auth = BetterAuth(verifiers=[deployment(Reply(b"", status=404))[0]])

    with pytest.raises(ConfigurationError, match="404"):
        async with auth.lifespan(FastAPI()):
            raise AssertionError("the application started")  # pragma: no cover


async def test_a_set_without_a_key_for_the_configured_algorithms_stops_it(
    records: list[logging.LogRecord],
) -> None:
    """Without this it is silent: the key is dropped without a word, and every token is a 401."""
    verifier, _ = deployment(json_reply({"keys": [ELSEWHERE.jwk]}), algorithms=("EdDSA", "RS256"))

    message = await refused(verifier)

    assert f"jwks at {ADDRESS} holds no key this verifier can use" in message
    assert "it offers ES256, and algorithms= accepts EdDSA, RS256" in message
    assert "skipped" not in message
    assert lines(records) == [], "no fetch failed: the error is all that says it"


async def test_the_advice_steps_back_where_the_fault_says_what_to_change() -> None:
    """None of the three things to check is wrong where a set has more keys than are read."""
    many = [{**SIGNER.jwk, "kid": f"k{at}"} for at in range(jwks.MAX_KEYS + 1)]
    verifier, _ = deployment(json_reply({"keys": many}))

    message = await refused(verifier)

    assert "it carries 33 keys, over the 32 cap" in message
    assert message.endswith(
        "Unless the fault itself says what to change, check base_url=, that Better Auth's jwt"
        " plugin is mounted there, and algorithms=; or omit startup()/lifespan to let the first"
        " token fetch the key set instead."
    )


async def test_one_key_of_a_configured_algorithm_is_enough() -> None:
    verifier, _ = deployment(json_reply({"keys": [ELSEWHERE.jwk, SIGNER.jwk]}))

    await verifier.prepare()

    assert await verified(verifier)


@pytest.mark.parametrize(
    ("entry", "algorithm"),
    [({**SIGNER.jwk, "use": "enc"}, "EdDSA"), (weak_rsa_signer().jwk, "RS256")],
    ids=["for another use", "too small"],
)
async def test_keys_that_are_all_skipped_stop_it_and_the_error_points_at_the_lines(
    entry: dict[str, Any], algorithm: str, records: list[logging.LogRecord]
) -> None:
    verifier, _ = deployment(json_reply({"keys": [entry]}), algorithms=(algorithm,))

    message = await refused(verifier)

    assert f"it offers {algorithm}, and algorithms= accepts {algorithm}" in message
    assert "was skipped" in message
    assert any("is not usable for signature verification" in line for line in lines(records))


async def test_what_the_set_offers_is_written_as_labels_and_not_without_end() -> None:
    hostile = 'ES256"\n2026-01-01 CRITICAL forged log line'
    entries = [{**ELSEWHERE.jwk, "kid": f"k{at}", "alg": f"alg-{at // 2}"} for at in range(24)]
    verifier, _ = deployment(json_reply({"keys": [{**ELSEWHERE.jwk, "alg": hostile}, *entries]}))

    message = await refused(verifier)

    assert "forged" not in message
    assert "\n" not in message
    eight = ", ".join(["<redacted>", *[f"alg-{at}" for at in range(7)]])
    assert f"it offers {eight}, and algorithms= accepts" in message, "eight names, each once"


async def test_an_empty_set_does_not_stop_it_and_is_said(
    records: list[logging.LogRecord], clock: Clock
) -> None:
    """A healthy server's answer: with `rotationInterval`, Better Auth leaves out keys past their
    grace period and makes the next one with the next token it signs."""
    verifier, transport = deployment(json_reply({"keys": []}), GOOD)

    await BetterAuth(verifiers=[verifier]).startup()

    assert lines(records) == [none_left("it holds no key")]
    clock.advance(WINDOW)
    assert await verified(verifier)
    assert transport.calls == 2


CANNOT_ANSWER: dict[str, tuple[Answer, str]] = {
    "no connection": (
        TransportFailure(reason="x", client_error=ConnectionError),
        "ConnectionError",
    ),
    "a timeout": (TimeoutError(), "TimeoutError"),
    "an error of a transport of one's own": (OSError("planted"), "OSError"),
    "a refusal of a transport of one's own": (
        AuthServiceUnavailable(reason="planted"),
        "AuthServiceUnavailable",
    ),
    # The transport refuses these before it reads the status, so a 503 page can be behind them.
    "an answer over the cap": (ResponseTooLarge(max_bytes=9), "ResponseTooLarge"),
    "an encoded answer": (ContentEncodingRejected(encoding="br"), "ContentEncodingRejected"),
    **{
        str(status): (Reply(b"", status=status), f"it answered {status}")
        for status in (408, 425, 429, 500, 502, 503, 599)
    },
}


@pytest.mark.parametrize(("answer", "cause"), CANNOT_ANSWER.values(), ids=list(CANNOT_ANSWER))
async def test_a_server_that_cannot_answer_now_does_not_stop_it(
    answer: Answer, cause: str, records: list[logging.LogRecord], clock: Clock
) -> None:
    verifier, transport = deployment(answer, GOOD)

    async with BetterAuth(verifiers=[verifier]).lifespan(FastAPI()):
        assert lines(records) == [none_left(cause)]
        clock.advance(WINDOW)
        assert await verified(verifier)
    assert transport.calls == 2


@pytest.mark.parametrize(
    "fault",
    [
        ConfigurationError("a transport that was built without its certificate"),
        InvalidCredential(reason="planted"),
    ],
    ids=lambda each: type(each).__name__,
)
async def test_an_error_of_ours_that_a_transport_raises_goes_through_and_is_said_again(
    fault: Exception, clock: Clock, records: list[logging.LogRecord]
) -> None:
    """The second call is inside the window, so nothing is fetched, and no line was written: without
    a word of its own it would let the application start."""
    verifier, transport = deployment(fault, fault, GOOD)

    with pytest.raises(type(fault)) as caught:
        await verifier.prepare()
    assert caught.value is fault
    again = await refused(verifier)

    assert f"the last fetch of {ADDRESS} raised {type(fault).__name__}" in again
    assert "10 seconds after it" in again
    assert "base_url" not in again, "advice about an answer: there was none"
    assert "certificate" not in again
    assert "planted" not in again
    assert transport.calls == 1
    clock.advance(WINDOW)
    with pytest.raises(type(fault)) as caught:
        await verifier.prepare()
    assert caught.value is fault
    clock.advance(WINDOW)
    await verifier.prepare()
    assert transport.calls == 3
    assert lines(records) == []


async def test_a_memory_failure_while_the_answer_is_read_is_said_again_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def starved(document: bytes) -> object:
        raise MemoryError

    monkeypatch.setattr(jwks.json, "loads", starved)
    verifier, transport = deployment(GOOD)

    with pytest.raises(MemoryError):
        await verifier.prepare()

    again = await refused(verifier)
    assert "raised MemoryError" in again
    assert again.endswith("That error says why there is no key set.")
    assert transport.calls == 1


async def test_the_error_a_first_token_met_is_said_by_a_start_that_follows_it() -> None:
    verifier, transport = deployment(ConfigurationError("planted"))

    with pytest.raises(ConfigurationError, match="planted"):
        await verified(verifier)

    assert "raised ConfigurationError" in await refused(verifier)
    assert transport.calls == 1


# ---------------------------------------------------------------- called again, together, cut short


async def test_a_second_call_fetches_nothing_while_the_set_is_fresh(clock: Clock) -> None:
    verifier, transport = deployment(GOOD)

    await verifier.prepare()
    clock.advance(WINDOW + 1.0)  # the next fetch may start; none is needed
    await verifier.prepare()

    assert transport.calls == 1


async def test_two_calls_at_once_make_one_fetch() -> None:
    gate = anyio.Event()
    transport = ScriptedTransport(GOOD, gate=gate)
    verifier = JwtVerifier(base_url=ORIGIN, transport=transport)

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            group.start_soon(verifier.prepare)
            group.start_soon(verifier.prepare)
            await until(lambda: verifier._keys.waiting == 1)  # pyright: ignore[reportPrivateUsage]
            gate.set()

    assert transport.calls == 1


async def test_a_call_after_a_wrong_answer_says_it_again_and_asks_again_after_the_window(
    clock: Clock,
) -> None:
    verifier, transport = deployment(Reply(b"", status=404), GOOD)

    first = await refused(verifier)
    second = await refused(verifier)

    assert first == second
    assert transport.calls == 1, "the ten seconds between two fetches hold here too"
    clock.advance(WINDOW)
    await verifier.prepare()
    assert transport.calls == 2


@pytest.mark.parametrize(
    ("answer", "cause"),
    [
        (Reply(b"", status=503), "it answered 503"),
        (AuthServiceUnavailable(reason="planted"), "AuthServiceUnavailable"),
        (json_reply({"keys": []}), "it holds no key"),
    ],
    ids=["a 503", "a refusal of the transport's own", "a set of no keys"],
)
async def test_a_wrong_answer_does_not_outlive_the_next_one(
    answer: Answer, cause: str, records: list[logging.LogRecord], clock: Clock
) -> None:
    """A 404, then a restart: what counts is what the server says now."""
    verifier, _ = deployment(Reply(b"", status=404), answer)
    await refused(verifier)
    clock.advance(WINDOW)

    await verifier.prepare()

    assert lines(records)[-1] == none_left(cause)


async def test_a_set_with_no_usable_key_is_asked_for_again_after_the_window(clock: Clock) -> None:
    """It is as fresh as any other, and would be believed for five minutes: too long for a server
    whose algorithm was just put right."""
    verifier, transport = deployment(json_reply({"keys": [ELSEWHERE.jwk]}), GOOD)

    assert await refused(verifier) == await refused(verifier)
    assert transport.calls == 1
    clock.advance(WINDOW)
    await verifier.prepare()

    assert transport.calls == 2
    assert await verified(verifier)


async def test_a_wrong_answer_does_not_stop_one_that_still_has_a_key_set(clock: Clock) -> None:
    """`startup()` called again later: the set on hand still verifies, so nothing is refused."""
    verifier, transport = deployment(GOOD, Reply(b"", status=404))
    await verifier.prepare()
    clock.advance(STALE)

    await verifier.prepare()

    assert transport.calls == 2
    assert await verified(verifier)


async def test_a_wrong_answer_stops_one_whose_key_set_is_too_old_to_serve(clock: Clock) -> None:
    verifier, _ = deployment(GOOD, Reply(b"", status=404), max_stale=600.0)
    await verifier.prepare()
    clock.advance(601.0)

    assert "answered 404" in await refused(verifier)


async def test_a_cancelled_call_leaves_the_lock_and_the_window_free(
    records: list[logging.LogRecord],
) -> None:
    gate = anyio.Event()
    transport = ScriptedTransport(GOOD, gate=gate)
    verifier = JwtVerifier(base_url=ORIGIN, transport=transport)

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            group.start_soon(verifier.prepare)
            await until(lambda: transport.calls == 1)
            group.cancel_scope.cancel()
    gate.set()

    assert await verified(verifier)
    assert transport.calls == 2
    assert lines(records) == [], "a cancelled call is no failed fetch"


async def test_a_transport_that_never_answers_does_not_hold_the_start(
    records: list[logging.LogRecord], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The shipped transports have a deadline of their own. One's own may have none."""
    monkeypatch.setattr(jwks, "START_UP_LIMIT", 0.02)
    gate = anyio.Event()
    transport = ScriptedTransport(GOOD, gate=gate)
    verifier = JwtVerifier(base_url=ORIGIN, transport=transport)

    with anyio.fail_after(GUARD):
        await verifier.prepare()

    assert lines(records) == [none_left("TimeoutError")]
    gate.set()
    assert await verified(verifier), "the first token starts a fetch of its own at once"


async def test_the_start_gives_a_transport_thirty_seconds() -> None:
    deadlines: list[float] = []

    class Noting(ScriptedTransport):
        async def get(self, url: str, **options: Any) -> TransportResponse:
            deadlines.append(anyio.current_effective_deadline())
            return await super().get(url, **options)

    before = anyio.current_time()
    await JwtVerifier(base_url=ORIGIN, transport=Noting(GOOD)).prepare()

    (deadline,) = deadlines
    assert before + 30.0 <= deadline <= anyio.current_time() + 30.0


async def test_a_later_start_that_is_not_answered_says_that_the_set_on_hand_serves(
    records: list[logging.LogRecord], monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> None:
    transport = ScriptedTransport(GOOD)
    verifier = JwtVerifier(base_url=ORIGIN, transport=transport)
    await verifier.prepare()
    clock.advance(STALE)
    monkeypatch.setattr(jwks, "START_UP_LIMIT", 0.02)
    transport.gate = anyio.Event()

    with anyio.fail_after(GUARD):
        await verifier.prepare()

    assert lines(records) == [
        f"jwks refresh failed for {ADDRESS}; serving the key set on hand (TimeoutError)"
    ]


async def test_an_unknown_key_id_is_not_remembered_by_the_start() -> None:
    verifier, _ = deployment(GOOD)

    await verifier.prepare()

    assert verifier._keys.remembered == 0  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(InvalidCredential):
        await verifier.verify(ELSEWHERE.sign(claims()), User)


# ---------------------------------------------------------------- two event loops


@pytest.mark.parametrize("cancelled", [False, True], ids=["finished", "cancelled"])
def test_start_up_in_one_loop_serves_a_token_in_the_next(cancelled: bool) -> None:
    """`asyncio.run(auth.startup())` in a script that then runs the server: the key set and the
    lock belong to no loop. An HTTP client's pooled connections do; see `docs/mode-b-jwt.md`."""

    async def first() -> None:
        if not cancelled:
            await verifier.prepare()
            return
        with anyio.move_on_after(0.02):
            await verifier.prepare()

    async def then() -> str:
        with anyio.fail_after(GUARD):
            return await verified(verifier)

    held = json.dumps(KEY_SET)
    transport = OnceHeld(held, hold=cancelled)
    verifier = JwtVerifier(base_url=ORIGIN, transport=transport)

    asyncio.run(first())
    assert transport.calls == 1, "the first loop asked"

    assert asyncio.run(then())
    assert transport.calls == (2 if cancelled else 1)


class OnceHeld(ScriptedTransport):
    """Answers `body`; with `hold`, never answers the first call. Makes nothing outside a loop."""

    def __init__(self, body: str, *, hold: bool) -> None:
        super().__init__(Reply(body.encode()))
        self._hold = hold

    async def get(self, url: str, **options: Any) -> Any:
        if self._hold and self.calls == 0:
            self.calls += 1
            await anyio.sleep_forever()
        return await super().get(url, **options)
