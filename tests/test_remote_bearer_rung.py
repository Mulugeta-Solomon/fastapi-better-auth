"""What the readiness probe makes of the answer to a made-up bearer token, by the whole table.

The rung asks whether the server signs a dot-less bearer token itself. The evidence is a cookie
that the answer to the token sets and the answer to the bare request did not, told by its name. An
answer that is no evidence passes only where nothing depends on it: with
`refuse_unsigned_bearer=True` it is refused.

`tests/better_auth_stand_in.py` answers, behind a transport of one's own and behind both shipped
adapters, and every case runs on asyncio and on trio.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

import pytest

from fastapi_better_auth import (
    AuthServiceUnavailable,
    ConfigurationError,
    CsrfDisabled,
    RemoteVerifier,
)
from fastapi_better_auth._internal import remote_probe
from fastapi_better_auth._internal.once import Once
from tests.better_auth_stand_in import (
    BARE,
    BEARER,
    STICKY,
    WAYS,
    StandIn,
    reached_by,
)
from tests.log_hygiene import capturing
from tests.remote_fixtures import COOKIE_NAME, ORIGIN, URI
from tests.remote_outage import lines
from tests.transports import Reply

pytestmark = pytest.mark.anyio

UPSTREAM_FIX = "bearer({ requireSignature: true })"

PASSES = "passes"
ADVISES = "passes, with the advice in the log"
ACCEPTED = "refuses a server that accepts the token"
NO_ANSWER = "refuses an answer that shows nothing"
OUTAGE = "is to be tried again"

RAISES: Mapping[str, tuple[type[Exception], str]] = {
    ACCEPTED: (ConfigurationError, "accepted a manufactured bearer token"),
    NO_ANSWER: (ConfigurationError, "does not show whether an unsigned bearer token is accepted"),
    OUTAGE: (AuthServiceUnavailable, "readiness probe"),
}


@dataclass(frozen=True)
class Case:
    server: Mapping[str, Any]
    off: str
    """What the probe does without `refuse_unsigned_bearer`."""
    on: str
    """And with it."""
    options: Mapping[str, Any] = field(default_factory=dict[str, Any])


COOKIE_LESS_ERRORS = (301, 400, 401, 403, 404, 405, 418)
TRANSIENT = (408, 425, 429, 500, 502, 503)

CASES: dict[str, Case] = {
    "a strict server": Case({}, PASSES, PASSES),
    "a permissive server": Case({"strict": False}, ADVISES, ACCEPTED),
    "a strict server behind a proxy that sets a cookie": Case({"adds": (STICKY,)}, PASSES, PASSES),
    "a permissive one behind it": Case({"strict": False, "adds": (STICKY,)}, ADVISES, ACCEPTED),
    "a permissive one behind two of them": Case(
        {"strict": False, "adds": (STICKY, "AWSALBCORS=x; Path=/")}, ADVISES, ACCEPTED
    ),
    "a permissive server with a cookie name of its own": Case(
        {"strict": False, "name": "__Secure-app.session_token"}, ADVISES, ACCEPTED
    ),
    "a cookie on the bearer answer alone, whatever its name": Case(
        {"instead": {BEARER: Reply(b"null", headers=(("set-cookie", "x=1"),))}}, ADVISES, ACCEPTED
    ),
    "a cookie with no name on the bearer answer alone": Case(
        {"instead": {BEARER: Reply(b"null", headers=(("set-cookie", "=1"),))}}, ADVISES, ACCEPTED
    ),
    "a cookie with no name on every answer": Case({"adds": ("=1",)}, PASSES, NO_ANSWER),
    **{
        f"a {status} to the token": Case({"instead": {BEARER: status}}, PASSES, NO_ANSWER)
        for status in COOKIE_LESS_ERRORS
    },
    **{
        f"a {status} to the token": Case({"instead": {BEARER: status}}, PASSES, OUTAGE)
        for status in TRANSIENT
    },
    "a 401 to the token behind a proxy that sets a cookie": Case(
        {"instead": {BEARER: 401}, "adds": (STICKY,)}, PASSES, NO_ANSWER
    ),
    "a 503 to the token behind it": Case(
        {"instead": {BEARER: 503}, "adds": (STICKY,)}, PASSES, OUTAGE
    ),
    "a 503 that sets a new cookie": Case(
        {
            "instead": {
                BEARER: Reply(b"", status=503, headers=(("set-cookie", f"{COOKIE_NAME}="),))
            },
            "adds": (STICKY,),
        },
        ADVISES,
        ACCEPTED,
    ),
    "a 401 that sets a new cookie": Case(
        {"instead": {BEARER: Reply(b"", status=401, headers=(("set-cookie", f"{COOKIE_NAME}="),))}},
        ADVISES,
        ACCEPTED,
    ),
}


@pytest.fixture(autouse=True)
def advice_not_given_yet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remote_probe, "_advised", Once())


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def built(transport: Any, **options: Any) -> RemoteVerifier:
    options.setdefault("secure_cookies", False)
    return RemoteVerifier(
        base_url=ORIGIN,
        transport=transport,
        csrf=CsrfDisabled(reason="the probe carries no request of a client's"),
        **options,
    )


async def outcome(way: str, server: StandIn, **options: Any) -> str:
    """What `probe()` did, as one of the words above; anything else it raises fails the test."""
    async with reached_by(way, server) as transport:
        try:
            await built(transport, **options).probe()
        except (AuthServiceUnavailable, ConfigurationError) as refusal:
            said = refusal.reason if isinstance(refusal, AuthServiceUnavailable) else str(refusal)
            [word] = [
                word
                for word, (kind, phrase) in RAISES.items()
                if type(refusal) is kind and phrase in said
            ]
            return word
    return PASSES


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("label", list(CASES))
async def test_without_the_flag_nobody_is_refused(
    label: str, way: str, records: list[logging.LogRecord]
) -> None:
    case = CASES[label]
    server = StandIn(**case.server)

    assert await outcome(way, server, **case.options) == PASSES

    said = [line for line in lines(records) if UPSTREAM_FIX in line]
    assert len(said) == (case.off == ADVISES)
    assert len(lines(records)) == len(said), "and it says nothing else"
    assert server.asked == [BARE, BEARER], "two requests, and no third"


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("label", list(CASES))
async def test_with_the_flag_only_a_judged_answer_passes(
    label: str, way: str, records: list[logging.LogRecord]
) -> None:
    case = CASES[label]
    server = StandIn(**case.server)

    assert await outcome(way, server, refuse_unsigned_bearer=True, **case.options) == case.on

    assert [line for line in lines(records) if UPSTREAM_FIX in line] == [], "it refuses instead"
    assert server.asked == [BARE, BEARER]


@pytest.mark.parametrize("status", COOKIE_LESS_ERRORS)
async def test_the_refusal_of_an_answer_that_shows_nothing_says_what_it_was(status: int) -> None:
    async with reached_by(WAYS[0], StandIn(instead={BEARER: status})) as transport:
        with pytest.raises(ConfigurationError) as caught:
            await built(transport, refuse_unsigned_bearer=True).probe()

    message = str(caught.value)
    assert message.startswith(f"get-session answered {status} at {URI} to a manufactured bearer")
    assert "in front of Better Auth" in message
    assert "refuse_unsigned_bearer" in message


async def test_a_refusal_names_no_cookie_that_an_answer_set() -> None:
    planted = "planted-cookie-name-51c7"
    server = StandIn(strict=False, adds=(f"{planted}=1",), name=f"{planted}.session_token")

    async with reached_by(WAYS[0], server) as transport:
        with pytest.raises(ConfigurationError) as caught:
            await built(transport, refuse_unsigned_bearer=True).probe()

    named = planted in str(caught.value)
    assert not named
