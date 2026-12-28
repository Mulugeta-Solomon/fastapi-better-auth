"""What the readiness probe makes of the answer to a made-up bearer token, by the whole table.

The rung asks whether the server signs a dot-less bearer token itself. The evidence is a cookie
that the answer to the token sets and the answer to the bare request did not, told by its name. An
answer that is no evidence passes only where nothing depends on it: with
`refuse_unsigned_bearer=True` it is refused.

No cookie at all is what a strict server answers, and also what is left of a permissive one's answer
when something takes the cookie away. With the flag and `secret=`, a third request tells the two
apart: a signed cookie of no session, which Better Auth clears whatever its posture. `CONTROLLED` is
the table of its answers.

`tests/better_auth_stand_in.py` answers, behind a transport of one's own and behind both shipped
adapters, and every case runs on asyncio and on trio.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

import anyio
import pytest

from fastapi_better_auth import (
    AuthServiceUnavailable,
    ConfigurationError,
    CsrfDisabled,
    InvalidCredential,
    RemoteVerifier,
    SessionRevoked,
    SharedSecret,
    User,
)
from fastapi_better_auth._internal import remote_probe
from fastapi_better_auth._internal.once import Once, OnceByKey
from tests.better_auth_stand_in import (
    BARE,
    BEARER,
    COOKIE,
    STICKY,
    WAYS,
    OnesOwn,
    StandIn,
    reached_by,
)
from tests.log_hygiene import capturing
from tests.remote_fixtures import (
    COOKIE_NAME,
    ORIGIN,
    OTHER_VALUE,
    SECRET,
    SECRET_VALUE,
    SECURE_NAME,
    TOKEN,
    URI,
    document,
    request,
    sign,
)
from tests.remote_outage import LINE, Deployment, lines
from tests.transports import Reply, json_reply

pytestmark = pytest.mark.anyio

UPSTREAM_FIX = "bearer({ requireSignature: true })"

PASSES = "passes"
ADVISES = "passes, with the advice in the log"
ACCEPTED = "refuses a server that accepts the token"
UNPROVEN = "refuses a server that does not set the signed cookie again"
NO_ANSWER = "refuses an answer that shows nothing"
OUTAGE = "is to be tried again"

RAISES: Mapping[str, tuple[type[Exception], str]] = {
    ACCEPTED: (ConfigurationError, "accepted a manufactured bearer token"),
    NO_ANSWER: (ConfigurationError, "does not show whether an unsigned bearer token is accepted"),
    UNPROVEN: (ConfigurationError, "did not set it again"),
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


UNCONTROLLED = (
    "RemoteVerifier(refuse_unsigned_bearer=True) passed get-session at %s without a control: a"
    " server that accepts an unsigned bearer token looks the same where its set-cookie does not"
    " arrive, as behind a proxy that removes it or with the customSession plugin of Better Auth"
    " before 1.7.8. Give RemoteVerifier the server's secret= to have the probe tell them apart."
)
"""The one line of a pass that nothing controls."""

NO_ANSWERS = (201, 204, 206, 301, 400, 401, 403, 404, 405, 418)
TRANSIENT = (408, 425, 429, 500, 502, 503)

NOT_NULL: Mapping[str, Reply] = {
    "a page": Reply(b"<html>sign in</html>", content_type="text/html"),
    "an error in JSON": json_reply({"error": "unauthorized"}),
    "an empty body": Reply(b""),
    "a session document": json_reply(document()),
    "null that is not served as JSON": Reply(b"null", content_type="text/html"),
    "null with no content type": Reply(b"null", content_type=None),
}
"""A `200` that is not what `get-session` answers where there is no session."""


def with_a_new_cookie(reply: Reply) -> Reply:
    return replace(reply, headers=(*reply.headers, ("set-cookie", f"{COOKIE_NAME}=; Max-Age=0")))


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
    "a permissive server whose cookies are set on every answer too": Case(
        {
            "strict": False,
            "adds": (f"{COOKIE_NAME}=", f"{COOKIE_NAME.replace('token', 'data')}="),
        },
        PASSES,
        PASSES,
    ),
    "a cookie with no name on every answer": Case({"adds": ("=1",)}, PASSES, NO_ANSWER),
    **{
        f"a {status} to the token": Case({"instead": {BEARER: status}}, PASSES, NO_ANSWER)
        for status in NO_ANSWERS
    },
    **{
        f"a {status} to the token": Case({"instead": {BEARER: status}}, PASSES, OUTAGE)
        for status in TRANSIENT
    },
    **{
        f"{label} to the token": Case({"instead": {BEARER: reply}}, PASSES, NO_ANSWER)
        for label, reply in NOT_NULL.items()
    },
    **{
        f"{label} to the token, with a new cookie": Case(
            {"instead": {BEARER: with_a_new_cookie(reply)}}, ADVISES, NO_ANSWER
        )
        for label, reply in NOT_NULL.items()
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
        NO_ANSWER,
    ),
    "a 401 that sets a new cookie": Case(
        {"instead": {BEARER: Reply(b"", status=401, headers=(("set-cookie", f"{COOKIE_NAME}="),))}},
        ADVISES,
        NO_ANSWER,
    ),
}


@pytest.fixture(autouse=True)
def advice_not_given_yet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remote_probe, "_advised", Once())
    monkeypatch.setattr(remote_probe, "_uncontrolled", OnceByKey())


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

    said = [UNCONTROLLED % URI] if case.on == PASSES else []
    assert lines(records) == said, "it says that a pass was not controlled, and nothing else"
    assert server.asked == [BARE, BEARER]


@pytest.mark.parametrize("status", NO_ANSWERS)
async def test_the_refusal_of_an_answer_that_shows_nothing_says_what_it_was(status: int) -> None:
    async with reached_by(WAYS[0], StandIn(instead={BEARER: status})) as transport:
        with pytest.raises(ConfigurationError) as caught:
            await built(transport, refuse_unsigned_bearer=True).probe()

    message = str(caught.value)
    assert message.startswith(f"get-session answered {status} at {URI} to a manufactured bearer")
    assert "in front of Better Auth" in message
    assert "a plugin of its own" in message
    assert "refuse_unsigned_bearer" in message


@pytest.mark.parametrize(
    ("reply", "said"),
    [
        (NOT_NULL["a page"], "200 with something other than null as application/json"),
        (NOT_NULL["a session document"], "200 with something other than null as application/json"),
        (
            Reply(b"null", headers=(("set-cookie", "=1"),)),
            "200 with a set-cookie in which no cookie name can be read",
        ),
    ],
    ids=["a page", "a session document", "a cookie with no name"],
)
async def test_the_refusal_of_a_200_says_what_was_wrong_with_it(reply: Reply, said: str) -> None:
    server = StandIn(instead={COOKIE: reply})
    async with reached_by(WAYS[0], server) as transport:
        with pytest.raises(ConfigurationError) as caught:
            await built(transport, refuse_unsigned_bearer=True, secret=SECRET).probe()

    message = str(caught.value)
    named = TOKEN in message or "sign in" in message
    assert message.startswith(f"get-session answered {said} at {URI} to a signed cookie")
    assert not named, "nothing of the body"


@pytest.mark.parametrize("handed_over", ["=1", ["a=1"]], ids=["a cookie with no name", "a list"])
async def test_a_set_cookie_nothing_can_be_read_from_is_what_the_refusal_tells_to_look_for(
    handed_over: Any,
) -> None:
    """It is on every answer, so nothing treats a request with a credential differently."""
    odd = Odd({}, set_cookie=handed_over)
    with pytest.raises(ConfigurationError) as caught:
        await built(odd, refuse_unsigned_bearer=True).probe()

    message = str(caught.value)
    assert "200 with a set-cookie in which no cookie name can be read" in message
    assert "sets a cookie without a name" in message
    assert "Transport of your own" in message
    assert "differently" not in message


ODD: Mapping[str, Mapping[str, Any]] = {
    "a content type that is a list": {"content_type": ["application/json"]},
    "a content type that is None": {"content_type": None},
    "a body that is None": {"content": None},
    "a 401 whose body is None": {"content": None, "status_code": 401},
}
"""What a transport of one's own can hand over that no HTTP client does."""


@pytest.mark.parametrize("label", list(ODD))
async def test_an_answer_that_cannot_be_read_refuses_nobody_without_the_flag(
    label: str, records: list[logging.LogRecord]
) -> None:
    await built(Odd({BEARER: ODD[label]})).probe()

    assert lines(records) == []


@pytest.mark.parametrize("kind", [BEARER, COOKIE])
@pytest.mark.parametrize("label", list(ODD))
async def test_an_answer_that_cannot_be_read_shows_nothing_with_the_flag(
    label: str, kind: str
) -> None:
    odd = Odd({kind: ODD[label]})
    with pytest.raises(ConfigurationError, match="does not show whether"):
        await built(odd, refuse_unsigned_bearer=True, secret=SECRET).probe()


async def test_running_out_of_memory_over_an_answer_is_no_verdict_on_the_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def starved(response: Any) -> bool:
        raise MemoryError

    server = StandIn()
    verifier = built(OnesOwn(server), refuse_unsigned_bearer=True, secret=SECRET)
    with monkeypatch.context() as patched:
        patched.setattr(remote_probe, "is_cacheable_null", starved)
        with pytest.raises(MemoryError):
            await verifier.prepare()

    assert verifier._contract_failure is None  # pyright: ignore[reportPrivateUsage]


class Odd:
    """A strict server behind a transport that hands over the answers of some kinds oddly."""

    def __init__(self, odd: Mapping[str, Mapping[str, Any]], set_cookie: Any = None) -> None:
        self._server = StandIn()
        self._inner = OnesOwn(self._server)
        self._odd = odd
        self._set_cookie = set_cookie

    async def get(self, url: str, *, headers: Any = None, max_bytes: int) -> Any:
        answer = await self._inner.get(url, headers=headers, max_bytes=max_bytes)
        given = dict(self._odd.get(self._server.asked[-1], {}))
        if "content_type" in given:
            given["headers"] = {"content-type": given.pop("content_type")}
        if self._set_cookie is not None:
            given["headers"] = {**answer.headers, "set-cookie": self._set_cookie}
        return replace(answer, **given)

    async def post(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("get-session is a GET")  # pragma: no cover


async def test_a_refusal_names_no_cookie_that_an_answer_set() -> None:
    planted = "planted-cookie-name-51c7"
    server = StandIn(strict=False, adds=(f"{planted}=1",), name=f"{planted}.session_token")

    async with reached_by(WAYS[0], server) as transport:
        with pytest.raises(ConfigurationError) as caught:
            await built(transport, refuse_unsigned_bearer=True).probe()

    named = planted in str(caught.value)
    assert not named


# ---------------------------------------------------------------- the control, with `secret=`

OTHER = SharedSecret(OTHER_VALUE)
THIRD = SharedSecret("Hx5Rt9Vb2Nm7Kj4Lp8Qw3Ez6Ty1Ua0Sd")
CLEARED = f"{COOKIE_NAME}=; Max-Age=0"
ALL_THREE = (BARE, BEARER, COOKIE)
ONE = {"secret": SECRET}


@dataclass(frozen=True)
class Controlled:
    server: Mapping[str, Any]
    does: str
    options: Mapping[str, Any] = field(default_factory=lambda: ONE)
    asked: tuple[str, ...] = ALL_THREE


CONTROLLED: dict[str, Controlled] = {
    "a strict server": Controlled({}, PASSES),
    "a permissive server": Controlled({"strict": False}, ACCEPTED, asked=(BARE, BEARER)),
    "a permissive server whose cookie does not arrive": Controlled(
        {"strict": False, "hides": True}, UNPROVEN
    ),
    "a strict server whose cookie does not arrive": Controlled({"hides": True}, UNPROVEN),
    "a strict server behind a proxy that sets a cookie": Controlled({"adds": (STICKY,)}, PASSES),
    "a permissive one behind it, whose cookie does not arrive": Controlled(
        {"strict": False, "hides": True, "adds": (STICKY,)}, UNPROVEN
    ),
    "a server that clears its cookie on every answer": Controlled(
        {"strict": False, "adds": (CLEARED, f"{COOKIE_NAME.replace('token', 'data')}=")}, UNPROVEN
    ),
    "a strict server with another secret": Controlled({"secret": OTHER_VALUE}, UNPROVEN),
    "a strict server with another cookie name": Controlled({"name": "app.session_token"}, UNPROVEN),
    "a strict server with the secure name, read as the plain one": Controlled(
        {"name": SECURE_NAME}, UNPROVEN
    ),
    "a strict server with the secure name, read as it": Controlled(
        {"name": SECURE_NAME}, PASSES, {"secret": SECRET, "secure_cookies": True}
    ),
    "a strict server with a prefix of its own, read as it": Controlled(
        {"name": "__Secure-app.session_token"},
        PASSES,
        {"secret": SECRET, "secure_cookies": True, "cookie_name": "app.session_token"},
    ),
    "the first of two secrets": Controlled({}, PASSES, {"secrets": [SECRET, OTHER]}),
    "the second of two secrets": Controlled(
        {}, PASSES, {"secrets": [OTHER, SECRET]}, (*ALL_THREE, COOKIE)
    ),
    "neither of two secrets": Controlled(
        {}, UNPROVEN, {"secrets": [OTHER, THIRD]}, (*ALL_THREE, COOKIE)
    ),
    "a cookie of another name on the signed answer alone": Controlled(
        {"instead": {COOKIE: Reply(b"null", headers=(("set-cookie", STICKY),))}}, UNPROVEN
    ),
    "a cookie with no name on the signed answer alone": Controlled(
        {"instead": {COOKIE: Reply(b"null", headers=(("set-cookie", "=1"),))}}, NO_ANSWER
    ),
    **{
        f"a {status} to the signed cookie": Controlled({"instead": {COOKIE: status}}, NO_ANSWER)
        for status in NO_ANSWERS
    },
    **{
        f"a {status} to the signed cookie": Controlled({"instead": {COOKIE: status}}, OUTAGE)
        for status in TRANSIENT
    },
    **{
        f"{label} to the signed cookie": Controlled({"instead": {COOKIE: reply}}, NO_ANSWER)
        for label, reply in NOT_NULL.items()
    },
    **{
        f"{label} to the signed cookie, which it sets again": Controlled(
            {"instead": {COOKIE: with_a_new_cookie(reply)}}, NO_ANSWER
        )
        for label, reply in NOT_NULL.items()
    },
    "a 401 that clears the signed cookie": Controlled(
        {"instead": {COOKIE: Reply(b"", status=401, headers=(("set-cookie", CLEARED),))}}, NO_ANSWER
    ),
    "a 503 that clears the signed cookie": Controlled(
        {"instead": {COOKIE: Reply(b"", status=503, headers=(("set-cookie", CLEARED),))}}, OUTAGE
    ),
    "no answer to the signed cookie": Controlled(
        {"instead": {COOKIE: OSError("no route")}}, OUTAGE
    ),
    "a 401 to the token": Controlled({"instead": {BEARER: 401}}, NO_ANSWER, asked=(BARE, BEARER)),
}


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("label", list(CONTROLLED))
async def test_with_the_secret_a_pass_is_controlled(
    label: str, way: str, records: list[logging.LogRecord]
) -> None:
    case = CONTROLLED[label]
    server = StandIn(**case.server)

    assert await outcome(way, server, refuse_unsigned_bearer=True, **case.options) == case.does

    assert tuple(server.asked) == case.asked
    assert lines(records) == [], "a pass that was controlled says nothing, and a refusal raises"


@pytest.mark.parametrize("entry", ["prepare", "a request"])
@pytest.mark.parametrize("label", list(CONTROLLED))
async def test_start_up_and_the_first_request_are_controlled_too(label: str, entry: str) -> None:
    """They reach the probe by another way than `probe()`, with the same secrets and name."""
    case = CONTROLLED[label]
    server = StandIn(**case.server)
    forwarded = (COOKIE,) if case.does == PASSES and entry == "a request" else ()

    async with reached_by(WAYS[0], server) as transport:
        verifier = built(transport, refuse_unsigned_bearer=True, **case.options)
        did = await entered(entry, verifier)

    assert did == case.does
    assert tuple(server.asked) == (*case.asked, *forwarded)


async def test_a_wrong_secret_is_found_at_start_up_and_never_by_a_request() -> None:
    """Three pages say so. A cookie the server signed fails the signature check, which comes before
    the lazy probe: nothing is sent, and the refusal is the one a forgery gets."""
    server = StandIn()
    async with reached_by(WAYS[0], server) as transport:
        verifier = built(transport, refuse_unsigned_bearer=True, secret=OTHER)
        credential = verifier.extract(request(cookies=(f"{COOKIE_NAME}={sign(TOKEN)}",)))
        assert credential is not None
        with pytest.raises(InvalidCredential):
            await verifier.verify(credential, User)
        assert server.asked == []

        with pytest.raises(ConfigurationError, match="Check that secret= is the server's own"):
            await verifier.prepare()


async def entered(entry: str, verifier: RemoteVerifier) -> str:
    """What the probe did beneath `prepare()` or a request, as one of the words above."""
    try:
        if entry == "prepare":
            await verifier.prepare()
        else:
            name = verifier.credential_source.removeprefix("cookie:")
            # One its own signature check lets by, or the request never reaches the probe.
            value = sign(TOKEN, verifier.secrets[0].get_secret_value())
            credential = verifier.extract(request(cookies=(f"{name}={value}",)))
            assert credential is not None
            with pytest.raises((InvalidCredential, SessionRevoked)):
                await verifier.verify(credential, User)
    except (AuthServiceUnavailable, ConfigurationError) as refusal:
        said = refusal.reason if isinstance(refusal, AuthServiceUnavailable) else str(refusal)
        if entry == "prepare" and "during startup" in said:
            return OUTAGE
        [word] = [word for word, (_, phrase) in RAISES.items() if phrase in said]
        return word
    return PASSES


@pytest.mark.parametrize("label", list(CONTROLLED))
async def test_without_the_flag_the_secret_sends_no_third_request(label: str) -> None:
    case = CONTROLLED[label]
    server = StandIn(**case.server)

    assert await outcome(WAYS[0], server, **case.options) == PASSES

    assert server.asked == [BARE, BEARER]


async def test_each_signed_cookie_is_made_up_afresh_under_the_name_the_verifier_reads() -> None:
    server = StandIn(hides=True)

    for _ in range(2):
        await outcome(
            WAYS[0],
            server,
            refuse_unsigned_bearer=True,
            secrets=[SECRET, OTHER],
            secure_cookies=True,
        )

    names = {cookie.partition("=")[0] for cookie in server.cookies}
    distinct = len({cookie.partition("=")[2].partition(".")[0] for cookie in server.cookies})
    assert names == {SECURE_NAME}
    assert distinct == len(server.cookies) == 4


async def test_the_refusal_names_what_to_check_and_no_value() -> None:
    server = StandIn(hides=True)
    async with reached_by(WAYS[0], server) as transport:
        with pytest.raises(ConfigurationError) as caught:
            await built(transport, refuse_unsigned_bearer=True, secret=SECRET).probe()

    message = str(caught.value)
    for named in ("secret=", repr(COOKIE_NAME), "secure_cookies", "customSession", "1.7.8"):
        assert named in message, named
    assert "or sets it on every answer" in message
    assert "removes set-cookie" in message
    assert "Transport of your own" in message
    assert URI in message
    [cookie] = server.cookies
    token = cookie.partition("=")[2].partition(".")[0]
    leaked = SECRET_VALUE in message or token in message
    assert not leaked


@pytest.mark.parametrize("entry", ["prepare", "probe"])
async def test_a_pass_without_the_secret_is_said_once_for_each_server(
    entry: str, records: list[logging.LogRecord]
) -> None:
    async with reached_by(WAYS[0], StandIn()) as transport:
        for base_path in ("/api/auth", "/api/auth", "/other"):
            verifier = built(transport, refuse_unsigned_bearer=True, base_path=base_path)
            await getattr(verifier, entry)()

    elsewhere = URI.replace("/api/auth", "/other")
    assert lines(records) == [UNCONTROLLED % URI, UNCONTROLLED % elsewhere]


async def test_a_refusal_of_the_control_is_remembered_and_an_outage_of_it_is_not() -> None:
    hidden = StandIn(hides=True)
    down = StandIn(instead={COOKIE: 503})
    async with reached_by(WAYS[0], hidden) as transport:
        refusing = built(transport, refuse_unsigned_bearer=True, secret=SECRET)
        for _ in range(2):
            with pytest.raises(ConfigurationError, match="did not set it again"):
                await refusing.prepare()
    async with reached_by(WAYS[0], down) as transport:
        waiting = built(transport, refuse_unsigned_bearer=True, secret=SECRET, clock=Ticking())
        with pytest.raises(ConfigurationError, match="during startup"):
            await waiting.prepare()
        down.instead = {}
        await waiting.prepare()

    assert hidden.asked == list(ALL_THREE), "a contract failure is not asked about again"
    assert down.asked == [*ALL_THREE, *ALL_THREE]


class Ticking:
    """A clock on which every reading is an hour after the last, past the retry window."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        self.now += 3600.0
        return self.now


async def test_a_control_that_gets_no_answer_is_said_when_a_request_waits_for_it(
    records: list[logging.LogRecord],
) -> None:
    async with reached_by(WAYS[0], StandIn(instead={COOKIE: TimeoutError()})) as transport:
        deployment = Deployment(transport, refuse_unsigned_bearer=True, secret=SECRET)
        refusal = await deployment.refused()

    assert type(refusal) is AuthServiceUnavailable
    assert lines(records) == [LINE % "the readiness probe timed out"]


async def test_a_cancelled_control_does_not_spend_the_retry_window() -> None:
    held = Held()
    verifier = built(held, refuse_unsigned_bearer=True, secret=SECRET)

    with anyio.move_on_after(5) as scope:
        async with anyio.create_task_group() as group:
            group.start_soon(verifier.prepare)
            await held.reached.wait()
            group.cancel_scope.cancel()
    assert not scope.cancelled_caught, "the control was never sent"

    held.open = True
    await verifier.prepare()


class Held:
    """A strict server that does not answer the signed cookie until it is opened."""

    def __init__(self) -> None:
        self.reached = anyio.Event()
        self.open = False
        self._server = StandIn()

    async def get(self, url: str, *, headers: Any = None, max_bytes: int) -> Any:
        if "cookie" in headers and not self.open:
            self.reached.set()
            await anyio.sleep_forever()
        async with reached_by(WAYS[0], self._server) as transport:
            return await transport.get(url, headers=headers, max_bytes=max_bytes)

    async def post(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("get-session is a GET")  # pragma: no cover
