"""A refusal built from upstream's get-session answer leaves that answer in no frame here (F76).

A get-session answer names the session token. When `RemoteVerifier` refuses what upstream
answered, the refusal unwinds through every frame that read the answer, and with the default
configuration that refusal is the exception the application receives: a reporter that captures
frame locals reads each of those frames. `ANSWERS` is every way the verifier refuses or fails once
upstream has answered, read off `session_document_from`, `_decoded`, `_status_failure`,
`_document`, `_session` and what they call, and off the lazy readiness probe, whose bare GET is
answered too. Each answer names the session token wherever its shape allows a body (a
mismatched one names another session's token, which is a needle as well). Each one also carries a
`set-cookie` naming the presented cookie whole, on every reply the row scripts, because a header
is possible on every shape, `200 + null` included: a frame that keeps only the headers is found
too. `test_every_answer_names_a_token_or_says_why_it_cannot` keeps both true. Each answer that
carries a user also carries the user half's email and name (`tests/user_half.py`), which are
needles as well; one that cannot says why (`NO_USER`), and only pydantic's own frame may hold them
when the application's validator raises.

Each row drives the dispatcher through the resolver FastAPI awaits, on both backends, with the
default configuration and with `unavailable_status=503`. The exception the application receives
is walked in every frame with `holding` for every needle; the rendered log must name none; and
whatever is logged with a traceback is walked the same way, after the request and at `emit`. The
recording transport holds the answer and the outbound cookie by construction, and the connection
is the credential's carrier, so both are ignored, as in `tests/refusal_frames.py`.

Covered elsewhere, not here: an injected monotonic clock that raises in `observe`, `latched` or
the negative cache (`tests/test_monotonic_clock_frames.py`), and a `now=` that answers the wrong
type (`tests/test_refusal_clock_contained.py`). The probe's bearer rung has a row for each branch:
its new cookie refused under `refuse_unsigned_bearer`, its advisory warning without it, and, with
no new cookie, the refusal of a transient status and of one that shows neither posture.

Rows are parametrized by label and build their answer inside the test, and the helpers return
names, never values, so a failure here cannot print the credential.
"""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any

import pytest
from pydantic import create_model, field_validator

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    ConfigurationError,
    CsrfDisabled,
    InvalidCredential,
    SessionExpired,
    SessionRevoked,
    User,
)
from fastapi_better_auth._internal import remote_probe
from fastapi_better_auth._internal.once import Once
from fastapi_better_auth._internal.remote_verifier import RemoteVerifier
from fastapi_better_auth._internal.unavailable import AuthServiceUnavailable503
from tests import remote_fixtures
from tests.emit_frames import library_frames, watching
from tests.fakes import resolver_of
from tests.log_hygiene import capturing, interrupted_log
from tests.refusal_frames import Unparsable, holding
from tests.test_refusal_clock_contained import SeamBroke, leaked_into, raising, rendered
from tests.test_store_report_frames import REFUSED_DOCUMENTS, row_holders
from tests.transports import Reply, json_reply
from tests.user_half import USER_FIELDS, USER_NEEDLES, carries_the_user

OTHER_TOKEN = "AnotherSessionToken0123456789xyz"
"""The token a mismatched answer names instead: another session's live credential."""

NEEDLES = {
    "token": remote_fixtures.TOKEN,
    "cookie": remote_fixtures.COOKIE_VALUE,
    "signature": remote_fixtures.COOKIE_VALUE.rpartition(".")[2],
    "other token": OTHER_TOKEN,
    **USER_NEEDLES,
}
"""What must never be held, by name: the credentials, and the user half's email and name
(`tests/user_half.py`). Module constants, which `pytest -l` never renders."""

WHOLE = json.dumps(remote_fixtures.document(**USER_FIELDS)).encode()
"""A real get-session answer for the presented cookie: it names the session token and carries
the user half's needles."""

NESTING = 1_000_000
"""Arrays around the answer. Deep enough that the decoder raises `RecursionError` whether the
interpreter counts nesting (3.13 and older) or guards the C stack (3.14 and newer); its row
raises the verifier's cap to `NESTED_CAP` so a real adapter would read that much."""
NESTED_CAP = 4 * 1024 * 1024

CONFIGS: dict[str, dict[str, Any]] = {
    "default": {},
    "unavailable_status=503": {"unavailable_status": 503},
}


class ModelBroke(RuntimeError):
    """What a user model's validator raises: not a validation error, so it escapes `verify`."""


class ValidatorBreaks(User):
    @field_validator("id", mode="before")
    @classmethod
    def _breaks(cls, value: object) -> object:
        raise ModelBroke("the user model's validator broke")


def fresh_unparsable() -> type[User]:
    """A model no answer here satisfies, new each time: `_advise` warns once per model."""
    return create_model("FreshUnparsable", __base__=Unparsable)


class RaisesOnSecondRead:
    """A `now=` that answers the expiry check and raises at the ban check, the second read."""

    def __init__(self) -> None:
        self.reads = 0

    def __call__(self) -> datetime:
        self.reads += 1
        if self.reads > 1:
            raise SeamBroke("the test clock broke")
        return datetime.now(timezone.utc)


def _answering(**over: Any) -> Callable[[], Reply]:
    return lambda: json_reply(remote_fixtures.document(**{**USER_FIELDS, **over}))


def _whole(status: int = 200, content_type: str | None = "application/json") -> Callable[[], Reply]:
    return lambda: Reply(WHOLE, status=status, content_type=content_type)


def _shaped(build: Callable[[dict[str, Any]], object]) -> Callable[[], Reply]:
    """A JSON answer built from a fresh document, so no row edits another's."""
    return lambda: json_reply(build(remote_fixtures.document(**USER_FIELDS)))


def _without(half: str, key: str) -> Callable[[dict[str, Any]], object]:
    def edit(document: dict[str, Any]) -> object:
        del document[half][key]
        return document

    return edit


def _replacing(half: str, key: str, value: object) -> Callable[[dict[str, Any]], object]:
    def edit(document: dict[str, Any]) -> object:
        document[half][key] = value
        return document

    return edit


@dataclass(frozen=True)
class Answer:
    """One way upstream answers and the verifier refuses or fails, and how the row knows which.

    `refusal` is what the application receives with the default configuration, `says` a part of
    its reason (or its text), and `site` a library frame the first exception was raised through.
    `logged` is the type logged with a traceback, if any. `names` are the needles the answer's body
    carries; `cannot_name` says why an answer's body carries none. Every reply the row scripts also
    carries `remote_fixtures.SET_COOKIE`. `new_cookie` puts a second one beside it on the answer under
    test, whose name the bare answer did not set: that is what the bearer rung reads as acceptance.
    `bearer_rung` makes the probe's bare GET answer `200 + null`, so the answer under test is the
    bearer rung's, refused under `refuse_unsigned_bearer`; `advisory` leaves that flag off.
    `interrupted` interrupts the row's line while it is written, and the interrupt is what leaves.
    `outside` names the frames that are not this library's which hold the user on the logged
    traceback: pydantic's, validating the application's model.
    """

    reply: Callable[[], Reply]
    refusal: type[BaseException]
    says: str
    site: str
    names: tuple[str, ...] = ("token",)
    cannot_name: str = ""
    new_cookie: bool = False
    logged: type[BaseException] | None = None
    probed: bool = True
    secret: bool = False
    now: Callable[[], Callable[[], datetime]] | None = None
    model: Callable[[], type[User]] = lambda: User
    interrupted: bool = False
    bearer_rung: bool = False
    advisory: bool = False
    max_bytes: int | None = None
    outside: tuple[str, ...] = ()

    def own(self) -> Reply:
        """The answer under test, with the `set-cookie` every reply here has."""
        return cookied(
            self.reply(), remote_fixtures.SET_COOKIE, *([NEW] if self.new_cookie else [])
        )

    def answers(self) -> tuple[Reply, ...]:
        return (cookied(json_reply(None)), self.own()) if self.bearer_rung else (self.own(),)


NEW = f"{remote_fixtures.TOKEN}={remote_fixtures.COOKIE_VALUE}; Path=/"
"""A cookie whose name is the token itself, so that a frame which keeps a name is found as well."""


def cookied(reply: Reply, *cookies: str) -> Reply:
    """`reply` with the cookies in one `set-cookie`, joined as a transport joins repeated ones."""
    joined = ", ".join(cookies or (remote_fixtures.SET_COOKIE,))
    return replace(reply, headers=(*reply.headers, ("set-cookie", joined)))


def sets_the_cookie(reply: Reply) -> bool:
    """Whether a reply's `set-cookie` names the presented cookie, its name and its whole value."""
    whole = f"{remote_fixtures.COOKIE_NAME}={remote_fixtures.COOKIE_VALUE}"
    return whole in reply.response().headers.get("set-cookie", "")


PYDANTIC_VALIDATING = "main.py:model_validate.obj"
"""Pydantic's own frame, holding the payload it validates when the application's validator
raises: a third party's frame, outside what this library can scrub."""

NO_USER = {
    "the bearer rung answered null and a set-cookie, refused": "the body is null",
    "a JSON string that is the token": "the body is a bare string, with no user in it",
    "200 + null, signature not verified": "the body is the literal null and nothing else",
    "200 + null, signature verified": "the body is the literal null and nothing else",
    "an answer with no user": "the row is the answer that carries no user",
    "an answer whose user is not an object": "the user is replaced by a bare id string",
    "an interrupt at the session warning": "the answer is the session half alone",
    "the probe answered an unreadable session document": "the answer is the session half alone",
}
"""The answers whose body carries no user half, each saying why (`tests/user_half.py`)."""

DOCUMENT_FROM = "remote_response.py:session_document_from"
UNREADABLE = "answered a document this bridge cannot read"
NOT_AN_OBJECT = "it is not a JSON object"
PROBE_CONTRACT = "remote_probe.py:_assert_null_contract"

NESTED_ANSWER = "the answer nested past the recursion limit"

ANSWERS: dict[str, Answer] = {
    # `_status_failure`, one row per branch.
    "a 429 carrying the answer": Answer(
        _whole(status=429), AuthServiceUnavailable, "rate-limited upstream (429)", DOCUMENT_FROM
    ),
    "a 404 carrying the answer": Answer(
        _whole(status=404), AuthServiceUnavailable, "check base_path=", DOCUMENT_FROM
    ),
    "a 405 carrying the answer": Answer(
        _whole(status=405), AuthServiceUnavailable, "check base_path=", DOCUMENT_FROM
    ),
    "a 415 carrying the answer": Answer(
        _whole(status=415), AuthServiceUnavailable, "check base_path=", DOCUMENT_FROM
    ),
    "a 302 carrying the answer": Answer(
        _whole(status=302), AuthServiceUnavailable, "redirects are never followed", DOCUMENT_FROM
    ),
    "a 500 carrying the answer": Answer(
        _whole(status=500), AuthServiceUnavailable, "get-session answered 500 from", DOCUMENT_FROM
    ),
    "a 201 carrying the answer": Answer(
        _whole(status=201), AuthServiceUnavailable, "get-session answered 201 from", DOCUMENT_FROM
    ),
    # The media type.
    "the answer served as text/html": Answer(
        _whole(content_type="text/html"), AuthServiceUnavailable, "is served as", DOCUMENT_FROM
    ),
    "the answer with no content type": Answer(
        _whole(content_type=None), AuthServiceUnavailable, "is served as", DOCUMENT_FROM
    ),
    # `_decoded`, one row per exception it catches that a body can raise.
    "the answer cut one byte short": Answer(
        lambda: Reply(WHOLE[:-1]),
        AuthServiceUnavailable,
        "it is not JSON",
        "remote_response.py:_decoded",
    ),
    "the answer with a byte that is not UTF-8": Answer(
        lambda: Reply(WHOLE[:-1] + b"\xff}"),
        AuthServiceUnavailable,
        "it is not JSON",
        "remote_response.py:_decoded",
    ),
    NESTED_ANSWER: Answer(
        lambda: Reply(b"[" * NESTING + WHOLE + b"]" * NESTING),
        AuthServiceUnavailable,
        "it is not JSON",
        "remote_response.py:_decoded",
        max_bytes=NESTED_CAP,
    ),
    # JSON, but not an object.
    "a JSON array around the answer": Answer(
        _shaped(lambda document: [document]), AuthServiceUnavailable, NOT_AN_OBJECT, DOCUMENT_FROM
    ),
    "a JSON string that is the token": Answer(
        lambda: json_reply(remote_fixtures.TOKEN),
        AuthServiceUnavailable,
        NOT_AN_OBJECT,
        DOCUMENT_FROM,
    ),
    # `parse_session_document` and `parse_stored_user`, one row per refusal they warn about.
    "an answer with no user": Answer(
        _shaped(lambda document: {"session": document["session"]}),
        AuthServiceUnavailable,
        UNREADABLE,
        DOCUMENT_FROM,
    ),
    "an answer whose user is not an object": Answer(
        _shaped(lambda document: {**document, "user": "u1"}),
        AuthServiceUnavailable,
        UNREADABLE,
        DOCUMENT_FROM,
    ),
    "an answer whose session has no expiry": Answer(
        _shaped(_without("session", "expiresAt")), AuthServiceUnavailable, UNREADABLE, DOCUMENT_FROM
    ),
    "an answer whose user has no id": Answer(
        _shaped(_without("user", "id")), AuthServiceUnavailable, UNREADABLE, DOCUMENT_FROM
    ),
    "an answer whose banned is not a boolean": Answer(
        _shaped(_replacing("user", "banned", "yes")),
        AuthServiceUnavailable,
        UNREADABLE,
        DOCUMENT_FROM,
    ),
    "an answer whose banExpires is not a date": Answer(
        _shaped(_replacing("user", "banExpires", "soon")),
        AuthServiceUnavailable,
        UNREADABLE,
        DOCUMENT_FROM,
    ),
    # `200 + null`.
    "200 + null, signature not verified": Answer(
        lambda: json_reply(None),
        InvalidCredential,
        "upstream reports no session for this cookie",
        DOCUMENT_FROM,
        names=(),
        cannot_name="the body is the literal null and nothing else",
    ),
    "200 + null, signature verified": Answer(
        lambda: json_reply(None),
        SessionRevoked,
        "upstream reports the signed session is gone",
        DOCUMENT_FROM,
        names=(),
        cannot_name="the body is the literal null and nothing else",
        secret=True,
    ),
    # `_session` and what it calls.
    "an answer naming another session's token": Answer(
        _answering(token=OTHER_TOKEN),
        InvalidCredential,
        "naming a different token",
        "remote_verifier.py:_session",
        names=("other token",),
    ),
    "an expired session": Answer(
        _answering(expires=remote_fixtures.FAR_PAST),
        SessionExpired,
        "has expired",
        "refusal_clock.py:check_expiry",
    ),
    "a banned user": Answer(
        _answering(banned=True), SessionRevoked, "is banned", "refusal_clock.py:check_ban"
    ),
    "a user the model cannot parse": Answer(
        _answering(),
        InvalidCredential,
        "requiredField: [missing]",
        "parsing.py:parse_user",
        model=fresh_unparsable,
    ),
    # Contained: an exception escapes `verify`, the uniform 401, logged with its traceback.
    "a now= that raises at the expiry check": Answer(
        _answering(),
        InvalidCredential,
        "SeamBroke escaped RemoteVerifier.verify",
        "refusal_clock.py:check_expiry",
        logged=SeamBroke,
        now=lambda: raising,
    ),
    "a now= that raises at the ban check": Answer(
        _answering(banned=True, banExpires=remote_fixtures.FAR_FUTURE),
        InvalidCredential,
        "SeamBroke escaped RemoteVerifier.verify",
        "refusal_clock.py:check_ban",
        logged=SeamBroke,
        now=RaisesOnSecondRead,
    ),
    "a user model whose validator raises": Answer(
        _answering(),
        InvalidCredential,
        "ModelBroke escaped RemoteVerifier.verify",
        "parsing.py:parse_user",
        logged=ModelBroke,
        model=lambda: ValidatorBreaks,
        outside=(PYDANTIC_VALIDATING,),
    ),
    # An interrupt at each line written after the answer: nothing contains it, so the frames it
    # leaves through are exactly as each function's own clean-up left them.
    "an interrupt at the 429 warning": Answer(
        _whole(status=429), KeyboardInterrupt, "", "remote_backoff.py:observe", interrupted=True
    ),
    "an interrupt at the warning that the call could not be used": Answer(
        _whole(status=500),
        KeyboardInterrupt,
        "",
        "remote_response.py:_status_failure",
        interrupted=True,
    ),
    "an interrupt at the session warning": Answer(
        _shaped(lambda document: {"session": document["session"]}),
        KeyboardInterrupt,
        "",
        "diagnostics.py:unusable",
        interrupted=True,
    ),
    "an interrupt at the session warning, its user parsed": Answer(
        _shaped(_without("session", "expiresAt")),
        KeyboardInterrupt,
        "",
        "diagnostics.py:unusable",
        interrupted=True,
    ),
    "an interrupt at the user warning": Answer(
        _shaped(_replacing("user", "banned", "yes")),
        KeyboardInterrupt,
        "",
        "diagnostics.py:unusable",
        interrupted=True,
    ),
    "an interrupt at the user model warning": Answer(
        _answering(),
        KeyboardInterrupt,
        "",
        "parsing.py:_advise",
        model=fresh_unparsable,
        interrupted=True,
    ),
    # The lazy readiness probe: a cold verifier's first request sends a bare GET first.
    "the probe answered a live session document": Answer(
        _whole(),
        ConfigurationError,
        "replaying a retained upstream cookie",
        PROBE_CONTRACT,
        probed=False,
    ),
    "the probe answered an unreadable session document": Answer(
        _shaped(lambda document: {"session": document["session"]}),
        ConfigurationError,
        "with a non-null body",
        PROBE_CONTRACT,
        probed=False,
    ),
    "the probe answered a JSON array around the answer": Answer(
        _shaped(lambda document: [document]),
        ConfigurationError,
        "with a non-null body",
        PROBE_CONTRACT,
        probed=False,
    ),
    "the probe answered the answer as text/html": Answer(
        _whole(content_type="text/html"),
        ConfigurationError,
        "answered an anonymous request as",
        PROBE_CONTRACT,
        probed=False,
    ),
    "the probe answered the answer cut one byte short": Answer(
        lambda: Reply(WHOLE[:-1]),
        ConfigurationError,
        "with a body that is not JSON",
        "remote_probe.py:_decoded",
        probed=False,
    ),
    "the probe answered a 404 carrying the answer": Answer(
        _whole(status=404),
        ConfigurationError,
        "check that base_path=",
        PROBE_CONTRACT,
        probed=False,
    ),
    "the probe answered a 503 carrying the answer": Answer(
        _whole(status=503),
        AuthServiceUnavailable,
        "readiness probe answered 503",
        "remote_probe.py:_refuse_transient",
        probed=False,
    ),
    "an interrupt at the probe's transient warning": Answer(
        _whole(status=503),
        KeyboardInterrupt,
        "",
        "remote_probe.py:_refuse_transient",
        probed=False,
        interrupted=True,
    ),
    # The probe's bearer rung. A cookie the bare answer did not set decides its branch.
    "the bearer rung answered a 503 carrying the answer": Answer(
        _whole(status=503),
        AuthServiceUnavailable,
        "readiness probe answered 503",
        "remote_probe.py:_advise",
        probed=False,
        bearer_rung=True,
    ),
    "the bearer rung answered a 401 carrying the answer": Answer(
        _whole(status=401),
        ConfigurationError,
        "does not show whether an unsigned bearer token is accepted",
        "remote_probe.py:_refuse_unjudged",
        probed=False,
        bearer_rung=True,
    ),
    "the bearer rung answered a 200 carrying the answer": Answer(
        _whole(),
        ConfigurationError,
        "200 with something other than null as application/json",
        "remote_probe.py:_refuse_unjudged",
        probed=False,
        bearer_rung=True,
    ),
    "an interrupt at the bearer rung's transient warning": Answer(
        _whole(status=503),
        KeyboardInterrupt,
        "",
        "remote_probe.py:_advise",
        probed=False,
        interrupted=True,
        bearer_rung=True,
    ),
    "the bearer rung answered the answer and a set-cookie": Answer(
        _whole(),
        ConfigurationError,
        "200 with something other than null as application/json",
        "remote_probe.py:_advise",
        probed=False,
        bearer_rung=True,
        new_cookie=True,
    ),
    "the bearer rung answered null and a set-cookie, refused": Answer(
        lambda: json_reply(None),
        ConfigurationError,
        "accepted a manufactured bearer token",
        "remote_probe.py:_advise",
        probed=False,
        bearer_rung=True,
        names=(),
        cannot_name="the body is null",
        new_cookie=True,
    ),
    "an interrupt at the bearer rung's advisory warning": Answer(
        _whole(),
        KeyboardInterrupt,
        "",
        "remote_probe.py:_advise",
        probed=False,
        interrupted=True,
        bearer_rung=True,
        advisory=True,
        new_cookie=True,
    ),
}


# ---------------------------------------------------------------- the instruments


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def built(row: Answer, upstream: remote_fixtures.RecordingTransport) -> RemoteVerifier:
    options: dict[str, Any] = {}
    if row.secret:
        options["secret"] = remote_fixtures.SECRET
    if row.now is not None:
        options["now"] = row.now()
    if row.bearer_rung and not row.advisory:
        options["refuse_unsigned_bearer"] = True
        options["secret"] = remote_fixtures.SECRET
    if row.max_bytes is not None:
        options["max_bytes"] = row.max_bytes
    if row.probed:
        return remote_fixtures.verifier(upstream, **options)
    return RemoteVerifier(
        base_url=remote_fixtures.ORIGIN,
        transport=upstream,
        csrf=CsrfDisabled(reason="these rows are about upstream's answer, not cross-site requests"),
        secure_cookies=False,
        **options,
    )


async def received(resolve: Callable[..., Any], connection: object) -> BaseException:
    """What the dispatcher raises to the application. Caught here, so the row's own frame, which
    holds the answer's label and the transport, is not on the traceback."""
    try:
        await resolve(connection)
    except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 - each row asserts what it was
        return exc
    raise AssertionError("upstream's answer was not refused")


def held(exc: BaseException, ignore: list[object]) -> list[str]:
    """Every `file:function.local`, and every exception entered, carrying any needle; names."""
    return sorted(
        {where for needle in NEEDLES.values() for where in holding(exc, needle, ignore=ignore)}
    )


def said(exc: BaseException) -> str:
    reason = getattr(exc, "reason", None)
    return reason if isinstance(reason, str) else str(exc)


def tracebacks(records: list[logging.LogRecord]) -> list[BaseException]:
    return [
        record.exc_info[1]
        for record in records
        if record.exc_info is not None and record.exc_info[1] is not None
    ]


def first_raised(row: Answer, exc: BaseException, logged: list[BaseException]) -> BaseException:
    """The exception raised at the row's site: the one a contained accident logged, or what the
    application received."""
    if row.logged is not None:
        [only] = logged
        return only
    return exc


# ---------------------------------------------------------------- the rows


def test_every_answer_names_a_token_or_says_why_it_cannot() -> None:
    """The existing rows' blind spot, closed: an answer that names no token gives a walk nothing
    to find, so each one names what it can, and one that cannot says why. Every reply a row
    scripts carries a `set-cookie` as well."""
    silent = [label for label, row in ANSWERS.items() if not row.names and not row.cannot_name]
    both = [label for label, row in ANSWERS.items() if row.names and row.cannot_name]
    missing = [
        label
        for label, row in ANSWERS.items()
        if not all(NEEDLES[name].encode() in row.reply().content for name in row.names)
    ]
    named_anyway = [
        label
        for label, row in ANSWERS.items()
        if row.cannot_name
        and any(needle.encode() in row.reply().content for needle in NEEDLES.values())
    ]

    unset = [
        label
        for label, row in ANSWERS.items()
        if not all(sets_the_cookie(each) for each in row.answers())
    ]

    assert silent == [], "an answer names no token and does not say why"
    assert both == [], "an answer both names a token and says it cannot"
    assert missing == [], "an answer does not carry the token it claims to"
    assert named_anyway == [], "an answer said to name nothing names a needle"
    assert unset == [], "a reply carries no set-cookie naming the cookie"


@pytest.mark.anyio
@pytest.mark.parametrize("config", list(CONFIGS))
@pytest.mark.parametrize(
    "label",
    [
        pytest.param(label, marks=pytest.mark.reaches_recursion_limit)
        if label == NESTED_ANSWER
        else label
        for label in ANSWERS
    ],
)
async def test_upstreams_answer_is_in_no_frame_of_what_the_application_receives(
    label: str, config: str, records: list[logging.LogRecord], monkeypatch: pytest.MonkeyPatch
) -> None:
    row = ANSWERS[label]
    # The bearer rung's advisory warning fires once per process; each run needs its own.
    monkeypatch.setattr(remote_probe, "_advised", Once())
    upstream = remote_fixtures.RecordingTransport(*row.answers())
    connection = remote_fixtures.with_cookie()
    auth = BetterAuth(verifiers=[built(row, upstream)], **CONFIGS[config])
    resolve = resolver_of(auth.current_session(user_model=row.model()))
    ignore: list[object] = [upstream, connection]
    interrupting = interrupted_log() if row.interrupted else contextlib.nullcontext()

    with watching(tuple(NEEDLES.values()), ignore=ignore) as seen, interrupting:
        exc = await received(resolve, connection)

    replaced = config != "default" and row.refusal is AuthServiceUnavailable
    expected = AuthServiceUnavailable503 if replaced else row.refusal
    assert type(exc) is expected, f"the application received {type(exc).__name__}"
    assert row.says in said(exc), "the refusal did not come from the row's branch"
    logged = tracebacks(records)
    assert [type(each) for each in logged] == ([] if row.logged is None else [row.logged])
    if not replaced:
        origin = first_raised(row, exc, logged)
        assert row.site in library_frames(origin), "not raised through the row's site"
    assert held(exc, ignore) == []
    assert leaked_into(rendered(records), NEEDLES) == []
    assert [held(each, ignore) for each in logged] == [list(row.outside) for _ in logged]
    assert [each.held for each in seen if each.logged is not None] == [row.outside for _ in logged]


def test_every_answer_carries_the_user_or_says_why_it_cannot() -> None:
    """The user half's blind spot, closed as the token's is: an answer whose body carries no user
    gives the user needles nothing to find, so it says why."""
    silent = [
        label
        for label, row in ANSWERS.items()
        if not carries_the_user(row.reply().content) and label not in NO_USER
    ]
    carried_anyway = [
        label for label in NO_USER if carries_the_user(ANSWERS[label].reply().content)
    ]

    assert silent == [], "an answer carries no user and does not say why"
    assert carried_anyway == [], "an answer said to carry no user carries one"


async def raised_by_verify(verifier: RemoteVerifier) -> BaseException:
    """What `verify` itself raises for the presented cookie. Not through the dispatcher, which
    empties this package's frames before it logs what it contained (`core.py::_contained`)."""
    credential = verifier.extract(remote_fixtures.with_cookie())
    assert credential is not None
    try:
        await verifier.verify(credential, User)
    except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 - each row asserts what it was
        return exc
    raise AssertionError("upstream's answer was not refused")


@pytest.mark.anyio
@pytest.mark.parametrize("refused", list(REFUSED_DOCUMENTS))
async def test_an_interrupted_line_leaves_no_id_or_time_of_the_row_in_a_verifier_frame(
    refused: str, records: list[logging.LogRecord]
) -> None:
    """`ANSWERS`' needles are the credentials and the user's email and name. These are the ids
    and the times, on `test_store_report_frames.py`'s rows: one per refusal of the reader."""
    row = REFUSED_DOCUMENTS[refused]
    answer = json_reply(row.document(remote_fixtures.TOKEN))
    upstream = remote_fixtures.RecordingTransport(answer, answer)
    verifier = remote_fixtures.verifier(upstream)
    assert type(await raised_by_verify(verifier)) is AuthServiceUnavailable
    warned = [each.getMessage() for each in records if each.name == "fastapi_better_auth"]
    assert row.why in warned[0]

    with interrupted_log():
        exc = await raised_by_verify(verifier)

    assert type(exc) is KeyboardInterrupt
    assert row.reader in library_frames(exc)
    assert row_holders(exc, remote_fixtures.TOKEN, [upstream]) == []
