"""A status that is no number is an answer nobody can use, and is never printed.

`TransportResponse.status_code` is an `int` by its type, and an application's own `Transport` can
put anything there. The number is read by the object's type, before anything is compared or
written, so nothing of the object runs: not how it compares, not its hash, not its text. An answer
without a number is refused as an answer that is no use in that mode, and says `<redacted>`. A
number of any `int` class, a `bool` included, is the number it is.
"""

from __future__ import annotations

import ast
import logging
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, replace
from http import HTTPStatus
from typing import Any

import pytest

from fastapi_better_auth import AuthServiceUnavailable, ConfigurationError, TransportResponse
from fastapi_better_auth._internal.reasons import status_label, status_number
from tests import remote_fixtures, test_jwks_outage_line
from tests.jwks_fixtures import wind_jwks_clock
from tests.jwt_fixtures import KEY_SET
from tests.log_hygiene import capturing, rendered, src_files
from tests.remote_fixtures import SECRET, URI
from tests.remote_outage import LINE, NULL, SESSION, Deployment, Upstream, lines
from tests.tokens import Clock
from tests.transports import Reply, ScriptedTransport, json_reply

PLANTED = "s3cret-text-in-a-status"


class EqualToAll:
    """Equal to every number, in no way different from one, and with text of its own."""

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False

    def __hash__(self) -> int:
        return hash(200)

    def __repr__(self) -> str:
        return PLANTED


class NeverCompared:
    """Raises whatever is asked of it."""

    __hash__ = None  # type: ignore[assignment]

    def __eq__(self, other: object) -> bool:
        raise RuntimeError(PLANTED)

    def __repr__(self) -> str:
        raise RuntimeError(PLANTED)


class SaysItIsAnInt:
    """`isinstance(..., int)` believes it. Its type is no `int`."""

    @property
    def __class__(self) -> Any:  # pyright: ignore[reportIncompatibleMethodOverride]
        return int

    def __repr__(self) -> str:
        return PLANTED


class Dressed(int):
    """An `int` that is written and compared in its own way, and is still its number."""

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False

    def __hash__(self) -> int:
        return 0

    def __str__(self) -> str:
        return PLANTED

    def __repr__(self) -> str:
        return PLANTED

    def __format__(self, spec: str) -> str:
        return PLANTED


NO_NUMBER: dict[str, Callable[[], Any]] = {
    "text": lambda: "200",
    "other text": lambda: PLANTED,
    "none": lambda: None,
    "a float equal to 200": lambda: 200.0,
    "a float equal to 302": lambda: 302.0,
    "a float equal to 404": lambda: 404.0,
    "a float equal to 429": lambda: 429.0,
    "a float equal to 503": lambda: 503.0,
    "a list": lambda: [200],
    "equal to everything": EqualToAll,
    "raises when compared": NeverCompared,
    "says it is an int": SaysItIsAnInt,
}


def answering(reply: Reply, status: Any) -> Any:
    """`reply` with `status` where the number belongs."""
    return replace(reply, status=status)


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return wind_jwks_clock(monkeypatch)


every_status = pytest.mark.parametrize("label", list(NO_NUMBER))


# ---------------------------------------------------------------- the number


@every_status
def test_what_is_no_int_by_its_type_has_no_number(label: str) -> None:
    status = NO_NUMBER[label]()

    assert status_number(status) is None
    assert status_label(status) == "<redacted>"


@pytest.mark.parametrize(
    ("status", "number"),
    [(200, 200), (-1, -1), (True, 1), (False, 0), (HTTPStatus.NOT_FOUND, 404), (Dressed(503), 503)],
)
def test_an_int_of_any_class_is_its_number(status: Any, number: int) -> None:
    found = status_number(status)

    assert (type(found), found) == (int, number)
    assert status_label(status) == str(number)


# ---------------------------------------------------------------- the key set


@pytest.mark.anyio
@every_status
async def test_a_key_set_answered_without_a_number_is_not_used(
    label: str, clock: Clock, records: list[logging.LogRecord]
) -> None:
    answer = answering(json_reply(KEY_SET), NO_NUMBER[label]())
    deployment = test_jwks_outage_line.Deployment(ScriptedTransport(answer))

    refusal = await deployment.refused()

    assert type(refusal) is AuthServiceUnavailable
    assert refusal.reason == f"jwks answered <redacted> from {test_jwks_outage_line.ADDRESS}"
    assert lines(records) == [test_jwks_outage_line.NONE_LEFT % "it answered <redacted>"]
    assert PLANTED not in rendered(records)


@pytest.mark.anyio
@every_status
async def test_a_refresh_answered_without_a_number_leaves_the_set_on_hand(
    label: str, clock: Clock, records: list[logging.LogRecord]
) -> None:
    answer = answering(json_reply({"keys": []}), NO_NUMBER[label]())
    deployment = test_jwks_outage_line.Deployment(ScriptedTransport(json_reply(KEY_SET), answer))

    await deployment.ask()
    clock.advance(test_jwks_outage_line.STALE)
    await deployment.ask()

    assert lines(records) == [test_jwks_outage_line.SERVING % "it answered <redacted>"]


# ---------------------------------------------------------------- get-session


@pytest.mark.anyio
@every_status
@pytest.mark.parametrize("reply", [SESSION, NULL], ids=["a session", "null"])
async def test_a_session_answered_without_a_number_is_not_used_or_remembered(
    reply: Reply, label: str, records: list[logging.LogRecord]
) -> None:
    """Asked twice: neither the cache of dead cookies nor the back-off after a 429 holds it."""
    deployment = Deployment(Upstream(answering(reply, NO_NUMBER[label]())))

    refusals = [await deployment.refused(), await deployment.refused()]

    assert [type(refusal) for refusal in refusals] == [AuthServiceUnavailable] * 2
    assert {each.reason for each in refusals} == {f"get-session answered <redacted> from {URI}"}
    assert deployment.upstream.calls == 2
    assert deployment.verifier.remembered == 0
    assert lines(records) == [LINE % "it answered <redacted>"]
    assert PLANTED not in rendered(records)


CONTRACT = (
    f"get-session answered <redacted> at {URI}; an anonymous request must answer 200 with a null"
    " body for Mode C to read it."
)
POSTURE = (
    f"get-session answered <redacted> at {URI} to a manufactured bearer token, which does not show"
    " whether an unsigned bearer token is accepted, so RemoteVerifier(refuse_unsigned_bearer=True)"
    " refuses the server. The bare request was answered 200 with null, so look for what treats a"
    " request with a credential differently: something in front of Better Auth, or a plugin of its own"
    " that reads the same header, as the API-key plugin can. Or drop the flag to go back to the"
    " advisory check."
)


async def failed_probes(upstream: Upstream, **options: Any) -> list[str]:
    """What a request, `prepare()` and `probe()` raise, each on a verifier of its own."""
    raised: list[str] = []
    for entry in ("a request", "prepare", "probe"):
        deployment = Deployment(upstream, **options)
        asked: dict[str, Callable[[], Any]] = {
            "a request": deployment.ask,
            "prepare": deployment.verifier.prepare,
            "probe": deployment.verifier.probe,
        }
        with pytest.raises(ConfigurationError) as caught:
            await asked[entry]()
        raised.append(str(caught.value))
    return raised


@pytest.mark.anyio
@every_status
async def test_a_probe_answered_without_a_number_does_not_pass(
    label: str, records: list[logging.LogRecord]
) -> None:
    upstream = Upstream(probe=answering(NULL, NO_NUMBER[label]()))

    assert await failed_probes(upstream) == [CONTRACT] * 3
    assert upstream.calls == 0
    assert lines(records) == []


@pytest.mark.anyio
@every_status
async def test_the_bearer_rung_answered_without_a_number_does_not_pass(
    label: str, records: list[logging.LogRecord]
) -> None:
    upstream = Upstream()
    upstream.bearer = answering(NULL, NO_NUMBER[label]())

    assert (
        await failed_probes(upstream, refuse_unsigned_bearer=True, secret=SECRET) == [POSTURE] * 3
    )
    assert upstream.calls == 0
    assert lines(records) == []


@pytest.mark.anyio
@every_status
async def test_the_advisory_bearer_rung_refuses_nobody_for_it(label: str) -> None:
    upstream = Upstream()
    upstream.bearer = answering(NULL, NO_NUMBER[label]())

    assert (await Deployment(upstream).ask()).user.id == remote_fixtures.USER_ID


# ---------------------------------------------------------------- a number, as before

SAID: dict[int, str] = {
    1: f"get-session answered 1 from {URI}",
    201: f"get-session answered 201 from {URI}",
    299: f"get-session answered 299 from {URI}",
    300: f"get-session answered 300 from {URI}; redirects are never followed",
    399: f"get-session answered 399 from {URI}; redirects are never followed",
    400: f"get-session answered 400 from {URI}",
    404: f"get-session answered 404 at {URI}; check base_path=",
    405: f"get-session answered 405 at {URI}; check base_path=",
    415: f"get-session answered 415 at {URI}; check base_path=",
    429: "get-session is rate-limited upstream (429); backing off 5s",
    503: f"get-session answered 503 from {URI}",
}
OF_A_CLASS: dict[str, Callable[[int], Any]] = {"an int": int, "an int of its own": Dressed}


@pytest.mark.anyio
@pytest.mark.parametrize("made", list(OF_A_CLASS))
@pytest.mark.parametrize("number", list(SAID))
async def test_a_number_is_answered_by_its_value(
    number: int, made: str, records: list[logging.LogRecord]
) -> None:
    status = OF_A_CLASS[made](number)

    refusal = await Deployment(Upstream(answering(SESSION, status))).refused()

    assert type(refusal) is AuthServiceUnavailable
    assert refusal.reason == SAID[number]
    if number != 429:
        assert lines(records) == [LINE % f"it answered {number}"]
    assert PLANTED not in rendered(records)


@pytest.mark.anyio
async def test_a_bool_is_its_number(clock: Clock, records: list[logging.LogRecord]) -> None:
    keys = test_jwks_outage_line.Deployment(ScriptedTransport(answering(json_reply(KEY_SET), True)))

    refusal = await Deployment(Upstream(answering(SESSION, True))).refused()
    no_keys = await keys.refused()

    assert refusal.reason == f"get-session answered 1 from {URI}"
    assert no_keys.reason == f"jwks answered 1 from {test_jwks_outage_line.ADDRESS}"


@pytest.mark.anyio
@pytest.mark.parametrize("ok", [200, HTTPStatus.OK, Dressed(200)], ids=["int", "enum", "its own"])
async def test_a_200_of_any_int_class_is_accepted(ok: Any, clock: Clock) -> None:
    upstream = Upstream(answering(SESSION, ok), probe=answering(NULL, ok))
    keys = test_jwks_outage_line.Deployment(ScriptedTransport(answering(json_reply(KEY_SET), ok)))

    assert (await Deployment(upstream).ask()).user.id == remote_fixtures.USER_ID
    assert (await keys.ask()).user.id


TRANSIENT = (
    "get-session readiness probe answered 503 (server error), a transient status; it is retried"
    f" rather than remembered [{URI}]"
)
ELSEWHERE = (
    f"get-session answered 404 at {URI}; check that base_path= names where Better Auth is mounted."
)


@pytest.mark.anyio
@pytest.mark.parametrize("made", list(OF_A_CLASS))
async def test_the_probe_names_a_number_by_its_value(
    made: str, records: list[logging.LogRecord]
) -> None:
    refused = [
        await Deployment(Upstream(probe=answering(NULL, OF_A_CLASS[made](503)))).refused(),
        *[
            await _misconfigured(answering(NULL, OF_A_CLASS[made](number)))
            for number in (404, 302, 201)
        ],
    ]

    must = "an anonymous request must answer 200 with a null body for Mode C to read it."
    assert [str(getattr(each, "reason", each)) for each in refused] == [
        TRANSIENT,
        ELSEWHERE,
        f"get-session answered 302 at {URI}; {must}",
        f"get-session answered 201 at {URI}; {must}",
    ]
    (line,) = lines(records)
    assert line.startswith("get-session readiness probe answered 503 (server error), so")


async def _misconfigured(probe: Any) -> BaseException:
    with pytest.raises(ConfigurationError) as caught:
        await Deployment(Upstream(probe=probe)).ask()
    return caught.value


# ---------------------------------------------------------------- where it is read


RAW_STATUS_READS: Mapping[str, str] = {
    "authz.py:_answered": "an `AuthorizationRefused`'s own, which `judge_refusal` holds to its rules",
    "httpx_transports.py:_fetch": "a transport building the answer, from its client's own status",
}
"""The functions that read a `status_code` as it is, once each, with the reason."""

NUMBERED_STATUS_READS: Mapping[str, int] = {
    "jwks.py:_check_answer": 1,
    "remote_backoff.py:observe": 1,
    "remote_probe.py:_assert_null_contract": 1,
    "remote_probe.py:_read": 1,
    "remote_probe.py:run_probe": 1,
    "remote_response.py:_status_failure": 1,
    "remote_response.py:is_cacheable_null": 1,
    "remote_response.py:session_document_from": 1,
}
"""The functions that read an answer's status, and how often, always through `status_number`."""

WRAP = "wrap the read in `status_number(...)` from reasons.py, and count it in the lists above"


@dataclass(frozen=True)
class StatusRead:
    """One read of a `status_code`: its function, and whether `status_number` is handed it."""

    place: str
    line: int
    numbered: bool


def _reads_a_status(node: ast.AST) -> bool:
    """As an attribute, through `getattr`, or in a class pattern of a `match`."""
    if isinstance(node, ast.Attribute):
        return node.attr == "status_code" and isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.MatchClass):
        return "status_code" in node.kwd_attrs
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and any(isinstance(a, ast.Constant) and a.value == "status_code" for a in node.args[1:2])
    )


def status_reads(tree: ast.Module, file: str) -> list[StatusRead]:
    found: list[StatusRead] = []
    handed: set[int] = set()

    def visit(node: ast.AST, function: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "status_number"
        ):
            handed.update(map(id, node.args))
        if _reads_a_status(node):
            line: int = getattr(node, "lineno", 0)
            found.append(StatusRead(f"{file}:{function}", line, id(node) in handed))
        for child in ast.iter_child_nodes(node):
            visit(child, function)

    visit(tree, "<module>")
    return found


def unwrapped_reads(reads: list[StatusRead]) -> list[str]:
    return [
        f"{read.place} (line {read.line}) reads `status_code` as it is: wrap it in"
        " `status_number(...)` from reasons.py, or list it in `RAW_STATUS_READS` with the reason"
        for read in reads
        if not read.numbered and read.place not in RAW_STATUS_READS
    ]


def test_every_status_of_an_answer_is_read_as_a_number_first() -> None:
    """All of `src/`, by syntax tree: a raw value answers with what the object says of itself."""
    reads = [
        read
        for path in src_files()
        for read in status_reads(ast.parse(path.read_text(encoding="utf-8")), path.name)
    ]

    assert not unwrapped_reads(reads), "\n".join(unwrapped_reads(reads))
    raw = Counter(read.place for read in reads if not read.numbered)
    assert raw == dict.fromkeys(RAW_STATUS_READS, 1), WRAP
    assert Counter(read.place for read in reads if read.numbered) == NUMBERED_STATUS_READS, WRAP


MATCHED = "match response:\n        case TransportResponse(status_code=200):\n            pass"


@pytest.mark.parametrize(
    "body",
    [
        "return response.status_code",
        "return str(response.status_code)",
        'return getattr(response, "status_code")',
        'return getattr(response, "status_code", 200)',
        MATCHED,
    ],
    ids=["attribute", "in a call", "getattr", "getattr with a default", "match"],
)
def test_a_raw_read_is_found_however_it_is_written(body: str) -> None:
    tree = ast.parse(f"def judge(response):\n    {body}\n")

    (problem,) = unwrapped_reads(status_reads(tree, "planted.py"))

    assert problem.startswith("planted.py:judge (line ")
    assert "wrap it in `status_number(...)` from reasons.py" in problem


@pytest.mark.parametrize(
    ("body", "reads"),
    [
        ("status_number(response.status_code)", 1),
        ('status_number(getattr(response, "status_code"))', 1),
        ("response.status_code = 503", 0),
    ],
)
def test_a_wrapped_read_or_a_write_is_no_problem(body: str, reads: int) -> None:
    found = status_reads(ast.parse(f"def judge(response):\n    {body}\n"), "planted.py")

    assert len(found) == reads
    assert unwrapped_reads(found) == []


def test_the_fixture_puts_the_object_itself_in_the_answer() -> None:
    odd = NeverCompared()
    response = answering(NULL, odd).response()

    assert isinstance(response, TransportResponse)
    assert response.status_code is odd
