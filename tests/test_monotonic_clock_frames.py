"""An injected monotonic clock that raises, at any read of it, leaves the credential in no frame.

`RemoteVerifier(clock=...)` is public, and the verifier hands that clock on to its negative cache
and its 429 latch. A clock that raises escapes `verify` as an ordinary exception, and the
dispatcher contains it (D-066): the uniform 401, with the exception logged at ERROR with its
traceback. Whatever frames that traceback keeps are read by any locals-capturing reporter, so
every read of an injected clock gets a row here: the clock raises at exactly that read, on a
request carrying a real session cookie, through a real application, on both backends.

`READS` is the table of every such read, and a syntax-tree walk of the package keeps it whole: a
read the table does not name fails `test_the_table_names_every_read_of_an_injected_clock` with
its file and line. A read that has no row says why beside it, citing the code that shows it.
The wall clock (`now=`, `refusal_clock.py`) is not an injected monotonic clock and already has its
rows in `test_refusal_clock_contained.py`; the walk's rule leaves it out, by parameter name.

Assertions are bool-first and the helpers return names, never values, so a failure here cannot
print the credential.
"""

from __future__ import annotations

import ast
import inspect
import logging
import pathlib
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import anyio
import pytest
from fastapi import HTTPException
from starlette.requests import HTTPConnection

import fastapi_better_auth
from fastapi_better_auth import (
    BetterAuth,
    CsrfDisabled,
    InvalidCredential,
    JwtVerifier,
    SessionError,
)
from fastapi_better_auth._internal.remote_verifier import RemoteVerifier
from tests import remote_fixtures
from tests.emit_frames import Looking, function_of, is_library, library_frames, walked, watching
from tests.fakes import client, resolver_of, session_app
from tests.log_hygiene import capturing
from tests.refusal_frames import holding
from tests.test_refusal_clock_contained import (
    UNIFORM,
    chained,
    escaped,
    escapes,
    leaked_into,
    observing,
    rendered,
)
from tests.transports import Reply, json_reply
from tests.user_half import USER_FIELDS, USER_NEEDLES

PACKAGE = pathlib.Path(fastapi_better_auth.__file__).parent
CLOCK_PARAMETER = "clock"
"""What makes a clock an injected monotonic one: a constructor parameter of this name."""

NEEDLES = {
    "token": remote_fixtures.TOKEN,
    "cookie": remote_fixtures.COOKIE_VALUE,
    "signature": remote_fixtures.COOKIE_VALUE.rpartition(".")[2],
    **USER_NEEDLES,
}
"""What must never be held, by name: the credential's parts and the user half's email and name
(`tests/user_half.py`), which the 429 and 503 bodies carry. Module constants, which `pytest -l`
never renders."""

COOKIE = f"{remote_fixtures.COOKIE_NAME}={remote_fixtures.COOKIE_VALUE}"
LOGGED = "RemoteVerifier.verify raised"


class ClockBroke(RuntimeError):
    """What the injected clock raises: a type the log must name."""


class BreakingClock:
    """Monotonic seconds that never move, except at one read: the `nth` from `site` raises.

    `site` is a library function as `file:function`. Which frame called is read off the stack at
    the call, so the clock raises at that read and nowhere else; `broke` records each time it did.
    """

    def __init__(self, site: str, nth: int = 1) -> None:
        self.site = site
        self.left = nth
        self.now = 1000.0
        self.broke: list[str] = []

    def __call__(self) -> float:
        here = inspect.currentframe()
        caller = None if here is None else here.f_back
        called_from = "" if caller is None or not is_library(caller) else function_of(caller)
        here = caller = None
        if called_from == self.site:
            self.left -= 1
        if called_from == self.site and self.left <= 0:
            self.broke.append(called_from)
            raise ClockBroke("the injected monotonic clock broke")
        return self.now


# ---------------------------------------------------------------- the table


@dataclass(frozen=True)
class Read:
    """One read of an injected clock: where it is, and the row that makes it raise or why none.

    `file` is relative to the package, `function` encloses the call and `callee` is what is
    called. Keyed by function rather than by line, so a fix that moves a line keeps its entry;
    the walk resolves the line, and a function that reads twice is listed twice.
    """

    file: str
    function: str
    callee: str
    row: str = ""
    no_row: str = ""

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.file, self.function, self.callee)


KEY_SET_CLOCK = (
    "JwtVerifier takes no clock= and builds its JwksClient without one"
    " (_internal/jwt_verifier.py:163), and JwksClient is not in the package's __all__"
    " (__init__.py:60), so no public constructor injects this clock"
)
"""Why the key-set client's reads have no row; held true by
`test_the_key_set_clock_is_not_injectable_through_a_public_constructor`."""

THE_LINE = (
    "what reads it is not the answer but the line about it: UpstreamOutage.failed"
    " (_internal/remote_outage.py:70) contains whatever the clock raises, so nothing escapes verify"
)
"""Why the latch's read has no row here; held true by `test_remote_outage_hygiene.py`, which makes
the clock raise at exactly that read and finds the refusal unchanged and nothing left in a frame."""

READS = (
    Read("_internal/negative_cache.py", "holds", "_clock", row="negative_cache.py:holds"),
    Read("_internal/negative_cache.py", "remember", "_clock", row="negative_cache.py:remember"),
    Read("_internal/remote_backoff.py", "latched", "_clock", row="remote_backoff.py:latched"),
    Read("_internal/remote_backoff.py", "observe", "_clock", row="remote_backoff.py:observe"),
    Read(
        "_internal/remote_verifier.py", "_may_probe", "_clock", row="remote_verifier.py:_may_probe"
    ),
    Read(
        "_internal/remote_verifier.py",
        "_attempt_probe",
        "_clock",
        row="remote_verifier.py:_attempt_probe",
    ),
    Read(
        "_internal/remote_verifier.py",
        "_attempt_probe",
        "_clock",
        row="remote_verifier.py:_attempt_probe, as it fails",
    ),
    Read("_internal/stores/outage.py", "admit", "_clock", no_row=THE_LINE),
    Read("_internal/jwks.py", "_now", "_clock", no_row=KEY_SET_CLOCK),
    Read("_internal/jwks.py", "_is_fresh", "_now", no_row=KEY_SET_CLOCK),
    Read("_internal/jwks.py", "_honoured", "_now", no_row=KEY_SET_CLOCK),
    Read("_internal/jwks.py", "_may_fetch", "_now", no_row=KEY_SET_CLOCK),
    Read("_internal/jwks.py", "_refresh", "_now", no_row=KEY_SET_CLOCK),
    Read("_internal/jwks.py", "_refresh", "_now", no_row=KEY_SET_CLOCK),
    Read("_internal/jwks.py", "_is_remembered", "_now", no_row=KEY_SET_CLOCK),
    Read("_internal/jwks.py", "_remember", "_now", no_row=KEY_SET_CLOCK),
)


@dataclass(frozen=True)
class Scenario:
    """The requests that reach one read: every one is refused, and the last reads the clock there.

    `probed=False` leaves the readiness probe unconfirmed, the only way the probe's own reads are
    reached on a request; `answers` is what upstream says, the probe's bare GET included. `nth` is
    which read of that function raises, and a function with two has the second row's words after a
    comma.
    """

    answers: tuple[Reply, ...]
    requests: int
    probed: bool = True
    nth: int = 1


COOKIE_SET = remote_fixtures.SET_COOKIE_HEADER
NULL = json_reply(None, headers=COOKIE_SET)
RATE_LIMITED = json_reply(remote_fixtures.document(**USER_FIELDS), status=429, headers=COOKIE_SET)
UNAVAILABLE = json_reply(remote_fixtures.document(**USER_FIELDS), status=503, headers=COOKIE_SET)
"""A 429 and a 503 may carry any body, so each carries a get-session answer naming the token: an
answer that names nothing gives the walk nothing to find. Only `NULL`'s body cannot name it,
because `200 + null` is the one shape the negative cache remembers. Every one carries a
`set-cookie` naming the cookie whole, which any shape can, so a frame keeping only the headers is
found too."""

SCENARIOS = {
    # Upstream answers 200 + null and the verdict is remembered; the second request reads it.
    "negative_cache.py:holds": Scenario((NULL,), requests=2),
    # The 200 + null is being remembered when the clock is read.
    "negative_cache.py:remember": Scenario((NULL,), requests=1),
    # A 429 latches; the second request asks the latch whether it still holds.
    "remote_backoff.py:latched": Scenario((RATE_LIMITED,), requests=2),
    # The 429 is being observed when the clock is read.
    "remote_backoff.py:observe": Scenario((RATE_LIMITED,), requests=1),
    # The lazy probe met a 503 and stamped its attempt; the second request asks the window.
    "remote_verifier.py:_may_probe": Scenario((UNAVAILABLE,), requests=2, probed=False),
    # The first request runs the lazy probe, which stamps its attempt before it sends anything,
    # so upstream never answers and what it would have said cannot matter.
    "remote_verifier.py:_attempt_probe": Scenario((NULL,), requests=1, probed=False),
    # The lazy probe met a 503, and the attempt is stamped again as it ends.
    "remote_verifier.py:_attempt_probe, as it fails": Scenario(
        (UNAVAILABLE,), requests=1, probed=False, nth=2
    ),
}


# ---------------------------------------------------------------- the walk


@dataclass(frozen=True)
class Found:
    """One call of an injected clock in the source, with the line the walk found it on."""

    file: str
    function: str
    callee: str
    line: int

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.file, self.function, self.callee)


def _on_self(node: ast.expr) -> str | None:
    """The attribute name of `self.<name>`, or `None` for anything else."""
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.attr if node.value.id == "self" else None
    return None


def _parameters(function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    arguments = function.args
    return [each.arg for each in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)]


def _methods(cls: ast.ClassDef) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [node for node in cls.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _names_clock(node: ast.AST) -> bool:
    return any(isinstance(each, ast.Name) and each.id == CLOCK_PARAMETER for each in ast.walk(node))


def _clock_attributes(cls: ast.ClassDef) -> set[str]:
    """`self.<name>` assigned from the `clock` parameter in `__init__`, however it is wrapped."""
    held: set[str] = set()
    for method in _methods(cls):
        if method.name != "__init__" or CLOCK_PARAMETER not in _parameters(method):
            continue
        for node in ast.walk(method):
            if isinstance(node, ast.Assign) and _names_clock(node.value):
                held |= {name for name in map(_on_self, node.targets) if name is not None}
            elif isinstance(node, ast.AnnAssign) and node.value and _names_clock(node.value):
                name = _on_self(node.target)
                held |= set() if name is None else {name}
    return held


def _calls(node: ast.AST, names: set[str]) -> Iterator[ast.Call]:
    for each in ast.walk(node):
        if isinstance(each, ast.Call) and _on_self(each.func) in names:
            yield each


def _readers(cls: ast.ClassDef, clocks: set[str]) -> set[str]:
    """A method that only answers the time: `self` alone, `-> float`, calling the clock."""
    return {
        method.name
        for method in _methods(cls)
        if _parameters(method) == ["self"]
        and isinstance(method.returns, ast.Name)
        and method.returns.id == "float"
        and any(_calls(method, clocks))
    }


def _class_reads(cls: ast.ClassDef, file: str) -> Iterator[Found]:
    clocks = _clock_attributes(cls)
    if not clocks:
        return
    read_through = clocks | _readers(cls, clocks)
    for method in _methods(cls):
        for call in _calls(method, read_through):
            yield Found(file, method.name, _on_self(call.func) or "", call.lineno)


def _parameter_reads(tree: ast.Module, file: str) -> Iterator[Found]:
    """A function that takes `clock` and calls it, outside any constructor."""
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if CLOCK_PARAMETER not in _parameters(function):
            continue
        calls = [each for each in ast.walk(function) if isinstance(each, ast.Call)]
        for call in calls:
            if isinstance(call.func, ast.Name) and call.func.id == CLOCK_PARAMETER:
                yield Found(file, function.name, CLOCK_PARAMETER, call.lineno)


def discovered() -> list[Found]:
    """Every call of an injected monotonic clock under the package, by syntax tree."""
    found: list[Found] = []
    for path in sorted(PACKAGE.rglob("*.py")):
        file = path.relative_to(PACKAGE).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                found.extend(_class_reads(node, file))
        found.extend(_parameter_reads(tree, file))
    return found


def unlisted(found: list[Found], table: tuple[Read, ...]) -> tuple[list[str], list[str]]:
    """The reads the table does not name (`file:line`), and the entries no read matches."""
    tabled = Counter(read.key for read in table)
    seen = Counter(each.key for each in found)
    missing = [
        f"{each.file}:{each.line} ({each.function} calls self.{each.callee}())"
        for each in found
        if seen[each.key] > tabled[each.key]
    ]
    stale = [
        f"{file} {function} -> {callee}"
        for (file, function, callee), count in tabled.items()
        if count > seen[(file, function, callee)]
    ]
    return missing, stale


def test_the_table_names_every_read_of_an_injected_clock() -> None:
    found = discovered()

    assert len(found) >= len(READS), "the walk finds fewer reads than the table holds"
    missing, stale = unlisted(found, READS)
    assert missing == [], f"a read of an injected clock has no entry in READS: {missing}"
    assert stale == [], f"an entry in READS matches no read in the source: {stale}"


def test_the_walk_reports_a_read_the_table_leaves_out() -> None:
    """The check above, shown to fail: drop one entry and the walk names its file and line."""
    found = discovered()
    dropped = READS[0]

    missing, stale = unlisted(found, tuple(read for read in READS if read is not dropped))

    [line] = [each.line for each in found if each.key == dropped.key]
    assert missing == [f"{dropped.file}:{line} ({dropped.function} calls self.{dropped.callee}())"]
    assert stale == []


def test_every_read_has_a_row_or_says_why_not() -> None:
    both_or_neither = [read.key for read in READS if bool(read.row) == bool(read.no_row)]
    unknown = [read.row for read in READS if read.row and read.row not in SCENARIOS]
    uncited = [
        read.key for read in READS if read.no_row and not re.search(r"\.py:\d+", read.no_row)
    ]
    orphaned = sorted(set(SCENARIOS) - {read.row for read in READS})

    assert both_or_neither == [], "each read has exactly one of a row and a reason for none"
    assert unknown == [], "a row the table names has no scenario"
    assert uncited == [], "a reason for no row cites no file:line"
    assert orphaned == [], "a scenario no read of the table names"


def test_the_key_set_clock_is_not_injectable_through_a_public_constructor() -> None:
    """What `KEY_SET_CLOCK` says, held true: the reason stops being one the day either changes."""
    assert CLOCK_PARAMETER not in inspect.signature(JwtVerifier).parameters
    assert not hasattr(fastapi_better_auth, "JwksClient")
    assert "JwksClient" not in fastapi_better_auth.__all__


# ---------------------------------------------------------------- the rows


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def built(upstream: remote_fixtures.RecordingTransport, clock: BreakingClock, probed: bool) -> Any:
    if probed:
        return remote_fixtures.verifier(upstream, clock=clock)
    return RemoteVerifier(
        base_url=remote_fixtures.ORIGIN,
        transport=upstream,
        csrf=CsrfDisabled(reason="these rows are about the clock, not cross-site requests"),
        secure_cookies=False,
        clock=clock,
    )


def held_in_frames(exc: BaseException, ignore: list[object]) -> list[str]:
    """Every `file:function.local` on the traceback, any frame, carrying any credential part."""
    return sorted(
        {where for needle in NEEDLES.values() for where in holding(exc, needle, ignore=ignore)}
    )


ROWED = [read.row for read in READS if read.row]


@pytest.mark.parametrize("row", ROWED)
def test_a_clock_that_raises_at_this_read_is_contained_and_leaves_nothing(
    row: str, client_backend: str, records: list[logging.LogRecord]
) -> None:
    scenario = SCENARIOS[row]
    site = row.partition(",")[0]
    clock = BreakingClock(site, scenario.nth)
    upstream = remote_fixtures.RecordingTransport(*scenario.answers)
    app = session_app(BetterAuth(verifiers=[built(upstream, clock, scenario.probed)]))
    observed: list[HTTPException] = []
    observing(app, observed)
    looking = Looking(tuple(NEEDLES.values()), (upstream,), (HTTPConnection,))

    with (
        watching(looking.needles, ignore=looking.ignore, ignore_types=looking.ignore_types) as seen,
        client(app, client_backend) as http,
    ):
        answers = [
            http.get("/required", headers={"cookie": COOKIE}) for _ in range(scenario.requests)
        ]

    assert [answer.status_code for answer in answers] == [401] * scenario.requests
    assert answers[-1].json() == UNIFORM
    assert clock.broke == [site], "the clock did not raise at this read, or raised elsewhere too"
    assert escapes(records) == [(LOGGED, ClockBroke.__name__)]
    logged = escaped(records)
    assert library_frames(logged)[-1] == site, "the logged exception was not raised at this read"
    assert leaked_into(rendered(records), NEEDLES) == []
    refusal = observed[-1]
    assert type(refusal) is InvalidCredential
    assert getattr(refusal, "reason", "") == f"{ClockBroke.__name__} escaped RemoteVerifier.verify"
    assert leaked_into(repr(refusal), NEEDLES) == []
    assert not chained(refusal), "the 401 carries the escaped exception"
    assert not chained(logged), "the escaped exception carries a chain"
    assert held_in_frames(logged, [upstream]) == []
    assert walked(refusal, looking).held_in_library == ()
    [at_emit] = [each for each in seen if each.message == LOGGED]
    assert at_emit.held_in_library == ()


LATCHED = "remote_backoff.py:latched"


@pytest.mark.anyio
async def test_a_clock_that_raises_in_latched_under_observe_leaves_the_429_in_no_frame(
    records: list[logging.LogRecord],
) -> None:
    """The same read reached from `observe`: a 429 that raced past the gate meets the window
    another 429 set, and `latched` reads the clock with `observe`'s frame below it.

    Two requests pass the gate before either is answered, held at the transport until both are
    there. The first 429 sets the window; the second asks `latched` from inside `observe`, and the
    clock raises there. Driven through the resolver FastAPI awaits, so the two run at once.
    """
    clock = BreakingClock(LATCHED)
    gate = anyio.Event()
    upstream = remote_fixtures.RecordingTransport(RATE_LIMITED, gate=gate)
    resolve = resolver_of(BetterAuth(verifiers=[built(upstream, clock, True)]).current_session())
    connections = [remote_fixtures.with_cookie(), remote_fixtures.with_cookie()]
    ignore: list[object] = [upstream, *connections]
    refused: list[str] = []

    async def request(connection: HTTPConnection) -> None:
        try:
            await resolve(connection)
        except SessionError as exc:
            refused.append(type(exc).__name__)

    with watching(tuple(NEEDLES.values()), ignore=ignore) as seen:
        async with anyio.create_task_group() as group:
            for connection in connections:
                group.start_soon(request, connection)
            await anyio.wait_all_tasks_blocked()
            gate.set()

    assert upstream.calls == 2, "both requests were not past the gate before either was answered"
    assert sorted(refused) == ["AuthServiceUnavailable", "InvalidCredential"]
    assert clock.broke == [LATCHED]
    assert escapes(records) == [(LOGGED, ClockBroke.__name__)]
    logged = escaped(records)
    assert library_frames(logged)[-2:] == ("remote_backoff.py:observe", LATCHED)
    assert leaked_into(rendered(records), NEEDLES) == []
    assert held_in_frames(logged, ignore) == []
    [at_emit] = [each for each in seen if each.message == LOGGED]
    assert at_emit.held_in_library == ()
