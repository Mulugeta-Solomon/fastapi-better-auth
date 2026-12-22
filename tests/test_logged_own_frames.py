"""While an unexpected error is being logged, no frame of this library on its traceback holds a
credential, a stored row or the user, whichever line of the library the error came from.

`SECURITY.md` ("Traceback hygiene") says so of the logged traceback. `test_emit_time_frames.py`
holds it for errors raised beneath a `try` that clears its frame. These rows plant one in the
helpers beneath it, and read the record at `emit`. What a row expects is the same on every Python;
the rows for an error that arrives as a function is entered run from 3.13.

The table is the promise, not the proof of the clean-up in `own_frames.py`: some of its rows, and
some of the asynchronous store's, also hold without it, because the function or its caller drops
the value itself.

A frame of the application's, or of another library, is not this library's to clear: its rows are
in `test_own_frames.py`, with the clean-up's own.
"""

from __future__ import annotations

import pathlib
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import anyio
import pytest
from exceptiongroup import BaseExceptionGroup, ExceptionGroup

from fastapi_better_auth import SyncStoreAdapter
from fastapi_better_auth._internal import (
    authz,
    cookie_parsing,
    cookie_verifier,
    core,
    csrf,
    frozen,
    httpx_transports,
    jwt_verifier,
    lookup_deadline,
    negative_cache,
    parsing,
    reasons,
    refusal_clock,
    remote_response,
    remote_verifier,
    signing,
)
from fastapi_better_auth._internal.stores import (
    diagnostics,
    records,
    redis_store,
    revocation,
    session_document,
    sqlalchemy_core,
    sqlalchemy_store,
    sync_store,
    task_handoff,
    thread_handoff,
    upstream,
)
from tests import cookies, stores
from tests.emit_frames import library_frames
from tests.memory_sites import at_emit
from tests.planted import (
    ROUTES,
    SIGNED,
    Arrange,
    Asked,
    Asks,
    Deployment,
    PairThatBreaks,
    Planted,
    asks_for,
    contained,
    contained_by_hand,
    cookie,
    deployment,
    entered,
    held_by_the_library,
    left_by,
    library_functions,
    plant,
    routed,
    sql,
    through_a_rule,
    through_the_dispatcher,
)
from tests.skips import platform_lacks_if

SQL_ROUTES = pytest.mark.parametrize("route", list(ROUTES))


@dataclass(frozen=True)
class Row:
    """Where the error is planted, and the library function that is then on the traceback."""

    mode: str
    arrange: Arrange
    function: str
    logged: str = "Planted"
    message: str | None = None


def broken_pairs(owner: Any, times: int) -> Arrange:
    """The walk over the cookie pairs breaks on the pair after the session cookie's."""

    def arrange(patch: pytest.MonkeyPatch) -> None:
        real = owner.cookie_pairs

        def pairs(header: str) -> tuple[Any, ...]:
            return (*real(header), PairThatBreaks("other", times))

        patch.setattr(owner, "cookie_pairs", pairs)

    return arrange


def broken_chunks(patch: pytest.MonkeyPatch) -> None:
    """The walk that joins the chunks breaks on the one after the last, its index read once."""

    def ordered(chunks: list[Any], key: Callable[[Any], Any]) -> list[Any]:
        return [*sorted(chunks, key=key), PairThatBreaks(len(chunks), 1)]

    patch.setattr(cookie_parsing, "sorted", ordered, raising=False)


def broken_report(patch: pytest.MonkeyPatch) -> None:
    """The stored user reads as unusable, and the line that says so breaks."""

    def unreadable(payload: object, subject: str) -> None:
        del payload, subject

    patch.setattr(session_document, "parse_stored_user", unreadable)
    plant(diagnostics, "fingerprint")(patch)


ROWS: dict[str, Row] = {
    # the cookie, before anything is believed of it
    "extract: the names": Row(
        "cookie",
        broken_pairs(cookie_verifier, 0),
        "cookie_verifier.py:extract",
        message="CookieVerifier.extract raised",
    ),
    "extract: the match": Row(
        "cookie",
        broken_pairs(cookie_verifier, 1),
        "cookie_verifier.py:extract",
        message="CookieVerifier.extract raised",
    ),
    "extract: remote": Row(
        "remote",
        broken_pairs(remote_verifier, 0),
        "remote_verifier.py:extract",
        message="RemoteVerifier.extract raised",
    ),
    "extract: bearer": Row(
        "bearer",
        plant(jwt_verifier, "SCHEME"),
        "jwt_verifier.py:extract",
        message="JwtVerifier.extract raised",
    ),
    "cookie: the chunks": Row("cookie in chunks", broken_chunks, "cookie_parsing.py:_reassembled"),
    "cookie: which are chunks": Row(
        "cookie in chunks",
        plant(cookie_parsing, "_is_chunk"),
        "cookie_parsing.py:_value_for_base",
    ),
    "cookie: its marker": Row(
        "cookie",
        plant(cookie_parsing, "fingerprint", "parse_signed_value"),
        "cookie_parsing.py:parse_signed_value",
    ),
    "cookie: unquoted": Row(
        "cookie",
        plant(cookie_parsing, "urllib", "unquoted_strictly"),
        "cookie_parsing.py:unquoted_strictly",
    ),
    "cookie: the digest": Row(
        "cookie",
        plant(cookie_parsing, "base64", "_standard_base64"),
        "cookie_parsing.py:_standard_base64",
    ),
    "cookie: hashed": Row(
        "cookie", plant(reasons, "hashlib", "fingerprint"), "reasons.py:fingerprint"
    ),
    "cookie: the signature": Row(
        "cookie", plant(signing, "hashlib", "verify_signature"), "signing.py:verify_signature"
    ),
    "cookie: the CSRF token": Row(
        "cookie with a CSRF token", plant(csrf, "hashlib", "_digest"), "csrf.py:_digest"
    ),
    "cookie: the deadline": Row(
        "cookie", plant(cookie_verifier, "lookup_deadline"), "cookie_verifier.py:_resolved"
    ),
    "cookie: the loop's clock": Row(
        "cookie",
        plant(lookup_deadline, "anyio", "lookup_deadline"),
        "lookup_deadline.py:lookup_deadline",
    ),
    "cookie: the expiry": Row(
        "cookie", plant(refusal_clock, "wall_clock"), "refusal_clock.py:for_expiry"
    ),
    "cookie: the user, copied": Row(
        "cookie", plant(frozen.ReadOnlyMapping, "copy"), "frozen.py:plain"
    ),
    "cookie: the user, parsed": Row("cookie", plant(parsing, "plain"), "parsing.py:_parsed_user"),
    # the bearer token
    "bearer: its shape": Row(
        "bearer",
        plant(jwt_verifier, "fingerprint", "_checked_shape"),
        "jwt_verifier.py:_checked_shape",
    ),
    "bearer: its lifetime": Row(
        "bearer",
        plant(jwt_verifier, "_numeric_date", "_check_lifetime"),
        "jwt_verifier.py:_check_lifetime",
    ),
    # the cookie sent on, and upstream's answer
    "remote: its marker": Row(
        "remote",
        plant(remote_verifier, "fingerprint", "_rung_one"),
        "remote_verifier.py:_rung_one",
    ),
    # holds wherever `_fetched` makes the call: `verify` empties the same headers
    "remote: the outbound slot": Row(
        "remote",
        plant(remote_verifier.RemoteVerifier, "_limiter"),
        "remote_verifier.py:_fetched",
    ),
    "remote: the cache's key": Row(
        "remote", plant(negative_cache, "hashlib", "_key"), "negative_cache.py:_key"
    ),
    "remote: the answer": Row(
        "remote",
        plant(remote_response, "json", "is_cacheable_null"),
        "remote_response.py:is_cacheable_null",
    ),
    "remote: the document": Row(
        "remote",
        plant(session_document, "as_moment", "parse_session_document"),
        "session_document.py:parse_session_document",
    ),
    # a shipped store or adapter the application asks itself
    "adapter: the headers": Row(
        "adapter",
        plant(httpx_transports, "_request_headers"),
        "httpx_transports.py:_fetch",
        logged="TransportFailure",
    ),
    "redis: the value": Row(
        "redis", plant(redis_store, "json", "_document"), "redis_store.py:_document"
    ),
    "redis: the watermark": Row("redis", plant(revocation, "as_watermark"), "revocation.py:judge"),
    "redis: a moment": Row(
        "redis", plant(upstream, "datetime", "as_moment"), "upstream.py:as_moment"
    ),
    "redis: the record": Row(
        "redis", plant(records, "freeze"), "session_document.py:parse_stored_user"
    ),
    "redis: a miss, reported": Row("redis", broken_report, "diagnostics.py:unusable"),
    "sql: a moment": Row(
        "sync", plant(sqlalchemy_core, "as_moment", "_payload"), "sqlalchemy_core.py:_payload"
    ),
    "sql: the call": Row("sync", plant(sync_store, "partial"), "sync_store.py:_select"),
    "sql: the hand-off": Row(
        "sync", plant(thread_handoff, "_post_to_this_loop"), "thread_handoff.py:run_in_worker"
    ),
    "sql: the answer": Row(
        "sync", plant(thread_handoff, "_Returned", "start"), "thread_handoff.py:start"
    ),
    "sql: the outcome, taken": Row(
        "sync",
        plant(vars(thread_handoff)["_Slot"], "answer"),
        "thread_handoff.py:run_in_worker",
    ),
    "sql: the outage": Row(
        "sync, table gone",
        plant(sqlalchemy_store, "report_once"),
        "sqlalchemy_store.py:_unavailable",
    ),
    "sql: the marker": Row(
        "sync, table gone",
        plant(sqlalchemy_core, "_subject"),
        "sqlalchemy_core.py:lookup_marker",
    ),
}


@pytest.mark.anyio
@pytest.mark.parametrize("label", list(ROWS))
async def test_no_library_frame_holds_a_value_while_the_error_is_logged(
    label: str, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = ROWS[label]
    async with deployment(row.mode, tmp_path) as made:
        row.arrange(monkeypatch)
        if row.message is not None:
            made = Deployment(made.ask, made.needles, made.ignore, row.message)
        accident = await contained(made)

    logged = accident.seen.logged
    assert logged is not None
    assert type(logged).__name__ == row.logged
    assert row.function in library_functions(logged)
    assert held_by_the_library(accident.seen) == []


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
@pytest.mark.parametrize(
    ("mode", "arrange", "function"),
    [
        ("async", plant(task_handoff, "_Holder"), "task_handoff.py:run"),
        ("async", plant(sqlalchemy_core, "rows"), "sqlalchemy_store.py:_queried"),
        ("async", plant(sqlalchemy_core, "as_moment", "_payload"), "sqlalchemy_core.py:_payload"),
        (
            "async, table gone",
            plant(sqlalchemy_core, "_subject"),
            "sqlalchemy_core.py:lookup_marker",
        ),
    ],
    ids=["the holder", "the rows", "a moment", "the marker"],
)
async def test_no_frame_of_the_asynchronous_store_does(
    mode: str,
    arrange: Arrange,
    function: str,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with deployment(mode, tmp_path) as made:
        arrange(monkeypatch)
        accident = await contained(made)

    assert type(accident.seen.logged) is Planted
    assert function in library_functions(accident.seen.logged)
    assert held_by_the_library(accident.seen) == []


# ---------------------------------------------------------------- the application asks a SQL store


@pytest.mark.anyio
@SQL_ROUTES
@pytest.mark.parametrize(
    ("mode", "arrange", "function"),
    [
        ("sync", plant(sqlalchemy_core, "as_moment", "_payload"), "sqlalchemy_core.py:_payload"),
        (
            "sync, table gone",
            plant(sqlalchemy_core, "_subject"),
            "sqlalchemy_core.py:lookup_marker",
        ),
    ],
    ids=["a moment", "the marker"],
)
async def test_nor_when_a_verifier_a_rule_or_a_lookup_asks_the_store(
    route: str,
    mode: str,
    arrange: Arrange,
    function: str,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with deployment(mode, tmp_path, route) as made:
        arrange(monkeypatch)
        accident = await contained(made)

    assert type(accident.seen.logged) is Planted
    assert function in library_functions(accident.seen.logged)
    assert held_by_the_library(accident.seen) == []


def by_one_step(ask: Asked) -> Any:
    """How a rule that has no event loop to ask on gets an error at once."""
    coroutine: Any = ask()
    try:
        return coroutine.send(None)
    finally:
        coroutine.close()


@SQL_ROUTES
def test_nor_when_the_store_is_asked_with_no_event_loop(route: str, tmp_path: pathlib.Path) -> None:
    """Nothing is planted: the hand-off to a worker thread finds no loop to come back to."""

    async def connected() -> SyncStoreAdapter:
        async with sql(tmp_path, "sync") as store:
            assert isinstance(store, SyncStoreAdapter)
            return store

    store = anyio.run(connected)
    ask = asks_for(store, stores.TOKEN)
    made = routed(route, ask, [stores.TOKEN], [store])
    if route == "rule":
        made = Deployment(
            through_a_rule(ask, by_one_step), made.needles, made.ignore, made.message, made.status
        )

    accident = contained_by_hand(made)

    assert isinstance(accident.seen.logged, RuntimeError)
    assert "thread_handoff.py:run_in_worker" in library_functions(accident.seen.logged)
    assert held_by_the_library(accident.seen) == []


def test_nor_when_a_cookie_is_verified_with_no_event_loop() -> None:
    """Nothing is planted: the lookup's deadline is read from a loop that is not there."""
    made = cookie(cookies.http(cookie=f"{cookies.COOKIE}={SIGNED}"))

    accident = contained_by_hand(made)

    assert isinstance(accident.seen.logged, RuntimeError)
    assert "cookie_verifier.py:_resolved" in library_functions(accident.seen.logged)
    assert held_by_the_library(accident.seen) == []


# ---------------------------------------------------------------- an awaitable that holds it


class Pending:
    """What a plain `def verify` can answer: an awaitable of its own, holding the credential."""

    def __init__(self, credential: str) -> None:
        self.credential = credential

    def __await__(self) -> Any:
        raise Planted


class AnswersAnAwaitable(Asks):
    def extract(self, connection: Any) -> str | None:
        return SIGNED

    def verify(self, credential: str, user_model: type[Any]) -> Any:
        return Pending(credential)


@pytest.mark.anyio
async def test_the_dispatcher_drops_the_awaitable_before_it_logs() -> None:
    async def never() -> None:
        raise NotImplementedError

    connection = cookies.http()
    made = Deployment(
        through_the_dispatcher(AnswersAnAwaitable(never), connection),
        (SIGNED,),
        (connection,),
        "AnswersAnAwaitable.verify raised",
    )

    accident = await contained(made)

    assert type(accident.seen.logged) is Planted
    assert "core.py:_verified" in library_functions(accident.seen.logged)
    assert held_by_the_library(accident.seen) == []


# ---------------------------------------------------------------- the errors linked to it


def wrapped(how: str, ask: Asked) -> Asked:
    """`ask`, whose error reaches the dispatcher linked to another, or as members of a group."""

    async def as_the_cause() -> None:
        try:
            await ask()
        except Planted as error:
            raise RuntimeError("the application's own") from error

    async def as_the_context() -> None:
        try:
            await ask()
        except Planted:
            raise RuntimeError("the application's own")

    async def child() -> None:
        await ask()

    async def as_members() -> None:
        async with anyio.create_task_group() as group:
            group.start_soon(child)
            group.start_soon(child)

    return {"cause": as_the_cause, "context": as_the_context, "group": as_members}[how]


@pytest.mark.anyio
@SQL_ROUTES
@pytest.mark.parametrize("how", ["cause", "context", "group"])
async def test_nor_does_one_on_a_linked_error_or_on_a_group_s_members(
    how: str, route: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def ask() -> Any:
        return cookie_parsing.parse_signed_value(SIGNED)

    made = routed(route, wrapped(how, ask), [SIGNED], [])
    plant(cookie_parsing, "fingerprint", "parse_signed_value")(monkeypatch)

    accident = await contained(made)

    logged = accident.seen.logged
    assert logged is not None
    assert isinstance(logged, BaseExceptionGroup) is (how == "group")
    assert "cookie_parsing.py:parse_signed_value" in library_functions(logged)
    assert held_by_the_library(accident.seen) == []


@pytest.mark.anyio
@SQL_ROUTES
async def test_nor_does_one_on_the_group_s_own_traceback(
    route: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record is of the group, and the refusal of its one member, which has no traceback here.

    Planted: no real path was found on which a group leaves a function that still holds a value."""

    def breaks(material: str) -> str:
        del material
        raise ExceptionGroup("a task group", [Planted()])

    async def ask() -> Any:
        return cookie_parsing.parse_signed_value(SIGNED)

    made = routed(route, ask, [SIGNED], [])
    monkeypatch.setattr(cookie_parsing, "fingerprint", breaks)

    accident = await contained(made)

    logged = accident.seen.logged
    assert logged is not None
    assert "cookie_parsing.py:parse_signed_value" in library_frames(logged)
    assert isinstance(logged, ExceptionGroup)
    assert getattr(accident.left, "reason", "").startswith("Planted escaped ")
    assert held_by_the_library(accident.seen) == []


# ---------------------------------------------------------------- an error put into a frame

ENTERED: dict[str, tuple[str, Callable[..., Any]]] = {
    "CookieVerifier.verify": ("cookie", cookie_verifier.CookieVerifier.verify),
    "CookieVerifier._resolved": ("cookie", vars(cookie_verifier.CookieVerifier)["_resolved"]),
    "CookieVerifier._looked_up": ("cookie", vars(cookie_verifier.CookieVerifier)["_looked_up"]),
    "parse_signed_value": ("cookie", cookie_parsing.parse_signed_value),
    "verify_signature": ("cookie", signing.verify_signature),
    "JwtVerifier.verify": ("bearer", jwt_verifier.JwtVerifier.verify),
    "RemoteVerifier.verify": ("remote", remote_verifier.RemoteVerifier.verify),
    "RemoteVerifier._fetched": ("remote", vars(remote_verifier.RemoteVerifier)["_fetched"]),
    "RedisSessionStore": ("redis", redis_store.RedisSessionStore.fetch_session_by_token),
    "SyncStoreAdapter": ("sync", sync_store.SyncStoreAdapter.fetch_session_by_token),
    "SyncStoreAdapter._select": ("sync", vars(sync_store.SyncStoreAdapter)["_select"]),
    "run_in_worker": ("sync", thread_handoff.run_in_worker),
}


@pytest.mark.anyio
@pytest.mark.parametrize("name", list(ENTERED))
@platform_lacks_if(
    sys.version_info < (3, 13),
    reason="before Python 3.13 clearing a suspended frame closes it, so a coroutine's frame is"
    " left alone",
)
async def test_nor_when_the_error_arrives_as_a_function_is_entered(
    name: str, tmp_path: pathlib.Path
) -> None:
    """As one a signal handler raises can: before the function's first line, its own clean-up
    included, with everything it was handed in its frame."""
    mode, function = ENTERED[name]
    async with deployment(mode, tmp_path) as made:
        undo = entered(function)
        try:
            accident = await contained(made)
        finally:
            undo()

    logged = accident.seen.logged
    assert type(logged) is Planted
    assert function.__name__ in {each.rpartition(":")[2] for each in library_functions(logged)}
    assert held_by_the_library(accident.seen) == []


# ---------------------------------------------------------------- nothing else changes


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("mode", "route", "arrange"),
    [
        ("cookie", "verifier", plant(reasons, "hashlib", "fingerprint")),
        ("bearer", "verifier", plant(jwt_verifier, "fingerprint", "_checked_shape")),
        ("remote", "verifier", plant(remote_verifier, "fingerprint", "_rung_one")),
        ("redis", "verifier", plant(redis_store, "json", "_document")),
        ("sync", "verifier", plant(sqlalchemy_core, "as_moment", "_payload")),
        ("redis", "rule", plant(redis_store, "json", "_document")),
        ("redis", "lookup", plant(redis_store, "json", "_document")),
    ],
    ids=["cookie", "bearer", "remote", "redis", "sql", "rule", "lookup"],
)
async def test_the_rendered_record_and_the_refusal_are_as_they_were_without_the_clean_up(
    mode: str,
    route: str,
    arrange: Arrange,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def answered() -> list[object]:
        with at_emit() as seen:
            left = await left_by(made.ask)
        [record] = [each for each in seen if each.logged is not None]
        assert "Traceback (most recent call last)" in record.text
        facts = [getattr(left, name, None) for name in ("status_code", "headers", "reason")]
        return [type(left), *facts, record.message, record.level, record.frames, record.text]

    def nothing(error: BaseException | None) -> None:
        del error

    async with deployment(mode, tmp_path, route) as made:
        arrange(monkeypatch)
        with_it = await answered()
        monkeypatch.setattr(core, "empty_own_frames", nothing)
        monkeypatch.setattr(authz, "empty_own_frames", nothing)
        without_it = await answered()

    assert with_it == without_it


def test_every_module_a_credential_passes_through_has_a_row() -> None:
    """By the module whose frame the row reads. The list is by hand: a module a credential comes to
    pass through is added to it."""
    passed_through = {
        module.__name__.rpartition(".")[2]
        for module in (
            cookie_parsing,
            cookie_verifier,
            csrf,
            diagnostics,
            frozen,
            httpx_transports,
            jwt_verifier,
            lookup_deadline,
            negative_cache,
            parsing,
            reasons,
            refusal_clock,
            remote_response,
            remote_verifier,
            signing,
            redis_store,
            revocation,
            session_document,
            sqlalchemy_core,
            sqlalchemy_store,
            sync_store,
            thread_handoff,
            upstream,
        )
    }
    read = {row.function.partition(".")[0] for row in ROWS.values()}
    assert passed_through - read == set()
