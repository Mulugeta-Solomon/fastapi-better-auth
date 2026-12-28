"""`CookieVerifier.prepare()`: one lookup with a made-up token, and a store that cannot answer it
stops the application.

The lookup is no user's. It counts in no outage, and the line a real outage writes once is still to
come after it. What the store answers is not judged, only that it does. The error names what an
operator needs, the store's class and what the outage line names, and nothing the store or its
driver said: the token is made up, but the driver's text is not.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import logging
import pathlib
import re
import time
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Any

import anyio
import pytest
from fastapi import FastAPI

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    BetterAuthError,
    ConfigurationError,
    CookieVerifier,
    CsrfDisabled,
    InvalidCredential,
    JwtVerifier,
    PreparedVerifier,
    RedisSessionStore,
    RemoteVerifier,
    SessionRevoked,
    StoredSession,
    StoredUser,
    SyncStoreAdapter,
)
from fastapi_better_auth._internal import store_proof
from fastapi_better_auth._internal.stores.outage import MADE_UP_LOOKUP
from tests.cookies import SECRET, FakeStore, stored_session
from tests.deadlines import (
    GUARD,
    OUTAGE_HEAD,
    DriverGate,
    ScriptedStore,
    every_slot_returned,
    hung_store,
    until,
    verifier,
)
from tests.emit_frames import function_of, is_library, traceback_frames
from tests.log_hygiene import HOSTILE_NAMES, LIBRARY_LOGGER, capturing
from tests.log_rows import COOKIE, ask
from tests.refusal_frames import holding
from tests.stores import (
    FLAVOURS,
    TOKEN,
    DeniedError,
    DriverFault,
    RecordingRedis,
    StoreFixture,
)
from tests.tokens import ORIGIN
from tests.transports import Reply, ScriptedTransport

pytestmark = pytest.mark.anyio

MADE_UP = re.compile(r"[A-Za-z0-9]{32}")
PLANTED = "postgresql://role:s3cret@db.internal/planted-text"
NO_CSRF = CsrfDisabled(reason="these rows are about the start")
WATERMARK = "revoked-sessions-before-"


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def outage_lines(records: list[logging.LogRecord]) -> list[str]:
    written = [each.getMessage() for each in records if each.name == LIBRARY_LOGGER]
    return [line for line in written if line.startswith(OUTAGE_HEAD)]


async def refused(built: CookieVerifier) -> ConfigurationError:
    with pytest.raises(ConfigurationError) as caught:
        await built.prepare()
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    return caught.value


class GoneError(Exception):
    sqlstate = "08006"

    def __init__(self) -> None:
        super().__init__(PLANTED)


def test_a_cookie_verifier_is_a_prepared_verifier() -> None:
    assert isinstance(verifier(FakeStore()), PreparedVerifier)


# ---------------------------------------------------------------- a store of the application's own


async def test_it_asks_the_store_once_for_a_token_nobody_has() -> None:
    store = FakeStore()
    built = verifier(store)

    async with BetterAuth(verifiers=[built]).lifespan(FastAPI()):
        (first,) = store.session_calls
    await built.prepare()

    assert MADE_UP.fullmatch(first)
    (_, second) = store.session_calls  # nothing is remembered: each start asks again
    assert MADE_UP.fullmatch(second)
    assert second != first
    assert store.user_calls == []


async def test_an_overridden_dependency_does_not_keep_the_start_from_asking() -> None:
    """The override replaces what a route asks. A test that must not reach the store leaves the
    lifespan out, or stubs the store."""
    store = FakeStore()
    auth = BetterAuth(verifiers=[verifier(store)])
    app = FastAPI(lifespan=auth.lifespan)
    app.dependency_overrides[auth.current_session()] = lambda: None

    async with app.router.lifespan_context(app):
        assert len(store.session_calls) == 1


class Answering(FakeStore):
    """Gives `answer` for any token, or raises it."""

    def __init__(self, answer: Any) -> None:
        super().__init__()
        self._answer = answer

    async def fetch_session_by_token(self, token: str) -> StoredSession | None:
        await super().fetch_session_by_token(token)
        if isinstance(self._answer, Exception):
            raise self._answer
        return self._answer


@pytest.mark.parametrize(
    "answer",
    [
        None,
        stored_session("another-token"),
        "no record at all",
        SessionRevoked(reason="no such session"),
        InvalidCredential(reason="no such session"),
    ],
    ids=["a miss", "a session", "something else", "a revoked session", "a refusal"],
)
async def test_what_the_store_answers_is_not_judged(answer: Any) -> None:
    """A store may refuse a token it does not know with a `SessionError`: that is its answer."""
    store = Answering(answer)

    await verifier(store).prepare()

    assert len(store.session_calls) == 1


async def test_a_store_that_raises_stops_the_application(records: list[logging.LogRecord]) -> None:
    store = FakeStore(session_error=GoneError())
    auth = BetterAuth(verifiers=[verifier(store)])

    with pytest.raises(ConfigurationError) as caught:
        async with auth.lifespan(FastAPI()):
            raise AssertionError("the application started")  # pragma: no cover

    message = str(caught.value)
    assert "look a session up in its FakeStore during startup" in message
    assert "(GoneError, SQLSTATE 08006)" in message
    assert PLANTED not in message
    assert store.session_calls[0] not in message
    assert outage_lines(records) == []


@pytest.mark.parametrize("error", [None, GoneError()], ids=["answered", "raised"])
async def test_the_context_of_the_start_is_given_back(error: Exception | None) -> None:
    built = verifier(FakeStore(session_error=error))

    if error is None:
        await built.prepare()
    else:
        await refused(built)

    assert MADE_UP_LOOKUP.get() is None


async def test_neither_the_token_nor_the_store_s_error_is_on_the_error_that_leaves() -> None:
    store = FakeStore(session_error=GoneError())

    left = await refused(verifier(store))

    for needle in (store.session_calls[0], PLANTED):
        assert holding(left, needle, ignore=[store]) == []
    kept = [
        f"{function_of(frame)}.{name}"
        for frame in traceback_frames(left)
        if is_library(frame)
        for name, value in frame.f_locals.items()
        if isinstance(value, BaseException) and value is not left
    ]
    assert kept == []


async def test_the_advice_is_true_of_a_store_that_would_answer_a_request() -> None:
    """One that needs a request, whose pool opens later, or whose pool is another loop's."""
    message = str(await refused(verifier(FakeStore(session_error=LookupError()))))

    assert message.endswith(
        "startup (LookupError). A request with a session cookie may be refused. Fix reachability,"
        " what the store's login may read, or what a store of your own needs before it can answer;"
        " or omit startup()/lifespan to leave it to the first request."
    )


async def test_a_refusal_of_the_store_s_own_is_named_by_class_only() -> None:
    left = await refused(verifier(Answering(AuthServiceUnavailable(reason=PLANTED))))

    assert "(AuthServiceUnavailable)" in str(left)
    assert PLANTED not in str(left)


@pytest.mark.parametrize("name", HOSTILE_NAMES.values(), ids=list(HOSTILE_NAMES))
async def test_a_class_name_is_written_as_a_label(name: str) -> None:
    hostile = type(name, (Answering,), {})(type(name, (Exception,), {})("x"))

    message = str(await refused(verifier(hostile)))

    assert "in its <redacted> during startup (<redacted>)" in message
    assert "forged" not in message


@pytest.mark.parametrize("kind", [ConfigurationError, BetterAuthError])
async def test_a_fault_the_store_names_itself_goes_through_as_it_is(
    kind: type[BetterAuthError],
) -> None:
    fault = kind("the table is not there")

    with pytest.raises(kind) as caught:
        await verifier(FakeStore(session_error=fault)).prepare()

    assert caught.value is fault


async def test_a_memory_failure_leaves_as_itself_and_not_as_advice_about_the_store() -> None:
    failure = MemoryError()

    with pytest.raises(MemoryError) as caught:
        await verifier(FakeStore(session_error=failure)).prepare()

    assert caught.value is failure
    left_by = [function_of(each) for each in traceback_frames(failure) if is_library(each)]
    assert left_by == ["cookie_verifier.py:prepare"]


async def test_a_failed_start_counts_in_no_outage_and_leaves_the_line_to_the_first_request(
    records: list[logging.LogRecord],
) -> None:
    """An application may catch the error and serve anyway: its log then says what it always did."""
    auth = BetterAuth(verifiers=[verifier(FakeStore(session_error=GoneError()))])

    with pytest.raises(ConfigurationError):
        await auth.startup()

    assert outage_lines(records) == []
    assert auth._watched[0][1].version == 0  # pyright: ignore[reportPrivateUsage]
    for _ in range(2):
        assert (await ask(auth.current_session(), COOKIE)).status == 401
    (line,) = outage_lines(records)
    assert "GoneError, SQLSTATE 08006" in line


# ---------------------------------------------------------------- the SQL stores

SQL_CASES = [("async", "asyncio"), ("sync", "asyncio"), ("sync", "trio")]
"""aiosqlite is an asyncio driver, so the async store has no trio leg."""


@pytest.fixture(params=SQL_CASES, ids="-".join)
def sql_case(request: pytest.FixtureRequest) -> tuple[str, str]:
    return request.param


class OnSql:
    """Every case on both SQL stores, and the synchronous one on both backends."""

    @pytest.fixture
    def anyio_backend(self, sql_case: tuple[str, str]) -> str:
        return sql_case[1]

    @pytest.fixture
    async def build(
        self, sql_case: tuple[str, str], tmp_path: pathlib.Path
    ) -> AsyncIterator[StoreFixture]:
        fixture = StoreFixture(tmp_path, sql_case[0])
        yield fixture
        await fixture.aclose()


class Wrapped:
    """A store of the application's own in front of one of ours."""

    def __init__(self, inner: Any, *, bare_thread: bool = False) -> None:
        self._inner = inner
        self._bare_thread = bare_thread

    async def fetch_session_by_token(self, token: str) -> StoredSession | None:
        if not self._bare_thread:
            return await self._inner.fetch_session_by_token(token)
        nothing = contextvars.Context()
        task = nothing.run(asyncio.ensure_future, self._inner.fetch_session_by_token(token))
        return await task

    async def fetch_user_by_id(self, user_id: str) -> StoredUser | None:
        return await self._inner.fetch_user_by_id(user_id)


class TestASqlStore(OnSql):
    async def test_it_reads_the_schema_and_makes_the_lookup_a_request_makes(
        self, build: StoreFixture, records: list[logging.LogRecord]
    ) -> None:
        store, sent = build()
        auth = BetterAuth(verifiers=[verifier(store)])

        await auth.startup()

        lookup = [line for line in sent.statements if "JOIN" in line]
        assert len(lookup) == 1
        assert sent.verbs <= {"SELECT", "PRAGMA"}
        assert TOKEN not in repr(sent.parameters)
        before = len(sent.statements)
        assert (await ask(auth.current_session(), COOKIE)).status == 200
        assert sent.statements[before:] == lookup, "the schema was read at the start"
        assert outage_lines(records) == []

    async def test_a_schema_the_store_cannot_read_is_the_error_connect_raises(
        self, build: StoreFixture
    ) -> None:
        store, _ = build(session_table="sessions", store_options={"session_table": "session"})
        with pytest.raises(ConfigurationError) as connecting:
            await store.connect()

        with pytest.raises(ConfigurationError) as starting:
            await verifier(store).prepare()

        assert str(starting.value) == str(connecting.value)

    @pytest.mark.parametrize("connected", [True, False], ids=["connected", "not connected"])
    async def test_a_database_that_refuses_is_named_by_its_driver_s_error(
        self,
        build: StoreFixture,
        connected: bool,
        monkeypatch: pytest.MonkeyPatch,
        records: list[logging.LogRecord],
    ) -> None:
        """A role without the grant passes `connect()` and fails the lookup; without `connect()`
        the same fault can come from the schema read."""
        store, _ = build()
        if connected:
            await store.connect()
        fault = DriverFault(build.engines[-1], monkeypatch)
        fault.error = DeniedError

        left = await refused(verifier(store))

        message = str(left)
        assert f"look a session up in its {type(store).__name__} during startup" in message
        assert "(DeniedError, SQLSTATE 42501)" in message
        assert "permission denied" not in message
        assert outage_lines(records) == []
        for needle in ("permission denied", TOKEN):
            found = holding(left, needle, ignore=[store, build.engines[-1]])
            assert found == []

    async def test_the_store_s_own_line_is_still_to_come_after_a_failed_start(
        self,
        build: StoreFixture,
        monkeypatch: pytest.MonkeyPatch,
        records: list[logging.LogRecord],
    ) -> None:
        store, _ = build()
        await store.connect()
        DriverFault(build.engines[-1], monkeypatch).error = DeniedError
        auth = BetterAuth(verifiers=[verifier(store)])

        with pytest.raises(ConfigurationError):
            await auth.startup()
        assert outage_lines(records) == []
        for _ in range(2):
            await ask(auth.current_session(), COOKIE)

        assert len(outage_lines(records)) == 1

    async def test_a_start_after_a_failed_one_succeeds_once_the_database_answers(
        self, build: StoreFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store, _ = build()
        fault = DriverFault(build.engines[-1], monkeypatch)
        built = verifier(store)
        fault.error = DeniedError
        await refused(built)
        fault.error = None

        await built.prepare()

    async def test_two_starts_at_once_read_the_schema_once(self, build: StoreFixture) -> None:
        store, sent = build()
        built = verifier(store)

        with anyio.fail_after(GUARD):
            async with anyio.create_task_group() as group:
                group.start_soon(built.prepare)
                group.start_soon(built.prepare)

        assert len([line for line in sent.statements if "JOIN" in line]) == 2
        columns = [line for line in sent.statements if 'table_xinfo("session")' in line]
        assert len(columns) == 1, sent.statements

    async def test_a_store_in_front_of_ours_has_the_driver_s_error_named_too(
        self,
        build: StoreFixture,
        monkeypatch: pytest.MonkeyPatch,
        records: list[logging.LogRecord],
    ) -> None:
        store, _ = build()
        await store.connect()
        DriverFault(build.engines[-1], monkeypatch).error = DeniedError

        message = str(await refused(verifier(Wrapped(store))))

        assert "in its Wrapped during startup (DeniedError, SQLSTATE 42501)" in message
        assert outage_lines(records) == []

    async def test_only_the_made_up_lookup_is_kept_out_of_the_log(
        self,
        build: StoreFixture,
        monkeypatch: pytest.MonkeyPatch,
        records: list[logging.LogRecord],
    ) -> None:
        """What a store starts during the lookup, a refresher say, inherits the lookup's context and
        can outlive the start. An outage it meets for another token is said as ever."""
        store, _ = build()
        await store.connect()
        DriverFault(build.engines[-1], monkeypatch).error = DeniedError

        class AsksForAnother(Wrapped):
            async def fetch_session_by_token(self, token: str) -> StoredSession | None:
                with pytest.raises(AuthServiceUnavailable):
                    await store.fetch_session_by_token(TOKEN)
                return None

        await verifier(AsksForAnother(store)).prepare()

        assert len(outage_lines(records)) == 1

    async def test_a_store_of_a_class_of_one_s_own_is_asked_through_its_own_lookup(
        self, build: StoreFixture
    ) -> None:
        store, sent = build()
        asked: list[str] = []

        async def cached(token: str) -> StoredSession | None:
            asked.append(token)
            return None

        vars(store)["fetch_session_by_token"] = cached

        await verifier(store).prepare()

        assert len(asked) == 1
        assert sent.statements == []


@pytest.mark.parametrize("anyio_backend", ["asyncio"])
async def test_a_lookup_moved_out_of_the_start_s_context_still_stops_the_application(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, records: list[logging.LogRecord]
) -> None:
    """Then the store cannot know whose lookup it is: it writes its line, and the error names its
    refusal instead of the driver's."""
    build = StoreFixture(tmp_path, "sync")
    store, _ = build()
    await store.connect()
    DriverFault(build.engines[-1], monkeypatch).error = DeniedError

    message = str(await refused(verifier(Wrapped(store, bare_thread=True))))

    assert "in its Wrapped during startup (AuthServiceUnavailable)" in message
    assert len(outage_lines(records)) == 1
    await build.aclose()


# ---------------------------------------------------------------- the Redis store


class Refusing(RecordingRedis):
    """A Redis whose user may not read the keys `refuses` picks."""

    def __init__(self, refuses: Callable[[str], bool]) -> None:
        super().__init__()
        self._refuses = refuses

    async def get(self, name: str) -> bytes | None:
        found = await super().get(name)
        if self._refuses(name):
            raise GoneError
        return found


@pytest.mark.parametrize("prefix", ["", "better-auth:"], ids=["no prefix", "a prefix"])
async def test_a_redis_store_is_asked_for_both_of_its_keys(prefix: str) -> None:
    client = RecordingRedis()

    await verifier(RedisSessionStore(client=client, key_prefix=prefix)).prepare()

    assert client.commands == {"get"}
    session, watermark = [name for _, (name,) in client.calls]
    assert MADE_UP.fullmatch(session.removeprefix(prefix))
    assert session.startswith(prefix)
    assert watermark.startswith(f"{prefix}{WATERMARK}")
    assert MADE_UP.fullmatch(watermark.removeprefix(f"{prefix}{WATERMARK}"))


@pytest.mark.parametrize("which", ["session", "revocation time"])
async def test_a_redis_that_refuses_either_key_stops_the_application(
    which: str, records: list[logging.LogRecord]
) -> None:
    client = Refusing(lambda name: (WATERMARK in name) == (which == "revocation time"))

    left = await refused(verifier(RedisSessionStore(client=client)))

    said = {
        "session": "could not look a session up in its RedisSessionStore",
        "revocation time": f"could not read a revocation time ({WATERMARK}<userId>) in its Redis",
    }
    assert said[which] in str(left)
    assert "(GoneError, SQLSTATE 08006)" in str(left)
    assert outage_lines(records) == []
    asked = [name.removeprefix(WATERMARK) for _, (name,) in client.calls]
    for needle in (*asked, PLANTED):
        assert holding(left, needle, ignore=[client]) == []


@pytest.mark.parametrize("where", ["a subclass", "the instance", "the class"])
async def test_a_redis_store_with_a_lookup_of_its_own_is_asked_through_that_alone(
    where: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It may not read the second key at all, and its user may rightly be refused it. A test that
    puts a stub in the lookup's place has no server for the second key either."""
    asked: list[str] = []

    class SessionsOnly(RedisSessionStore):
        async def fetch_session_by_token(self, token: str) -> StoredSession | None:
            asked.append(token)
            return None

    client = Refusing(lambda name: True)
    store = (SessionsOnly if where == "a subclass" else RedisSessionStore)(client=client)
    if where == "the instance":
        monkeypatch.setattr(store, "fetch_session_by_token", FakeStore().fetch_session_by_token)
    if where == "the class":
        own = SessionsOnly.fetch_session_by_token
        monkeypatch.setattr(RedisSessionStore, "fetch_session_by_token", own)

    await verifier(store).prepare()

    assert client.calls == []
    assert len(asked) == (0 if where == "the instance" else 1)


async def test_a_store_that_lends_our_redis_lookup_is_asked_for_both_keys_where_they_are() -> None:
    client = RecordingRedis()

    class Lends(FakeStore):
        def __init__(self) -> None:
            super().__init__()
            self.fetch_session_by_token = RedisSessionStore(client=client).fetch_session_by_token

    await verifier(Lends()).prepare()

    assert len(client.calls) == 2


async def test_a_redis_store_that_gives_its_client_through_a_property_is_asked_for_both() -> None:
    """One built on first use, or one for each tenant. Its requests read it the same way."""
    client = RecordingRedis()

    class Lazy(RedisSessionStore):
        @property
        def _client(self) -> Any:
            return client

        @_client.setter
        def _client(self, value: Any) -> None:  # pyright: ignore[reportIncompatibleVariableOverride]
            """What the constructor was given is not kept."""

    await verifier(Lazy(client=RecordingRedis())).prepare()

    assert len(client.calls) == 2


async def test_a_callable_that_only_looks_like_our_lookup_is_no_fault() -> None:
    class Bare:
        def __init__(self) -> None:
            self.__func__ = RedisSessionStore.fetch_session_by_token

        async def __call__(self, token: str) -> StoredSession | None:
            return None

    store = FakeStore()
    vars(store)["fetch_session_by_token"] = Bare()

    await verifier(store).prepare()


# ---------------------------------------------------------------- a store that never answers


async def test_a_store_that_never_answers_stops_the_application_at_the_limit(
    monkeypatch: pytest.MonkeyPatch, records: list[logging.LogRecord]
) -> None:
    monkeypatch.setattr(store_proof, "START_UP_LIMIT", 0.02)

    for lookup_timeout in (None, 0.01):
        with anyio.fail_after(GUARD):
            left = await refused(verifier(hung_store(), lookup_timeout=lookup_timeout))
        assert "(LookupDeadlineExceeded: no answer within 0.02 seconds)" in str(left)
    assert outage_lines(records) == []


class Late(ScriptedStore):
    """Ends after the limit: it swallows the cancellation, or blocks the loop so that none comes."""

    def __init__(self, end: Any, *, blocks: bool) -> None:
        super().__init__()
        self._end = end
        self._blocks = blocks

    async def fetch_session_by_token(self, token: str) -> StoredSession | None:
        self.session_calls += 1
        if self._blocks:
            time.sleep(0.04)  # noqa: ASYNC251 - what a driver does that is not asynchronous
        else:
            with contextlib.suppress(anyio.get_cancelled_exc_class()):
                await anyio.sleep_forever()
        if isinstance(self._end, Exception):
            raise self._end
        return self._end


@pytest.mark.parametrize("blocks", [False, True], ids=["swallows", "blocks"])
@pytest.mark.parametrize(
    "end",
    [None, stored_session("x"), SessionRevoked(reason="x"), GoneError()],
    ids=["a miss", "a session", "a refusal", "an error"],
)
async def test_what_comes_after_the_limit_is_no_answer(
    end: Any, blocks: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As for a request: whatever the store ends with, it did not answer in time."""
    monkeypatch.setattr(store_proof, "START_UP_LIMIT", 0.02)

    with anyio.fail_after(GUARD):
        left = await refused(verifier(Late(end, blocks=blocks), lookup_timeout=None))

    assert "could not look a session up in its Late during startup" in str(left)
    assert "(LookupDeadlineExceeded: no answer within 0.02 seconds)" in str(left)


async def test_a_fault_the_store_names_itself_goes_through_however_late(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(store_proof, "START_UP_LIMIT", 0.02)
    fault = ConfigurationError("the table is not there")

    with pytest.raises(ConfigurationError) as caught:
        await verifier(Late(fault, blocks=True), lookup_timeout=None).prepare()

    assert caught.value is fault


async def test_a_second_key_that_comes_after_the_limit_is_named_as_that_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(store_proof, "START_UP_LIMIT", 0.02)

    class SlowSecond(RecordingRedis):
        async def get(self, name: str) -> bytes | None:
            if WATERMARK in name:
                time.sleep(0.04)  # noqa: ASYNC251
            return await super().get(name)

    left = await refused(verifier(RedisSessionStore(client=SlowSecond()), lookup_timeout=None))

    assert "could not read a revocation time" in str(left)
    assert "(LookupDeadlineExceeded: no answer within 0.02 seconds)" in str(left)


async def test_the_limit_of_a_request_is_not_the_limit_of_the_start() -> None:
    """A start opens the connection and reads the schema; the lookups after it do not."""

    class SlowToWake(ScriptedStore):
        async def fetch_session_by_token(self, token: str) -> StoredSession | None:
            await anyio.sleep(0.05)
            return await super().fetch_session_by_token(token)

    store = SlowToWake()

    await verifier(store, lookup_timeout=0.001).prepare()

    assert store.completed == 1


@pytest.mark.parametrize(
    ("lookup_timeout", "limit"), [(None, 30.0), (5.0, 30.0), (90.0, 90.0)], ids=str
)
async def test_the_limit_is_thirty_seconds_or_a_longer_lookup_timeout(
    lookup_timeout: float | None, limit: float
) -> None:
    store = ScriptedStore()
    before = anyio.current_time()

    await verifier(store, lookup_timeout=lookup_timeout).prepare()

    (deadline,) = store.deadlines
    assert before + limit <= deadline <= anyio.current_time() + limit


async def test_a_driver_that_blocks_its_thread_does_not_hold_the_start(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, records: list[logging.LogRecord]
) -> None:
    """The start fails at the limit. The thread cannot be interrupted, and gives its slot back when
    the database answers."""
    monkeypatch.setattr(store_proof, "START_UP_LIMIT", 0.05)
    build = StoreFixture(tmp_path, "sync")
    store, _ = build()
    assert isinstance(store, SyncStoreAdapter)
    engine: Any = build.engines[-1]
    gate = DriverGate(engine, monkeypatch)

    with anyio.fail_after(GUARD):
        left = await refused(verifier(store, lookup_timeout=None))

    assert "in its SyncStoreAdapter during startup (LookupDeadlineExceeded" in str(left)
    gate.release.set()
    await every_slot_returned(store)
    assert outage_lines(records) == []
    await build.aclose()


async def test_a_cancelled_start_is_a_cancellation_and_the_next_one_works() -> None:
    store = hung_store()
    built = verifier(store)

    with anyio.fail_after(GUARD):
        async with anyio.create_task_group() as group:
            group.start_soon(built.prepare)
            await until(lambda: store.session_calls == 1)
            group.cancel_scope.cancel()
    store.hang_session = False

    await built.prepare()

    assert store.completed == 1


# ---------------------------------------------------------------- more than one verifier


async def test_the_first_fault_stops_in_declared_order() -> None:
    def cookie() -> tuple[CookieVerifier, FakeStore]:
        store = FakeStore(session_error=GoneError())
        return CookieVerifier(secret=SECRET, store=store, csrf=NO_CSRF), store

    def remote() -> tuple[Any, ScriptedTransport]:
        transport = ScriptedTransport(Reply(b"", status=404))
        return RemoteVerifier(
            base_url=ORIGIN, transport=transport, csrf=NO_CSRF, cookie_name="x"
        ), transport

    first, store = cookie()
    second, transport = remote()
    with pytest.raises(ConfigurationError, match="FakeStore"):
        await BetterAuth(verifiers=[first, second]).startup()
    assert transport.calls == 0

    first, store = cookie()
    second, transport = remote()
    with pytest.raises(ConfigurationError, match="404"):
        await BetterAuth(verifiers=[second, first]).startup()
    assert store.session_calls == []


async def test_a_healthy_store_does_not_hide_a_wrong_key_set_behind_it() -> None:
    store = FakeStore()
    transport = ScriptedTransport(Reply(b"", status=404))
    bearer = JwtVerifier(base_url=ORIGIN, transport=transport)

    with pytest.raises(ConfigurationError, match="answered 404"):
        await BetterAuth(verifiers=[verifier(store), bearer]).startup()

    assert len(store.session_calls) == 1


# ---------------------------------------------------------------- two event loops


@pytest.mark.parametrize("flavour", FLAVOURS)
def test_start_up_in_one_loop_serves_a_request_in_the_next(
    flavour: str, tmp_path: pathlib.Path
) -> None:
    """Of this library: no lock, limiter or task it keeps belongs to the first loop. What a driver
    keeps in its pool is the driver's: `docs/stores.md` says to start up where the server runs."""
    build = StoreFixture(tmp_path, flavour)
    store, sent = build()
    auth = BetterAuth(verifiers=[verifier(store)])

    async def served() -> int:
        try:
            return (await ask(auth.current_session(), COOKIE)).status
        finally:
            await build.aclose()

    asyncio.run(auth.startup())
    assert any("JOIN" in line for line in sent.statements), "the first loop made the lookup"

    assert asyncio.run(served()) == 200
