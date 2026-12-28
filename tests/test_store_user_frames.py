"""The user a shipped store read leaves no frame of the store when its lookup fails afterwards.

The stores already drop the session token from every frame a failure leaves through (D-094,
`test_store_refusal_frames.py`). The user row travels beside the token as far as the record, and
there the two part: the user is promoted on its own (`user_from`, `parse_stored_user`) and kept by
the frame that built it. These rows make a lookup fail after the user was read where
`test_store_report_frames.py` (a line interrupted while it is written, on the lookup by token) does
not reach: the by-id lookup's own line, the connection's close failing once the rows are read,
and, for Redis, the revocation watermark's read failing or being cancelled after the stored
document (and its user) was parsed. Each row's seed carries `tests/user_half.py`'s two needles,
and the walk asserts no library frame holds either, nor the session token.

Every row first pins what it is about: the exception's type, and the store frame it was raised
through. The SQL rows run on both SQL flavours and, for the sync adapter, on both backends; the
Redis rows on both backends.
"""

from __future__ import annotations

import pathlib
from collections.abc import AsyncIterator, Callable
from typing import Any

import anyio
import pytest
from sqlalchemy.engine import Connection
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncConnection

from fastapi_better_auth import AuthServiceUnavailable, RedisSessionStore
from tests.deadlines import abandoned_once_inside
from tests.emit_frames import library_frames, library_locals
from tests.log_hygiene import interrupted_log
from tests.refusal_frames import RAISED, holding
from tests.stores import (
    TOKEN,
    USER_ID,
    USER_ROW,
    DeniedError,
    RecordingRedis,
    StoreFixture,
    stored,
    wire_user,
)
from tests.test_store_refusal_frames import CASES, Caught
from tests.user_half import USER_FIELDS, carries_the_user, library_holders, outside_holders

NEEDLED_USER_ROW = {**USER_ROW, **USER_FIELDS}
"""The seeded user row, carrying both needles. The shared seed is left as it is."""


@pytest.fixture(params=list(CASES))
def case(request: pytest.FixtureRequest) -> str:
    value = request.param
    assert isinstance(value, str)
    return value


@pytest.fixture
def anyio_backend(case: str) -> str:
    return CASES[case][1]


@pytest.fixture
def flavour(case: str) -> str:
    return CASES[case][0]


@pytest.fixture
async def build(tmp_path: pathlib.Path, flavour: str) -> AsyncIterator[StoreFixture]:
    fixture = StoreFixture(tmp_path, flavour)
    yield fixture
    await fixture.aclose()


NO_HOLDER: dict[str, list[str]] = {"library": [], "outside": []}


def user_holders(exc: BaseException, ignore: list[object] | None = None) -> dict[str, list[str]]:
    """Library holders of the user needles, and every other holder: a library frame reached only
    through an exception a local keeps is not in `library_holders`' set, and is seen here."""
    return {
        "library": library_holders(exc, ignore or []),
        "outside": outside_holders(exc, ignore or []),
    }


def id_holders(exc: BaseException, user_id: str) -> list[str]:
    """Library holders of the user's id as the row stores it."""
    owned = library_locals(exc)
    return [where for where in holding(exc, user_id) if where in owned]


def token_holders(exc: BaseException, ignore: list[object] | None = None) -> list[str]:
    """Library holders of the session token: the stop rule's credential check, on every row."""
    owned = library_locals(exc)
    return [
        where
        for where in holding(exc, TOKEN, ignore=ignore or [])
        if where in owned or where.startswith(RAISED)
    ]


# ---------------------------------------------------------------- the SQL stores


def seeded(build: StoreFixture, **user: Any) -> Any:
    store, _ = build(None, users=({**NEEDLED_USER_ROW, **user},))
    return store


async def looked_up(store: Any, by_id: bool) -> object:
    if by_id:
        return await store.fetch_user_by_id(USER_ID)
    return await store.fetch_session_by_token(TOKEN)


@pytest.mark.anyio
async def test_the_seed_reaches_the_store_s_frames_with_both_needles(build: StoreFixture) -> None:
    """The rows below are about a user the store read: here it is read, needles and all."""
    store = seeded(build)

    record = await store.fetch_session_by_token(TOKEN)
    user = await store.fetch_user_by_id(USER_ID)

    assert record is not None
    assert (carries_the_user(record.user), carries_the_user(user)) == (True, True)


@pytest.mark.anyio
async def test_an_interrupted_line_in_the_by_id_lookup_leaves_the_user_in_no_store_frame(
    build: StoreFixture,
) -> None:
    """`fetch_user_by_id`'s own rows, refused for a `banned` that is not a boolean: the lookup by
    token is `test_store_report_frames.py`'s."""
    store = seeded(build, banned=2)

    with interrupted_log(), pytest.raises(KeyboardInterrupt) as caught:
        await store.fetch_user_by_id(USER_ID)

    assert "sqlalchemy_store.py:fetch_user_by_id" in library_frames(caught.value)
    assert "sqlalchemy_core.py:user_from" in library_frames(caught.value)
    assert user_holders(caught.value) == NO_HOLDER
    assert id_holders(caught.value, USER_ID) == []
    assert token_holders(caught.value) == []


IDENTITY_REFUSED = "different user than the id it was found under"


@pytest.mark.anyio
async def test_a_user_found_under_another_id_leaves_the_user_in_no_store_frame(
    build: StoreFixture, caplog: pytest.LogCaptureFixture
) -> None:
    """`check_identity`: a case-insensitive id column answers the row of the upper-cased id for
    the lower-cased one, and `user_from` refuses it. First the refusal itself, under a working
    log; then the same line interrupted, the user's row bound in the store's frames."""
    assert USER_ID != USER_ID.upper()
    build_types = {"user_types": {"id": "TEXT NOT NULL PRIMARY KEY COLLATE NOCASE"}}
    store, _ = build(None, users=({**NEEDLED_USER_ROW, "id": USER_ID.upper()},), **build_types)

    with caplog.at_level("WARNING", logger="fastapi_better_auth"):
        assert await store.fetch_user_by_id(USER_ID) is None
    records = list(caplog.records)
    assert any(IDENTITY_REFUSED in record.getMessage() for record in records)
    # The walk reads this frame's locals, and `caplog` leads it through the whole pytest session.
    del caplog
    with interrupted_log(), pytest.raises(KeyboardInterrupt) as caught:
        await store.fetch_user_by_id(USER_ID)

    assert "sqlalchemy_core.py:user_from" in library_frames(caught.value)
    assert user_holders(caught.value) == NO_HOLDER
    assert id_holders(caught.value, USER_ID.upper()) == []
    assert token_holders(caught.value) == []


@pytest.fixture
def close_fails(flavour: str, monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    """How to make every connection's close fail once it has closed: after the rows were read."""

    def failure() -> OperationalError:
        return OperationalError("ROLLBACK", None, DeniedError("the server went away"))

    def install() -> None:
        if flavour == "async":
            original_async = AsyncConnection.close

            async def closed_then_failed(self: AsyncConnection) -> None:
                await original_async(self)
                raise failure()

            monkeypatch.setattr(AsyncConnection, "close", closed_then_failed)
            return
        original = Connection.close

        def closed_then_failed_sync(self: Connection) -> None:
            original(self)
            raise failure()

        monkeypatch.setattr(Connection, "close", closed_then_failed_sync)

    return install


@pytest.mark.anyio
@pytest.mark.parametrize("by_id", [False, True], ids=["by token", "by id"])
async def test_an_outage_at_close_after_the_rows_were_read_leaves_the_user_in_no_frame(
    build: StoreFixture, close_fails: Callable[[], None], by_id: bool
) -> None:
    """A guard, and no proof of a drop this package made: the close fails inside `_queried`
    (async) or the worker's call (sync), before any frame on the refusal's traceback has bound
    the rows, and the driver's error is not chained to the refusal. Undoing `fetch_user_by_id`'s
    drop of `found` leaves this row green (measured); it would fail if a change bound the rows
    above the close, or chained the driver's error back on."""
    store = seeded(build)
    await store.connect()
    close_fails()

    with pytest.raises(AuthServiceUnavailable) as caught:
        await looked_up(store, by_id)

    assert "session store lookup could not complete" in caught.value.reason
    assert user_holders(caught.value) == NO_HOLDER
    assert token_holders(caught.value) == []


# ---------------------------------------------------------------- RedisSessionStore


class WatermarkFails(RecordingRedis):
    """Answers the session document, then fails the revocation watermark's read."""

    async def get(self, name: str) -> bytes | None:
        if name.startswith("revoked-sessions-before-"):
            raise ConnectionError("redis went away mid-read")
        return await super().get(name)


class WatermarkHangs(RecordingRedis):
    """Answers the session document, then never answers the watermark's read."""

    def __init__(self, values: dict[str, str]) -> None:
        super().__init__(values)
        self.arrived = anyio.Event()

    async def get(self, name: str) -> bytes | None:
        if name.startswith("revoked-sessions-before-"):
            self.arrived.set()
            await anyio.sleep_forever()
        return await super().get(name)


def _needled_user(**overrides: Any) -> dict[str, Any]:
    return wire_user(**USER_FIELDS, **overrides)


class TestRedisStore:
    """After the document (and its user) was parsed: the watermark read. A line that is
    interrupted is `test_store_report_frames.py`'s."""

    @pytest.fixture(params=["asyncio", "trio"])
    def anyio_backend(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    def test_the_stored_document_carries_the_user(self) -> None:
        assert carries_the_user(stored(user=_needled_user()))

    @pytest.mark.anyio
    async def test_a_failed_watermark_read_leaves_the_user_in_no_store_frame(self) -> None:
        client = WatermarkFails({TOKEN: stored(user=_needled_user())})
        store = RedisSessionStore(client=client)

        with pytest.raises(ConnectionError) as caught:
            await store.fetch_session_by_token(TOKEN)

        assert "redis_store.py:_unless_revoked" in library_frames(caught.value)
        assert user_holders(caught.value, [client]) == NO_HOLDER
        assert token_holders(caught.value, [client]) == []

    @pytest.mark.anyio
    async def test_a_cancelled_watermark_read_leaves_the_user_in_no_store_frame(self) -> None:
        client = WatermarkHangs({TOKEN: stored(user=_needled_user())})
        store = RedisSessionStore(client=client)
        caught = Caught()

        await abandoned_once_inside(
            client.arrived.wait, caught.around(lambda: store.fetch_session_by_token(TOKEN))
        )

        assert caught.error is not None
        assert "redis_store.py:_unless_revoked" in library_frames(caught.error)
        assert user_holders(caught.error, [client]) == NO_HOLDER
        assert token_holders(caught.error, [client]) == []
