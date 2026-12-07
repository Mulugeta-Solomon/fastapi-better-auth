"""A store's warning that raises leaves no token in the frames it raises through.

A store that refuses a stored record says so through `stores/diagnostics.py::unusable`, handing
it the token (or the Redis key built from it) to fingerprint. `logging` does not contain a
logger-level filter that raises (`tests.log_hygiene.broken_log_filter`), so a deployment's broken
filter turns that warning into an exception which propagates out of the lookup, through
`unusable` and every store frame above it - each holding the token, the key, the row or the stored
document as it does so. A reporter that captures frame locals would read them there.

Every row plants one record the store refuses, under a broken filter, and walks what propagates
with `tests/emit_frames.py`. It first pins that the filter's own exception came out of the
expected frame, so a row cannot pass because nothing was logged. The SQL rows run on both
flavours (the async store on asyncio alone, as in `test_store_refusal_frames.py`); the Redis rows
on both backends.
"""

from __future__ import annotations

import json
import pathlib
from collections.abc import AsyncIterator, Mapping
from typing import Any, cast

import pytest

from fastapi_better_auth import RedisSessionStore
from tests.emit_frames import Emitted, Looking, walked
from tests.log_hygiene import broken_log_filter
from tests.stores import (
    SESSION_ROW,
    TOKEN,
    USER_ID,
    USER_ROW,
    RecordingRedis,
    StoreFixture,
    stored,
    wire_session,
    wire_user,
)
from tests.user_half import USER_FIELDS, carries_the_user, library_holders, outside_holders

BROKEN = "a deployment's log filter is broken"
"""What `tests.log_hygiene`'s broken filter raises; pinned so a row knows the warning raised."""

CLEAN = {"held": (), "shown": ()}

CASES = {
    "async-asyncio": ("async", "asyncio"),
    "sync-asyncio": ("sync", "asyncio"),
    "sync-trio": ("sync", "trio"),
}

SQL_RECORDS: Mapping[str, tuple[str, dict[str, Any]]] = {
    "two rows for one token": (
        "sqlalchemy_core.py:_only",
        {"unique_token": False, "sessions": (SESSION_ROW, {**SESSION_ROW, "id": "second-row"})},
    ),
    "an unreadable expiry": (
        "sqlalchemy_core.py:session_from",
        {
            "relax_session_columns": ("expiresAt",),
            "sessions": ({**SESSION_ROW, "expiresAt": None},),
        },
    ),
    "a banned flag that is not a boolean": (
        "sqlalchemy_core.py:user_from",
        {"users": ({**USER_ROW, "banned": 7},)},
    ),
}
"""Each planted record, the function whose `unusable` call refuses it, and the schema keywords."""

WATERMARK_KEY = f"revoked-sessions-before-{USER_ID}"
OTHER_TOKEN = "another-session-token-0123456789"
"""The token a planted value names instead of the one it sits under: a live credential too."""

REDIS_RECORDS: Mapping[str, tuple[str, dict[str, str]]] = {
    "a value that is not JSON": ("redis_store.py:_document", {TOKEN: "not json"}),
    "a JSON value that is not an object": (
        "redis_store.py:_document",
        {TOKEN: json.dumps([TOKEN])},
    ),
    "a value naming another token": (
        "redis_store.py:_record",
        {TOKEN: stored(session=wire_session(token=OTHER_TOKEN))},
    ),
    "an unreadable expiry": (
        "session_document.py:parse_session_document",
        {TOKEN: stored(session=wire_session(expiresAt="soon"))},
    ),
    "a banned flag that is not a boolean": (
        "session_document.py:parse_stored_user",
        {TOKEN: stored(user=wire_user(banned="yes"))},
    ),
    "an unreadable revocation watermark": (
        "revocation.py:judge",
        {TOKEN: stored(), WATERMARK_KEY: "soon"},
    ),
}
"""The same for the Redis store: the frame that refuses, and what the client answers."""


NO_USER = {
    "a value that is not JSON": "the value is refused before it is parsed, so it holds no user",
    "a JSON value that is not an object": "a JSON array holds no `{session, user}` document",
}
"""The planted records that carry no user, each saying why (`tests/user_half.py`)."""


def in_library(seen: Emitted) -> dict[str, tuple[str, ...]]:
    return {"held": seen.held_in_library, "shown": seen.shown.in_library}


def needled_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    """`schema`, every user row it seeds (the shared seed when it names none) carrying both."""
    users = schema.get("users", (USER_ROW,))
    return {**schema, "users": tuple({**user, **USER_FIELDS} for user in users)}


def needled_values(values: Mapping[str, str]) -> dict[str, str]:
    """`values`, the user half of every stored `{session, user}` document carrying both needles."""
    return {key: _needled_document(value) for key, value in values.items()}


def _needled_document(value: str) -> str:
    try:
        document: object = json.loads(value)
    except ValueError:
        return value
    if not isinstance(document, dict):
        return value
    held = cast("dict[str, Any]", document)
    user: object = held.get("user")
    if not isinstance(user, dict):
        return value
    return json.dumps({**held, "user": {**cast("dict[str, Any]", user), **USER_FIELDS}})


async def failed_report(store: Any) -> BaseException:
    with broken_log_filter(), pytest.raises(RuntimeError) as caught:
        await store.fetch_session_by_token(TOKEN)
    return caught.value


# ---------------------------------------------------------------- the SQL stores


class TestSqlStores:
    @pytest.fixture(params=list(CASES))
    def case(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    @pytest.fixture
    def anyio_backend(self, case: str) -> str:
        return CASES[case][1]

    @pytest.fixture
    async def build(self, tmp_path: pathlib.Path, case: str) -> AsyncIterator[StoreFixture]:
        fixture = StoreFixture(tmp_path, CASES[case][0])
        yield fixture
        await fixture.aclose()

    @pytest.mark.anyio
    @pytest.mark.parametrize("planted", list(SQL_RECORDS))
    async def test_a_raising_warning_leaves_the_token_in_no_store_frame(
        self, build: StoreFixture, planted: str
    ) -> None:
        refusing, schema = SQL_RECORDS[planted]
        store, _ = build(**schema)
        await store.connect()

        error = await failed_report(store)

        seen = walked(error, Looking((TOKEN,)))
        assert str(error) == BROKEN
        assert "diagnostics.py:unusable" in seen.library_frames
        assert refusing in seen.library_frames
        assert in_library(seen) == CLEAN

    @pytest.mark.anyio
    @pytest.mark.parametrize("planted", list(SQL_RECORDS))
    async def test_a_raising_warning_leaves_the_user_in_no_store_frame(
        self, build: StoreFixture, planted: str
    ) -> None:
        """The same records, the seeded user carrying `tests/user_half.py`'s needles. Walked
        with `library_holders`, which keeps a hit on an exception entered as well as on a local,
        and `outside_holders`, which sees a library frame reached only through an exception a
        local keeps (not in `library_holders`' set of frames) and every frame not this library's."""
        refusing, schema = SQL_RECORDS[planted]
        store, _ = build(**needled_schema(schema))
        await store.connect()

        error = await failed_report(store)

        assert str(error) == BROKEN
        assert refusing in walked(error, Looking(())).library_frames
        assert (library_holders(error), outside_holders(error)) == ([], [])


# ---------------------------------------------------------------- RedisSessionStore


class TestRedisStore:
    @pytest.fixture(params=["asyncio", "trio"])
    def anyio_backend(self, request: pytest.FixtureRequest) -> str:
        value = request.param
        assert isinstance(value, str)
        return value

    @pytest.mark.anyio
    @pytest.mark.parametrize("planted", list(REDIS_RECORDS))
    async def test_a_raising_warning_leaves_the_token_in_no_store_frame(self, planted: str) -> None:
        refusing, values = REDIS_RECORDS[planted]
        client = RecordingRedis(values)
        store = RedisSessionStore(client=client)

        error = await failed_report(store)

        # The fake holds the planted record by construction, and the store's frames reach it
        # through `self`: out of scope, as in `tests/refusal_frames.py`. The store is not.
        seen = walked(error, Looking((TOKEN, OTHER_TOKEN), (client,)))
        assert str(error) == BROKEN
        assert "diagnostics.py:unusable" in seen.library_frames
        assert refusing in seen.library_frames
        assert in_library(seen) == CLEAN

    @pytest.mark.parametrize("planted", list(REDIS_RECORDS))
    def test_every_planted_record_carries_the_user_or_says_why_not(self, planted: str) -> None:
        _refusing, values = REDIS_RECORDS[planted]
        carried = carries_the_user(needled_values(values)[TOKEN])

        assert carried is (planted not in NO_USER)

    @pytest.mark.anyio
    @pytest.mark.parametrize("planted", list(REDIS_RECORDS))
    async def test_a_raising_warning_leaves_the_user_in_no_store_frame(self, planted: str) -> None:
        refusing, values = REDIS_RECORDS[planted]
        client = RecordingRedis(needled_values(values))
        store = RedisSessionStore(client=client)

        error = await failed_report(store)

        assert str(error) == BROKEN
        assert refusing in walked(error, Looking(())).library_frames
        assert (library_holders(error, [client]), outside_holders(error, [client])) == ([], [])
