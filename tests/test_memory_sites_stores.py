"""The shipped stores: a memory failure beneath a lookup leaves with nothing beneath the lookup.

Driven as a custom verifier or an application calls a store directly. On a request the shipped
verifiers turn a store's failure into `AuthServiceUnavailable`, which their own suites pin.
`tests/memory_sites.py` has the plant and the checks.
"""

from __future__ import annotations

import pathlib
from collections.abc import AsyncIterator
from typing import Any

import pytest

from fastapi_better_auth import RedisSessionStore, SqlAlchemySessionStore, SyncStoreAdapter
from fastapi_better_auth._internal.stores import sqlalchemy_core
from tests.memory_sites import (
    ERRORS,
    EXPECTED_LINKS,
    OTHER_ERRORS,
    Plant,
    covers,
    frameless_from,
    left_by,
    link_kinds,
    raising_text,
    stack_kept,
)
from tests.stores import FLAVOURS, TOKEN, USER_ID, RecordingRedis, StoreFixture, stored

EMAIL = "seed@example.com"
"""The seeded user's own data: in a row, and in the stored document."""

SqlStore = SqlAlchemySessionStore | SyncStoreAdapter


@pytest.fixture(params=FLAVOURS)
async def sql(tmp_path: pathlib.Path, request: pytest.FixtureRequest) -> AsyncIterator[SqlStore]:
    fixture = StoreFixture(tmp_path, str(request.param))
    store, _log = fixture()
    yield store
    await fixture.aclose()


def site(name: str) -> str:
    return f"sqlalchemy_store.py:{name}"


# aiosqlite is an asyncio driver: the SQL rows have no trio leg.
on_asyncio = pytest.mark.parametrize("anyio_backend", ["asyncio"])


@covers(("sqlalchemy_store.py", "CoreStore.connect"))
@pytest.mark.anyio
@on_asyncio
@pytest.mark.parametrize("kind", list(ERRORS))
async def test_connect(sql: SqlStore, kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    monkeypatch.setattr(sql, "_ready", plant.coroutine_function())

    left = await left_by(sql.connect)

    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site("connect")) == []
    else:
        assert frameless_from(left, plant, site("connect")) == []


@covers(("sqlalchemy_store.py", "CoreStore.fetch_session_by_token"))
@pytest.mark.anyio
@on_asyncio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("beneath", ["_select", "session_from"])
async def test_fetch_session_by_token(
    sql: SqlStore, kind: str, beneath: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    plant = Plant(kind)
    if beneath == "_select":
        monkeypatch.setattr(sql, "_select", plant.coroutine_function())
    else:
        monkeypatch.setattr(sqlalchemy_core, "session_from", plant.function())

    left = await left_by(lambda: sql.fetch_session_by_token(TOKEN))

    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site("fetch_session_by_token")) == []
    else:
        assert frameless_from(left, plant, site("fetch_session_by_token"), [TOKEN, EMAIL]) == []


@pytest.mark.anyio
@on_asyncio
async def test_fetch_session_by_token_drops_the_token_its_own_line_holds(sql: SqlStore) -> None:
    plant = Plant("MemoryError")

    left = await left_by(lambda: sql.fetch_session_by_token(raising_text(TOKEN, plant)))

    assert frameless_from(left, plant, site("fetch_session_by_token"), [TOKEN]) == []


@covers(("sqlalchemy_store.py", "CoreStore.fetch_user_by_id"))
@pytest.mark.anyio
@on_asyncio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("beneath", ["_select", "user_from"])
async def test_fetch_user_by_id(
    sql: SqlStore, kind: str, beneath: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    plant = Plant(kind)
    if beneath == "_select":
        monkeypatch.setattr(sql, "_select", plant.coroutine_function())
    else:
        monkeypatch.setattr(sqlalchemy_core, "user_from", plant.function())

    left = await left_by(lambda: sql.fetch_user_by_id(USER_ID))

    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site("fetch_user_by_id")) == []
    else:
        assert frameless_from(left, plant, site("fetch_user_by_id"), [USER_ID, EMAIL]) == []


@pytest.mark.anyio
@on_asyncio
async def test_fetch_user_by_id_drops_the_id_its_own_line_holds(sql: SqlStore) -> None:
    plant = Plant("MemoryError")

    left = await left_by(lambda: sql.fetch_user_by_id(raising_text(USER_ID, plant)))

    assert frameless_from(left, plant, site("fetch_user_by_id"), [USER_ID]) == []


# ---------------------------------------------------------------- the adapter's worker thread


@pytest.fixture
async def adapter(tmp_path: pathlib.Path) -> AsyncIterator[SyncStoreAdapter]:
    fixture = StoreFixture(tmp_path, "sync")
    store, _log = fixture()
    assert isinstance(store, SyncStoreAdapter)
    yield store
    await fixture.aclose()


@covers(
    ("sqlalchemy_store.py", "CoreStore.fetch_session_by_token"),
    ("sqlalchemy_store.py", "CoreStore.fetch_user_by_id"),
)
@pytest.mark.anyio
@pytest.mark.parametrize("chain", list(EXPECTED_LINKS))
@pytest.mark.parametrize("lookup", ["session", "user"])
async def test_a_lookup_that_fails_on_the_adapter_s_worker_thread(
    adapter: SyncStoreAdapter, lookup: str, chain: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both backends: the fault is raised on the worker thread, beneath the query the adapter runs
    there, and crosses back to the store's entry point as the same object."""
    plant = Plant("MemoryError", chain=chain)
    monkeypatch.setattr(sqlalchemy_core, "rows", plant.function())

    if lookup == "session":
        left = await left_by(lambda: adapter.fetch_session_by_token(TOKEN))
    else:
        left = await left_by(lambda: adapter.fetch_user_by_id(USER_ID))

    entry, needle = (
        ("fetch_session_by_token", TOKEN)
        if lookup == "session"
        else (
            "fetch_user_by_id",
            USER_ID,
        )
    )
    assert frameless_from(left, plant, site(entry), [needle, EMAIL]) == []
    assert link_kinds(left) == EXPECTED_LINKS[chain]


# ---------------------------------------------------------------- Redis


def redis_store() -> tuple[RedisSessionStore, RecordingRedis]:
    client = RecordingRedis({TOKEN: stored()})
    return RedisSessionStore(client=client), client


REDIS_SITE = "redis_store.py:fetch_session_by_token"


@covers(("redis_store.py", "RedisSessionStore.fetch_session_by_token"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("beneath", ["get", "_record"])
async def test_redis_fetch_session_by_token(
    kind: str, beneath: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, client = redis_store()
    plant = Plant(kind)
    owner: Any = client if beneath == "get" else store
    monkeypatch.setattr(
        owner, beneath, plant.coroutine_function() if beneath == "get" else plant.function()
    )

    left = await left_by(lambda: store.fetch_session_by_token(TOKEN))

    if kind in OTHER_ERRORS:
        assert stack_kept(plant, REDIS_SITE) == []
    else:
        assert frameless_from(left, plant, REDIS_SITE, [TOKEN, EMAIL], ignore=[client]) == []


@pytest.mark.anyio
async def test_redis_fetch_session_by_token_drops_the_token_its_own_line_holds() -> None:
    store, client = redis_store()
    plant = Plant("MemoryError")

    left = await left_by(lambda: store.fetch_session_by_token(raising_text(TOKEN, plant)))

    assert frameless_from(left, plant, REDIS_SITE, [TOKEN], ignore=[client]) == []
