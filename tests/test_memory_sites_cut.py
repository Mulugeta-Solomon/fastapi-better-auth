"""A `MemoryError` raised inside a handler beneath an entry point leaves with nothing linked.

In each row an error whose text holds `MARKER` is being handled beneath the entry point when the
`MemoryError` is raised: something the handler's body calls raises it. The same object leaves, or is
logged, with no traceback from beneath the entry point, no `__cause__`, no `__context__`, and
`__suppress_context__` false; the text rendered for it does not contain `MARKER`. At the places
that contain an accident, the answer, the message and the level are the bare `MemoryError` row's.
`tests/memory_sites.py` has the plant and the checks.
"""

from __future__ import annotations

import logging
import pathlib
import traceback
from collections.abc import AsyncIterator
from typing import Any, NoReturn, TypeVar

import pytest
from sqlalchemy.exc import DBAPIError
from starlette.requests import HTTPConnection

from fastapi_better_auth import Session, SyncStoreAdapter, User, parse_user
from fastapi_better_auth._internal import parsing
from fastapi_better_auth._internal.stores import sqlalchemy_core
from tests.memory_sites import (
    SITE_KINDS,
    Plant,
    at_emit,
    covers,
    frames_of,
    left_by,
    real_frames_of,
    slots_of,
)
from tests.stores import TOKEN, USER_ID, StoreFixture
from tests.test_memory_sites_core import HEADER, gate, resolving
from tests.test_memory_sites_stores import site

MARKER = "handled-text-marker-3f1c9d"
UserModelT = TypeVar("UserModelT", bound=User)


def nothing_linked(left: BaseException, plant: Plant, entry: str) -> None:
    assert left is plant.only
    assert frames_of(left)[-1:] == [entry]
    assert (left.__cause__, left.__context__, left.__suppress_context__) == (None, None, False)
    assert MARKER not in "".join(traceback.format_exception(left))


# ---------------------------------------------------------------- raise sites


class Aged(User):
    age: int


@covers(("parsing.py", "parse_user"))
@pytest.mark.anyio
async def test_parse_user_with_a_memory_failure_in_the_validation_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plant = Plant("MemoryError")
    monkeypatch.setattr(parsing, "_summarize", plant.function())
    payload = {"id": "u1", "email": "cut@example.com", "age": MARKER}

    left = await left_by(lambda: parse_user(Aged, payload))

    nothing_linked(left, plant, "parsing.py:parse_user")


def refusing_the_query(*args: Any, **kwargs: Any) -> Any:
    raise DBAPIError("SELECT 1", {"token": MARKER}, Exception("driver"), hide_parameters=False)


@pytest.fixture
async def async_store(tmp_path: pathlib.Path) -> AsyncIterator[Any]:
    fixture = StoreFixture(tmp_path, "async")
    store, _log = fixture()
    yield store
    await fixture.aclose()


@pytest.fixture
async def adapter(tmp_path: pathlib.Path) -> AsyncIterator[SyncStoreAdapter]:
    fixture = StoreFixture(tmp_path, "sync")
    store, _log = fixture()
    assert isinstance(store, SyncStoreAdapter)
    yield store
    await fixture.aclose()


async def lookup_with_a_memory_failure_in_the_handler(
    store: Any, lookup: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    plant = Plant("MemoryError")
    monkeypatch.setattr(sqlalchemy_core, "rows", refusing_the_query)
    monkeypatch.setattr(sqlalchemy_core, "lookup_unavailable", plant.function())

    if lookup == "session":
        left = await left_by(lambda: store.fetch_session_by_token(TOKEN))
    else:
        left = await left_by(lambda: store.fetch_user_by_id(USER_ID))

    nothing_linked(
        left, plant, site("fetch_session_by_token" if lookup == "session" else "fetch_user_by_id")
    )


@covers(
    ("sqlalchemy_store.py", "CoreStore.fetch_session_by_token"),
    ("sqlalchemy_store.py", "CoreStore.fetch_user_by_id"),
)
@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
@pytest.mark.parametrize("lookup", ["session", "user"])
async def test_a_sql_lookup_with_a_memory_failure_in_the_database_error_handler(
    async_store: Any, lookup: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    await lookup_with_a_memory_failure_in_the_handler(async_store, lookup, monkeypatch)


@covers(
    ("sqlalchemy_store.py", "CoreStore.fetch_session_by_token"),
    ("sqlalchemy_store.py", "CoreStore.fetch_user_by_id"),
)
@pytest.mark.anyio
@pytest.mark.parametrize("lookup", ["session", "user"])
async def test_a_sync_adapter_lookup_with_a_memory_failure_in_the_database_error_handler(
    adapter: SyncStoreAdapter, lookup: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    await lookup_with_a_memory_failure_in_the_handler(adapter, lookup, monkeypatch)


# ---------------------------------------------------------------- logging places


def handling(plant: Plant) -> None:
    """Handle an error whose text holds `MARKER`; the handler's body raises the plant's error."""
    try:
        raise ValueError(f"bad token {MARKER}")
    except ValueError:
        plant.fire()


class Handling:
    """A custom verifier whose `extract` or `verify` meets a memory failure while handling."""

    credential_source = f"header:{HEADER}"

    def __init__(self, method: str, plant: Plant) -> None:
        self.method = method
        self.plant = plant

    def extract(self, connection: HTTPConnection) -> str | None:
        if self.method == "extract":
            handling(self.plant)
        return connection.headers.get(HEADER)

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        del credential, user_model
        handling(self.plant)
        raise AssertionError("not reached")


def one_record(seen: list[Any], plant: Plant, message: str) -> None:
    assert [(each.message, each.level) for each in seen] == [(message, logging.ERROR)]
    assert seen[0].logged is plant.only
    assert (plant.only.__cause__, plant.only.__context__) == (None, None)
    assert MARKER not in seen[0].text


@covers(("core.py", "_extracted"), ("core.py", "_verified"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize("method", ["extract", "verify"])
async def test_a_verifier_that_meets_a_memory_failure_while_handling(method: str) -> None:
    plant = Plant("MemoryError")
    with at_emit() as seen:
        left = await left_by(resolving(Handling(method, plant)))

    assert type(left).__name__ == "InvalidCredential"
    assert (getattr(left, "status_code", None), getattr(left, "reason", None)) == (
        401,
        f"MemoryError escaped Handling.{method}",
    )
    one_record(seen, plant, f"Handling.{method} raised")


class LockedMemoryError(MemoryError):
    """A `MemoryError` whose class refuses the write of `__traceback__`."""

    __traceback__ = property(lambda self: None)  # pyright: ignore[reportAssignmentType]


@covers(("core.py", "_extracted"), ("core.py", "_verified"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize("method", ["extract", "verify"])
async def test_a_verifier_whose_memory_failure_refuses_a_write_is_still_refused(
    method: str,
) -> None:
    class Refusing(Handling):
        def extract(self, connection: HTTPConnection) -> str | None:
            if self.method == "extract":
                raise LockedMemoryError
            return connection.headers.get(HEADER)

        async def verify(
            self, credential: str, user_model: type[UserModelT]
        ) -> Session[UserModelT]:
            del credential, user_model
            raise LockedMemoryError

    with at_emit() as seen:
        left = await left_by(resolving(Refusing(method, Plant("MemoryError"))))

    assert type(left).__name__ == "InvalidCredential"
    assert (getattr(left, "status_code", None), getattr(left, "reason", None)) == (
        401,
        f"LockedMemoryError escaped Refusing.{method}",
    )
    assert [(each.message, each.level) for each in seen] == [
        (f"Refusing.{method} raised", logging.ERROR)
    ]


@covers(("authz.py", "permitted"), ("authz.py", "granted"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize(
    ("dependency", "what"),
    [("require", "authorization predicate"), ("membership", "membership lookup")],
)
async def test_a_rule_whose_memory_failure_refuses_a_write_is_still_refused(
    dependency: str, what: str
) -> None:
    def rule(session: Session[Any]) -> bool:
        del session
        raise LockedMemoryError

    async def lookup(resource_id: str, session: Session[Any]) -> str:
        del resource_id, session
        raise LockedMemoryError

    with at_emit() as seen:
        left = await left_by(gate(dependency, rule if dependency == "require" else lookup))

    assert type(left).__name__ == "NotAuthorized"
    assert (getattr(left, "status_code", None), getattr(left, "reason", None)) == (
        403,
        f"LockedMemoryError escaped the {what}",
    )
    assert [(each.message, each.level) for each in seen] == [(f"the {what} raised", logging.ERROR)]


@covers(("authz.py", "permitted"), ("authz.py", "granted"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize(
    ("dependency", "what"),
    [("require", "authorization predicate"), ("membership", "membership lookup")],
)
async def test_a_rule_that_meets_a_memory_failure_while_handling(
    dependency: str, what: str
) -> None:
    plant = Plant("MemoryError")

    def rule(session: Session[Any]) -> bool:
        del session
        handling(plant)
        return True

    async def lookup(resource_id: str, session: Session[Any]) -> str:
        del resource_id, session
        handling(plant)
        return "owner"

    with at_emit() as seen:
        left = await left_by(gate(dependency, rule if dependency == "require" else lookup))

    assert type(left).__name__ == "NotAuthorized"
    assert (getattr(left, "status_code", None), getattr(left, "reason", None)) == (
        403,
        f"MemoryError escaped the {what}",
    )
    one_record(seen, plant, f"the {what} raised")


# ---------------------------------------------------------------- a class that refuses or drops a write


def refused_while_handling(kind: type[BaseException]) -> NoReturn:
    """Raise `kind()` while an error whose text holds `MARKER` is being handled."""
    try:
        raise ValueError(f"bad token {MARKER}")
    except ValueError:
        raise kind()


class RefusedWhileHandling:
    """A custom verifier whose `extract` or `verify` raises `kind()` while handling."""

    credential_source = f"header:{HEADER}"

    def __init__(self, method: str, kind: type[BaseException]) -> None:
        self.method = method
        self.kind = kind

    def extract(self, connection: HTTPConnection) -> str | None:
        if self.method == "extract":
            refused_while_handling(self.kind)
        return connection.headers.get(HEADER)

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        del credential, user_model
        refused_while_handling(self.kind)


def one_record_without_links(seen: list[Any], message: str, kind: type[BaseException]) -> None:
    assert [(each.message, each.level) for each in seen] == [(message, logging.ERROR)]
    logged = seen[0].logged
    assert type(logged) is kind
    assert slots_of(logged) == (None, None, None, False)
    assert not seen[0].record_traceback
    assert seen[0].frames == ()
    assert MARKER not in seen[0].text


@covers(("core.py", "_extracted"), ("core.py", "_verified"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(SITE_KINDS.values()), ids=list(SITE_KINDS))
@pytest.mark.parametrize("method", ["extract", "verify"])
async def test_a_verifier_whose_failure_refuses_or_drops_writes_while_handling(
    method: str, kind: type[BaseException]
) -> None:
    with at_emit() as seen:
        left = await left_by(resolving(RefusedWhileHandling(method, kind)))

    assert type(left).__name__ == "InvalidCredential"
    assert (getattr(left, "status_code", None), getattr(left, "reason", None)) == (
        401,
        f"{kind.__name__} escaped RefusedWhileHandling.{method}",
    )
    one_record_without_links(seen, f"RefusedWhileHandling.{method} raised", kind)


@covers(("authz.py", "permitted"), ("authz.py", "granted"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(SITE_KINDS.values()), ids=list(SITE_KINDS))
@pytest.mark.parametrize(
    ("dependency", "what"),
    [("require", "authorization predicate"), ("membership", "membership lookup")],
)
async def test_a_rule_whose_failure_refuses_or_drops_writes_while_handling(
    dependency: str, what: str, kind: type[BaseException]
) -> None:
    def rule(session: Session[Any]) -> bool:
        del session
        refused_while_handling(kind)

    async def lookup(resource_id: str, session: Session[Any]) -> str:
        del resource_id, session
        refused_while_handling(kind)

    with at_emit() as seen:
        left = await left_by(gate(dependency, rule if dependency == "require" else lookup))

    assert type(left).__name__ == "NotAuthorized"
    assert (getattr(left, "status_code", None), getattr(left, "reason", None)) == (
        403,
        f"{kind.__name__} escaped the {what}",
    )
    one_record_without_links(seen, f"the {what} raised", kind)


@covers(("parsing.py", "parse_user"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(SITE_KINDS.values()), ids=list(SITE_KINDS))
async def test_parse_user_whose_failure_refuses_or_drops_writes_while_handling(
    kind: type[BaseException], monkeypatch: pytest.MonkeyPatch
) -> None:
    raised: list[BaseException] = []

    def summarizing(*args: Any, **kwargs: Any) -> NoReturn:
        try:
            refused_while_handling(kind)
        except BaseException as error:
            raised.append(error)
            raise

    monkeypatch.setattr(parsing, "_summarize", summarizing)
    payload = {"id": "u1", "email": "cut@example.com", "age": MARKER}

    left = await left_by(lambda: parse_user(Aged, payload))

    assert len(raised) == 1 and left is raised[0]
    assert real_frames_of(left)[-1:] == ["parsing.py:parse_user"]
    assert slots_of(left)[1:] == (None, None, False)
    assert MARKER not in "".join(traceback.format_exception(left))
