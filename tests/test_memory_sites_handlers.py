"""Entry points called from inside an `except`, and application code between two entry points.

When the caller of an entry point is handling an error, Python makes that error the `__context__`
of the `MemoryError` again at the entry point's `raise`. These rows pin what the entry point
leaves in that case: the same object, nothing beneath the entry point, the handled error as its
`__context__`, and the handled error untouched, its own traceback still on it.

The last two rows put application code between two shipped entry points: it handles a group it
raised itself and, inside that `except`, calls an inner entry point that meets the `MemoryError`.
`tests/memory_sites.py` has the plant and the checks.
"""

from __future__ import annotations

import logging
from typing import Any, NoReturn, TypeVar

import pytest
from exceptiongroup import ExceptionGroup
from starlette.requests import HTTPConnection

from fastapi_better_auth import BetterAuth, Session, User, parse_user
from tests.fakes import FakeVerifier
from tests.memory_sites import (
    HELD,
    Locked,
    Plant,
    at_emit,
    covers,
    frameless_from,
    frames_of,
    left_by,
    link_kinds,
    linked_groups,
)
from tests.stores import TOKEN
from tests.test_memory_sites_core import HEADER, resolving
from tests.test_memory_sites_links import (
    HELPER,
    one_record_as_for_a_bare_memory_error,
)
from tests.test_memory_sites_parsing import PAYLOAD, model_firing
from tests.test_memory_sites_stores import REDIS_SITE, redis_store

UserModelT = TypeVar("UserModelT", bound=User)

KINDS = ["an ordinary error", "a group", "an error whose chain refuses a write"]
RAISE = "raised_with_marker"


def raised_with_marker(error: BaseException) -> NoReturn:
    """Raise `error` from a frame that holds `HELD`."""
    _marker = HELD
    raise error


def raise_handled(kind: str) -> NoReturn:
    if kind == "an ordinary error":
        raised_with_marker(RuntimeError("handled"))
    elif kind == "a group":
        try:
            raised_with_marker(ValueError("inner"))
        except ValueError as caught:
            raise ExceptionGroup("handled", [caught]) from None
    else:
        try:
            raised_with_marker(Locked("a link"))
        except Locked:
            raise RuntimeError("handled") from None
    raise AssertionError(kind)


# ---------------------------------------------------------------- called from inside an except


async def called_from_a_handler(kind: str, call: Any) -> tuple[BaseException, BaseException]:
    """What was handled, and what left `call()`, which was made inside the `except` for it."""
    try:
        raise_handled(kind)
    except BaseException as handled:  # noqa: BLE001 - the row handles every kind it raises
        return handled, await left_by(call)


@pytest.mark.anyio
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("entry", ["parse_user", "a store lookup"])
async def test_an_entry_point_called_from_inside_an_except(
    kind: str, entry: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    plant = Plant("MemoryError")
    if entry == "parse_user":
        model = model_firing(plant)

        def call() -> Any:
            return parse_user(model, dict(PAYLOAD))

        site = "parsing.py:parse_user"
    else:
        store, client = redis_store()
        monkeypatch.setattr(client, "get", plant.coroutine_function())

        def call() -> Any:
            return store.fetch_session_by_token(TOKEN)

        site = REDIS_SITE

    handled, left = await called_from_a_handler(kind, call)

    assert left is plant.only
    assert frames_of(left)[-1:] == [site]
    assert HELPER not in frames_of(left)
    assert left.__context__ is handled
    assert handled.__traceback__ is not None


# ---------------------------------------------------------------- between two entry points


def inner_entry_point(plant: Plant) -> None:
    parse_user(model_firing(plant), dict(PAYLOAD))


class Nesting(FakeVerifier):
    """A verifier that handles a group it raised and, inside the `except`, calls `parse_user`."""

    def __init__(self, plant: Plant) -> None:
        super().__init__(HEADER)
        self.plant = plant

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        del credential, user_model
        try:
            raise_handled("a group")
        except ExceptionGroup:
            inner_entry_point(self.plant)
        raise AssertionError("the inner entry point returned")

    async def prepare(self) -> None:
        try:
            raise_handled("a group")
        except ExceptionGroup:
            inner_entry_point(self.plant)

    def extract(self, connection: HTTPConnection) -> str | None:
        return connection.headers.get(HEADER)


@covers(("core.py", "_verified"), log=True)
@pytest.mark.anyio
async def test_a_group_handled_by_a_verifier_behind_the_dispatcher() -> None:
    plant = Plant("MemoryError")
    with at_emit() as seen:
        left = await left_by(resolving(Nesting(plant)))

    assert type(left).__name__ == "InvalidCredential"
    assert (getattr(left, "status_code", None), getattr(left, "reason", None)) == (
        401,
        "MemoryError escaped Nesting.verify",
    )
    one_record_as_for_a_bare_memory_error(seen, plant, "Nesting.verify raised", "no chain")
    assert RAISE not in seen[0].text
    assert [each.level for each in seen] == [logging.ERROR]


@covers(("core.py", "BetterAuth.startup"))
@pytest.mark.anyio
async def test_a_group_handled_by_a_verifier_behind_startup() -> None:
    plant = Plant("MemoryError")
    auth = BetterAuth(verifiers=[Nesting(plant)])

    left = await left_by(auth.startup)

    assert frameless_from(left, plant, "core.py:startup") == []
    assert linked_groups(left) == []
    assert link_kinds(left) == (None, None)
