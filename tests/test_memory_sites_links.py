"""A `MemoryError` with a group, or an error that refuses the write of `__traceback__`, linked to it.

Through the real entry points, on asyncio and trio. A linked exception group is cut from the chain,
so that no member of it is reachable from the error that leaves or is logged; when an error the
walk cannot clear is linked, both links of the `MemoryError` are cut and the same object is raised
or logged. At the places that contain an accident the answer, the message and the level are the
ones a bare `MemoryError` gets. `tests/memory_sites.py` has the plant, the checks and the chains.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from fastapi_better_auth import parse_user
from tests.memory_sites import (
    HELD,
    LINKED_GROUPS,
    LINKS_AFTER_THE_CUT,
    REFUSING,
    Plant,
    at_emit,
    covers,
    framed_links,
    frameless_from,
    frames_of,
    left_by,
    link_kinds,
    linked_groups,
)
from tests.refusal_frames import holding
from tests.stores import TOKEN
from tests.test_memory_sites_core import Failing, gate, resolving
from tests.test_memory_sites_parsing import EMAIL, PAYLOAD, model_firing
from tests.test_memory_sites_stores import REDIS_SITE, redis_store

CHAINS = [*LINKED_GROUPS, *REFUSING]
HELPER = "frameless.py:frameless"


def fired(chain: str) -> MemoryError:
    plant = Plant("MemoryError", chain=chain)
    try:
        plant.fire()
    except MemoryError as error:
        return error
    raise AssertionError("the plant raised nothing")


# ---------------------------------------------------------------- the instruments


@pytest.mark.parametrize("chain", LINKED_GROUPS)
def test_the_instruments_reach_a_linked_group_and_its_member(chain: str) -> None:
    error = fired(chain)

    assert linked_groups(error) == ["ExceptionGroup"]
    assert "ValueError" in framed_links(error)
    assert holding(error, HELD)


# ---------------------------------------------------------------- logging places


def one_record_as_for_a_bare_memory_error(
    seen: list[Any], plant: Plant, message: str, chain: str
) -> None:
    assert [(each.message, each.level) for each in seen] == [(message, logging.ERROR)]
    record = seen[0]
    assert record.logged is plant.only
    assert record.record_traceback is False
    assert record.handled is None
    assert framed_links(plant.only) == []
    assert linked_groups(plant.only) == []
    assert link_kinds(plant.only) == LINKS_AFTER_THE_CUT
    assert not holding(plant.only, HELD)
    if chain in LINKED_GROUPS:
        assert "_raised_holding" not in record.text
        assert "ValueError" not in record.text


@covers(("core.py", "_extracted"), ("core.py", "_verified"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize("method", ["extract", "verify"])
@pytest.mark.parametrize("chain", CHAINS)
async def test_a_verifier_s_accident_with_a_group_or_an_error_the_walk_cannot_clear(
    method: str, chain: str
) -> None:
    plant = Plant("MemoryError", chain=chain)
    with at_emit() as seen:
        left = await left_by(resolving(Failing(method, plant)))

    assert type(left).__name__ == "InvalidCredential"
    assert (getattr(left, "status_code", None), getattr(left, "reason", None)) == (
        401,
        f"MemoryError escaped Failing.{method}",
    )
    one_record_as_for_a_bare_memory_error(seen, plant, f"Failing.{method} raised", chain)


@covers(("authz.py", "permitted"), ("authz.py", "granted"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize(
    ("dependency", "what"),
    [("require", "authorization predicate"), ("membership", "membership lookup")],
)
@pytest.mark.parametrize("chain", CHAINS)
async def test_a_rule_s_accident_with_a_group_or_an_error_the_walk_cannot_clear(
    dependency: str, what: str, chain: str
) -> None:
    plant = Plant("MemoryError", chain=chain)
    rule = plant.function() if dependency == "require" else plant.coroutine_function()
    with at_emit() as seen:
        left = await left_by(gate(dependency, rule))

    assert type(left).__name__ == "NotAuthorized"
    assert (getattr(left, "status_code", None), getattr(left, "reason", None)) == (
        403,
        f"MemoryError escaped the {what}",
    )
    one_record_as_for_a_bare_memory_error(seen, plant, f"the {what} raised", chain)


# ---------------------------------------------------------------- raise sites


def leaves_as_the_same_error_with_nothing_beneath(
    left: BaseException,
    plant: Plant,
    site: str,
    needles: list[str],
    chain: str,
    ignore: list[Any] | None = None,
) -> None:
    assert frameless_from(left, plant, site, needles, ignore=ignore or []) == []
    assert link_kinds(left) == LINKS_AFTER_THE_CUT
    assert HELPER not in frames_of(left), chain


@covers(("parsing.py", "parse_user"))
@pytest.mark.anyio
@pytest.mark.parametrize("chain", CHAINS)
async def test_parse_user_with_a_group_or_an_error_the_walk_cannot_clear(chain: str) -> None:
    plant = Plant("MemoryError", chain=chain)
    model = model_firing(plant)

    left = await left_by(lambda: parse_user(model, dict(PAYLOAD)))

    leaves_as_the_same_error_with_nothing_beneath(
        left, plant, "parsing.py:parse_user", [EMAIL], chain
    )


@covers(("redis_store.py", "RedisSessionStore.fetch_session_by_token"))
@pytest.mark.anyio
@pytest.mark.parametrize("chain", CHAINS)
async def test_a_store_lookup_with_a_group_or_an_error_the_walk_cannot_clear(
    chain: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, client = redis_store()
    plant = Plant("MemoryError", chain=chain)
    monkeypatch.setattr(client, "get", plant.coroutine_function())

    left = await left_by(lambda: store.fetch_session_by_token(TOKEN))

    leaves_as_the_same_error_with_nothing_beneath(
        left, plant, REDIS_SITE, [TOKEN], chain, ignore=[client]
    )
