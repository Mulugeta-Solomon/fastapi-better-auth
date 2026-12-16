"""`parse_user`: a memory failure beneath it leaves with nothing beneath it, and its own frame no
longer holds the payload.

Driven as a custom verifier calls it. The plant is the application's own model, whose validator
runs while pydantic validates the payload. `tests/memory_sites.py` has the plant and the checks.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import model_validator

from fastapi_better_auth import User, parse_user
from fastapi_better_auth._internal import parsing
from tests.memory_sites import (
    ERRORS,
    OTHER_ERRORS,
    Plant,
    covers,
    frameless_from,
    left_by,
    stack_kept,
)

EMAIL = "memory-parsing-user@example.com"
PAYLOAD: dict[str, Any] = {"id": "u1", "email": EMAIL}
SITE = "parsing.py:parse_user"


def model_firing(plant: Plant) -> type[User]:
    class Firing(User):
        @model_validator(mode="before")
        @classmethod
        def fire(cls, data: Any) -> Any:
            plant.fire(data)

    return Firing


@covers(("parsing.py", "parse_user"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
async def test_a_validator(kind: str) -> None:
    plant = Plant(kind)
    model = model_firing(plant)

    left = await left_by(lambda: parse_user(model, dict(PAYLOAD)))

    if kind in OTHER_ERRORS:
        assert stack_kept(plant, SITE) == []
    else:
        assert frameless_from(left, plant, SITE, [EMAIL]) == []


@pytest.mark.anyio
async def test_a_refusal_s_advice(monkeypatch: pytest.MonkeyPatch) -> None:
    """Beneath the refusal's own path, once the payload was refused."""
    plant = Plant("MemoryError")
    monkeypatch.setattr(parsing, "_advise", plant.function())

    left = await left_by(lambda: parse_user(User, {"email": EMAIL}))

    assert frameless_from(left, plant, SITE, [EMAIL]) == []
