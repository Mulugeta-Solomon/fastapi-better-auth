"""The walk finds the user half in every shape it sits in on a refusal's path, before any row may
say it is absent.

The frame tables assert that no library frame holds `tests/user_half.py`'s needles. That is worth
nothing for a shape the walk cannot see, so each shape the enumeration found the user bound in is
planted here and found, by name: twice, once in a frame of this file and once in a library frame
(`core.py:_contained`, which keeps its `verifier` while a broken log filter raises out of its
`logger.exception`), carried as an attribute of the object that frame holds. The shapes are the
upstream row or JSON object (a `dict`), a `StoredUser` (a slotted record whose payload is a
slotted read-only mapping), the `StoredSession` that carries it, the rows a SQL store reads (a list of
`dict`s), a get-session body (`bytes` and `str`), decoded claims, the application's pydantic
model, and a `Session`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

import pytest

from fastapi_better_auth import Session, StoredSession, User
from fastapi_better_auth._internal.core import _contained  # pyright: ignore[reportPrivateUsage]
from tests.log_hygiene import broken_log_filter
from tests.refusal_frames import TOKEN, USER_ID, holding
from tests.user_half import (
    USER_NEEDLES,
    library_holders,
    needled_user,
    outside_holders,
    user_payload,
)

FILE = "test_user_half_carriers.py"
EXPIRES = datetime.now(timezone.utc) + timedelta(days=1)


def _session_record() -> StoredSession:
    return StoredSession(
        token=TOKEN,
        user_id=USER_ID,
        expires_at=EXPIRES,
        payload={"id": "sess", "userId": USER_ID},
        user=needled_user(),
    )


SHAPES: dict[str, Callable[[], object]] = {
    "a dict": user_payload,
    "a StoredUser": needled_user,
    "a StoredUser's payload, a read-only mapping": lambda: needled_user().payload,
    "a StoredSession": _session_record,
    "a SQL store's rows": lambda: [{"session_token": TOKEN, **user_payload()}],
    "a get-session body as bytes": lambda: json.dumps({"user": user_payload()}).encode(),
    "a get-session body as str": lambda: json.dumps({"user": user_payload()}),
    "decoded claims": lambda: {"sub": USER_ID, **user_payload()},
    "the application's model": lambda: User.model_validate(user_payload()),
    "a Session": lambda: Session(
        user=User.model_validate(user_payload()), expires_at=EXPIRES, raw={"userId": USER_ID}
    ),
}
"""Every shape the user half is bound in on the paths `tests/user_half.py` covers."""


class Carrier:
    """A verifier-shaped object holding one shape in an attribute, as a library frame holds it."""

    credential_source = "header:x-carrier"

    def __init__(self, held: object) -> None:
        self.held = held


def _planted(held: object) -> None:
    raise ValueError("refused")


def _raised_through_a_test_frame(held: object) -> BaseException:
    try:
        _planted(held)
    except ValueError as caught:
        return caught
    raise AssertionError("_planted did not raise")  # pragma: no cover


def _raised_through_a_library_frame(carrier: Carrier) -> BaseException:
    try:
        with broken_log_filter():
            _contained(ValueError("refused"), carrier, "verify")  # pyright: ignore[reportArgumentType]
    except RuntimeError as caught:
        return caught
    raise AssertionError("the broken filter did not raise")  # pragma: no cover


@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("needle", list(USER_NEEDLES))
def test_the_walk_finds_the_user_in_a_frame_of_this_file(shape: str, needle: str) -> None:
    error = _raised_through_a_test_frame(SHAPES[shape]())

    assert holding(error, USER_NEEDLES[needle]) == [
        f"{FILE}:_planted.held",
        f"{FILE}:_raised_through_a_test_frame.held",
    ]


@pytest.mark.parametrize("shape", list(SHAPES))
def test_the_walk_finds_the_user_in_a_library_frame(shape: str) -> None:
    carrier = Carrier(SHAPES[shape]())

    error = _raised_through_a_library_frame(carrier)

    assert library_holders(error) == ["core.py:_contained.verifier"]
    assert outside_holders(error) == [f"{FILE}:_raised_through_a_library_frame.carrier"]


def test_a_library_frame_holding_nothing_of_the_user_is_not_a_hit() -> None:
    """The control's other side: the same frame, carrying a user with neither needle."""
    error = _raised_through_a_library_frame(Carrier({"id": USER_ID, "email": "other"}))

    assert library_holders(error) == []


def test_every_shape_carries_both_needles() -> None:
    """A shape that lost a needle would make its row above prove half of what it says."""
    missing: list[str] = []
    for shape, build in SHAPES.items():
        for name, needle in USER_NEEDLES.items():
            if holding(_raised_through_a_test_frame(build()), needle) == []:
                missing.append(f"{shape}: {name}")

    assert missing == []
