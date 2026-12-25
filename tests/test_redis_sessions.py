"""What the live tests ask of a real Redis (tests/e2e/redis_sessions.py), asked of a fake one.

`watermark_written`: whether the server wrote a revocation time. The live differentials pin upstream's answer to this bool, so that "both accept" can only pass
where the running server wrote no revocation time for the user. The key's name is spelled out
here as well: it is the coupling those cases check, and a helper that read another name would
report "not written" on every version.

`one_user`: whether a stored document names one user, as `RedisSessionStore` requires. A helper that
always agreed would let a changed upstream reach the store, where it reads as a plain miss.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, cast

import pytest

from tests.e2e.redis_sessions import one_user, watermark_written

if TYPE_CHECKING:
    import redis.asyncio as aioredis

USER = "u1"
WATERMARK = "revoked-sessions-before-u1"


class Keys:
    """The one call the helper makes on a redis-py client: `EXISTS`, answering a count."""

    def __init__(self, *held: str) -> None:
        self.held = held
        self.asked: list[str] = []

    async def exists(self, key: str) -> int:
        self.asked.append(key)
        return int(key in self.held)

    def as_client(self) -> aioredis.Redis:
        """This fake, typed as the client the helper is annotated with."""
        return cast("aioredis.Redis", self)


@pytest.mark.anyio
async def test_a_revocation_time_for_the_user_is_written() -> None:
    keys = Keys(WATERMARK)

    written = await watermark_written(keys.as_client(), USER)

    assert written is True
    assert keys.asked == [WATERMARK]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "held",
    [(), ("revoked-sessions-before-u2",), ("active-sessions-u1",), ("u1",)],
    ids=["nothing", "another-user", "the-session-list", "the-bare-id"],
)
async def test_no_revocation_time_for_the_user_is_not_written(held: tuple[str, ...]) -> None:
    written = await watermark_written(Keys(*held).as_client(), USER)

    assert written is False


def test_a_document_that_names_one_user_is_one_users() -> None:
    assert one_user(json.dumps({"session": {"userId": USER}, "user": {"id": USER}}).encode())


@pytest.mark.parametrize(
    "document",
    [
        {"session": {"userId": USER}, "user": {"id": "u2"}},
        {"session": {"userId": USER.upper()}, "user": {"id": USER}},
        {"session": {"userId": None}, "user": {"id": None}},
        {"session": {"userId": 7}, "user": {"id": 7}},
        {"session": {"userId": ""}, "user": {"id": ""}},
        {"session": {"userId": " "}, "user": {"id": " "}},
        {"session": {}, "user": {"id": USER}},
        {"session": {"userId": USER}, "user": None},
        {"user": {"id": USER}},
        [],
    ],
    ids=[
        "two-users",
        "another-spelling",
        "null-ids",
        "numbers",
        "empty-ids",
        "blank-ids",
        "no-user-id",
        "no-user",
        "no-session",
        "a-list",
    ],
)
def test_a_document_the_store_would_refuse_is_not_one_users(document: object) -> None:
    assert one_user(json.dumps(document).encode()) is False


def test_a_value_that_is_not_json_is_not_one_users() -> None:
    assert one_user(b"not json") is False
