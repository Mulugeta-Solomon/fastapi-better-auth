"""`watermark_written` (tests/e2e/redis_sessions.py): whether the server wrote a revocation time.

The live differentials pin upstream's answer to this bool, so that "both accept" can only pass
where the running server wrote no revocation time for the user. The key's name is spelled out
here as well: it is the coupling those cases check, and a helper that read another name would
report "not written" on every version.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

import pytest

from tests.e2e.redis_sessions import watermark_written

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
