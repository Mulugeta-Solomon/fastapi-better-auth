"""The ten seconds between two attempts of the readiness probe count from the end of a failed one.

An attempt sends up to three requests, and one more for each further secret, and each may take as long
as the transport waits. Requests that arrive meanwhile wait for the attempt. They are refused with it
when it fails, however long it took, and none of them starts another.
"""

from __future__ import annotations

import traceback
from collections.abc import Mapping
from typing import Any

import anyio
import anyio.lowlevel
import pytest

from fastapi_better_auth import AuthServiceUnavailable, CsrfDisabled, RemoteVerifier
from fastapi_better_auth._internal.remote_verifier import PROBE_RETRY_INTERVAL
from tests.better_auth_stand_in import BARE, BEARER, COOKIE, WAYS, StandIn, reached_by
from tests.remote_fixtures import ORIGIN, SECRET
from tests.tokens import Clock

pytestmark = pytest.mark.anyio


def built(transport: Any, **options: Any) -> RemoteVerifier:
    return RemoteVerifier(
        base_url=ORIGIN,
        transport=transport,
        csrf=CsrfDisabled(reason="the probe carries no request of a client's"),
        secure_cookies=False,
        **options,
    )


ATTEMPTS: Mapping[str, tuple[str, Mapping[str, Any], int]] = {
    "the bare request": (BARE, {}, 1),
    "the made-up token": (BEARER, {"refuse_unsigned_bearer": True, "secret": SECRET}, 2),
    "the signed cookie": (COOKIE, {"refuse_unsigned_bearer": True, "secret": SECRET}, 3),
}
"""The request that gets no answer, the options that send it, and how many that attempt sends."""


@pytest.mark.parametrize("label", list(ATTEMPTS))
async def test_requests_that_waited_out_a_slow_attempt_are_refused_with_it(label: str) -> None:
    """The attempt takes longer than the ten seconds between two of them. The time counts from its
    end, so what waited for it makes no attempt of its own."""
    unanswered, options, sent = ATTEMPTS[label]
    clock = Clock()
    slow = Slow(clock, StandIn(instead={unanswered: TimeoutError()}))
    verifier = built(slow, clock=clock, **options)
    refused: list[BaseException] = []

    async def ask() -> None:
        with pytest.raises(AuthServiceUnavailable) as caught:
            await verifier._ready()  # pyright: ignore[reportPrivateUsage]
        refused.append(caught.value)

    async with anyio.create_task_group() as group:
        for _ in range(6):
            group.start_soon(ask)

    assert len(refused) == 6
    assert len(slow.server.asked) == sent, "one attempt for all of them"

    clock.advance(PROBE_RETRY_INTERVAL - 1)
    await ask()
    assert len(slow.server.asked) == sent, "and none until ten seconds after it ended"

    slow.server.instead = {}
    clock.advance(1)
    await verifier._ready()  # pyright: ignore[reportPrivateUsage]


async def test_the_refusal_is_in_no_local_of_the_frame_that_raised_it() -> None:
    """It is raised after its handler has ended, from a local. Left there, the error and its own
    traceback would hold each other until a collection."""
    slow = Slow(Clock(), StandIn(instead={BARE: TimeoutError()}))
    with pytest.raises(AuthServiceUnavailable) as caught:
        await built(slow)._ready()  # pyright: ignore[reportPrivateUsage]

    frames = [
        frame
        for frame, _ in traceback.walk_tb(caught.value.__traceback__)
        if frame.f_code.co_name == "_attempt_probe"
    ]
    assert frames, "the refusal did not come from the attempt"
    held = [name for each in frames for name, at in each.f_locals.items() if at is caught.value]
    assert held == []


class Slow:
    """Each answer, or the lack of one, takes as long as the whole time between two attempts."""

    def __init__(self, clock: Clock, server: StandIn) -> None:
        self.server = server
        self._clock = clock

    async def get(self, url: str, *, headers: Any = None, max_bytes: int) -> Any:
        await anyio.lowlevel.checkpoint()
        self._clock.advance(PROBE_RETRY_INTERVAL)
        async with reached_by(WAYS[0], self.server) as transport:
            return await transport.get(url, headers=headers, max_bytes=max_bytes)

    async def post(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("get-session is a GET")  # pragma: no cover
