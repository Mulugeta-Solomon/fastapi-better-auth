"""The latch behind every warning that is logged once: one caller is told yes, and never again."""

from __future__ import annotations

import contextlib
import threading
from concurrent.futures import ThreadPoolExecutor

from fastapi_better_auth._internal.once import Once

HELD = 0.2
"""Seconds a reader waits for a second one. With the lock none can come, so the test waits it out."""


class ReadTogether(Once):
    """A `Once` that holds each reader of `_fired` until a second thread has read it too: the one
    interleaving that would tell two callers yes, which threads alone almost never hit."""

    def __init__(self) -> None:
        self._value = False
        self._both = threading.Barrier(2)
        super().__init__()

    @property
    def _fired(self) -> bool:
        read = self._value
        with contextlib.suppress(threading.BrokenBarrierError):
            self._both.wait(HELD)
        return read

    @_fired.setter
    def _fired(self, value: bool) -> None:
        self._value = value


def test_one_of_two_threads_is_told_yes_and_nobody_after() -> None:
    latch = ReadTogether()

    with ThreadPoolExecutor(2) as pool:
        told = [future.result() for future in [pool.submit(latch.fire) for _ in range(2)]]

    assert sorted(told) == [False, True]
    assert latch.fire() is False
