"""The latch behind every warning that is logged once: one caller is told yes, and never again."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from fastapi_better_auth._internal.once import Once

THREADS = 8
ROUNDS = 50
"""A race is a matter of timing, so it is run many times over."""


def test_one_thread_of_many_is_told_yes() -> None:
    for _ in range(ROUNDS):
        latch, together = Once(), threading.Barrier(THREADS)

        def fired(latch: Once = latch, together: threading.Barrier = together) -> bool:
            together.wait()
            return latch.fire()

        with ThreadPoolExecutor(THREADS) as pool:
            told = [future.result() for future in [pool.submit(fired) for _ in range(THREADS)]]

        assert told.count(True) == 1
        assert latch.fire() is False
