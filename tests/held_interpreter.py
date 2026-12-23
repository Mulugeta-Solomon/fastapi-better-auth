"""A thread that allocates beside a memory reading, on the reading's own cue.

`tracemalloc` counts the whole process, so what another thread allocates while a reading is taken
is in the reading. A `Neighbour` makes that certain: it is always asking for the interpreter, and
the call being measured cues it and keeps running until it has acted or a while has passed.
"""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager

WAITING_SECONDS = 0.1
"""The switch interval while a neighbour runs: its wait for the interpreter is under way, with
this interval, when the reading starts."""

SETTLE_SECONDS = 0.02
"""Long enough for the neighbour to be inside that wait."""

MEET_SECONDS = 0.2
"""How long a cueing call keeps running: twice the neighbour's wait."""


class Neighbour:
    """A thread that gives the interpreter up and asks for it again, over and over, so it is
    waiting whenever another thread holds it. Cued, it runs `act` once, the first time it is
    handed the interpreter. Nothing in its loop or in `meet` keeps an allocation."""

    def __init__(self, act: Callable[[], object]) -> None:
        self._act = act
        self._cued = [False]
        self._acted = [False]
        self._stopped = [False]
        self._thread = threading.Thread(target=self._run)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stopped[0] = True
        self._thread.join()

    def meet(self, *, cue: bool) -> None:
        """With `cue`, cue the thread and keep the interpreter until it has acted or
        `MEET_SECONDS` pass; without, run the same lines and return at once. Never blocks."""
        self._cued[0] = cue
        deadline = time.monotonic() + (MEET_SECONDS if cue else 0.0)
        while not self._acted[0] and time.monotonic() < deadline:
            pass

    def wait_until_it_acted(self) -> None:
        deadline = time.monotonic() + 30
        while not self._acted[0]:
            assert time.monotonic() < deadline, "the neighbour was cued and never acted"
            time.sleep(0.001)

    def _run(self) -> None:
        while not self._stopped[0]:
            if self._cued[0]:
                self._cued[0] = False
                self._act()
                self._acted[0] = True
            time.sleep(0)


@contextmanager
def allocating_beside(act: Callable[[], object]) -> Generator[Neighbour]:
    """A started `Neighbour`, already waiting for the interpreter this thread holds."""
    interval = sys.getswitchinterval()
    sys.setswitchinterval(WAITING_SECONDS)
    neighbour = Neighbour(act)
    neighbour.start()
    try:
        time.sleep(0.001)  # it runs; getting the interpreter back sends it into a new wait
        settled = time.monotonic() + SETTLE_SECONDS
        while time.monotonic() < settled:
            pass
        yield neighbour
    finally:
        neighbour.stop()
        sys.setswitchinterval(interval)
