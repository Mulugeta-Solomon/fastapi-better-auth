"""Memory readings no other thread is in, and a thread that shows what one would do to them.

`tracemalloc` counts the whole process, so what another thread allocates or frees while a reading
is taken is in the reading: a difference of two readings can then come out too big, too small or
below zero. `interpreter_held` keeps every other thread from being handed the interpreter. A
`Neighbour` shows that it does: it is always asking for the interpreter, and the call being
measured cues it and keeps running until it has acted or a while has passed.
"""

from __future__ import annotations

import _thread
import gc
import sys
import threading
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager

HELD_SECONDS = 1.0
"""The switch interval while a reading is taken: how long this thread keeps the interpreter."""

LONGEST_READING_SECONDS = 0.9
"""A reading that took longer may have had a neighbour in it. Short of `HELD_SECONDS`, because a
timed wait can end a timer tick early."""

WAITING_SECONDS = 0.1
"""The switch interval while a neighbour runs: its wait for the interpreter is under way, with
this interval, when the reading starts."""

SETTLE_SECONDS = 0.02
"""Long enough for the neighbour to be inside that wait."""

MEET_SECONDS = 0.2
"""How long a cueing call keeps running: twice the neighbour's wait."""


def _set_back(interval: float) -> None:
    """Restore what `sys.getswitchinterval` read. CPython truncates to whole microseconds, so the
    number as read can come back one short: half a microsecond more lands on it."""
    sys.setswitchinterval(interval + 5e-7)


def _hand_over() -> None:
    """Make another thread hold the interpreter, then take it back: the new thread cannot release
    the lock without it. The caller gives the interpreter up only once, which keeps short its wait
    to get it back from a thread that never lets go."""
    ran = _thread.allocate_lock()
    ran.acquire()
    _thread.start_new_thread(ran.release, ())
    ran.acquire()


@contextmanager
def interpreter_held() -> Generator[None]:
    """No other thread is handed the interpreter in this block, and no collection runs in it.

    A thread waiting for the interpreter asks for it only when a whole wait passes with no change
    of holder (`take_gil`, CPython's `Python/ceval_gil`). So the switch interval is raised and the
    interpreter then changes hands: a wait begun before that sees the change and asks for nothing,
    and one begun after it lasts `HELD_SECONDS`. Raising the interval is not enough: a wait already
    under way ends after the old interval and asks.

    The block must not block or suspend. Start `tracemalloc` inside it: where it was off, no other
    thread then owns a traced block, so even a free made without the interpreter moves no count.
    Two things it does not stop. From CPython 3.15 a raw allocation made without the interpreter is
    traced. And from 3.12, while any thread has a trace function, every thread runs with the events
    on, and an event can build an integer in the call being measured: coverage gives one to each
    thread a test starts, so there a traced thread that is only waiting can still be in a reading.
    """
    interval = sys.getswitchinterval()
    collecting = gc.isenabled()
    gc.disable()  # a finalizer may block, and blocking gives the interpreter away
    sys.setswitchinterval(HELD_SECONDS)
    try:
        _hand_over()
        # After the hand-over: beside a thread that never lets go, that alone can take a second.
        started = time.monotonic()
        yield
        took = time.monotonic() - started
        assert took < LONGEST_READING_SECONDS, f"the reading took {took:.2f} s: it proves nothing"
    finally:
        _set_back(interval)
        if collecting:
            gc.enable()


class Neighbour:
    """A thread that gives the interpreter up and asks for it again, over and over, so it is
    waiting whenever another thread holds it. Cued, it runs `act` once, the first time it is
    handed the interpreter. Nothing in its loop or in `meet` keeps an allocation. It runs without
    the trace function coverage gives a new thread (see `interpreter_held`)."""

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
        until = time.monotonic() + (MEET_SECONDS if cue else 0.0)
        while not self._acted[0] and time.monotonic() < until:
            pass

    def wait_until_it_acted(self) -> None:
        until = time.monotonic() + 30
        while not self._acted[0]:
            assert time.monotonic() < until, "the neighbour was cued and never acted"
            time.sleep(0.001)

    def _run(self) -> None:
        sys.settrace(None)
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
    neighbour = Neighbour(act)
    neighbour.start()
    sys.setswitchinterval(WAITING_SECONDS)
    try:
        time.sleep(0.001)  # it runs; getting the interpreter back sends it into a new wait
        settled = time.monotonic() + SETTLE_SECONDS
        while time.monotonic() < settled:
            pass
        yield neighbour
    finally:
        neighbour.stop()
        _set_back(interval)
