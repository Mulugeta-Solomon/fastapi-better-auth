"""Locks whose turn goes to the newest waiter, for work a waiter restarts from nothing.

First-use schema discovery runs inside a request, under that request's `lookup_timeout`, one read
at a time. A read that overruns is abandoned with its caller, and the next holder starts it again
from nothing. `anyio.Lock` hands over first-in-first-out, so the next holder is the oldest waiter:
the one with the least budget left, only the gap between two arrivals. While requests arrive
faster than one read takes, every read is cut short by its holder's deadline and none completes,
on a database that is answering again (F22). Handed to the newest waiter instead, the next read
has close to a whole deadline to finish in.

A key-set fetch (`JwksClient`) and the readiness probe (`RemoteVerifier`) are such work too, cut
short by whatever cancels a request from outside. A waiter there may have no deadline at all, so
they take their turns under `NewestThenOldestLock`: every second one goes to the oldest waiter.

Waiters are ordered by arrival alone; no deadline is read. Built on `anyio.Event`, so it runs on
asyncio and on trio, and it is constructible outside a running loop: each waiter's event is made
inside `acquire`. A waiter cancelled while it waits leaves the line. One cancelled just as it is
handed the turn passes it on at once, without an `await` its own cancellation could interrupt, so
the turn is never lost and nobody is left waiting for it.
"""

from __future__ import annotations

from types import TracebackType

import anyio
import anyio.lowlevel


class NewestFirstLock:
    """One holder at a time; on release, the turn goes to the waiter that arrived last."""

    __slots__ = ("_held", "_waiters")

    def __init__(self) -> None:
        self._held = False
        self._waiters: list[anyio.Event] = []

    async def acquire(self) -> None:
        """Take the turn, waiting behind the current holder if there is one."""
        if not self._held:
            self._held = True
            return
        turn = anyio.Event()
        self._waiters.append(turn)
        try:
            await turn.wait()
        except BaseException:
            if turn.is_set():
                # Handed the turn as it was cancelled: give it straight on, so it is not lost.
                self.release()
            else:
                self._waiters.remove(turn)
            raise

    def release(self) -> None:
        """Hand the turn to the newest waiter, or leave it free if nobody waits."""
        if self._waiters:
            self._waiters.pop().set()
        else:
            self._held = False

    async def __aenter__(self) -> None:
        await self.acquire()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.release()


class NewestThenOldestLock(NewestFirstLock):
    """One holder at a time; the turn goes to the newest waiter, then the oldest, and so on.

    A waiter with `k` older waiters ahead of it holds the lock by hand-over `2 * (k + 1)`, whoever
    arrives after it: every second hand-over takes the oldest out of the line. One handed to a
    waiter that was being cancelled counts, and the next goes on from there.
    """

    __slots__ = ("_oldest_next", "_owner")

    def __init__(self) -> None:
        super().__init__()
        self._oldest_next = False
        self._owner: int | None = None

    @property
    def waiting(self) -> int:
        """How many waiters are in line. One handed the turn has left it."""
        return len(self._waiters)

    async def acquire(self) -> None:
        """Take the turn, waiting in line if there is a holder.

        The checkpoint comes first, while there is nothing to give back: a cancellation that is
        already pending takes no turn, and a holder that never waits still lets other tasks run.

        Raises:
            RuntimeError: If the calling task holds the turn: it would wait for itself.
        """
        task = anyio.get_current_task().id
        if self._owner == task:
            raise RuntimeError("this task already holds the lock")
        await anyio.lowlevel.checkpoint()
        await super().acquire()
        self._owner = task

    def acquire_nowait(self) -> None:
        """Take the turn if it is free. One handed to a waiter that has not run yet is not.

        Raises:
            anyio.WouldBlock: If it is held or handed over.
        """
        if self._held:
            raise anyio.WouldBlock
        # Asked for first: it allocates, and a failure after `_held` leaves a turn nobody gives back.
        task = anyio.get_current_task().id
        self._held = True
        self._owner = task

    def release(self) -> None:
        """Hand the turn on, or leave it free if nobody waits: the next line starts afresh."""
        self._owner = None
        if self._waiters:
            self._waiters.pop(0 if self._oldest_next else -1).set()
            self._oldest_next = not self._oldest_next
        else:
            self._held = self._oldest_next = False
