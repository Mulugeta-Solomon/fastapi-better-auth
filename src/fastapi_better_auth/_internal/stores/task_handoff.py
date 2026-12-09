"""A database call on an asyncio task of its own, which a caller that leaves cancels exactly once.

anyio cancels level-triggered: while a cancel scope is cancelled, every await inside it is
cancelled again. SQLAlchemy's asyncio layer and its drivers are written for asyncio's own,
deliver-once cancellation. A cancellation that lands in `execute` makes SQLAlchemy invalidate the
connection and close it gracefully under `asyncio.shield` - asyncpg sends the server a cancel
request on the way - and a second delivery interrupts that close, so SQLAlchemy cuts the socket
instead. The cancel request never goes out, and the server keeps running the abandoned statement,
holding a backend and whatever lock it queued for, while the client-side pool looks healthy.

So the call runs here, on a task outside the caller's cancel scope, and the caller waits for it
behind `asyncio.shield`. A caller that is cancelled - a deadline, a client gone - returns at once
and cancels the task once; SQLAlchemy and the driver then wind the call down in order. The
connection stays checked out of the engine's pool until they have, so the pool's own size bounds
the calls winding down. Nothing after that cancel is awaited on the caller's side: its scope would
cancel the await. The rest happens in callbacks.

A driver need not bound its own clean-up (asyncpg before 0.32 waits on a server that stopped
answering for as long as it does not answer), so the backstop is this module's: a call still
running `WIND_DOWN_SECONDS` after it was abandoned is cancelled again, and again at every further
interval until it ends. That second cancellation is the forced close - bounded, if not graceful.

The call's outcome is always consumed and never shown. A driver error's text can embed the bound
parameters, a session token among them (A1), and the rows hold the token and the user. asyncio
prints a task's unretrieved exception - from the task's finalizer, or at `asyncio.run` shutdown
for a task that ends with one after being cancelled there - and shows a finished task's result in
its `repr`, which debug mode logs for a slow step. So the task ends with neither: it ends with
`None`, and the outcome waits in a holder that `run` makes before the task exists and empties
itself. The call's error is raised again in the caller's task, where the store translates it. An
abandoned call's outcome is dropped unread: by the task's coroutine, if the caller left while the
call ran; by `run`, if the call had already ended.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

T = TypeVar("T")

WIND_DOWN_SECONDS = 5.0
"""How long an abandoned call may take to wind down before it is cancelled again.

Longer than SQLAlchemy's own two-second bound on a graceful close, so a driver that bounds its
clean-up finishes it cleanly - the statement cancelled on the server - before anything is forced.
"""

TASK_NAME = "fastapi-better-auth store call"


@dataclass(slots=True)
class _Returned(Generic[T]):
    """What the call returned. Slotted and not frozen, so `__init__`, the one frame of this
    class that holds the value, is a single store into a slot: it has no instance dictionary
    to allocate and makes no call."""

    value: T


_Outcome = _Returned[T] | Exception
"""What the call ended with: its return value wrapped, or what it raised exactly as raised, so a
returned exception object or `None` still differs from a raise."""


class _Holder(Generic[T]):
    """Where a call's outcome waits for its caller: made by `run` before the task, filled by the
    task's coroutine, emptied by `run`. Slots, so keeping an outcome is a store into a slot; and
    the default `repr`, which shows nothing the holder holds."""

    __slots__ = ("outcome", "waiting")

    def __init__(self) -> None:
        self.outcome: _Outcome[T] | None = None
        self.waiting = True
        """False once the caller has left `run`: whatever is kept afterwards has no reader."""


async def _kept(call: Callable[[], Awaitable[T]], held: _Holder[T]) -> None:
    """Run `call` and keep its outcome in `held`; end with `None`, never with an `Exception`.

    The handler builds nothing: the error it caught is the outcome, as it was raised. A wrapper
    that cannot be built is caught by the same handler and is the outcome in the value's place.
    The value is never bound to a local here.

    A caller that left while the call ran is seen here, as the outcome is kept: this is the one
    place it is written, in the same step as the check, so no caller can leave in between. The
    registry's done-callback could not do it: it holds no holder, and is not added at all for a
    call that had ended before its caller left (`run` empties the holder then).
    """
    try:
        held.outcome = _Returned(await call())
    except Exception as exc:  # noqa: BLE001 - kept for the caller's task, which raises it
        held.outcome = exc
    finally:
        # A store's call is a `partial` whose `repr` shows its parameters, the session token among
        # them, and this frame is on the traceback of the exception the caller raises again.
        del call
        if not held.waiting:
            held.outcome = None


class TaskHandoff:
    """The database calls one store has handed to tasks of their own.

    Holds every abandoned call's task until it ends: asyncio keeps only weak references to its
    tasks, and a call whose clean-up waits on something only it can reach would otherwise be
    collected mid-clean-up, its connection with it.

    Or until its loop is closed. Not every shutdown runs the done-callback first, and a task of a
    closed loop never ends; kept, it would hold its frames and the bound token for the life of the
    store, and a join on another loop would wait on it for good. So such entries are dropped,
    their backstop timers with them, whenever the registry is read or added to.
    """

    __slots__ = ("_abandoned", "_wind_down")

    def __init__(self, wind_down: float = WIND_DOWN_SECONDS) -> None:
        self._wind_down = wind_down
        self._abandoned: dict[asyncio.Task[object], asyncio.TimerHandle] = {}

    @property
    def winding_down(self) -> int:
        """How many abandoned calls have not ended yet, on a loop that is still open."""
        self._forget_closed_loops()
        return len(self._abandoned)

    async def run(self, call: Callable[[], Awaitable[T]]) -> T:
        """Await `call()` on a task of its own; a cancellation of the caller cancels it once.

        Its result is returned and its exception raised here, as if it had been awaited directly.
        """
        held: _Holder[T] | None = None
        try:
            held = _Holder()
            task = asyncio.get_running_loop().create_task(_kept(call, held), name=TASK_NAME)
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                self._abandon(task)
                raise
            outcome, held.outcome = held.outcome, None
            if isinstance(outcome, _Returned):
                return outcome.value
            if outcome is None:
                # Never an answer of nothing, which is `_Returned(None)`.
                raise RuntimeError("the store call's task ended without keeping its outcome")
            raise outcome
        finally:
            del call  # as `_kept`
            # A caller cancelled as its call completes - or whose call swallows its one cancel -
            # leaves with the task done and the rows in the holder: the token and the user's
            # columns. This frame is on the cancellation's traceback, so the holder is emptied, not
            # only unbound: an error kept in it reaches it again through its own traceback (F86).
            if held is not None:
                held.waiting = False
                held.outcome = None
            task = held = outcome = None

    async def settled(self) -> None:
        """Wait until every abandoned call has ended.

        For tests, which must not dispose an engine or close a loop under a call still winding
        down. A store has no close of its own to hang this on: its engine is the application's.
        """
        while self.winding_down:
            await asyncio.wait(tuple(self._abandoned))

    def _forget_closed_loops(self) -> None:
        for task in [task for task in self._abandoned if task.get_loop().is_closed()]:
            self._abandoned.pop(task).cancel()

    def _abandon(self, task: asyncio.Task[None]) -> None:
        """The caller left: cancel its call once, and own the task until it ends."""
        self._forget_closed_loops()
        if task.done():
            # It finished before the caller could read it: no connection is held, and it ended
            # with nothing, so there is nothing to wind down and nothing to retrieve.
            return
        task.cancel()
        self._abandoned[task] = self._backstop(task)
        task.add_done_callback(self._ended)

    def _backstop(self, task: asyncio.Task[object]) -> asyncio.TimerHandle:
        return task.get_loop().call_later(self._wind_down, self._cancel_again, task)

    def _cancel_again(self, task: asyncio.Task[object]) -> None:
        if task not in self._abandoned:
            return
        task.cancel()
        self._abandoned[task] = self._backstop(task)

    def _ended(self, task: asyncio.Task[object]) -> None:
        # Dropping the task is all that consuming it takes: `_kept` ends it with `None`, and a
        # task that ends with a value - or cancelled - has nothing asyncio reports.
        backstop = self._abandoned.pop(task, None)
        if backstop is not None:
            backstop.cancel()
