"""A blocking call on a worker thread that holds its slot for as long as the thread lives.

`anyio.to_thread.run_sync(..., abandon_on_cancel=True, limiter=...)` frees the caller when it is
cancelled, but the backends disagree about the limiter token. Trio returns it when the thread
ends. anyio's asyncio backend returns it as soon as the caller stops awaiting, while the thread
is still blocked in the database. A limiter meant to bound threads, and with them pooled
connections, then bounds only the callers still waiting, and a database hang turns every request
into one more stuck thread.

So the slot is taken here, on the event loop and cancellably, and given back by whoever is last:
- by the caller, if the thread never started or has already finished;
- by the thread itself, from its own `finally`, if the caller left first.

A caller whose call has ended gives it back as it takes the answer, and settles if that fails. The
limiter is asked whether the token is still taken (`_release`), so doing both gives it back once.

The thread cannot touch an anyio limiter directly, because that belongs to the loop. It posts the
release to the loop without blocking (`call_soon_threadsafe` on asyncio, `run_sync_soon` on trio).
If the loop has already gone, there is no limiter left to give back to.

What the call answers - its rows, or its error - never travels through the thread runner (F88).
The runner keeps what the worker returned in its own frames: on asyncio a finished future, on trio
the result waiting in the run's entry queue. A caller cancelled in the loop turn in which the
result came back leaves with a cancellation whose traceback holds those frames, and with them the
session token and the user's columns. So the worker returns nothing; the call's outcome goes into
the slot, kept only while the caller still waits, and the caller takes it out from there. A
caller that leaves instead drops it, and so does a thread that finds its caller gone, unread and
unlogged, as the runner drops an abandoned call's outcome.
"""

from __future__ import annotations

import asyncio
import enum
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, TypeVar

import anyio
from anyio.lowlevel import checkpoint
from anyio.to_thread import run_sync

T = TypeVar("T")

Post = Callable[[Callable[[], object]], object]


# Slots, and not frozen: `__init__` is one store into a slot. A frozen dataclass sets its field
# through a call, and a class without slots through an instance dictionary; either can allocate
# inside `__init__`, whose frame holds the value.
@dataclass(slots=True)
class _Returned:
    value: Any


_Outcome = _Returned | BaseException
"""What a call ended with: a value it returned, wrapped so that an answer of `None` or of an
exception object differs from no outcome and from an error; or the error it raised, kept as it
is, for nothing is built on the error path: building could fail too, and leave the slot running."""


class _State(enum.Enum):
    PENDING = "pending"
    """Slot taken; the thread has not started the call."""
    RUNNING = "running"
    """The call is the thread's to run, and the caller is still waiting for it."""
    ABANDONED = "abandoned"
    """The caller has left while the call was the thread's: the thread gives the slot back."""
    DONE = "done"
    """The call returned or raised."""
    WITHDRAWN = "withdrawn"
    """The caller left before the thread started, its token back or never taken; no call runs."""


class AbandonedBeforeStartError(Exception):
    """What the worker raises instead of running a call its caller already withdrew.

    The result has no reader: the caller is gone and the slot is already back.
    """


async def run_in_worker(limiter: anyio.CapacityLimiter, call: Callable[[], T]) -> T:
    """Run `call` on a worker thread holding one of `limiter`'s tokens until the thread is done.

    Waiting for the token is cancellable and starts no thread. A cancellation while the call
    runs frees the caller at once (`abandon_on_cancel`); the token stays with the thread.
    """
    slot: _Slot | None = None
    held: Callable[[], T] | None = call
    del call
    try:
        slot = _Slot(limiter, _post_to_this_loop())
        try:
            # A free token is taken here, not waited for: on asyncio, anyio before 4.16 gives back
            # the wrong borrower's when a task is cancelled just after its wait took a free one.
            # Asked first, not tried: what a refused try raises on trio depends on the version.
            if limiter.available_tokens < 1 or limiter.statistics().tasks_waiting:
                await limiter.acquire_on_behalf_of(slot)
            else:
                limiter.acquire_on_behalf_of_nowait(slot)
                await checkpoint()
            # The thread runner keeps what it is handed, and what it is given back, in its
            # frames, which are on the traceback of whatever comes back; a store's call is a
            # `partial` whose `repr` shows the session token, and its rows repeat it. So the
            # runner is handed `slot.start` alone, and is given back nothing: the slot holds the
            # call (`hold`) and then its outcome (`answer`).
            slot.hold(held)
            held = None  # before the call can raise: its error then finds no name for it here
            # A one-token limiter of its own, so this call is not also counted against (and
            # queued behind) the process-wide default thread limiter: `limiter` is the bound.
            await run_sync(slot.start, abandon_on_cancel=True, limiter=anyio.CapacityLimiter(1))
            return slot.answer()
        except BaseException:
            # Cancelled, or the token or the answer not taken. The call's own error passes here too,
            # raised by `answer` once the slot is back: there is then nothing left to give.
            slot.settle()
            raise
    finally:
        # As above, for this frame: a cancellation - queued for the slot or waiting on the
        # thread - leaves here. The slot holds the outcome, and the limiter the slot.
        held = slot = None
        del limiter


def _post_to_this_loop() -> Post:
    """How a worker thread hands a callback to the running loop without blocking on it."""
    try:
        return asyncio.get_running_loop().call_soon_threadsafe
    except RuntimeError:  # no asyncio loop in this thread: anyio is running on trio
        import trio

        return trio.lowlevel.current_trio_token().run_sync_soon


class _Slot:
    """One token's ownership, handed between the caller and its worker thread under a lock."""

    __slots__ = ("_calls", "_limiter", "_lock", "_outcome", "_post", "_state")

    def __init__(self, limiter: anyio.CapacityLimiter, post: Post) -> None:
        self._limiter = limiter
        self._post = post
        self._lock = threading.Lock()
        self._state = _State.PENDING
        # The held call, or nothing. A list, for `pop()()` runs the call with no name for it.
        self._calls: list[Callable[[], Any]] = []
        self._outcome: _Outcome | None = None

    def hold(self, call: Callable[[], Any]) -> None:
        """Keep `call` for the worker thread, which takes it out when it starts (`start`)."""
        with self._lock:
            self._calls.append(call)

    def start(self) -> None:
        """The worker thread's side: take the held call out and run it, unless it was withdrawn
        before it began, and keep what it ended with for a caller still waiting. Taken out as it
        is run, or let go by a caller that leaves first (`settle`), so nothing the thread runner
        was handed (this bound method) still reaches it by then; and it returns nothing, on every
        path, so nothing the runner is given back reaches the outcome."""
        with self._lock:
            if self._state is not _State.PENDING:
                raise AbandonedBeforeStartError
            self._state = _State.RUNNING
        outcome: _Outcome | None = None
        try:
            # This frame is on the call's error too, which another request may be logging as it
            # passes: the call has no name here. A `_Returned` that cannot be built is caught
            # below and kept as the error. A caller that left has let the call go: `pop` then
            # raises, and nobody is told.
            outcome = _Returned(self._calls.pop()())
        except BaseException as exc:  # noqa: BLE001 - kept for the caller, which raises it
            outcome = exc
        finally:
            # In the `finally`, so the thread gets here however the call ended: a caller that left
            # hands the slot to this thread, which must then give it back. One acquisition reads
            # the caller's state and keeps the outcome. Read in one and kept in a second, a caller
            # that left in between (`settle` while running) would find nothing to clear, and the
            # outcome would stay behind with nobody to take it. No function is entered here: one
            # that could not be would leave the slot `RUNNING` with no thread to give it back.
            with self._lock:
                # The type checker still reads `RUNNING` here: it cannot see `settle`, on the loop.
                abandoned = self._state is _State.ABANDONED  # pyright: ignore[reportUnnecessaryComparison]
                self._state = _State.DONE
                if not abandoned:
                    self._outcome = outcome
            del outcome  # this frame is on the call's error
            if abandoned:
                self._post_release()

    def answer(self) -> Any:
        """The caller's side once the thread runner has returned: give the slot back, take the
        outcome out, and return the call's value or raise its error, as the call did.

        No lock: the thread is done with the slot. An error here is followed by `settle`, which
        would wait on the event loop for a lock that error had left taken."""
        if self._outcome is None:
            # The runner came back without the thread having kept an outcome: never an answer
            # of nothing, which is `_Returned(None)`. The caller settles, as for any error here.
            raise RuntimeError("the worker thread's runner returned without the call's outcome")
        # An outcome is kept only once the call is done: the slot is ours. Given back first: if that
        # fails, the rows have no name in this frame, and `settle` drops them from the slot.
        self._release()
        outcome, self._outcome = self._outcome, None
        if isinstance(outcome, _Returned):
            return outcome.value
        error = outcome
        del outcome
        try:
            raise error
        finally:
            del error  # this frame is on the error's own traceback

    def settle(self) -> None:
        """The caller's side, on the loop, when it leaves without an answer. A thread that has the
        call to run is handed the slot; otherwise the slot is given back, if it was taken and
        `answer` has not done so, and an outcome kept for this caller, which ended in the turn it
        was cancelled in, is dropped unread. A call not yet taken out never runs."""
        with self._lock:
            self._calls.clear()  # in every state: the thread may be about to take it out
            if self._state is _State.RUNNING:
                self._state = _State.ABANDONED
                return
            if self._state is _State.PENDING:
                self._state = _State.WITHDRAWN
            self._outcome = None
        self._release()

    def _post_release(self) -> None:
        try:
            self._post(self._release)
        except RuntimeError:
            # The loop is closed or its run has finished (trio's `RunFinishedError` is a
            # RuntimeError): the limiter went with it, so there is nobody left to give back to.
            return

    def _release(self) -> None:
        """Give the token back, on the loop, unless the limiter says it is back already: a second
        release raises, in the caller or, posted to a trio loop, in the whole run."""
        if self in self._limiter.statistics().borrowers:
            self._limiter.release_on_behalf_of(self)
