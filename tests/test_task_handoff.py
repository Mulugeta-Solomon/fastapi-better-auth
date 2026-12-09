"""The asyncio hand-off behind `SqlAlchemySessionStore`: its backstop, its ownership, its join.

`test_cookie_lookup_async_handoff.py` proves what a store does with it; this proves the parts a
store cannot show on its own. A call whose clean-up never ends is cancelled again and again until
it does. An abandoned call that nothing else references is kept alive by the hand-off rather than
collected mid-clean-up. The join returns only once every abandoned call has ended. And an outcome
never reaches the loop's exception handler, not even when the loop shuts down mid-clean-up - the
path `asyncio.run` takes, which reports a leftover task's exception text and all.

The calls here are plain coroutines: no database, no driver, every wait an event bounded by
`GUARD`. The backstop runs on a bound no test waits out, and the loop's clock is moved past it one
round at a time (`LeapingClock`), so its timer fires exactly when the test says and never on a
slow machine's own schedule. A call that swallows cancellations is released in a `finally`, so a
regression that stops cancelling it fails the test in seconds and leaves the loop able to close.
"""

from __future__ import annotations

import asyncio
import contextlib
import dis
import gc
import logging
import weakref
from collections.abc import Callable, Coroutine, Generator
from typing import Any, NoReturn, cast

import anyio
import pytest

from fastapi_better_auth import SqlAlchemySessionStore
from fastapi_better_auth._internal.stores import task_handoff
from fastapi_better_auth._internal.stores.task_handoff import (
    TASK_NAME,
    WIND_DOWN_SECONDS,
    TaskHandoff,
)
from tests.deadlines import GUARD, LONG, LeapingClock
from tests.emit_frames import chained, library_frames, library_locals, traceback_frames, where
from tests.refusal_frames import holding, reaches
from tests.stores import TOKEN

BACKSTOP_ROUNDS = 3
"""Cancellations a stubborn call takes before it ends: the caller's, then two of the backstop's."""

SPINS = 20
"""Loop iterations a test lets pass to show that something did *not* happen in them."""


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


async def spin() -> None:
    for _ in range(SPINS):
        await asyncio.sleep(0)


async def bounded(event: asyncio.Event) -> None:
    """Wait for `event`, or fail the test within `GUARD`. Entered after any leap of the clock."""
    with anyio.fail_after(GUARD):
        await event.wait()


async def abandoned(handoff: TaskHandoff, call: Callable[[], Coroutine[Any, Any, object]]) -> None:
    """Run `call` through `handoff`, and cancel the caller as soon as the call has started."""
    started = asyncio.Event()

    async def tracked() -> object:
        started.set()
        return await call()

    with anyio.fail_after(GUARD), anyio.CancelScope() as caller:
        async with anyio.create_task_group() as group:
            group.start_soon(handoff.run, tracked)
            await started.wait()
            caller.cancel()
    assert caller.cancelled_caught


class Stubborn:
    """A call whose clean-up does not end on a cancellation: it ends on the `needed`-th.

    `reached(n)` is set when the `n`-th cancellation arrives. `released` ends the call however
    many have; every test sets it in a `finally`, because a call that swallows cancellations and
    is never released is a task no loop teardown can end.
    """

    def __init__(self, needed: int) -> None:
        self.needed = needed
        self.cancellations = 0
        self.released = asyncio.Event()
        self.ended = asyncio.Event()
        self._reached: dict[int, asyncio.Event] = {}

    def reached(self, count: int) -> asyncio.Event:
        return self._reached.setdefault(count, asyncio.Event())

    async def __call__(self) -> object:
        try:
            while not self.released.is_set():
                try:
                    await self.released.wait()
                except asyncio.CancelledError:
                    self.cancellations += 1
                    self.reached(self.cancellations).set()
                    if self.cancellations >= self.needed:
                        raise
            return None
        finally:
            self.ended.set()


@pytest.mark.anyio
async def test_the_wind_down_bound_is_longer_than_sqlalchemys_own_graceful_close() -> None:
    """SQLAlchemy gives a graceful close two seconds; a driver that bounds its own clean-up gets
    to finish it cleanly before the backstop forces anything."""
    assert WIND_DOWN_SECONDS > 2.0


def test_the_store_documents_the_bound_it_uses() -> None:
    """The class docstring states the wind-down bound in seconds; it must be this one."""
    assert f"within {WIND_DOWN_SECONDS:g} seconds" in (SqlAlchemySessionStore.__doc__ or "")
    assert f"every {WIND_DOWN_SECONDS:g} seconds" in (SqlAlchemySessionStore.__doc__ or "")


@pytest.mark.anyio
async def test_a_result_and_an_error_reach_the_waiting_caller_unchanged() -> None:
    handoff = TaskHandoff()
    failure = LookupError("the database said no")

    async def answers() -> int:
        return 7

    async def fails() -> int:
        raise failure

    with anyio.fail_after(GUARD):
        assert await handoff.run(answers) == 7
        with pytest.raises(LookupError) as caught:
            await handoff.run(fails)
    assert caught.value is failure
    assert caught.value.__context__ is None
    assert handoff.winding_down == 0


@pytest.mark.anyio
@pytest.mark.parametrize("first_raises", [False, True], ids=["both return", "the first raises"])
async def test_two_calls_at_once_each_reach_their_own_caller_with_their_own_outcome(
    first_raises: bool,
) -> None:
    """Both calls end before either caller resumes, the second released first: an outcome kept
    anywhere both calls share would be the last one written, and one caller would receive it."""
    handoff = TaskHandoff(wind_down=LONG)
    failure = LookupError(MARKER)
    values = [object(), object()]
    gates = [asyncio.Event(), asyncio.Event()]
    arrived = [asyncio.Event(), asyncio.Event()]
    tasks: list[list[asyncio.Task[Any]]] = [[], []]

    def call(index: int) -> Callable[[], Coroutine[Any, Any, object]]:
        async def answers() -> object:
            tasks[index].append(current())
            arrived[index].set()
            await gates[index].wait()
            if first_raises and index == 0:
                raise failure
            return values[index]

        return answers

    callers = [asyncio.ensure_future(handoff.run(call(index))) for index in range(2)]
    try:
        for event in arrived:
            await bounded(event)
        gates[1].set()
        gates[0].set()
        with anyio.fail_after(GUARD):
            await asyncio.wait(callers)
    finally:
        for gate in gates:
            gate.set()
        for caller in callers:
            caller.cancel()

    first, second = callers
    assert second.result() is values[1], "the second caller did not receive its own value"
    if first_raises:
        assert first.exception() is failure, "the first caller did not receive its own error"
    else:
        assert first.result() is values[0], "the first caller did not receive its own value"
    ((first_task,), (second_task,)) = tasks
    assert [first_task.result(), second_task.result()] == [None, None]
    assert handoff.winding_down == 0


@pytest.mark.anyio
async def test_a_call_whose_clean_up_does_not_end_is_cancelled_again_until_it_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One cancellation from the caller, then one from the backstop's own timer each time the
    clock passes the bound, until the call ends - and none after it has."""
    clock = LeapingClock(monkeypatch)
    handoff = TaskHandoff(wind_down=LONG)
    call = Stubborn(needed=BACKSTOP_ROUNDS)
    try:
        await abandoned(handoff, call)
        await bounded(call.reached(1))
        await spin()
        assert call.cancellations == 1, "the caller did not cancel its call exactly once"
        for count in range(2, BACKSTOP_ROUNDS + 1):
            clock.leap(LONG)
            await bounded(call.reached(count))
            await spin()
            assert call.cancellations == count, "one pass of the bound is one cancellation"
        await bounded(call.ended)
        with anyio.fail_after(GUARD):
            await handoff.settled()
        clock.leap(LONG)
        await spin()
    finally:
        call.released.set()

    assert call.cancellations == BACKSTOP_ROUNDS
    assert handoff.winding_down == 0


@pytest.mark.anyio
async def test_a_call_that_ends_within_the_bound_is_cancelled_once() -> None:
    handoff = TaskHandoff(wind_down=LONG)
    call = Stubborn(needed=1)
    try:
        await abandoned(handoff, call)
        with anyio.fail_after(GUARD):
            await handoff.settled()
        await spin()
    finally:
        call.released.set()

    assert call.cancellations == 1


@pytest.mark.anyio
async def test_the_handoff_owns_an_abandoned_call_until_it_ends() -> None:
    """asyncio keeps only weak references to its tasks. A call whose clean-up waits on something
    only it can reach would be collected mid-clean-up, its connection with it, if the hand-off
    did not hold it; and the join is what a test waits on before it disposes an engine."""
    handoff = TaskHandoff(wind_down=LONG)
    before = asyncio.all_tasks()

    async def clean_up_only_this_call_can_reach() -> object:
        loop = asyncio.get_running_loop()
        try:
            await loop.create_future()
        except asyncio.CancelledError:
            await asyncio.shield(loop.create_future())
        return None

    await abandoned(handoff, clean_up_only_this_call_can_reach)
    left = asyncio.all_tasks() - before
    try:
        assert len(left) == 1, f"expected the one abandoned call to be winding down: {left}"
        alive = weakref.ref(next(iter(left)))
        left.clear()
        del before
        gc.collect()

        task = alive()
        assert task is not None, "the abandoned call was collected while it was still winding down"
        assert handoff.winding_down == 1
        join = asyncio.ensure_future(handoff.settled())
        await spin()
        assert not join.done(), "the join returned while a call was still winding down"

        task.cancel()
        del task
        with anyio.fail_after(GUARD):
            await join
        assert handoff.winding_down == 0
    finally:
        for task in left:
            task.cancel()


def test_no_outcome_reaches_the_loop_even_when_it_shuts_down_mid_clean_up() -> None:
    """`asyncio.run` cancels whatever is left at shutdown and hands any task that then ends with
    an exception to the loop's exception handler, whose default prints the exception's text - a
    driver error's embeds the token. The abandoned call here ends with one, at shutdown."""
    reports: list[dict[str, Any]] = []

    async def call() -> object:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            try:
                await asyncio.shield(asyncio.Event().wait())
            except asyncio.CancelledError:
                raise LookupError(f"failed while matching ({TOKEN})") from None
        return None

    async def main() -> None:
        asyncio.get_running_loop().set_exception_handler(
            lambda _loop, context: reports.append(context)
        )
        handoff = TaskHandoff(wind_down=LONG)
        caller = asyncio.ensure_future(handoff.run(call))
        await spin()
        caller.cancel()
        # Bounded: a caller that waited for its call's clean-up would wait here for good.
        done, _ = await asyncio.wait({caller}, timeout=GUARD)
        assert caller in done, "the cancelled caller waited for its call's clean-up"
        assert caller.cancelled()
        assert handoff.winding_down == 1

    asyncio.run(main())
    gc.collect()
    assert reports == []


def test_a_call_left_on_a_closed_loop_is_forgotten_and_never_waited_on() -> None:
    """Not every shutdown runs the done-callback: a loop can be closed with a call still winding
    down. That entry can never end, so keeping it would hold its task, its frames and the bound
    token for the life of the store, and a later join on another loop would wait on it for good.
    A store built once and used by one loop per test is exactly that shape."""
    handoff = TaskHandoff(wind_down=LONG)
    call = Stubborn(needed=BACKSTOP_ROUNDS)
    loop = asyncio.new_event_loop()
    # The abandoned task is destroyed pending once forgotten; that report is expected here.
    loop.set_exception_handler(lambda _loop, _context: None)

    async def leave_a_call_winding_down() -> None:
        caller = asyncio.ensure_future(handoff.run(call))
        await spin()
        caller.cancel()
        await asyncio.wait({caller}, timeout=GUARD)
        await bounded(call.reached(1))

    try:
        loop.run_until_complete(leave_a_call_winding_down())
        assert handoff.winding_down == 1
    finally:
        loop.close()

    assert handoff.winding_down == 0, "an entry of a closed loop was kept"

    async def join_elsewhere() -> None:
        with anyio.fail_after(GUARD):
            await handoff.settled()

    anyio.run(join_elsewhere)


# ---------------------------------------------------------------- the call's outcome, as kept

WRAPPER_NAMES = ("_Raised", "_Returned")
"""Every outcome wrapper name the module has had, planted even where it no longer exists, so a
row about the error path still holds whatever a future wrapper is called."""

MARKER = f"failed while matching ({TOKEN})"
"""A driver error's text, the bound token in it."""


class Unbuildable:
    """A wrapper class whose instances cannot be allocated: each attempt raises a fresh
    `MemoryError`, kept in `failures` so a row can name the one the caller should receive."""

    def __init__(self) -> None:
        self.failures: list[MemoryError] = []
        failures = self.failures

        class Wrapper:
            def __new__(cls, *_args: object, **_kwargs: object) -> NoReturn:
                failure = MemoryError("no memory for an outcome wrapper")
                failures.append(failure)
                raise failure

        self.kind = Wrapper

    def plant(self, monkeypatch: pytest.MonkeyPatch, names: tuple[str, ...]) -> None:
        for name in names:
            monkeypatch.setattr(task_handoff, name, self.kind, raising=False)


def current() -> asyncio.Task[Any]:
    task = asyncio.current_task()
    assert task is not None
    return task


def slot_names(kind: type) -> list[str]:
    """Every slot `kind` and its bases declare, a private name mangled as its class mangles it."""
    names: list[str] = []
    for base in kind.__mro__:
        declared = cast("str | tuple[str, ...]", vars(base).get("__slots__", ()))
        for name in (declared,) if isinstance(declared, str) else declared:
            if name in ("__dict__", "__weakref__"):
                continue
            private = name.startswith("__") and not name.endswith("__")
            names.append(f"_{base.__name__.lstrip('_')}{name}" if private else name)
    return names


def slot_values(value: object) -> list[object]:
    """What `value` holds in its slots, the unset ones left out."""
    unset = object()
    return [
        held
        for name in slot_names(type(value))
        if (held := getattr(value, name, unset)) is not unset
    ]


def holders_of(task: asyncio.Task[Any]) -> list[object]:
    """Where the hand-off keeps a call's outcome: each local of the task's own coroutine that is
    an instance of a slotted class of `task_handoff`. Read while the call runs."""
    frame = getattr(task.get_coro(), "cr_frame", None)
    if frame is None:
        return []
    values = list(cast("dict[str, object]", frame.f_locals).values())
    return [
        value
        for value in values
        if type(value).__module__ == task_handoff.__name__ and slot_names(type(value))
    ]


def watch_holders(task: asyncio.Task[Any], look: Callable[[object], None]) -> None:
    """Hand each holder of `task` to `look` once the task is done, before the waiting caller
    resumes: the shield's callback, added first, only schedules the caller's next step."""
    found = holders_of(task)

    def done(_task: asyncio.Task[Any]) -> None:
        for holder in found:
            look(holder)

    task.add_done_callback(done)


@pytest.mark.anyio
async def test_an_error_reaches_the_waiting_caller_as_raised_when_no_wrapper_can_be_built(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    Unbuildable().plant(monkeypatch, WRAPPER_NAMES)
    failure = LookupError(MARKER)

    async def fails() -> int:
        raise failure

    with anyio.fail_after(GUARD), pytest.raises(LookupError) as caught:
        await TaskHandoff().run(fails)
    assert caught.value is failure
    assert caught.value.__context__ is None


@pytest.mark.anyio
async def test_the_call_s_own_error_is_kept_for_the_caller_and_the_task_ends_with_nothing() -> None:
    """Nothing is built between catching the call's error and keeping it: the error object itself
    waits in the holder, whatever a wrapper is called, and the task's result is `None`."""
    failure = LookupError(MARKER)
    kept: list[asyncio.Task[Any]] = []
    held: list[list[object]] = []

    async def fails() -> int:
        kept.append(current())
        watch_holders(current(), lambda found: held.append(slot_values(found)))
        raise failure

    with anyio.fail_after(GUARD), pytest.raises(LookupError):
        await TaskHandoff().run(fails)
    (task,) = kept
    assert not task.cancelled()
    assert task.exception() is None
    assert task.result() is None
    assert [any(value is failure for value in values) for values in held] == [True]


def abandoned_while_raising(kept: list[asyncio.Task[Any]] | None = None) -> list[dict[str, Any]]:
    """A call that raises the marker once its caller has left and it is cancelled. Returns what
    reached the loop's exception handler, read after the loop closed and everything left of the
    call was collected. `kept`, when given, holds the call's task, and so no report is possible."""
    reports: list[dict[str, Any]] = []

    async def main() -> None:
        asyncio.get_running_loop().set_exception_handler(
            lambda _loop, context: reports.append(context)
        )
        started = asyncio.Event()

        async def call() -> object:
            if kept is not None:
                kept.append(current())
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                raise LookupError(MARKER) from None
            return None

        handoff = TaskHandoff(wind_down=LONG)
        caller = asyncio.ensure_future(handoff.run(call))
        await bounded(started)
        caller.cancel()
        done, _ = await asyncio.wait({caller}, timeout=GUARD)
        assert caller in done and caller.cancelled()
        with anyio.fail_after(GUARD):
            await handoff.settled()
        assert handoff.winding_down == 0

    asyncio.run(main())
    gc.collect()
    return reports


def test_an_abandoned_call_s_error_reaches_no_report_when_no_wrapper_can_be_built(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    Unbuildable().plant(monkeypatch, WRAPPER_NAMES)

    assert abandoned_while_raising() == []


def test_an_abandoned_call_ends_with_nothing_when_no_wrapper_can_be_built(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The call raises once it is cancelled, so its task is not cancelled: it ends with `None`."""
    Unbuildable().plant(monkeypatch, WRAPPER_NAMES)
    kept: list[asyncio.Task[Any]] = []

    abandoned_while_raising(kept)

    (task,) = kept
    assert task.done()
    assert not task.cancelled()
    assert task.exception() is None, "the abandoned call ended with an error"
    assert task.result() is None


@pytest.mark.anyio
async def test_a_value_wrapper_that_cannot_be_built_reaches_the_caller_without_the_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The caller receives the build failure itself, and no library frame on its traceback holds
    what the call returned. The task still ends with a value."""
    unbuildable = Unbuildable()
    unbuildable.plant(monkeypatch, ("_Returned",))
    rows = [{"session_token": TOKEN}]
    kept: list[asyncio.Task[Any]] = []

    async def answers() -> object:
        kept.append(current())
        return rows

    with anyio.fail_after(GUARD), pytest.raises(MemoryError) as caught:
        await TaskHandoff().run(answers)
    assert unbuildable.failures == [caught.value]
    owned = library_locals(caught.value)
    assert [where for where in holding(caught.value, TOKEN) if where in owned] == []
    (task,) = kept
    assert not task.cancelled()
    assert task.exception() is None


@pytest.mark.anyio
@pytest.mark.parametrize("answer", [LookupError(MARKER), None], ids=["an exception object", "None"])
async def test_a_returned_value_is_answered_as_a_value_whatever_it_is(answer: object) -> None:
    async def answers() -> object:
        return answer

    with anyio.fail_after(GUARD):
        assert await TaskHandoff().run(answers) is answer


@pytest.mark.anyio
async def test_a_returned_value_s_wrapper_has_no_instance_dictionary() -> None:
    """Read from the holder once the task is done, where the wrapper waits for the caller."""
    answer = object()
    wrappers: list[object] = []

    async def answers() -> object:
        watch_holders(current(), lambda found: wrappers.extend(slot_values(found)))
        return answer

    with anyio.fail_after(GUARD):
        assert await TaskHandoff().run(answers) is answer
    wrapped = [held for held in wrappers if any(value is answer for value in slot_values(held))]
    assert len(wrapped) == 1, "no wrapper of the value was found in the holder"
    assert not hasattr(wrapped[0], "__dict__")


def test_building_a_returned_value_s_wrapper_makes_no_call() -> None:
    """The wrapper's `__init__` is one store into a slot. A call inside it (a frozen dataclass
    sets its field through `object.__setattr__`) can allocate its arguments, and an allocation
    that fails there leaves from inside `__init__`, the one frame that holds the value."""
    init = vars(task_handoff._Returned)["__init__"]  # pyright: ignore[reportPrivateUsage]

    assert [step.opname for step in dis.get_instructions(init) if "CALL" in step.opname] == []


@pytest.mark.anyio
async def test_a_cancelled_call_still_ends_cancelled() -> None:
    handoff = TaskHandoff(wind_down=LONG)
    kept: list[asyncio.Task[Any]] = []

    async def waits() -> object:
        kept.append(current())
        await asyncio.Event().wait()
        return None

    await abandoned(handoff, waits)
    with anyio.fail_after(GUARD):
        await handoff.settled()
    (task,) = kept
    assert task.cancelled()


# ---------------------------------------------------------------- the task hands back nothing

SHOWN = 8
"""A run of the token this long in a log line or a `repr` counts as shown. Short, because a
`repr` cut by `reprlib` keeps only a few characters at each end, followed by the closing quotes
and brackets of whatever holds the token."""

SLOT_LEVELS = 2
"""How far `through_slots` follows slots from a local: the holder's, then the wrapper's."""


def shown_runs(text: str) -> list[int]:
    """Where each run of `SHOWN` characters of the token that `text` holds starts: never a value."""
    width = SHOWN
    return [
        start for start in range(len(TOKEN) - width + 1) if TOKEN[start : start + width] in text
    ]


class Rows(list[dict[str, str]]):
    """A call's rows, which a weak reference can follow."""


def tracked_rows(into: list[weakref.ref[object]]) -> Rows:
    """Rows built here and handed back unbound, a weak reference to them added to `into`."""
    built = Rows([{"session_token": TOKEN}])
    into.append(weakref.ref(built))
    return built


class TrackedError(LookupError):
    """A driver error that adds a weak reference to itself to `into` as it is built."""

    def __init__(self, text: str, into: list[weakref.ref[object]]) -> None:
        super().__init__(text)
        into.append(weakref.ref(self))


def _reached(value: object, target: object, path: str, levels: int) -> list[str]:
    if value is target:
        return [path]
    if levels == 0:
        return []
    unset = object()
    return [
        found
        for name in slot_names(type(value))
        if (held := getattr(value, name, unset)) is not unset
        for found in _reached(held, target, f"{path}.{name}", levels - 1)
    ]


def through_slots(exc: BaseException, target: object) -> list[str]:
    """Every local on the traceback of `exc` and of its chain that is `target`, or reaches it
    through slots `SLOT_LEVELS` deep, matched by identity: `file:function.local.slot...`. A holder
    that still holds the object is a local that is not the object, so the slots are followed."""
    found: list[str] = []
    for link in chained(exc):
        for frame in traceback_frames(link):
            for name, value in list(frame.f_locals.items()):
                found.extend(_reached(value, target, where(frame, name), SLOT_LEVELS))
    return found


class AsyncioRecords(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


@contextlib.contextmanager
def asyncio_records() -> Generator[list[str], None, None]:
    """Every message the `asyncio` logger emits meanwhile, at every level."""
    logger = logging.getLogger("asyncio")
    handler = AsyncioRecords()
    level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    try:
        yield handler.messages
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)


async def answers_rows() -> object:
    return Rows([{"session_token": TOKEN}])


async def raises_marker() -> object:
    raise LookupError(MARKER)


ENDINGS: dict[str, Callable[[], Coroutine[Any, Any, object]]] = {
    "rows": answers_rows,
    "an error": raises_marker,
}


def in_debug_mode(call: Callable[[], Coroutine[Any, Any, object]]) -> tuple[str, list[str]]:
    """Run `call` through `run` on a loop in debug mode that reports every step as slow; return
    the finished task's `repr` and every `asyncio` record. Nothing the test owns ends with what
    the call ended with: the caller's error is caught inside `main`, which ends with `None`."""
    kept: list[asyncio.Task[Any]] = []

    async def tracked() -> object:
        kept.append(current())
        return await call()

    async def main() -> None:
        asyncio.get_running_loop().slow_callback_duration = 0
        with contextlib.suppress(LookupError):
            await TaskHandoff().run(tracked)

    with asyncio_records() as messages:
        asyncio.run(main(), debug=True)
    (task,) = kept
    return repr(task), list(messages)


@pytest.mark.parametrize("ending", list(ENDINGS))
def test_no_asyncio_record_and_no_task_repr_shows_what_the_call_ended_with(ending: str) -> None:
    """asyncio shows a finished task's result in its `repr`, and debug mode logs that `repr` for
    a slow step. The call's task ends with nothing, so neither holds a run of the token. The
    control: debug mode reported the call's task finishing, or the row would prove nothing."""
    shown, messages = in_debug_mode(ENDINGS[ending])

    finished = f"Executing <Task finished name='{TASK_NAME}'"
    assert [text for text in messages if text.startswith(finished)], "no finished step reported"
    assert [index for index, text in enumerate(messages) if shown_runs(text)] == []
    assert shown_runs(shown) == []


@pytest.mark.anyio
@pytest.mark.parametrize("ending", ["rows", "an error", "rows no wrapper can be built for"])
async def test_the_call_s_task_ends_with_nothing(
    ending: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    if ending == "rows no wrapper can be built for":
        Unbuildable().plant(monkeypatch, ("_Returned",))
    call = ENDINGS["an error" if ending == "an error" else "rows"]
    kept: list[asyncio.Task[Any]] = []

    async def tracked() -> object:
        kept.append(current())
        return await call()

    with anyio.fail_after(GUARD), contextlib.suppress(LookupError, MemoryError):
        await TaskHandoff().run(tracked)
    (task,) = kept
    assert not task.cancelled()
    assert task.result() is None


@pytest.mark.anyio
async def test_an_abandoned_call_s_rows_are_kept_nowhere_once_its_task_has_ended() -> None:
    """The call swallows its one cancellation and returns rows anyway. The test keeps the task
    and every holder, taken from inside the call; once the task has ended, nothing they reach
    holds the rows: the task ended with nothing, and the holder kept nothing for a caller gone."""
    handoff = TaskHandoff(wind_down=LONG)
    released = asyncio.Event()
    kept: list[object] = []
    returned: list[weakref.ref[object]] = []

    async def call() -> object:
        kept.extend((current(), *holders_of(current())))
        with contextlib.suppress(asyncio.CancelledError):
            await released.wait()
        return tracked_rows(returned)

    try:
        await abandoned(handoff, call)
        with anyio.fail_after(GUARD):
            await handoff.settled()
    finally:
        released.set()
    gc.collect()

    assert len(kept) > 1, "the task was kept without a holder: the row would check only the task"
    assert len(returned) == 1, "the call never returned its rows"
    assert returned[0]() is None, "something the test kept still reaches the rows"


@pytest.mark.anyio
@pytest.mark.parametrize("ending", ["rows", "an error"])
async def test_a_caller_cancelled_as_its_call_completes_keeps_nothing_it_ended_with(
    ending: str,
) -> None:
    """The call cancels its caller and ends in the same step, so the task is done when the
    caller leaves `run`, whose frame is on the cancellation's traceback. No local there reaches
    what the call ended with, slots followed; and with the collector off it is freed by the time
    the caller has left, which an error kept in a holder that was only unbound would not be: the
    error reaches the holder again through its own traceback. With the collector off, "freed"
    means freed by reference counting, which is CPython's behaviour and what this suite runs on."""
    handoff = TaskHandoff(wind_down=LONG)
    callers: list[asyncio.Task[Any]] = []
    errors: list[BaseException] = []
    ended: list[weakref.ref[object]] = []

    async def call() -> object:
        callers[0].cancel()
        if ending == "an error":
            raise TrackedError(MARKER, ended)
        return tracked_rows(ended)

    async def lookup() -> None:
        callers.append(current())
        try:
            await handoff.run(call)
        except asyncio.CancelledError as exc:
            errors.append(exc)
            raise

    collecting = gc.isenabled()
    gc.disable()
    try:
        task = asyncio.get_running_loop().create_task(lookup())
        with anyio.fail_after(GUARD):
            await asyncio.wait({task})
        assert task.cancelled()
        assert handoff.winding_down == 0, "the call was not done when its caller left"
        (error,) = errors
        assert "task_handoff.py:run" in library_frames(error)
        target = ended[0]()
        reached = [] if target is None else through_slots(error, target)
        del target
        assert reached == []
        assert ended[0]() is None, "what the call ended with outlived its caller"
    finally:
        if collecting:
            gc.enable()


@pytest.mark.anyio
async def test_the_holder_s_repr_shows_nothing_it_holds() -> None:
    """Read once the task is done, while the holder still keeps the rows for the caller."""
    seen: list[tuple[bool, str]] = []

    def look(holder: object) -> None:
        seen.append((reaches(holder, TOKEN), repr(holder)))

    async def answers() -> object:
        watch_holders(current(), look)
        return Rows([{"session_token": TOKEN}])

    with anyio.fail_after(GUARD):
        assert await TaskHandoff().run(answers) == [{"session_token": TOKEN}]
    assert [held for held, _ in seen] == [True], "no holder held the rows when it was read"
    assert [shown_runs(text) for _, text in seen] == [[]]


@pytest.mark.anyio
async def test_a_task_that_keeps_no_outcome_is_an_error_and_never_an_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An answer of nothing is a returned `None`, wrapped; an empty holder is not one."""

    async def keeps_nothing(*_args: object) -> None:
        return None

    monkeypatch.setattr(task_handoff, "_kept", keeps_nothing, raising=False)

    async def answers() -> object:
        return 7

    with anyio.fail_after(GUARD), pytest.raises(RuntimeError):
        await TaskHandoff().run(answers)
