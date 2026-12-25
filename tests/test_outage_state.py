"""The state behind `BetterAuth.outages()`: when a refusal counts, when an entry begins and ends.

The counting rule is held to an oracle that knows only times: over every order in which four
requests can begin and end, the count is the most refusals that do not overlap, among requests
begun after the last verified session. Every other row moves the two clocks by hand.
"""

from __future__ import annotations

import copy
import dataclasses
import itertools
import pickle
import threading
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from typing import Any, NamedTuple

import pytest

from fastapi_better_auth import Outage
from fastapi_better_auth._internal import outages
from fastapi_better_auth._internal.outages import OutageState
from tests.outage_support import SOURCE, START, entry, wall, wind_outage_clocks
from tests.tokens import Clock

HOUR = 3600.0
TWO_HOURS = 2 * HOUR


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return wind_outage_clocks(monkeypatch)


def refused_at(clock: Clock, *moments: float, state: OutageState | None = None) -> OutageState:
    """A state that counted one refusal at each of `moments`, one after another."""
    asked = OutageState(SOURCE) if state is None else state
    for moment in moments:
        clock.now = START + moment
        asked.answered(asked.version, refused=True)
    return asked


# ---------------------------------------------------------------- the counting rule, by oracle


class Step(NamedTuple):
    request: int
    what: str


def orders(requests: int) -> Iterator[tuple[Step, ...]]:
    """Every order in which `requests` can begin, and end refused or verified."""

    def grow(
        done: tuple[Step, ...], running: frozenset[int], following: int
    ) -> Iterator[tuple[Step, ...]]:
        if following == requests and not running:
            yield done
            return
        if following < requests:
            begun = Step(following, "begin")
            yield from grow((*done, begun), running | {following}, following + 1)
        for each in sorted(running):
            for end in ("refuse", "verify"):
                yield from grow((*done, Step(each, end)), running - {each}, following)

    return grow((), frozenset(), 0)


def refusals_since_a_session(played: list[Step]) -> list[tuple[int, int]]:
    """`(begun, ended)` of each refusal whose request began after the last session, by its end.
    A step's place in the order is its time."""
    session = max((at for at, step in enumerate(played) if step.what == "verify"), default=-1)
    begun = {step.request: at for at, step in enumerate(played) if step.what == "begin"}
    return [
        (begun[step.request], at)
        for at, step in enumerate(played)
        if step.what == "refuse" and begun[step.request] > session
    ]


def most_apart(spans: list[tuple[int, int]]) -> int:
    """The most of `spans` that can be picked with no two overlapping, by trying every pick."""
    for size in range(len(spans), 0, -1):
        for picked in itertools.combinations(spans, size):
            if all(later[0] > earlier[1] for earlier, later in itertools.pairwise(picked)):
                return size
    return 0


def expected(played: list[Step]) -> tuple[int, int, int] | None:
    """`(refusals, since, last)`: how many, the first refusal's time, and the time at which the
    count became what it is."""
    spans = refusals_since_a_session(played)
    count = most_apart(spans)
    if not count:
        return None
    reached = next(
        ended for ended in (span[1] for span in spans) if count == _count_at(played, ended)
    )
    return count, spans[0][1], reached


def _count_at(played: list[Step], at: int) -> int:
    return most_apart(refusals_since_a_session(played[: at + 1]))


def test_every_order_of_four_requests_counts_what_the_oracle_counts(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The thresholds are taken away, so each step's count can be read off the entry."""
    monkeypatch.setattr(outages, "LEAST_REFUSALS", 1)
    monkeypatch.setattr(outages, "LEAST_SECONDS", 0.0)
    played_orders = 0
    counts: set[int] = set()

    for order in orders(4):
        played_orders += 1
        state = OutageState(SOURCE)
        noted: dict[int, int] = {}
        for at, step in enumerate(order):
            clock.now = START + at
            if step.what == "begin":
                noted[step.request] = state.version
            else:
                state.answered(noted[step.request], refused=step.what == "refuse")
            wanted = expected(list(order[: at + 1]))
            listed = None if wanted is None else entry(wanted[1], wanted[2], wanted[0])
            assert state.outage() == listed, order[: at + 1]
            counts.add(0 if wanted is None else wanted[0])

    assert played_orders == 1680
    assert counts == {0, 1, 2, 3, 4}


# ---------------------------------------------------------------- when an entry begins


@pytest.mark.parametrize(
    ("moments", "listed"),
    [
        ((0, 30), None),
        ((0, 29, 29.999), None),
        ((0, 15, 29), None),
        ((0, 15, 30), entry(0, 30, 3)),
        ((0, 0, 30), entry(0, 30, 3)),
        ((0, 1, 2), None),
        ((0, 1, 2, 30), entry(0, 30, 4)),
        ((0, 3000), None),
        ((0, 3000, 3000), entry(0, 3000, 3)),
    ],
)
def test_three_refusals_over_thirty_seconds_are_an_entry_and_nothing_less(
    clock: Clock, moments: tuple[float, ...], listed: Outage | None
) -> None:
    assert refused_at(clock, *moments).outage() == listed


@pytest.mark.parametrize("moved", [-3600.0, 3600.0], ids=["set back", "set forward"])
def test_a_wall_clock_that_is_set_neither_hides_an_outage_nor_makes_one(
    clock: Clock, monkeypatch: pytest.MonkeyPatch, moved: float
) -> None:
    """The 30 seconds are measured on the clock nobody can set. `last` still says the wall's."""
    state = refused_at(clock, 0, 15)
    monkeypatch.setattr(outages, "wall_clock", lambda: wall(clock.now - START + moved))

    assert refused_at(clock, 29, state=state).outage() is None
    assert refused_at(clock, 30, state=state).outage() == entry(0, 30 + moved, 4)


def test_an_entry_moves_on_with_each_counted_refusal_and_keeps_its_beginning(clock: Clock) -> None:
    state = refused_at(clock, 0, 15, 30)

    refused_at(clock, 31, 90, state=state)

    assert state.outage() == entry(0, 90, 5)


# ---------------------------------------------------------------- when a stretch is too old


@pytest.mark.parametrize(
    ("moments", "listed"),
    [
        # Two refusals, then one after a gap: exactly two hours goes on, more starts afresh.
        ((0, 60, 60 + TWO_HOURS), entry(0, 60 + TWO_HOURS, 3)),
        ((0, 60, 61 + TWO_HOURS), None),
        # Three quick ones are not an entry yet, so they go stale as well.
        ((0, 1, 2, 2 + TWO_HOURS), entry(0, 2 + TWO_HOURS, 4)),
        ((0, 1, 2, 3 + TWO_HOURS), None),
        ((0, 1, 2, 20 * HOUR), None),
        # The gap is measured from the latest refusal, never from the first.
        ((0, TWO_HOURS, 2 * TWO_HOURS), entry(0, 2 * TWO_HOURS, 3)),
        ((0, 20 * HOUR, 40 * HOUR), None),
        # What follows a stale stretch is counted from the refusal that found it stale.
        ((0, 1, 2, 20 * HOUR, 20 * HOUR + 15), None),
        (
            (0, 1, 2, 20 * HOUR, 20 * HOUR + 15, 20 * HOUR + 30),
            entry(20 * HOUR, 20 * HOUR + 30, 3),
        ),
    ],
)
def test_a_stretch_that_is_no_entry_yet_starts_again_after_more_than_two_hours(
    clock: Clock, moments: tuple[float, ...], listed: Outage | None
) -> None:
    assert refused_at(clock, *moments).outage() == listed


def test_an_entry_never_goes_stale(clock: Clock) -> None:
    state = refused_at(clock, 0, 15, 30)
    clock.now = START + 100 * HOUR

    assert state.outage() == entry(0, 30, 3)
    refused_at(clock, 100 * HOUR, state=state)
    assert state.outage() == entry(0, 100 * HOUR, 4)


# ---------------------------------------------------------------- what a session does


@pytest.mark.parametrize("moments", [(0,), (0, 1, 2), (0, 15, 30)])
def test_a_session_ends_a_stretch_listed_or_not(clock: Clock, moments: tuple[float, ...]) -> None:
    state = refused_at(clock, *moments)

    state.answered(state.version, refused=False)

    assert state.outage() is None
    refused_at(clock, 31, 46, state=state)
    assert state.outage() is None
    refused_at(clock, 61, state=state)
    assert state.outage() == entry(31, 61, 3)


def test_a_refusal_begun_before_a_session_says_nothing_after_it(clock: Clock) -> None:
    """The version moves with every session, a stretch open or not."""
    state = OutageState(SOURCE)
    noted = state.version
    state.answered(state.version, refused=False)

    for moment in (0, 15, 30):
        clock.now = START + moment
        state.answered(noted, refused=True)

    assert state.version == noted + 1
    refused_at(clock, 31, 46, state=state)
    assert state.outage() is None


def test_a_session_begun_before_the_refusals_still_ends_the_stretch(clock: Clock) -> None:
    state = OutageState(SOURCE)
    noted = state.version
    refused_at(clock, 0, 15, 30, state=state)

    state.answered(noted, refused=False)

    assert state.outage() is None


# ---------------------------------------------------------------- the clocks


def broken_clock(error: BaseException) -> Callable[[], Any]:
    def reading() -> Any:
        raise error

    return reading


@pytest.mark.parametrize("name", ["monotonic_clock", "wall_clock"])
@pytest.mark.parametrize("error", [ValueError("broken"), MemoryError()], ids=["value", "memory"])
def test_a_clock_that_raises_changes_nothing_and_raises_nothing(
    clock: Clock, monkeypatch: pytest.MonkeyPatch, name: str, error: Exception
) -> None:
    state = refused_at(clock, 0, 15, 30)
    before = state.version
    with monkeypatch.context() as patched:
        patched.setattr(outages, name, broken_clock(error))
        state.answered(state.version, refused=True)

    assert state.version == before
    assert state.outage() == entry(0, 30, 3)
    assert error.__traceback__ is None
    refused_at(clock, 31, state=state)
    assert state.outage() == entry(0, 31, 4)


def test_a_session_reads_no_clock(clock: Clock, monkeypatch: pytest.MonkeyPatch) -> None:
    state = refused_at(clock, 0, 15, 30)
    for name in ("monotonic_clock", "wall_clock"):
        monkeypatch.setattr(outages, name, broken_clock(ValueError("broken")))

    state.answered(state.version, refused=False)

    assert state.outage() is None


@pytest.mark.parametrize("name", ["monotonic_clock", "wall_clock"])
def test_an_interrupt_leaves_as_itself_and_changes_nothing(
    clock: Clock, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    state = refused_at(clock, 0, 15, 30)
    before = state.version
    interrupt = KeyboardInterrupt()
    with monkeypatch.context() as patched:
        patched.setattr(outages, name, broken_clock(interrupt))
        with pytest.raises(KeyboardInterrupt) as left:
            state.answered(state.version, refused=True)

    assert left.value is interrupt
    assert state.version == before
    assert state.outage() == entry(0, 30, 3)


def test_the_shipped_clocks_give_aware_utc_and_monotonic_seconds() -> None:
    state = OutageState(SOURCE)
    before = datetime.now(timezone.utc)
    for _ in range(3):
        state.answered(state.version, refused=True)
    after = datetime.now(timezone.utc)

    stretch: Any = state._state[1]  # pyright: ignore[reportPrivateUsage]
    assert stretch.refusals == 3
    assert before <= stretch.since <= stretch.last <= after
    assert stretch.since.tzinfo is timezone.utc
    assert 0 <= stretch.ended - stretch.began < 30


def test_the_shipped_seconds_are_those_of_the_clock_nobody_can_set() -> None:
    before = time.monotonic()
    seconds = outages.monotonic_clock()

    assert before <= seconds <= time.monotonic()


# ---------------------------------------------------------------- the lock, and two threads


class RecordingLock:
    """Stands in for the lock: what the version was as it was taken and as it was given back."""

    def __init__(self, state: OutageState) -> None:
        self.state = state
        self.versions: list[int] = []

    def __enter__(self) -> None:
        self.versions.append(self.state.version)

    def __exit__(self, *exc: object) -> None:
        self.versions.append(self.state.version)


def test_every_change_is_made_under_the_lock_and_no_read_takes_it(clock: Clock) -> None:
    state = refused_at(clock, 0, 15)
    lock = RecordingLock(state)
    state._lock = lock  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]

    refused_at(clock, 30, state=state)
    assert state.outage() == entry(0, 30, 3)
    assert lock.versions == [2, 3]

    state.answered(state.version, refused=False)
    assert lock.versions == [2, 3, 3, 4]


def test_a_failure_while_the_lock_is_held_gives_it_back(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = refused_at(clock, 0, 15, 30)

    def starved(*fields: object) -> object:
        raise MemoryError

    with monkeypatch.context() as patched:
        patched.setattr(outages, "_Stretch", starved)
        state.answered(state.version, refused=True)

    assert state.outage() == entry(0, 30, 3)
    assert not state._lock.locked()  # pyright: ignore[reportPrivateUsage]


class BeatenToIt:
    """Stands in for the lock: another thread makes its change just before this one gets it."""

    def __init__(self, state: OutageState, *, refused: bool) -> None:
        self.state = state
        self.refused = refused
        self.held = threading.Lock()

    def __enter__(self) -> None:
        self.state._lock = self.held  # pyright: ignore[reportPrivateUsage]
        self.state.answered(self.state.version, refused=self.refused)

    def __exit__(self, *exc: object) -> None: ...


def test_the_version_is_compared_once_the_lock_is_held(clock: Clock) -> None:
    """A session verified in another thread comes between a refusal and the lock: the refusal began
    before it, so it is not counted, and it does not bring the ended stretch back."""
    state = refused_at(clock, 0)
    state._lock = BeatenToIt(state, refused=False)  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]

    refused_at(clock, 15, state=state)

    assert state.version == 2
    refused_at(clock, 16, 46, state=state)
    assert state.outage() is None


def test_a_session_builds_on_what_was_changed_before_it_got_the_lock(clock: Clock) -> None:
    state = refused_at(clock, 0)
    state._lock = BeatenToIt(state, refused=False)  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]

    state.answered(state.version, refused=False)

    assert state.version == 3


def test_two_threads_lose_no_change() -> None:
    state = OutageState(SOURCE)
    rounds = 2000
    together = threading.Barrier(2)

    def verified() -> None:
        together.wait()
        for _ in range(rounds):
            state.answered(state.version, refused=False)

    threads = [threading.Thread(target=verified) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert state.version == 2 * rounds


# ---------------------------------------------------------------- the record


def test_an_outage_is_built_by_keyword_and_cannot_be_changed() -> None:
    made = entry(0, 30, 3)

    with pytest.raises(TypeError):
        Outage(SOURCE, wall(0), wall(30), 3)  # pyright: ignore[reportCallIssue]
    with pytest.raises(dataclasses.FrozenInstanceError):
        made.refusals = 4  # pyright: ignore[reportAttributeAccessIssue]
    assert not hasattr(made, "__dict__")


class Label(str):
    """A `str` subclass a verifier could declare its source with: its own code must not run later."""

    __slots__ = ()

    def __str__(self) -> str:
        raise AssertionError("the label's own code ran")


def test_the_source_is_copied_as_plain_text(clock: Clock) -> None:
    state = OutageState(Label(SOURCE))

    listed = refused_at(clock, 0, 15, 30, state=state).outage()

    assert listed is not None
    assert type(listed.credential_source) is str
    assert listed.credential_source == SOURCE


def through_pickle(state: OutageState) -> OutageState:
    return pickle.loads(pickle.dumps(state))


@pytest.mark.parametrize(
    "copied",
    [copy.copy, copy.deepcopy, through_pickle],
    ids=["copy", "deepcopy", "pickle"],
)
def test_a_copy_names_the_same_verifier_and_counts_from_nothing(
    clock: Clock, copied: Callable[[OutageState], OutageState]
) -> None:
    """The lock cannot be copied, and two states with one count would say one outage twice."""
    state = refused_at(clock, 0, 15, 30)

    other = copied(state)

    assert (other.version, other.outage()) == (0, None)
    assert refused_at(clock, 40, 55, 70, state=other).outage() == entry(40, 70, 3)
    assert state.outage() == entry(0, 30, 3)
