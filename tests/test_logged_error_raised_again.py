"""A log handler that raises the very error it was given to write leaves that error as it was.

The two places that log an application's own accident hand it to the log with its traceback and its
cause. What a handler raises there is dropped, and an error of the logging's own loses its links
first (`best_effort`). The application's error keeps its own: whoever still has it, such as a handler
that writes its records later, finds what it was given.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Callable, Generator
from typing import Any

import pytest
from exceptiongroup import ExceptionGroup

from fastapi_better_auth import AuthorizationRefused, BetterAuth, Session, User
from fastapi_better_auth._internal.best_effort import best_effort
from tests.emit_frames import shown, traceback_frames
from tests.fakes import FakeVerifier
from tests.log_hygiene import LIBRARY_LOGGER
from tests.log_rows import PRESENTED, Answered, Escapes, ask, required

CAUSE = "the disk the application's own table is on"
SLOTS = ("__traceback__", "__cause__", "__context__", "__suppress_context__")


def slots(error: BaseException) -> list[object]:
    return [getattr(error, name) for name in SLOTS]


class Keeps(logging.Handler):
    """Holds its records and what their error's slots were, as a handler that writes them later."""

    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []
        self.had: list[list[object]] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)
        self.had.append(slots(given(record)))


def given(record: logging.LogRecord) -> BaseException:
    assert record.exc_info is not None
    error = record.exc_info[1]
    assert error is not None
    return error


class RaisesWhatItWasGiven(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        raise given(record)


@contextlib.contextmanager
def handlers(*added: logging.Handler) -> Generator[None, None, None]:
    library = logging.getLogger(LIBRARY_LOGGER)
    for handler in added:
        library.addHandler(handler)
    try:
        yield
    finally:
        for handler in added:
            library.removeHandler(handler)


def with_a_cause(error: Exception) -> Exception:
    try:
        try:
            raise KeyError("beside it")
        except KeyError:
            raise error from OSError(CAUSE)
    except Exception as raised:  # noqa: BLE001 - the same object, with its links
        return raised


async def of_a_verifier(method: str, error: Exception) -> Answered:
    return await ask(required(Escapes(method, error)), PRESENTED)


async def of_a_rule(_: str, error: Exception) -> Answered:
    def rule(session: Session[User]) -> bool:
        raise error

    gate = BetterAuth(verifiers=[FakeVerifier("x-session")]).require(rule, reason="a rule")
    return await ask(gate, PRESENTED)


async def of_a_lookup(_: str, error: Exception) -> Answered:
    async def member(resource_id: str, session: Session[User]) -> object:
        raise error

    auth = BetterAuth(verifiers=[FakeVerifier("x-session")])
    return await ask(auth.require_membership("org", member, reason="a member"), PRESENTED)


PLACES: dict[str, tuple[Any, str, int]] = {
    "extract": (of_a_verifier, "extract", 401),
    "verify": (of_a_verifier, "verify", 401),
    "a rule": (of_a_rule, "", 403),
    "a membership lookup": (of_a_lookup, "", 403),
}


@pytest.mark.anyio
@pytest.mark.parametrize("grouped", [False, True], ids=["alone", "in a group"])
@pytest.mark.parametrize("place", PLACES)
async def test_the_error_keeps_what_it_had_when_it_was_logged(place: str, grouped: bool) -> None:
    asked, method, status = PLACES[place]
    own = with_a_cause(RuntimeError("a table broke"))
    error = with_a_cause(ExceptionGroup("tasks", [own])) if grouped else own
    keeps = Keeps()

    with handlers(keeps, RaisesWhatItWasGiven()):
        answered = await asked(method, error)

    assert answered.status == status
    (record,), (had,) = keeps.records, keeps.had
    assert given(record) is error
    assert had[0] is not None
    assert all(now is then for now, then in zip(slots(error), had, strict=True))
    assert CAUSE in logging.Formatter().format(record)


@pytest.mark.anyio
@pytest.mark.parametrize("place", PLACES)
async def test_no_frame_the_line_was_written_from_stays_on_it(place: str) -> None:
    """What the raise put on its traceback goes again: nothing of `logging`, and no more frames of
    this package than a log that works leaves."""
    asked, method, _ = PLACES[place]
    left: list[list[str]] = []
    for added in ((Keeps(),), (Keeps(), RaisesWhatItWasGiven())):
        error = with_a_cause(RuntimeError("a table broke"))
        with handlers(*added):
            await asked(method, error)
        left.append([frame.f_code.co_name for frame in traceback_frames(error)])
        assert shown(error, PRESENTED.values(), ()).in_library == ()

    working, raising = left
    assert raising == working
    assert "emit" not in raising


@pytest.mark.anyio
async def test_a_refusal_an_application_raised_is_still_its_answer() -> None:
    answered = await of_a_rule("", AuthorizationRefused(detail="not in this group"))

    assert (answered.status, "not in this group" in answered.body) == (403, True)


# ---------------------------------------------------------------- the guard itself


def test_beside_an_error_another_one_is_dropped_as_without_it() -> None:
    about = with_a_cause(RuntimeError("the application's"))
    had = slots(about)
    other = with_a_cause(ValueError("the logging's"))

    with best_effort.beside(about):
        raise other

    assert slots(other) == [None, None, None, False]
    assert all(now is then for now, then in zip(slots(about), had, strict=True))


def with_a_context() -> Exception:
    """An error with nothing for its cause, raised while another was handled."""
    try:
        try:
            raise KeyError("beside it")
        except KeyError:
            raise RuntimeError("the application's")
    except RuntimeError as raised:
        return raised


@pytest.mark.parametrize(
    "make",
    [lambda: with_a_cause(RuntimeError("the application's")), with_a_context],
    ids=["a cause", "a context alone"],
)
def test_the_links_a_handler_gave_it_go_again(make: Callable[[], Exception]) -> None:
    """A handler that cannot write can raise the error `from` its own."""
    about = make()
    had = slots(about)

    with best_effort.beside(about):
        try:
            raise OSError("the log's own disk is full")
        except OSError as full:
            raise about from full

    assert all(now is then for now, then in zip(slots(about), had, strict=True))


def test_beside_an_error_an_interrupt_leaves() -> None:
    about = with_a_cause(RuntimeError("the application's"))

    with pytest.raises(KeyboardInterrupt), best_effort.beside(about):
        raise KeyboardInterrupt


def test_beside_an_error_a_line_that_is_written_changes_nothing() -> None:
    """A handler may cut the error's links on purpose, and what it did stays."""
    about = with_a_cause(RuntimeError("the application's"))

    with best_effort.beside(about):
        about.__cause__ = None

    assert about.__cause__ is None


def test_beside_nothing_it_is_the_guard() -> None:
    other = with_a_cause(ValueError("the logging's"))

    with best_effort.beside(None):
        raise other

    assert slots(other) == [None, None, None, False]


class Refuses(RuntimeError):
    """Lets nobody set a link, or read one, through its own class."""

    def __setattr__(self, name: str, value: object) -> None:
        raise TypeError(name)

    def __getattribute__(self, name: str) -> object:
        if name in SLOTS:
            raise TypeError(name)
        return super().__getattribute__(name)


def slots_past_its_class(error: BaseException) -> list[object]:
    return [BaseException.__dict__[name].__get__(error) for name in SLOTS]


def test_the_error_s_own_class_is_not_asked() -> None:
    about = with_a_cause(Refuses("the application's"))
    with pytest.raises(TypeError):
        slots(about)
    had = slots_past_its_class(about)
    assert isinstance(had[1], OSError)

    with best_effort.beside(about):
        raise about

    now = slots_past_its_class(about)
    assert all(each is then for each, then in zip(now, had, strict=True))


def test_a_link_another_handler_cut_comes_back_with_the_rest() -> None:
    """The error gets back what it had when the line was written, and not what a handler made of it
    before a later one raised."""
    about = with_a_cause(RuntimeError("the application's"))
    had = slots(about)

    with best_effort.beside(about):
        about.__cause__ = None
        raise about

    assert all(now is then for now, then in zip(slots(about), had, strict=True))
