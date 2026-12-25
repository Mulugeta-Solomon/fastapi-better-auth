"""What `with best_effort:` drops, what it lets out, and what it leaves of an error it dropped."""

from __future__ import annotations

import contextlib
import logging
import sys
from collections.abc import Generator

import pytest
from exceptiongroup import BaseExceptionGroup, ExceptionGroup

from fastapi_better_auth._internal.best_effort import best_effort
from fastapi_better_auth._internal.stores.diagnostics import created_ahead
from tests.log_hygiene import LIBRARY_LOGGER


class SaysItIsAnException(BaseException):
    """No `Exception` by its type, whatever `isinstance` is told."""

    @property
    def __class__(self) -> type:  # pyright: ignore[reportIncompatibleMethodOverride]
        return RuntimeError


@pytest.mark.parametrize(
    "error",
    [RuntimeError("x"), MemoryError(), RecursionError(), ExceptionGroup("x", [ValueError()])],
    ids=lambda error: type(error).__name__,
)
def test_an_exception_is_dropped(error: Exception) -> None:
    reached = False
    with best_effort:
        raise error
    reached = True

    assert reached


@pytest.mark.parametrize(
    "error",
    [
        KeyboardInterrupt(),
        SystemExit(),
        GeneratorExit(),
        SaysItIsAnException(),
        BaseExceptionGroup("x", [KeyboardInterrupt(), ValueError()]),
    ],
    ids=lambda error: type(error).__name__,
)
def test_what_is_no_exception_leaves_as_it_is(error: BaseException) -> None:
    cause = ValueError("the cause")
    error.__cause__ = cause

    with pytest.raises(BaseException) as caught, best_effort:
        raise error

    assert caught.value is error
    assert error.__cause__ is cause
    assert error.__traceback__ is not None


def test_nothing_is_in_flight_afterwards_and_nothing_replaces_the_handled_error() -> None:
    try:
        raise ValueError("being handled")
    except ValueError as handled:
        with best_effort:
            raise RuntimeError("the log's")

        assert sys.exc_info()[1] is handled
        assert (handled.__cause__, handled.__context__) == (None, None)


class RaisesTheSameError(logging.Filter):
    """A filter that made its error once, and raises that object each time."""

    def __init__(self) -> None:
        super().__init__()
        self.error = RuntimeError("a deployment's log filter is broken")
        self.raised = 0

    def filter(self, record: logging.LogRecord) -> bool:
        self.raised += 1
        raise self.error


@contextlib.contextmanager
def filtering(added: logging.Filter) -> Generator[None, None, None]:
    """`added` on this library's logger, for as long as the block runs."""
    library = logging.getLogger(LIBRARY_LOGGER)
    library.addFilter(added)
    try:
        yield
    finally:
        library.removeFilter(added)


def test_an_error_a_filter_keeps_holds_no_frame_and_no_other_error() -> None:
    """It would hold those of every request it was raised in for as long as the filter lives."""
    library = logging.getLogger(LIBRARY_LOGGER)
    keeping = RaisesTheSameError()

    library.addFilter(keeping)
    try:
        for _ in range(2):
            try:
                raise ValueError("being handled")
            except ValueError:
                created_ahead(5)
    finally:
        library.removeFilter(keeping)

    assert keeping.raised == 2
    error = keeping.error
    assert (error.__traceback__, error.__cause__, error.__context__) == (None, None, None)
