"""A Windows event loop's report of its own aborted wake-up read does not fail a test.

The race behind the report is too rare to wait for, so each test makes the report happen. It is
made at a fixture's teardown, through anyio's own test runner: that is where it fails a test.
`tests/windows_loop.py` says what the report is.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncGenerator, Awaitable, Callable
from typing import Any

import pytest
from anyio.pytest_plugin import get_runner

from tests.skips import platform_lacks_if
from tests.windows_loop import is_aborted_self_pipe_read

MESSAGE = "Error on reading from the event loop self pipe"
ABORTED = 995
"""`ERROR_OPERATION_ABORTED`."""
RESET_BY_PEER = 10054

windows_only = platform_lacks_if(
    sys.platform != "win32", reason="only the Windows loop reads its wake-up socket this way"
)


def os_error(kind: type[OSError], winerror: int) -> OSError:
    """An error carrying `winerror`. Set by hand: only Windows' constructor would take it."""
    error = kind(22, "the I/O operation was aborted")
    setattr(error, "winerror", winerror)  # noqa: B010 - not in the stubs off Windows
    return error


def report(message: str, exception: BaseException) -> dict[str, Any]:
    return {"message": message, "exception": exception}


STILL_REPORTED = [
    pytest.param("Error on reading from a pipe", ConnectionResetError, ABORTED, id="message"),
    pytest.param(MESSAGE, ConnectionResetError, RESET_BY_PEER, id="winerror"),
    pytest.param(MESSAGE, OSError, ABORTED, id="type"),
]


def at_a_fixtures_teardown(act: Callable[[asyncio.AbstractEventLoop], Awaitable[None]]) -> None:
    """Run `act` in the teardown of an async fixture, raising what that teardown would raise."""

    async def fixture() -> AsyncGenerator[None, None]:
        yield
        await act(asyncio.get_running_loop())

    with get_runner("asyncio", {}) as runner:
        for _ in runner.run_asyncgen_fixture(fixture, {}):
            pass


async def raise_in_a_callback(loop: asyncio.AbstractEventLoop, error: Exception) -> None:
    def fail() -> None:
        raise error

    loop.call_soon(fail)
    await asyncio.sleep(0)


def test_the_report_of_an_aborted_read_is_the_one_recognised() -> None:
    aborted = os_error(ConnectionResetError, ABORTED)

    assert is_aborted_self_pipe_read(report(MESSAGE, aborted))


class NarrowerReset(ConnectionResetError):
    """Not the type CPython raises."""


@pytest.mark.parametrize(("message", "kind", "winerror"), STILL_REPORTED)
def test_a_report_that_differs_in_one_thing_is_not_recognised(
    message: str, kind: type[OSError], winerror: int
) -> None:
    assert not is_aborted_self_pipe_read(report(message, os_error(kind, winerror)))


@pytest.mark.parametrize(
    "context",
    [
        pytest.param(report(MESSAGE, ConnectionResetError("reset")), id="no-winerror"),
        pytest.param(report(MESSAGE, os_error(NarrowerReset, ABORTED)), id="subclass"),
        pytest.param({"message": MESSAGE}, id="no-exception"),
        pytest.param({"exception": os_error(ConnectionResetError, ABORTED)}, id="no-message"),
        pytest.param({}, id="empty"),
    ],
)
def test_a_report_with_something_missing_or_narrower_is_not_recognised(
    context: dict[str, Any],
) -> None:
    assert not is_aborted_self_pipe_read(context)


@windows_only
def test_the_report_of_an_aborted_wake_up_read_does_not_fail_a_teardown() -> None:
    async def act(loop: asyncio.AbstractEventLoop) -> None:
        aborted = os_error(ConnectionResetError, ABORTED)
        loop.call_exception_handler(report(MESSAGE, aborted))

    at_a_fixtures_teardown(act)


async def end_the_loops_own_read(loop: asyncio.AbstractEventLoop, error: OSError) -> None:
    """Give CPython's handler of the wake-up read a read that failed with `error`, so the
    report, its message included, is CPython's own."""
    read: asyncio.Future[None] = loop.create_future()
    read.set_exception(error)
    getattr(loop, "_loop_self_reading")(read)  # noqa: B009 - private, not in the stubs


@windows_only
def test_cpythons_own_report_of_an_aborted_read_does_not_fail_a_teardown() -> None:
    async def act(loop: asyncio.AbstractEventLoop) -> None:
        await end_the_loops_own_read(loop, os_error(ConnectionResetError, ABORTED))

    at_a_fixtures_teardown(act)


@windows_only
def test_cpythons_own_report_of_another_failed_read_fails_the_teardown() -> None:
    error = os_error(ConnectionResetError, RESET_BY_PEER)

    async def act(loop: asyncio.AbstractEventLoop) -> None:
        await end_the_loops_own_read(loop, error)

    with pytest.raises(ConnectionResetError) as raised:
        at_a_fixtures_teardown(act)

    assert raised.value is error


@pytest.mark.parametrize(("message", "kind", "winerror"), STILL_REPORTED)
def test_another_report_fails_the_teardown(
    message: str, kind: type[OSError], winerror: int
) -> None:
    error = os_error(kind, winerror)

    async def act(loop: asyncio.AbstractEventLoop) -> None:
        loop.call_exception_handler(report(message, error))

    with pytest.raises(OSError) as raised:
        at_a_fixtures_teardown(act)

    assert raised.value is error


def test_an_error_in_a_callback_fails_the_teardown() -> None:
    error = ValueError("raised in a callback")

    async def act(loop: asyncio.AbstractEventLoop) -> None:
        await raise_in_a_callback(loop, error)

    with pytest.raises(ValueError) as raised:
        at_a_fixtures_teardown(act)

    assert raised.value is error


def test_a_handler_of_a_tests_own_sees_each_of_these() -> None:
    errors: list[Exception] = []
    seen: list[object] = []

    async def act(loop: asyncio.AbstractEventLoop) -> None:
        previous = loop.get_exception_handler()
        loop.set_exception_handler(lambda _loop, context: seen.append(context["exception"]))
        try:
            for row in STILL_REPORTED:
                message, kind, winerror = row.values
                assert isinstance(message, str) and isinstance(winerror, int)
                assert isinstance(kind, type) and issubclass(kind, OSError)
                errors.append(os_error(kind, winerror))
                loop.call_exception_handler(report(message, errors[-1]))
            errors.append(ValueError("raised in a callback"))
            await raise_in_a_callback(loop, errors[-1])
        finally:
            loop.set_exception_handler(previous)

    at_a_fixtures_teardown(act)

    assert seen == errors
    assert len(seen) == len(STILL_REPORTED) + 1
