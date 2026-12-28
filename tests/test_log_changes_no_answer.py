"""A line in the log changes no answer: a deployment's broken log filter or handler is not a
reason to answer a request, or a start-up, in another way.

`logging` contains neither a filter that raises nor a handler whose `handleError` raises, so either
one's error comes out of `logger.warning(...)`. Each row of `log_rows.py` writes one line; it is
run once under a working log and once under each broken one, and everything the two were answered
and kept is the same: status, body, headers, the class and the `reason` the application received,
and how often upstream or the database was asked.

An interrupt is not such an error. It leaves the request, whatever line it arrives in.

The record is pinned too: what a log pipeline reads of it, down to the function and the line, is
the library's own call and not a helper's.
"""

from __future__ import annotations

import contextlib
import logging
import pathlib
from collections.abc import AsyncIterator, Awaitable, Callable, Generator
from traceback import walk_tb
from typing import Any

import pytest

from fastapi_better_auth._internal import remote_probe
from fastapi_better_auth._internal.once import Once, OnceByKey
from tests import cookies
from tests.deadlines import verifier as cookie_verifier
from tests.log_calls import LogCall, log_calls
from tests.log_hygiene import LIBRARY_LOGGER, LogSite, capturing
from tests.log_rows import (
    ADVISED,
    COOKIE,
    LATCHED,
    LIMITED,
    PERMISSIVE,
    REMOTE,
    ROWS,
    SQL_ROWS,
    TRANSIENT,
    UNAVAILABLE,
    WANTED,
    Outcome,
    ask,
    bearer_answering,
    probed,
    remote,
    required,
    wanting,
)
from tests.remote_outage import Upstream
from tests.stores import TOKEN, StoreFixture
from tests.tokens import Clock

SQL_CASES = {
    "async-asyncio": ("async", "asyncio"),
    "sync-asyncio": ("sync", "asyncio"),
    "sync-trio": ("sync", "trio"),
}
"""aiosqlite is an asyncio driver, so the async store has no trio leg."""


class LogBroke(RuntimeError):
    """What the broken logs here raise."""


class RaisingFilter(logging.Filter):
    """Raises on the lines of `template`, or on every line; `met` is what it raised on."""

    def __init__(self, template: str | None) -> None:
        super().__init__()
        self._template = template
        self.met: list[str] = []

    def filter(self, record: logging.LogRecord) -> bool:
        if self._template is not None and record.msg != self._template:
            return True
        self.met.append(str(record.msg))
        raise LogBroke("a deployment's log filter is broken")


class RaisingHandler(logging.Handler):
    """Cannot write, and raises what `logging` expects a handler to report."""

    def __init__(self) -> None:
        super().__init__()
        self.met: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        try:
            raise OSError("the disk is full")
        except OSError:
            self.handleError(record)

    def handleError(self, record: logging.LogRecord) -> None:
        self.met.append(str(record.msg))
        raise LogBroke("a deployment's log handler is broken")


@contextlib.contextmanager
def a_filter_on_the_line(site: LogSite) -> Generator[list[str], None, None]:
    with _filtered(RaisingFilter(site.template)) as met:
        yield met


@contextlib.contextmanager
def a_filter_on_every_line(site: LogSite) -> Generator[list[str], None, None]:
    with _filtered(RaisingFilter(None)) as met:
        yield met


@contextlib.contextmanager
def _filtered(broken: RaisingFilter) -> Generator[list[str], None, None]:
    library = logging.getLogger(LIBRARY_LOGGER)
    library.addFilter(broken)
    try:
        yield broken.met
    finally:
        library.removeFilter(broken)


@contextlib.contextmanager
def a_handler_on_every_line(site: LogSite) -> Generator[list[str], None, None]:
    library = logging.getLogger(LIBRARY_LOGGER)
    broken = RaisingHandler()
    library.addHandler(broken)
    try:
        yield broken.met
    finally:
        library.removeHandler(broken)


BROKEN_LOGS = {
    "a filter on the line": a_filter_on_the_line,
    "a filter on every line": a_filter_on_every_line,
    "a handler on every line": a_handler_on_every_line,
}


@pytest.fixture
async def sql(case: str, tmp_path: pathlib.Path) -> AsyncIterator[StoreFixture]:
    fixture = StoreFixture(tmp_path, SQL_CASES[case][0])
    yield fixture
    await fixture.aclose()


@pytest.fixture(autouse=True)
def advice_not_given_yet(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    """Both lines of the unsigned-bearer rung have a latch that outlives a run, so each gets its own."""

    def reset() -> None:
        monkeypatch.setattr(remote_probe, "_advised", Once())
        monkeypatch.setattr(remote_probe, "_uncontrolled", OnceByKey())

    reset()
    return reset


async def compared(
    site: LogSite,
    statuses: tuple[int, ...],
    broken: str,
    run: Callable[[], Awaitable[Outcome]],
    reset: Callable[[], None],
) -> None:
    with capturing() as records:
        working = await run()
    said = [record.msg for record in records if record.name == LIBRARY_LOGGER]
    assert site.template in said, "the row does not write its line"
    assert working.statuses == statuses
    assert [answer.linked for answer in working.answers] == [()] * len(statuses)

    reset()
    with BROKEN_LOGS[broken](site) as met:
        outcome = await run()

    assert outcome == working
    lines = [line for line in said if broken != "a filter on the line" or line == site.template]
    assert met == lines, "a line was lost, or written again"


@pytest.mark.anyio
@pytest.mark.parametrize("broken", list(BROKEN_LOGS))
@pytest.mark.parametrize("label", list(ROWS))
async def test_a_log_that_raises_changes_no_answer(
    label: str, broken: str, advice_not_given_yet: Callable[[], None]
) -> None:
    row = ROWS[label]

    await compared(row.site, row.statuses, broken, row.run, advice_not_given_yet)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("case", "anyio_backend"),
    [(case, backend) for case, (_, backend) in SQL_CASES.items()],
    ids=list(SQL_CASES),
)
@pytest.mark.parametrize("broken", list(BROKEN_LOGS))
@pytest.mark.parametrize("label", list(SQL_ROWS))
async def test_a_log_that_raises_changes_no_answer_of_a_sql_store(
    label: str, broken: str, sql: StoreFixture, advice_not_given_yet: Callable[[], None]
) -> None:
    row = SQL_ROWS[label]

    await compared(row.site, row.statuses, broken, lambda: row.run(sql), advice_not_given_yet)


@pytest.mark.anyio
async def test_a_handler_that_raises_takes_nothing_from_the_record_another_one_was_given() -> None:
    """The contained error is on it with its traceback, as under a working log. That the library's
    frames there are empty is `test_logged_own_frames.py`'s."""
    label = "an error out of verify"
    with capturing_before(a_handler_on_every_line, ROWS[label].site) as records:
        outcome = await ROWS[label].run()

    assert outcome.statuses == (401,)
    (record,) = [each for each in records if each.msg == ROWS[label].site.template]
    assert record.exc_info is not None
    error, traceback = record.exc_info[1:]
    assert type(error) is RuntimeError
    assert traceback is not None and traceback is error.__traceback__
    assert [frame.f_code.co_name for frame, _ in walk_tb(traceback)] == ["_verified", "verify"]


@contextlib.contextmanager
def capturing_before(
    broken: Callable[[LogSite], contextlib.AbstractContextManager[list[str]]], site: LogSite
) -> Generator[list[logging.LogRecord], None, None]:
    """Two handlers on the library's logger: one that keeps each record, then the broken one."""
    records: list[logging.LogRecord] = []
    keeping = logging.Handler()
    keeping.emit = records.append  # type: ignore[method-assign]
    library = logging.getLogger(LIBRARY_LOGGER)
    library.addHandler(keeping)
    try:
        with broken(site):
            yield records
    finally:
        library.removeHandler(keeping)


# ---------------------------------------------------------------- an interrupt


class Stopped(BaseException):
    """No `Exception`, as a `KeyboardInterrupt` and a cancellation are none."""


class StoppingFilter(logging.Filter):
    def __init__(self, template: str) -> None:
        super().__init__()
        self._template = template

    def filter(self, record: logging.LogRecord) -> bool:
        if record.msg == self._template:
            raise Stopped
        return True


@contextlib.contextmanager
def stopped_at(site: LogSite) -> Generator[None, None, None]:
    library = logging.getLogger(LIBRARY_LOGGER)
    stopping = StoppingFilter(site.template)
    library.addFilter(stopping)
    try:
        yield
    finally:
        library.removeFilter(stopping)


@pytest.mark.anyio
@pytest.mark.parametrize("label", list(ROWS))
async def test_an_interrupt_in_the_line_still_leaves(label: str) -> None:
    row = ROWS[label]

    with stopped_at(row.site), pytest.raises(Stopped):
        await row.run()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("case", "anyio_backend"),
    [(case, backend) for case, (_, backend) in SQL_CASES.items()],
    ids=list(SQL_CASES),
)
@pytest.mark.parametrize("label", list(SQL_ROWS))
async def test_an_interrupt_in_a_sql_store_s_line_still_leaves(
    label: str, sql: StoreFixture
) -> None:
    row = SQL_ROWS[label]

    with stopped_at(row.site), pytest.raises(Stopped):
        await row.run(sql)


def limited() -> tuple[Any, Any, Clock]:
    clock = Clock()
    return required(remote(probed(LIMITED), clock=clock)), REMOTE, clock


def advised() -> tuple[Any, Any, Clock]:
    clock = Clock()
    return required(remote(bearer_answering(PERMISSIVE), clock=clock)), REMOTE, clock


def unavailable() -> tuple[Any, Any, Clock]:
    clock = Clock()
    return required(remote(Upstream(probe=UNAVAILABLE), clock=clock)), REMOTE, clock


def wanted() -> tuple[Any, Any, Clock]:
    store = cookies.FakeStore(sessions={TOKEN: cookies.stored_session(TOKEN)})
    return required(cookie_verifier(store), wanting()), COOKIE, Clock()


ONCE: dict[str, tuple[LogSite, Callable[[], tuple[Any, Any, Clock]], int]] = {
    "the back-off": (LATCHED, limited, 401),
    "the unsigned-bearer advice": (ADVISED, advised, 200),
    "the probe's transient status": (TRANSIENT, unavailable, 401),
    "a model's missing field": (WANTED, wanted, 401),
}
"""The lines written once: the latch is closed before its line is written."""


@pytest.mark.anyio
@pytest.mark.parametrize("label", list(ONCE))
async def test_a_line_that_was_interrupted_is_not_written_again(label: str) -> None:
    site, deployed, status = ONCE[label]
    dependency, headers, clock = deployed()
    with stopped_at(site), pytest.raises(Stopped):
        await ask(dependency, headers)
    clock.advance(11)

    with capturing() as records:
        answer = await ask(dependency, headers)

    assert answer.status == status
    assert [record for record in records if record.msg == site.template] == []


# ---------------------------------------------------------------- the record


def assert_written_by(record: logging.LogRecord, call: LogCall) -> None:
    assert record.name == LIBRARY_LOGGER
    level = "error" if call.site.level == "exception" else call.site.level
    assert record.levelname == level.upper()
    assert record.module == call.site.module
    assert pathlib.Path(record.pathname) == call.path
    assert record.funcName == call.function
    assert call.first_line <= record.lineno <= call.last_line
    assert (record.exc_info is not None) == call.gives_an_error
    record.getMessage()


@pytest.mark.anyio
@pytest.mark.parametrize("label", list(ROWS))
async def test_the_record_names_the_function_that_wrote_the_line(label: str) -> None:
    row = ROWS[label]
    (call,) = [each for each in log_calls() if each.site == row.site]

    with capturing() as records:
        await row.run()

    written = [record for record in records if record.msg == row.site.template]
    assert written
    for record in written:
        assert_written_by(record, call)


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
@pytest.mark.parametrize("label", list(SQL_ROWS))
async def test_the_record_of_a_sql_store_names_the_function_that_wrote_the_line(
    label: str, tmp_path: pathlib.Path
) -> None:
    row = SQL_ROWS[label]
    (call,) = [each for each in log_calls() if each.site == row.site]
    build = StoreFixture(tmp_path, "sync")

    with capturing() as records:
        await row.run(build)
    await build.aclose()

    written = [record for record in records if record.msg == row.site.template]
    assert written
    for record in written:
        assert_written_by(record, call)
