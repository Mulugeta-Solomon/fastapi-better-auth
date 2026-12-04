"""What the 429 latch reads of upstream's answer, and what it still does with it (F78).

`BackoffLatch.observe` is handed upstream's get-session answer, which can name the session in its
body and in a `set-cookie` header. It reads the status, and the headers only on a 429, and keeps
nothing of the answer while it asks the clock or warns: `tests/test_remote_answer_frames.py` and
`tests/test_monotonic_clock_frames.py` walk those frames. These rows hold what `observe` does
unchanged: a response that is not a 429 is ignored without its headers being read; a 429 while
latched is ignored and does not extend the window; a 429 while unlatched sets the window from the
back-off upstream named and warns once, in the same words. `tests/test_remote_backoff.py` keeps
the latch's own rules (the header order, the default, the clamp, clearing by time).
"""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping
from typing import cast

import pytest

from fastapi_better_auth import TransportResponse
from fastapi_better_auth._internal.remote_backoff import BackoffLatch
from tests.log_hygiene import capturing

LIBRARY_LOGGER = "fastapi_better_auth"
WARNED = "get-session is rate-limited upstream (429); backing off 7s before the next call"
"""The latch's one line, word for word, for a 429 that names a seven-second back-off."""


class Clock:
    def __init__(self) -> None:
        self.now = 500.0

    def __call__(self) -> float:
        return self.now


class CountedAnswer:
    """An answer that counts each read of its headers, so a row can say none happened."""

    def __init__(self, status: int, headers: Mapping[str, str]) -> None:
        self.status_code = status
        self._headers = headers
        self.header_reads = 0

    @property
    def headers(self) -> Mapping[str, str]:
        self.header_reads += 1
        return self._headers


def reply(status: int, **headers: str) -> TransportResponse:
    return TransportResponse(status_code=status, headers=dict(headers), content=b"")


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def warnings_of(records: list[logging.LogRecord]) -> list[str]:
    return [
        record.getMessage()
        for record in records
        if record.name == LIBRARY_LOGGER and record.levelno == logging.WARNING
    ]


@pytest.mark.parametrize("status", [200, 302, 401, 404, 500, 503])
def test_an_answer_that_is_not_a_429_is_ignored_without_its_headers_being_read(
    status: int, records: list[logging.LogRecord]
) -> None:
    latch = BackoffLatch(clock=Clock())
    answer = CountedAnswer(status, {"x-retry-after": "10"})

    latch.observe(cast("TransportResponse", answer))

    assert answer.header_reads == 0, "the headers of an answer that is not a 429 were read"
    assert not latch.latched()
    assert warnings_of(records) == []


def test_a_429_has_its_headers_read() -> None:
    """The instrument above, proved: a 429 is read, so a count of zero means something."""
    latch = BackoffLatch(clock=Clock())
    answer = CountedAnswer(429, {"x-retry-after": "10"})

    latch.observe(cast("TransportResponse", answer))

    assert answer.header_reads > 0
    assert latch.latched()


def test_a_429_while_unlatched_sets_the_window_it_names_and_warns_once_in_the_same_words(
    records: list[logging.LogRecord],
) -> None:
    clock = Clock()
    latch = BackoffLatch(clock=clock)

    latch.observe(reply(429, **{"x-retry-after": "7"}))

    assert warnings_of(records) == [WARNED]
    clock.now += 6.999
    assert latch.latched()
    clock.now += 0.001
    assert not latch.latched(), "the window is the seven seconds upstream named"


def test_a_429_while_latched_is_ignored_and_does_not_extend_the_window(
    records: list[logging.LogRecord],
) -> None:
    clock = Clock()
    latch = BackoffLatch(clock=clock)
    latch.observe(reply(429, **{"x-retry-after": "7"}))
    clock.now += 5.0

    latch.observe(reply(429, **{"x-retry-after": "60"}))

    assert warnings_of(records) == [WARNED], "a 429 while latched warned again"
    clock.now += 2.0
    assert not latch.latched(), "a 429 while latched extended the window"
