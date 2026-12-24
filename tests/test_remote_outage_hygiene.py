"""What the line about an unusable get-session may carry, and that saying it changes no answer.

The line names the configured address and a cause made of this library's own words, a status
number and a class name. The cookie, a header, the body and whatever text a custom `Transport`
puts into its own error are in none of it. Saying it is best effort: a deployment's log filter or
handler that raises, or an injected clock that raises, leaves the same refusal with nothing on its
traceback.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager

import anyio
import pytest

from fastapi_better_auth import AuthServiceUnavailable
from fastapi_better_auth._internal.transport import TransportFailure
from tests.log_hygiene import (
    broken_log_filter,
    broken_log_handler,
    capturing,
    needles,
    rendered,
)
from tests.refusal_frames import holding
from tests.remote_fixtures import (
    COOKIE_VALUE,
    SET_COOKIE_HEADER,
    TOKEN,
    document,
    with_cookie,
)
from tests.remote_outage import KINDS, LINE, PROBE_KINDS, Deployment, Kind, Upstream, lines
from tests.test_monotonic_clock_frames import BreakingClock
from tests.transports import Answer, Reply, json_reply

pytestmark = pytest.mark.anyio

NEEDLES = needles(COOKIE_VALUE, TOKEN)
PLANTED = f"[ConnectError] the request was cookie: {COOKIE_VALUE}"
"""A custom transport's own text. It starts as a shipped adapter's does, to be taken for one."""


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def leaked(text: str) -> bool:
    return any(needle in text for needle in NEEDLES)


def held(refusal: BaseException, *ignore: object) -> list[str]:
    return sorted({where for each in NEEDLES for where in holding(refusal, each, ignore=ignore)})


# ---------------------------------------------------------------- the text


NAMING = document()
"""An answer that names the session token in its body."""

ANSWERS: dict[str, Answer] = {
    "a 500 with a body and a cookie": json_reply(NAMING, status=500, headers=SET_COOKIE_HEADER),
    "a page that repeats the cookie": Reply(COOKIE_VALUE.encode(), content_type="text/html"),
    "a content type that is the token": Reply(b"null", content_type=TOKEN),
    "a body that is no JSON": Reply(COOKIE_VALUE.encode(), headers=SET_COOKIE_HEADER),
    "a list": json_reply([NAMING], headers=SET_COOKIE_HEADER),
    "a document it cannot read": json_reply({**NAMING, "user": 3}, headers=SET_COOKIE_HEADER),
}


@pytest.mark.parametrize("label", list(ANSWERS))
async def test_nothing_of_the_request_or_the_answer_is_in_the_line(
    label: str, records: list[logging.LogRecord]
) -> None:
    await Deployment(Upstream(ANSWERS[label])).refused()

    assert [line for line in lines(records) if line.startswith("get-session")]
    assert not leaked(rendered(records))


class LeakyError(Exception):
    """A custom transport's own error, with the cookie in its text."""


def planted_attribute() -> TransportFailure:
    """Text where a shipped adapter keeps the class of its client's error."""
    failure = TransportFailure(reason=PLANTED)
    failure.client_error = COOKIE_VALUE  # type: ignore[assignment]
    return failure


CUSTOM: dict[str, tuple[Callable[[], Exception], str]] = {
    "its own class": (lambda: LeakyError(PLANTED), "LeakyError"),
    "the internal class": (lambda: TransportFailure(reason=PLANTED), "TransportFailure"),
    "the token in the brackets": (
        lambda: TransportFailure(reason=f"[{TOKEN}] https://auth.example.com"),
        "TransportFailure",
    ),
    "text for the class": (planted_attribute, "TransportFailure"),
}


@pytest.mark.parametrize("label", list(CUSTOM))
async def test_a_custom_transports_text_is_never_printed(
    label: str, records: list[logging.LogRecord]
) -> None:
    make, name = CUSTOM[label]
    called = Deployment(Upstream(make()))
    probed = Deployment(Upstream(probe=make()))

    refusals = [await called.refused(), await probed.refused()]

    assert lines(records) == [
        LINE % f"the fetch failed ({name})",
        LINE % f"the readiness probe could not reach it ({name})",
    ]
    assert not leaked(rendered(records))
    assert [f"[{name}]" in refusal.reason for refusal in refusals] == [True, True]
    assert not any(leaked(refusal.reason) for refusal in refusals)


async def test_a_custom_transports_own_refusal_is_said_by_its_class(
    records: list[logging.LogRecord],
) -> None:
    """`AuthServiceUnavailable` raised by the transport leaves as it is, with the reason its
    author wrote. The line has the class only."""
    refusal = AuthServiceUnavailable(reason=PLANTED)

    called = await Deployment(Upstream(refusal)).refused()
    probed = await Deployment(Upstream(probe=refusal)).refused()

    assert called is probed is refusal
    assert lines(records) == [
        LINE % "the fetch failed (AuthServiceUnavailable)",
        LINE % "the readiness probe could not reach it (AuthServiceUnavailable)",
    ]
    assert not leaked(rendered(records))


# ---------------------------------------------------------------- the answer


BROKEN_LOGS: dict[str, Callable[[], AbstractContextManager[None]]] = {
    "filter": broken_log_filter,
    "handler": broken_log_handler,
}

SAID: dict[str, tuple[Kind, bool]] = {
    **{
        f"the call, {label}": (kind, False)
        for label, kind in KINDS.items()
        # The reader warns about that document itself, in a line this change does not touch.
        if label != "another document"
    },
    **{f"the probe, {label}": (kind, True) for label, kind in PROBE_KINDS.items()},
}


def deployed(kind: Kind, probing: bool) -> Deployment:
    return Deployment(Upstream(probe=kind.answer) if probing else Upstream(kind.answer))


@pytest.mark.parametrize("broken", list(BROKEN_LOGS))
@pytest.mark.parametrize("label", list(SAID))
async def test_a_log_that_raises_leaves_the_same_refusal(label: str, broken: str) -> None:
    kind, probing = SAID[label]
    deployment = deployed(kind, probing)
    connection = with_cookie()

    with BROKEN_LOGS[broken]():
        refusal = await deployment.refused(connection)

    assert type(refusal) is AuthServiceUnavailable
    assert refusal.reason.startswith(kind.reason)
    assert (refusal.__cause__, refusal.__context__) == (None, None)
    assert held(refusal, connection, deployment.upstream) == []


@pytest.mark.parametrize("broken", list(BROKEN_LOGS))
async def test_a_log_that_raises_leaves_a_full_queues_refusal(broken: str) -> None:
    gate = anyio.Event()

    class Slow(Upstream):
        async def get(self, *args: object, **kwargs: object) -> object:
            answer = await super().get(*args, **kwargs)  # type: ignore[arg-type]
            if self.calls:
                await gate.wait()
            return answer

    deployment = Deployment(Slow(), concurrency=1, queue_timeout=0.1)
    connection = with_cookie()

    async with anyio.create_task_group() as group:
        group.start_soon(deployment.ask)
        await anyio.wait_all_tasks_blocked()
        with BROKEN_LOGS[broken]():
            refusal = await deployment.refused(connection)
        gate.set()

    assert refusal.reason == "get-session outbound queue saturated after 0.1s"
    assert (refusal.__cause__, refusal.__context__) == (None, None)
    assert held(refusal, connection, deployment.upstream) == []


@pytest.mark.parametrize("label", list(SAID))
async def test_a_clock_that_raises_where_the_line_reads_it_leaves_the_same_refusal(
    label: str, records: list[logging.LogRecord]
) -> None:
    kind, probing = SAID[label]
    clock = BreakingClock("outage.py:admit")
    deployment = Deployment(
        Upstream(probe=kind.answer) if probing else Upstream(kind.answer), clock=clock
    )
    connection = with_cookie()

    refusal = await deployment.refused(connection)

    assert clock.broke == ["outage.py:admit"], "the clock was not read where the line is decided"
    assert type(refusal) is AuthServiceUnavailable
    assert refusal.reason.startswith(kind.reason)
    assert (refusal.__cause__, refusal.__context__) == (None, None)
    assert held(refusal, connection, deployment.upstream) == []
    assert lines(records) == []


async def test_a_call_that_completes_does_not_read_the_clock_for_the_line() -> None:
    """So a clock cannot fail a request that works on account of a line nobody needs."""
    clock = BreakingClock("outage.py:rearm")
    upstream = Upstream(KINDS["a 500"].answer)
    deployment = Deployment(upstream, clock=clock)
    await deployment.refused()

    await deployment.completes()

    assert clock.broke == []
