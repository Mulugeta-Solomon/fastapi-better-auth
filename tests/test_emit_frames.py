"""The emit-time instrument, proved before `test_emit_time_frames.py` uses it.

Each probe is a hand-made function that logs on this library's logger from inside an `except`, so
the record is emitted while that function's frame is still live: one that holds a token while it
logs is seen, the same one scrubbing first is not, and one that keeps an exception in a local is
reported as keeping it. The rest pin the instrument's own edges: the logged exception itself is
not "kept", an ignored object is not a hit, a `repr` that raises is recorded rather than fatal,
the handler comes off on every path, and a fault inside `emit` fails the test without turning
the log call into a raise.
"""

from __future__ import annotations

import logging
from typing import Any, cast

import pytest

from fastapi_better_auth import BetterAuth, SessionError
from tests.emit_frames import watching
from tests.fakes import connection, resolver_of
from tests.log_hygiene import LIBRARY_LOGGER, QuietlyRaisingVerifier
from tests.refusal_frames import TOKEN, holding

FILE = "test_emit_frames.py"
MESSAGE = "a probe's accident"
library = logging.getLogger(LIBRARY_LOGGER)


class Unprintable:
    def __repr__(self) -> str:
        raise RuntimeError("this repr is broken")


def logs_holding(session_token: str) -> None:
    try:
        raise RuntimeError("an accident")
    except RuntimeError:
        library.exception(MESSAGE)


def logs_then_scrubs(session_token: str) -> None:
    """The shape of the defect: scrubbed in `finally`, which runs after the record is emitted."""
    try:
        try:
            raise RuntimeError("an accident")
        except RuntimeError:
            library.exception(MESSAGE)
    finally:
        del session_token


def scrubs_then_logs(session_token: str) -> None:
    try:
        raise RuntimeError("an accident")
    except RuntimeError:
        del session_token
        library.exception(MESSAGE)


def keeps_a_refusal() -> None:
    try:
        raise RuntimeError("an accident")
    except RuntimeError as exc:
        logged = exc
        library.exception(MESSAGE)
        failure = ValueError("the refusal decided in here")
    assert logged is not failure


def carries(held: list[str]) -> None:
    try:
        raise RuntimeError("an accident")
    except RuntimeError:
        library.exception(MESSAGE)


class Carrier:
    """Stands in for the connection: an object out of scope by type, not by identity."""

    def __init__(self, value: str) -> None:
        self.value = value


def carries_both(held: Carrier, loose: str) -> None:
    try:
        raise RuntimeError("an accident")
    except RuntimeError:
        library.exception(MESSAGE)


def logs_beside(broken: Unprintable) -> None:
    try:
        raise RuntimeError("an accident")
    except RuntimeError:
        library.exception(MESSAGE)


class TestAtEmit:
    def test_a_frame_that_logs_while_holding_a_token_is_seen(self) -> None:
        with watching([TOKEN]) as emitted:
            logs_holding(TOKEN)

        assert [(each.message, each.level) for each in emitted] == [(MESSAGE, logging.ERROR)]
        assert emitted[0].held == (f"{FILE}:logs_holding.session_token",)
        assert emitted[0].shown.everywhere == (f"{FILE}:logs_holding.session_token",)

    def test_a_scrub_in_finally_is_seen_at_emit_and_missed_after_the_fact(self) -> None:
        """Why the instrument exists: the after-the-fact walk passes this frame."""
        with watching([TOKEN]) as emitted:
            logs_then_scrubs(TOKEN)

        logged = emitted[0].logged
        assert logged is not None
        assert emitted[0].held == (f"{FILE}:logs_then_scrubs.session_token",)
        assert holding(logged, TOKEN) == []
        assert emitted[0].again().held == ()

    def test_read_again_a_frame_that_never_scrubs_still_holds_it(self) -> None:
        with watching([TOKEN]) as emitted:
            logs_holding(TOKEN)

        later = emitted[0].again()
        assert (later.message, later.held) == (MESSAGE, (f"{FILE}:logs_holding.session_token",))
        assert later.shown.everywhere == (f"{FILE}:logs_holding.session_token",)

    def test_an_object_of_an_ignored_type_is_not_a_hit_and_others_still_are(self) -> None:
        carrier = Carrier(TOKEN)

        with watching([TOKEN]) as emitted:
            carries_both(carrier, TOKEN)
        with watching([TOKEN], ignore_types=(Carrier,)) as ignoring:
            carries_both(carrier, TOKEN)

        both = (f"{FILE}:carries_both.held", f"{FILE}:carries_both.loose")
        assert emitted[0].held == emitted[0].again().held == both
        assert ignoring[0].held == ignoring[0].again().held == (f"{FILE}:carries_both.loose",)

    def test_the_same_frame_scrubbing_first_is_not_seen(self) -> None:
        with watching([TOKEN]) as emitted:
            scrubs_then_logs(TOKEN)

        assert [each.message for each in emitted] == [MESSAGE]
        assert emitted[0].held == ()
        assert emitted[0].shown.everywhere == ()

    def test_a_test_frame_is_not_a_library_frame(self) -> None:
        with watching([TOKEN]) as emitted:
            logs_holding(TOKEN)

        assert emitted[0].held_in_library == ()
        assert emitted[0].shown.in_library == ()
        assert emitted[0].library_frames == ()

    @pytest.mark.anyio
    async def test_a_library_frame_is_named_as_one(self) -> None:
        """The dispatcher's own frame, seen on a real contained accident's traceback."""
        auth = BetterAuth(verifiers=[QuietlyRaisingVerifier()])
        resolve = resolver_of(auth.current_session())

        with watching([TOKEN]) as emitted, pytest.raises(SessionError):
            await resolve(connection(x_quiet=TOKEN))

        assert [each.message for each in emitted] == ["QuietlyRaisingVerifier.verify raised"]
        assert emitted[0].library_frames == ("core.py:_verified",)

    def test_an_ignored_object_is_not_a_hit(self) -> None:
        carrier = [TOKEN]

        with watching([TOKEN]) as emitted:
            carries(carrier)
        with watching([TOKEN], ignore=[carrier]) as ignoring:
            carries(carrier)

        assert emitted[0].held == emitted[0].shown.everywhere == (f"{FILE}:carries.held",)
        assert ignoring[0].held == ignoring[0].shown.everywhere == ()

    def test_a_repr_that_raises_is_recorded_and_not_fatal(self) -> None:
        with watching([TOKEN]) as emitted:
            logs_beside(Unprintable())

        assert [each.message for each in emitted] == [MESSAGE]
        assert emitted[0].shown.unrepresentable == (f"{FILE}:logs_beside.broken",)
        assert emitted[0].shown.everywhere == ()

    def test_a_record_without_an_exception_is_kept_with_nothing_walked(self) -> None:
        with watching([TOKEN]) as emitted:
            library.warning("a plain line")

        assert [(each.message, each.logged) for each in emitted] == [("a plain line", None)]
        assert emitted[0].kept() == []


class TestAfterTheFact:
    def test_a_frame_that_keeps_an_exception_is_reported_as_keeping_it(self) -> None:
        with watching([TOKEN]) as emitted:
            keeps_a_refusal()

        assert emitted[0].kept(library_only=False) == [
            f"{FILE}:keeps_a_refusal.failure<ValueError>"
        ]

    def test_only_library_frames_count_by_default(self) -> None:
        with watching([TOKEN]) as emitted:
            keeps_a_refusal()

        assert emitted[0].kept() == []


class TestTheHandler:
    def test_it_comes_off_when_the_body_raises(self) -> None:
        before = list(library.handlers)

        with pytest.raises(ZeroDivisionError), watching([TOKEN]):
            _ = 1 / 0

        assert library.handlers == before

    def test_it_comes_off_when_the_body_completes(self) -> None:
        before = list(library.handlers)

        with watching([TOKEN]):
            assert len(library.handlers) == len(before) + 1

        assert library.handlers == before

    def test_a_fault_inside_emit_fails_the_test_and_not_the_log_call(self) -> None:
        not_a_needle = cast("Any", [42])

        with pytest.raises(AssertionError, match="TypeError"), watching(not_a_needle):
            logs_holding(TOKEN)
