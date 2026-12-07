"""The instrument reads what a reporter writes: a method's `self`, and every carrier it names.

`tests/refusal_frames.py` is the instrument behind D-094; `test_refusal_frames_cookie.py` proves
the one walk from hand-made exceptions. This file proves what the walk reads as a value. A miss
here is the defect - every assertion that rests on `holding` would pass while the promise is
broken - so each case plants the credential in one carrier and asserts it is found, by name.

`self` is a frame local like any other: a reporter that captures locals serializes it. An object
whose attribute carries the credential is found as its method's `self`, and the same object passed
in `ignore` is not, which is how a row puts a test fake or an operator's object out of scope.
"""

from __future__ import annotations

import pytest

from tests.refusal_frames import MAX_DEPTH, TOKEN, buried, holding

FILE = "test_refusal_frames_carriers.py"


def _leaky(session_token: str) -> None:
    raise ValueError("first")


def _leaked() -> ValueError:
    """A `ValueError` whose own traceback holds `TOKEN` in `_leaky`'s frame, and nothing else."""
    try:
        _leaky(TOKEN)
    except ValueError as caught:
        return caught
    raise AssertionError("_leaky did not raise")  # pragma: no cover


LEAKY = f"{FILE}:_leaky.session_token"


# ---------------------------------------------------------------- `self`


class Keeper:
    """An object that keeps the credential in an attribute, and refuses from a method."""

    def __init__(self, held: object) -> None:
        self.held = held

    def refuse(self) -> None:
        raise ValueError("refused")


class KeptFailure(ValueError):
    """An exception that carries the credential as an attribute and raises from its own method."""

    held: object = None

    def refuse(self) -> None:
        raise RuntimeError("refused")


class TestSelf:
    def test_an_object_carrying_the_credential_is_found_as_its_method_s_self(self) -> None:
        with pytest.raises(ValueError) as caught:
            Keeper(TOKEN).refuse()

        assert holding(caught.value, TOKEN) == [f"{FILE}:refuse.self"]

    def test_the_same_object_passed_in_ignore_is_not_found(self) -> None:
        """The precondition is the exact list: this test's own `keeper` local is on the traceback
        too, and `ignore` takes the one object, so both entries go together."""
        keeper = Keeper(TOKEN)

        with pytest.raises(ValueError) as caught:
            keeper.refuse()

        own_local = f"{FILE}:test_the_same_object_passed_in_ignore_is_not_found.keeper"
        assert holding(caught.value, TOKEN) == [f"{FILE}:refuse.self", own_local]
        assert holding(caught.value, TOKEN, ignore=[keeper]) == []

    def test_a_self_that_is_deeper_than_the_limit_is_not_found(self) -> None:
        """`self` counts as the frame local, depth zero, exactly as any other local does."""
        with pytest.raises(ValueError) as caught:
            Keeper(buried(TOKEN, MAX_DEPTH - 1)).refuse()
        with pytest.raises(ValueError) as beyond:
            Keeper(buried(TOKEN, MAX_DEPTH)).refuse()

        assert holding(caught.value, TOKEN) == [f"{FILE}:refuse.self"]
        assert holding(beyond.value, TOKEN) == []

    def test_an_exception_that_is_the_self_of_a_frame_is_checked_and_still_followed(self) -> None:
        """The failure is `self` in `refuse`, so it is a hit there as a value; it is also entered,
        as a hit under its type's name, and its own traceback is followed to `_leaky`. Passed in
        `ignore`, it is no hit as a value anywhere, and its traceback is still followed."""
        failure = KeptFailure("refused")
        failure.held = TOKEN
        failure.__context__ = _leaked()

        with pytest.raises(RuntimeError) as caught:
            failure.refuse()

        own_local = (
            f"{FILE}:test_an_exception_that_is_the_self_of_a_frame_is_checked_and_still_followed"
            ".failure"
        )
        assert holding(caught.value, TOKEN) == sorted(
            ["(raised):KeptFailure", f"{FILE}:refuse.self", own_local, LEAKY]
        )
        assert holding(caught.value, TOKEN, ignore=[failure]) == [LEAKY]
