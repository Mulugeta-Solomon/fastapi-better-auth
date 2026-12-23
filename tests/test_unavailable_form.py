"""The 503 form of `AuthServiceUnavailable`: one object that tells the same truth everywhere.

A handler, a log line and a house envelope all read it, so status, body and headers agree on
the instance, and `repr` and pickling keep what it is. The 401 form is untouched, and the guard
on subclasses still refuses a class that tries to answer 503 by a constant.
"""

from __future__ import annotations

import copy
import gc
import pickle
import traceback
from collections.abc import Callable, Mapping
from typing import ClassVar

import pytest

from fastapi_better_auth import BEARER_CHALLENGE, AuthServiceUnavailable, SessionError
from fastapi_better_auth._internal.unavailable import (
    UNAVAILABLE_DETAIL,
    AuthServiceUnavailable503,
)

REASON = "session store lookup did not answer within 5.0s [fp=9f3ab21c]"
RETRY_AFTER = 7


@pytest.fixture(autouse=True)
def collect_dead_subclasses() -> None:
    """Rogue subclasses briefly enter `__subclasses__()` before their creation raises."""
    gc.collect()


def answer() -> AuthServiceUnavailable503:
    return AuthServiceUnavailable503(reason=REASON, retry_after=RETRY_AFTER)


def test_it_is_still_an_auth_service_unavailable_with_the_same_reason() -> None:
    error = answer()

    assert isinstance(error, AuthServiceUnavailable)
    assert isinstance(error, SessionError)
    assert error.reason == REASON


def test_every_attribute_a_reader_can_take_says_503() -> None:
    error = answer()
    expected = {"Retry-After": str(RETRY_AFTER)}

    assert (error.status_code, error.detail, error.headers) == (503, UNAVAILABLE_DETAIL, expected)
    assert error.response_status == 503
    assert error.response_detail == UNAVAILABLE_DETAIL
    assert error.response_headers == expected
    assert error.retry_after == RETRY_AFTER


def test_the_detail_is_generic() -> None:
    assert UNAVAILABLE_DETAIL == "Service unavailable"


def test_it_carries_no_authentication_challenge() -> None:
    error = answer()

    for headers in (error.headers, error.response_headers):
        assert headers is not None
        assert {name.lower() for name in headers} == {"retry-after"}


def test_the_headers_are_per_instance_and_the_envelope_view_is_read_only() -> None:
    first, second = answer(), answer()
    assert first.headers is not None
    assert first.headers is not second.headers

    first.headers["X-Edited"] = "1"

    assert second.headers == {"Retry-After": str(RETRY_AFTER)}
    assert first.response_headers == {"Retry-After": str(RETRY_AFTER)}
    view = first.response_headers
    assert view is not None
    with pytest.raises(TypeError):
        view["X-Edited"] = "1"  # pyright: ignore[reportIndexIssue]


def test_the_class_constants_are_untouched() -> None:
    """The 503 lives on the instance; the class still holds the sanctioned 401 constants."""
    assert AuthServiceUnavailable503.response_status == 401
    assert AuthServiceUnavailable503.response_headers is BEARER_CHALLENGE
    assert AuthServiceUnavailable.response_status == 401


def test_the_401_form_is_untouched() -> None:
    error = AuthServiceUnavailable(reason=REASON)

    assert (error.status_code, error.detail, error.headers) == (
        401,
        "Not authenticated",
        {"WWW-Authenticate": "Bearer"},
    )
    assert error.response_status == 401
    assert error.response_headers is BEARER_CHALLENGE
    assert repr(error) == f"AuthServiceUnavailable(reason={REASON!r})"
    assert type(pickle.loads(pickle.dumps(error))) is AuthServiceUnavailable


def test_the_503_form_is_named_as_the_class_it_is_a_form_of() -> None:
    """A log line and a saved search read the same with and without the opt-in (#205)."""
    form, public = type(answer()), AuthServiceUnavailable

    assert form is not public
    assert (form.__name__, form.__qualname__, form.__module__) == (
        public.__name__,
        public.__qualname__,
        public.__module__,
    )


def test_the_last_line_of_a_traceback_names_the_same_class_in_both_forms() -> None:
    """What differs after the name is `str()`: the status and the detail, never the reason."""
    default, opted = (
        traceback.format_exception(error)[-1].partition(": ")
        for error in (AuthServiceUnavailable(reason=REASON), answer())
    )

    assert opted[0] == default[0]
    assert (default[2], opted[2]) == ("401: Not authenticated\n", "503: Service unavailable\n")


def test_repr_carries_the_reason_and_the_retry_after_and_str_carries_neither() -> None:
    error = answer()

    assert repr(error) == f"AuthServiceUnavailable(reason={REASON!r}, retry_after={RETRY_AFTER})"
    assert REASON not in str(error)


def pickled(error: AuthServiceUnavailable503) -> object:
    return pickle.loads(pickle.dumps(error))


def copied(error: AuthServiceUnavailable503) -> object:
    return copy.copy(error)


def deep_copied(error: AuthServiceUnavailable503) -> object:
    return copy.deepcopy(error)


@pytest.mark.parametrize("revive", [pickled, copied, deep_copied])
def test_it_survives_pickle_and_copy_as_the_503(
    revive: Callable[[AuthServiceUnavailable503], object],
) -> None:
    revived = revive(answer())

    assert type(revived) is AuthServiceUnavailable503
    assert isinstance(revived, AuthServiceUnavailable503)
    assert revived.reason == REASON
    assert revived.retry_after == RETRY_AFTER
    assert (revived.status_code, revived.headers) == (503, {"Retry-After": str(RETRY_AFTER)})
    assert revived.response_status == 503


def test_retry_after_is_keyword_only_and_required() -> None:
    with pytest.raises(TypeError):
        AuthServiceUnavailable503(reason=REASON)  # pyright: ignore[reportCallIssue]
    with pytest.raises(TypeError):
        AuthServiceUnavailable503(REASON, RETRY_AFTER)  # pyright: ignore[reportCallIssue]


def test_a_subclass_still_may_not_answer_503_by_a_class_constant() -> None:
    with pytest.raises(TypeError, match="response_status"):

        class Loud(AuthServiceUnavailable):  # pyright: ignore[reportUnusedClass]
            response_status: ClassVar[int] = 503

    with pytest.raises(TypeError, match="response_status"):

        class Louder(AuthServiceUnavailable503):  # pyright: ignore[reportUnusedClass]
            response_status: ClassVar[int] = 503


def test_a_subclass_still_may_not_drop_the_challenge_by_a_class_constant() -> None:
    with pytest.raises(TypeError, match="response_headers"):

        class Quiet(AuthServiceUnavailable):  # pyright: ignore[reportUnusedClass]
            response_headers: ClassVar[Mapping[str, str] | None] = {"Retry-After": "5"}
