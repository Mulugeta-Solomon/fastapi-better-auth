"""`is_null_body` (tests/e2e/null_body.py): whether a get-session body is literally `null`.

The live lane asserts on this bool instead of on the parsed body, because a failing assertion on
the body prints it, and a session body carries the session token.
"""

from __future__ import annotations

import json

import pytest

from tests.e2e.null_body import is_null_body

SESSION_BODY = json.dumps({"session": {"token": "not-a-real-token"}, "user": {"id": "u1"}})


@pytest.mark.parametrize("text", ["null", " null\n"], ids=["bare", "padded"])
def test_a_null_body_is_null(text: str) -> None:
    assert is_null_body(text)


@pytest.mark.parametrize(
    "text",
    [SESSION_BODY, "{}", "false", "0", '""', "[]"],
    ids=["session", "empty-object", "false", "zero", "empty-string", "empty-list"],
)
def test_anything_else_is_not_null(text: str) -> None:
    """Only JSON `null` is upstream's "no session"; a falsy value is not it."""
    assert not is_null_body(text)


def test_a_body_that_is_not_json_raises() -> None:
    """Not `null` and not a session: a broken answer fails the leg rather than passing it."""
    with pytest.raises(json.JSONDecodeError):
        is_null_body("<html>")
