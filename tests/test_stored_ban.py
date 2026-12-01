"""`document_admits` (tests/e2e/stored_ban.py): `check_ban` on the user a stored document carries.

The live ban case compares the bridge with this verdict, worked out from the raw Redis document
rather than from anything the store returned, so it is the document's own user that decides it.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.e2e.stored_ban import document_admits, rewritten

PAST = "2020-01-01T00:00:00.000Z"
FUTURE = "2999-01-01T00:00:00.000Z"
"""Both as `JSON.stringify(new Date())` writes them: UTC, a trailing `Z`, three fractional digits."""


def document(**user: Any) -> bytes:
    """A `{session, user}` document as Better Auth stores it, with the user half given here."""
    session = {"token": "not-a-real-token", "userId": "u1", "expiresAt": FUTURE, "banned": True}
    return json.dumps({"session": session, "user": {"id": "u1", **user}}).encode()


@pytest.mark.parametrize(
    "user",
    [{"banned": False}, {}, {"banned": None}, {"banned": True, "banExpires": PAST}],
    ids=["not-banned", "no-admin-plugin", "null-banned", "lapsed-ban"],
)
def test_a_user_the_ban_check_admits(user: dict[str, Any]) -> None:
    """The session half says `banned: true` in every case: only the user half may decide."""
    assert document_admits(document(**user))


@pytest.mark.parametrize(
    "user",
    [
        {"banned": True},
        {"banned": True, "banExpires": None},
        {"banned": True, "banExpires": FUTURE},
    ],
    ids=["permanent", "null-expiry", "until-later"],
)
def test_a_user_the_ban_check_refuses(user: dict[str, Any]) -> None:
    assert not document_admits(document(**user))


def test_a_user_half_that_does_not_parse_is_no_verdict() -> None:
    """A `banned` that is not a boolean is a document the bridge refuses whole; this helper says
    so loudly rather than inventing a ban verdict for it."""
    with pytest.raises(AssertionError, match="does not parse"):
        document_admits(document(banned="yes"))


class TestRewritten:
    """`rewritten`: a stored document re-encoded, with fields laid over its user half only."""

    def test_with_no_field_it_is_the_same_document_and_still_admitted(self) -> None:
        original = document(banned=False, name="Ada")

        again = rewritten(original)

        assert json.loads(again) == json.loads(original)
        assert document_admits(again)

    def test_a_ban_laid_over_the_user_half_is_refused(self) -> None:
        original = document(banned=False, name="Ada")

        banned = rewritten(original, banned=True, banExpires=None)

        assert document_admits(original)
        assert not document_admits(banned)

    def test_only_the_user_half_changes(self) -> None:
        original = json.loads(document(banned=False, name="Ada"))

        banned = json.loads(rewritten(json.dumps(original).encode(), banned=True))

        assert banned["session"] == original["session"]
        assert banned["user"] == {**original["user"], "banned": True}

    def test_it_is_encoded_as_json_stringify_encodes(self) -> None:
        """No space after a separator, as upstream writes it: the bridge is then shown the same
        bytes a server would hold, apart from the field laid over."""
        again = rewritten(b'{"session": {"token": "t"}, "user": {"id": "u1"}}')

        assert again == b'{"session":{"token":"t"},"user":{"id":"u1"}}'
