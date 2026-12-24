"""A stored Redis document whose session and user name two different users is refused.

The store takes the revocation time by `session.userId` and hands on the embedded `user`, and the
SQL stores join the user on `session.userId`. Better Auth writes one user into both places; an
application's own code can write another. One session is one person, so the store refuses it.

The check is the Redis store's own. `get-session` answers the same shape to `RemoteVerifier`,
where an application may reshape either id on purpose, so the shared reader does not compare them.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest

from fastapi_better_auth import (
    CookieVerifier,
    CsrfDisabled,
    RedisSessionStore,
    SessionError,
    SharedSecret,
    User,
)
from fastapi_better_auth._internal.reasons import fingerprint
from fastapi_better_auth._internal.stores.session_document import parse_session_document
from tests import remote_fixtures
from tests.emit_frames import library_frames, library_locals
from tests.log_hygiene import broken_log_filter
from tests.refusal_frames import RAISED, holding
from tests.stores import (
    SESSION_ID,
    TOKEN,
    USER_ID,
    DecodingRedis,
    RecordingRedis,
    stored,
    wire_session,
    wire_user,
)
from tests.transports import json_reply
from tests.user_half import USER_EMAIL, USER_FIELDS

LIBRARY_LOGGER = "fastapi_better_auth"
OTHER_USER_ID = "another-user-id-Zr5Lm9Qx2Tk7Vb3N"
SECRET = SharedSecret("Qb8Xm2vTz6Lp1RkYd9Wn4Hs7Cj3Fg5Ae")


def refusal(why: str, kind: str = "session") -> str:
    """The whole line, so that nothing else can ride on it."""
    return f"stored {kind} is unusable ({why}); answering a miss [{fingerprint(TOKEN)}]"


TWO_USERS = refusal("its session and its user name two different users")
MISSING = refusal("a value it must carry is missing or unreadable")
NO_USER_ID = refusal("its id is missing or blank", "user")


def document(session_user: object, user: object) -> str:
    return stored(session=wire_session(userId=session_user), user=wire_user(id=user))


def warned(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [each.getMessage() for each in caplog.records if each.name == LIBRARY_LOGGER]


async def looked_up(client: RecordingRedis, caplog: pytest.LogCaptureFixture) -> Any:
    with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
        return await RedisSessionStore(client=client).fetch_session_by_token(TOKEN)


class TestTwoUsers:
    @pytest.mark.anyio
    @pytest.mark.parametrize("client_class", [RecordingRedis, DecodingRedis])
    async def test_it_is_a_miss_with_one_warning_and_no_revocation_time_is_read(
        self, client_class: type[RecordingRedis], caplog: pytest.LogCaptureFixture
    ) -> None:
        client = client_class({TOKEN: document(OTHER_USER_ID, USER_ID)})

        record = await looked_up(client, caplog)

        assert record is None
        assert client.calls == [("get", (TOKEN,))]
        assert warned(caplog) == [TWO_USERS]
        for hidden in (TOKEN, USER_ID, OTHER_USER_ID, SESSION_ID):
            assert hidden not in caplog.text

    @pytest.mark.anyio
    async def test_the_verifier_refuses_it_as_it_does_any_unusable_document(self) -> None:
        refused = await refusal_for(document(OTHER_USER_ID, USER_ID))
        unreadable = await refusal_for("not json")

        assert isinstance(refused, SessionError)
        assert type(refused) is type(unreadable)

    @pytest.mark.anyio
    async def test_a_document_naming_another_token_is_refused_for_that_first(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        value = stored(session=wire_session(token="another-token", userId=OTHER_USER_ID))

        record = await looked_up(RecordingRedis({TOKEN: value}), caplog)

        assert record is None
        assert warned(caplog) == [
            refusal("it names a different session than the key it was found under")
        ]


async def refusal_for(value: str) -> Exception:
    verifier = CookieVerifier(
        secret=SECRET,
        store=RedisSessionStore(client=RecordingRedis({TOKEN: value})),
        csrf=CsrfDisabled(reason="this row is about the stored document, not CSRF"),
        secure_cookies=False,
    )
    connection = remote_fixtures.with_cookie(
        remote_fixtures.sign(TOKEN, SECRET.get_secret_value())
    )
    credential = verifier.extract(connection)
    assert credential is not None
    try:
        await verifier.verify(credential, User)
    except Exception as exc:  # noqa: BLE001 - the caller asserts what was raised
        return exc
    raise AssertionError("the document was not refused")


class TestWhatCountsAsTheSameUser:
    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "identifier",
        [USER_ID, "7", "usér-ídentifier"],
        ids=["text", "digits", "non-ascii"],
    )
    async def test_two_equal_ids_are_honoured(
        self, identifier: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        client = RecordingRedis({TOKEN: document(identifier, identifier)})

        record = await looked_up(client, caplog)

        assert record is not None
        assert record.user_id == identifier
        assert record.user is not None
        assert record.user.id == identifier
        assert client.calls[1] == ("get", (f"revoked-sessions-before-{identifier}",))
        assert warned(caplog) == []

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        ("session_user", "user", "lines"),
        [
            (USER_ID.lower(), USER_ID, [TWO_USERS]),
            (f"{USER_ID} ", USER_ID, [TWO_USERS]),
            (USER_ID, f"{USER_ID} ", [TWO_USERS]),
            ("07", "7", [TWO_USERS]),
            (7, "7", [MISSING]),
            ("7", 7, [NO_USER_ID, MISSING]),
            (7, 7, [NO_USER_ID, MISSING]),
        ],
        ids=[
            "case",
            "trailing space on the session's",
            "trailing space on the user's",
            "leading zero",
            "number on the session",
            "number on the user",
            "number on both",
        ],
    )
    async def test_anything_else_is_a_miss(
        self,
        session_user: object,
        user: object,
        lines: list[str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Ids are compared as they are stored: nothing is folded, trimmed or converted. An id
        that is not text never gets as far as the comparison."""
        client = RecordingRedis({TOKEN: document(session_user, user)})

        record = await looked_up(client, caplog)

        assert record is None
        assert client.calls == [("get", (TOKEN,))]
        assert warned(caplog) == lines


class TestARaisingLogFilter:
    @pytest.mark.anyio
    async def test_no_library_frame_holds_an_id_the_token_or_the_document(self) -> None:
        value = stored(
            session=wire_session(userId=OTHER_USER_ID), user=wire_user(**USER_FIELDS)
        )
        client = RecordingRedis({TOKEN: value})
        store = RedisSessionStore(client=client)

        with broken_log_filter(), pytest.raises(RuntimeError) as caught:
            await store.fetch_session_by_token(TOKEN)

        assert "redis_store.py:_record" in library_frames(caught.value)
        owned = library_locals(caught.value)
        held = [
            site
            for needle in (TOKEN, USER_ID, OTHER_USER_ID, SESSION_ID, USER_EMAIL)
            for site in holding(caught.value, needle, ignore=[client])
            if site in owned or site.startswith(RAISED)
        ]
        assert held == []


class TestRemoteModeDoesNotCompareThem:
    """The shared reader and Mode C answer this document as they did before the store refused it."""

    def test_the_shared_reader_keeps_both_ids(self) -> None:
        parsed = json.loads(document(OTHER_USER_ID, USER_ID))

        record = parse_session_document(parsed, TOKEN)

        assert record is not None
        assert record.user_id == OTHER_USER_ID
        assert record.user is not None
        assert record.user.id == USER_ID

    @pytest.mark.anyio
    async def test_remote_mode_answers_the_session_as_before(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        answered = remote_fixtures.document()
        answered["session"]["userId"] = OTHER_USER_ID
        upstream = remote_fixtures.RecordingTransport(json_reply(answered))

        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            session = await remote_fixtures.run(
                remote_fixtures.verifier(upstream), remote_fixtures.with_cookie()
            )

        assert session.user.id == remote_fixtures.USER_ID
        assert session.raw["userId"] == OTHER_USER_ID
        assert warned(caplog) == []
