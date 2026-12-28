"""`impersonatedBy` in a `{session, user}` document: what `Session.impersonated_by` reads of it.

Text is read as it is, and an integer as its decimal digits, as the SQL stores read an integer
column. Anything else is `None`, and never a refusal: the field says who is behind a session, not
what the session may do. `Session.raw` keeps what was sent.

Both readers of the document are walked: `RedisSessionStore` behind `CookieVerifier`, and
`RemoteVerifier`. `RemoteVerifier` says nothing of a value it cannot read. What a store says of one is
in `test_unread_impersonator.py`, and its line is left out here.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from fastapi_better_auth import CookieVerifier, CsrfDisabled, RedisSessionStore, Session, User
from tests import remote_fixtures
from tests.stores import TOKEN, RecordingRedis, stored, wire_session
from tests.transports import json_reply

ABSENT = object()
PAST_INT64 = 2**64 + 1

SENT: tuple[tuple[str, object, str | None], ...] = (
    ("text", "admin-user-id", "admin-user-id"),
    ("digits as text", "7", "7"),
    ("number", 7, "7"),
    ("zero", 0, "0"),
    ("negative number", -7, "-7"),
    ("number past int64", PAST_INT64, "18446744073709551617"),
    ("true", True, None),
    ("false", False, None),
    ("fraction", 7.5, None),
    ("whole float", 7.0, None),
    ("empty text", "", None),
    ("blank text", "   ", None),
    ("list", [7], None),
    ("object", {"id": 7}, None),
    ("null", None, None),
    ("absent", ABSENT, None),
)


async def through_the_redis_store(sent: object) -> Session[User]:
    session = wire_session() if sent is ABSENT else wire_session(impersonatedBy=sent)
    verifier = CookieVerifier(
        secret=remote_fixtures.SECRET,
        store=RedisSessionStore(client=RecordingRedis({TOKEN: stored(session=session)})),
        csrf=CsrfDisabled(reason="this row is about the stored document, not CSRF"),
        secure_cookies=False,
    )
    connection = remote_fixtures.with_cookie(remote_fixtures.sign(TOKEN))
    credential = verifier.extract(connection)
    assert credential is not None
    return await verifier.verify(credential, User)


async def through_remote_mode(sent: object) -> Session[User]:
    answered = remote_fixtures.document()
    if sent is ABSENT:
        del answered["session"]["impersonatedBy"]
    else:
        answered["session"]["impersonatedBy"] = sent
    upstream = remote_fixtures.RecordingTransport(json_reply(answered))
    return await remote_fixtures.run(
        remote_fixtures.verifier(upstream), remote_fixtures.with_cookie()
    )


@pytest.mark.anyio
@pytest.mark.parametrize("read", [through_the_redis_store, through_remote_mode], ids=["a", "c"])
@pytest.mark.parametrize(
    ("sent", "expected"),
    [(sent, expected) for _label, sent, expected in SENT],
    ids=[label for label, _sent, _expected in SENT],
)
async def test_what_is_read_and_what_stays_on_raw(
    read: Any, sent: object, expected: str | None, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="fastapi_better_auth"):
        session: Session[User] = await read(sent)

    assert session.impersonated_by == expected
    if sent is ABSENT:
        assert "impersonatedBy" not in session.raw
    else:
        assert type(session.raw["impersonatedBy"]) is type(sent)
        assert session.raw["impersonatedBy"] == sent
    said = [each.getMessage() for each in caplog.records if each.name == "fastapi_better_auth"]
    if read is through_the_redis_store:
        said = [line for line in said if "impersonatedBy" not in line]
    assert said == []
