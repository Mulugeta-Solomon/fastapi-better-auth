"""`CookieVerifier` takes a user from a store only when it is the session's own.

The library's stores compare the two ids themselves. A store of the application's own may not, and
the user it hands over is the one the request is signed in as. So the verifier compares the
session's `user_id` with the user's `id`, for every store, wherever the user came from, and with the
`id` in the user's payload, which is what the application's user model is made of.

Both are compared as text, because such a store may hand over a number or a uuid on either side.
"""

from __future__ import annotations

import enum
import hmac
import logging
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from pydantic import field_validator

from fastapi_better_auth import (
    AuthServiceUnavailable,
    InvalidCredential,
    SessionExpired,
    SessionRevoked,
    StoredUser,
    User,
)
from fastapi_better_auth._internal.reasons import fingerprint
from tests.cookies import (
    CAPTURED_TOKEN,
    COOKIE,
    FAR_PAST,
    http,
    run,
    sign,
    stored_session,
    stored_user,
    verifier,
)
from tests.emit_frames import library_frames, library_locals
from tests.log_hygiene import LIBRARY_LOGGER, capturing, errors_in_flight, interrupted_log
from tests.refusal_frames import RAISED, holding

OWN = "session-user-Hb5Vx1Qm6pRt"
OTHER = "another-user-Yc7Lf3Kd9sWn"
MARKER = f"[{fingerprint(CAPTURED_TOKEN)}]"
REASON = f"the session and its user have two different user ids {MARKER}"
LINE = (
    "stored session is unusable (the store answered a user whose id is not the session's user id);"
    f" answering a miss {MARKER}"
)
ONE = uuid.UUID("0b6f2f0e-6f0a-4f9e-9a55-3d1f0b7c9a11")
HIGH = chr(0xD800)
LOW = chr(0xDC80)


class Named(str, enum.Enum):
    """Text by its type, whose `str()` is another text."""

    ANN = "ann"


class OneSession:
    """A store of an application's own: one session, and one user embedded in it or found by id."""

    def __init__(self, session_user: Any, user: StoredUser, *, embed: bool, **session: Any) -> None:
        self._record = stored_session(
            CAPTURED_TOKEN, user_id=session_user, user=user if embed else None, **session
        )
        self._user = user
        self.asked_for: list[Any] = []

    async def fetch_session_by_token(self, token: str) -> Any:
        return self._record

    async def fetch_user_by_id(self, user_id: str) -> StoredUser:
        self.asked_for.append(user_id)
        return self._user


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def said(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.name == LIBRARY_LOGGER]


class AnyId(User):
    """A model that takes any id as it is, and needs none."""

    id: Any = None


async def asked(store: OneSession, model: type[User] = AnyId) -> Any:
    connection = http(cookie=f"{COOKIE}={sign(CAPTURED_TOKEN)}")
    return await run(verifier(store=store), connection, model)  # type: ignore[arg-type]


def in_the_record(session_user: Any, identifier: Any, **fields: Any) -> StoredUser:
    """A user with this id on the record, and none in the payload."""
    return stored_user(id=identifier, payload={"email": "a@example.com"}, **fields)


def in_the_payload(session_user: Any, identifier: Any, **fields: Any) -> StoredUser:
    """The session's own id on the record, and this one in the payload."""
    return stored_user(id=session_user, payload={"id": identifier}, **fields)


Place = Callable[..., StoredUser]
PLACED = pytest.mark.parametrize("place", [in_the_record, in_the_payload])


EMBEDDED = pytest.mark.parametrize("embed", [True, False], ids=["embedded", "by id"])


@pytest.mark.anyio
@EMBEDDED
@PLACED
async def test_another_user_is_refused_with_one_warning(
    place: Place, embed: bool, records: list[logging.LogRecord]
) -> None:
    store = OneSession(OWN, place(OWN, OTHER), embed=embed)

    with pytest.raises(SessionRevoked) as caught:
        await asked(store)

    assert caught.value.reason == REASON
    assert said(records) == [LINE]
    assert [record.levelname for record in records if record.name == LIBRARY_LOGGER] == ["WARNING"]
    for hidden in (OWN, OTHER, CAPTURED_TOKEN):
        assert hidden not in f"{caught.value.reason} {said(records)}"


@pytest.mark.anyio
@EMBEDDED
@PLACED
async def test_it_is_said_before_the_other_user_s_ban_is_read(
    place: Place, embed: bool, records: list[logging.LogRecord]
) -> None:
    store = OneSession(OWN, place(OWN, OTHER, banned=True), embed=embed)

    with pytest.raises(SessionRevoked) as caught:
        await asked(store)

    assert caught.value.reason == REASON
    assert said(records) == [LINE]


@pytest.mark.anyio
async def test_a_session_that_has_expired_is_that_first(records: list[logging.LogRecord]) -> None:
    store = OneSession(OWN, stored_user(id=OTHER), embed=True, expires_at=FAR_PAST)

    with pytest.raises(SessionExpired):
        await asked(store)

    assert said(records) == []


BOTH_WAYS = {
    "text": (OWN, OWN),
    "text beyond ascii": ("usér-\N{GRINNING FACE}", "usér-\N{GRINNING FACE}"),
    "a uuid and its text": (ONE, str(ONE)),
    "two uuids": (ONE, uuid.UUID(ONE.hex)),
    "a number and its digits": (7, "7"),
    "two numbers": (7, 7),
    "an enumeration's text and the text": (Named.ANN, "ann"),
    "text that utf-8 cannot write": (f"ann{HIGH}", f"ann{HIGH}"),
    "bytes and the text they hold": ("usér".encode(), "usér"),
    "a bytearray and its text": (bytearray(b"ann"), "ann"),
    "two of bytes that are no text": (b"\xff", b"\xff"),
}


@pytest.mark.anyio
@pytest.mark.parametrize("swapped", [False, True], ids=["this way", "the other way"])
@pytest.mark.parametrize("pair", BOTH_WAYS.values(), ids=list(BOTH_WAYS))
@PLACED
async def test_one_id_in_two_types_is_one_user(
    place: Place, pair: tuple[Any, Any], swapped: bool, records: list[logging.LogRecord]
) -> None:
    session_user, user = reversed(pair) if swapped else pair

    session = await asked(OneSession(session_user, place(session_user, user), embed=True))

    assert session.user.id is (user if place is in_the_payload else None)
    assert said(records) == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("session_user", "user"),
    [
        (OWN, OWN),
        (str(ONE), ONE),
        (ONE, str(ONE)),
        ("7", 7),
        (7, "7"),
        (b"ann", "ann"),
        ("ann", b"ann"),
        (f"ann{HIGH}", f"ann{HIGH}"),
    ],
    ids=[
        "text",
        "the user's a uuid",
        "the session's a uuid",
        "the user's a number",
        "the session's a number",
        "the session's bytes",
        "the user's bytes",
        "text that utf-8 cannot write",
    ],
)
@PLACED
async def test_a_user_found_by_id_may_have_it_in_another_type(
    place: Place, session_user: Any, user: Any
) -> None:
    """The store is asked with the value it gave, whatever its type."""
    store = OneSession(session_user, place(session_user, user), embed=False)

    session = await asked(store)

    assert session.user.id is (user if place is in_the_payload else None)
    assert len(store.asked_for) == 1 and store.asked_for[0] is session_user


@pytest.mark.anyio
@EMBEDDED
async def test_bytes_in_the_payload_sign_in_as_the_text_they_hold(embed: bool) -> None:
    """The library's own `User` reads them as text."""
    store = OneSession("ann", in_the_payload("ann", b"ann"), embed=embed)

    assert (await asked(store, User)).user.id == "ann"


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("session_user", "text"), [(OWN, OWN), (7, "7"), (ONE, str(ONE)), (b"ann", "ann")], ids=type
)
async def test_a_failed_lookup_by_id_is_named_by_the_id_s_text(
    session_user: Any, text: str, records: list[logging.LogRecord]
) -> None:
    class Down(OneSession):
        async def fetch_user_by_id(self, user_id: str) -> StoredUser:
            raise RuntimeError("the database is gone")

    store = Down(session_user, stored_user(), embed=False)

    with pytest.raises(AuthServiceUnavailable) as caught:
        await asked(store)

    (said_once,) = said(records)
    assert said_once.startswith("session store lookup could not complete (RuntimeError,")
    assert said_once.endswith(f"[{fingerprint(text)}]")
    assert held_by_the_library(caught.value, [store]) == []


@pytest.mark.anyio
@EMBEDDED
@pytest.mark.parametrize("payload", [{}, {"id": None}], ids=["no id", "a null"])
async def test_a_payload_without_an_id_is_the_user_model_s_to_judge(
    payload: dict[str, Any], embed: bool, records: list[logging.LogRecord]
) -> None:
    store = OneSession(OWN, stored_user(id=OWN, payload=payload), embed=embed)

    assert (await asked(store)).user.id is None
    with pytest.raises(InvalidCredential) as caught:
        await asked(store, User)

    assert "payload rejected" in str(caught.value.reason)
    assert [each for each in said(records) if "unusable" in each] == []


@pytest.mark.anyio
async def test_the_payload_s_own_value_is_compared_and_not_the_model_s() -> None:
    """An application's model may make another id of it."""

    class Prefixed(User):
        @field_validator("id")
        @classmethod
        def _prefixed(cls, value: str) -> str:
            return f"tenant-1:{value}"

    session = await asked(OneSession(OWN, in_the_payload(OWN, OWN), embed=True), Prefixed)

    assert session.user.id == f"tenant-1:{OWN}"


TWO = {
    "another case": ("Ann", "ann"),
    "a space at the end": ("ann ", "ann"),
    "a zero in front": ("07", 7),
    "an accent written in two ways": ("é", "e\u0301"),
    "a uuid and its text in upper case": (ONE, str(ONE).upper()),
    "a uuid and its text without hyphens": (ONE, ONE.hex),
    "a number and a float": (7, 7.0),
    "two texts that utf-8 cannot write": (HIGH, LOW),
    "one that utf-8 cannot write and what stands for it": (HIGH, "?"),
    "one that utf-8 cannot write and its escape": (HIGH, "\\ud800"),
    "bytes and how Python writes them": (b"ann", "b'ann'"),
    "bytes and text in another case": (b"ann", "Ann"),
    "one that utf-8 cannot write and its three bytes": (HIGH, b"\xed\xa0\x80"),
    "bytes that are no text and what may stand for them": (b"\xff", chr(0xDCFF)),
}


@pytest.mark.anyio
@pytest.mark.parametrize("swapped", [False, True], ids=["this way", "the other way"])
@pytest.mark.parametrize("pair", TWO.values(), ids=list(TWO))
@PLACED
async def test_nothing_is_folded_trimmed_or_converted(
    place: Place, pair: tuple[Any, Any], swapped: bool, records: list[logging.LogRecord]
) -> None:
    session_user, user = reversed(pair) if swapped else pair

    with pytest.raises(SessionRevoked) as caught:
        await asked(OneSession(session_user, place(session_user, user), embed=True))

    assert caught.value.reason == REASON
    assert said(records) == [LINE]


@pytest.mark.anyio
@EMBEDDED
@pytest.mark.parametrize(
    ("session_user", "user"),
    [(None, OWN), (OWN, None), (None, None), (None, "None"), ("None", None)],
)
async def test_a_record_with_no_id_is_nobody_s(
    session_user: Any, user: Any, embed: bool, records: list[logging.LogRecord]
) -> None:
    with pytest.raises(SessionRevoked) as caught:
        await asked(OneSession(session_user, in_the_record(session_user, user), embed=embed))

    assert caught.value.reason == REASON
    assert said(records) == [LINE]


@pytest.mark.anyio
@EMBEDDED
@pytest.mark.parametrize("own", [0, "", False], ids=repr)
async def test_a_payload_id_that_is_falsy_is_still_an_id(own: Any, embed: bool) -> None:
    with pytest.raises(SessionRevoked) as caught:
        await asked(OneSession(OWN, in_the_payload(OWN, own), embed=embed))

    assert caught.value.reason == REASON


@pytest.mark.anyio
@PLACED
async def test_the_two_are_compared_in_constant_time(
    place: Place, monkeypatch: pytest.MonkeyPatch
) -> None:
    compared: list[tuple[Any, Any]] = []
    real = hmac.compare_digest

    def spy(one: Any, other: Any) -> bool:
        compared.append((one, other))
        return real(one, other)

    monkeypatch.setattr(hmac, "compare_digest", spy)

    with pytest.raises(SessionRevoked):
        await asked(OneSession(OWN, place(OWN, OTHER), embed=True))

    assert (OWN.encode(), OTHER.encode()) in compared


class NoText:
    """An id of an application's own type that cannot be written as text."""

    def __init__(self) -> None:
        self.held = OTHER

    def __str__(self) -> str:
        raise LookupError("no text for this id")


def held_by_the_library(error: BaseException, ignore: list[object]) -> list[str]:
    owned = library_locals(error)
    return [
        site
        for needle in (CAPTURED_TOKEN, OWN, OTHER)
        for site in holding(error, needle, ignore=ignore)
        if site in owned or site.startswith(RAISED)
    ]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "store",
    [
        OneSession(NoText(), in_the_record(None, OWN), embed=True),
        OneSession(OWN, in_the_record(OWN, NoText()), embed=True),
        OneSession(OWN, in_the_payload(OWN, NoText()), embed=True),
        OneSession(NoText(), in_the_record(None, OWN), embed=False),
    ],
    ids=["the session's", "the user's", "the payload's", "the session's, the user by id"],
)
async def test_an_id_that_has_no_text_is_the_application_s_error(store: OneSession) -> None:
    """It leaves as it is, as an error of the user model does: the dispatcher logs it and refuses."""

    with pytest.raises(LookupError, match="no text for this id") as caught:
        await asked(store)

    assert "cookie_verifier.py:_resolved" in library_frames(caught.value)
    assert held_by_the_library(caught.value, [store]) == []


@pytest.mark.anyio
@EMBEDDED
@PLACED
async def test_an_interrupted_line_leaves_no_id_and_no_token_in_a_library_frame(
    place: Place, embed: bool
) -> None:
    store = OneSession(OWN, place(OWN, OTHER), embed=embed)

    with interrupted_log(), pytest.raises(KeyboardInterrupt) as caught:
        await asked(store)

    assert "cookie_verifier.py:_resolved" in library_frames(caught.value)
    assert held_by_the_library(caught.value, [store]) == []


@pytest.mark.anyio
async def test_the_line_is_written_with_no_error_in_flight() -> None:
    with errors_in_flight() as seen, pytest.raises(SessionRevoked):
        await asked(OneSession(OWN, stored_user(id=OTHER), embed=True))

    assert seen == [None]
