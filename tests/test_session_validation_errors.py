"""A `ValidationError` raised while a `Session` is built shows no input in its message.

`Session` sets `hide_input_in_errors`, so pydantic's message names the field and the error type
and leaves out `input_value` and `input_type`. The message only: the error object still holds
what it was given, as any exception holds its arguments.

Through a real authentication, a `Session` refused while it is built is logged by the library
with the error's text. The rows plant an error inside the instance check pydantic asks of the
application's user-model instance (pydantic's model metaclass's own `__instancecheck__`), which
pydantic answers as "not an instance", and read the logged record: no part of the user's id, the
user's email or the session token, by prefix or by suffix, since pydantic's own rendering keeps
the start and the end of a value and drops its middle.
"""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import pytest
from pydantic import BaseModel, SecretStr, ValidationError
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    BetterAuth,
    CookieVerifier,
    CsrfDisabled,
    InvalidCredential,
    Session,
    StoredSession,
    StoredUser,
    User,
)
from tests import remote_fixtures
from tests.fakes import resolver_of
from tests.log_hygiene import FORMATTER, capturing
from tests.refusal_frames import (
    COOKIE_NAME,
    KEY_SET,
    SECRET,
    SIGNER,
    Store,
    jwt_verifier,
    request,
    signed,
)
from tests.tokens import claims
from tests.transports import ScriptedTransport, json_reply

USER_ID = "Zx9QkW4mTn7Rv2Lp8Hs5Jd3Fb6Gc1Ya0"
EMAIL = "Kq7Wz3Np9Lx2Vb@Rv5Tm2Hd8Jf4.Bc6Yq"
TOKEN = "Pf3Gh8Jk2Lm5Nq9Rs4Tv7Wx1Yz6Bd0Ce"
FAR_FUTURE = datetime(2999, 1, 1, tzinfo=timezone.utc)
DISABLED = CsrfDisabled(reason="these rows are about a refused Session's text, not CSRF")
LENGTHS = (6, 8, 12, 16, 20, 24)
"""Six characters and up: every value here is random letters and digits, so no fragment that
long turns up in a log record by chance."""


def fragments(value: str) -> set[str]:
    """The whole value, and its first and last `LENGTHS` characters."""
    pieces = {value}
    for length in LENGTHS:
        if length < len(value):
            pieces.update({value[:length], value[-length:]})
    return pieces


def shown(text: str, values: dict[str, str]) -> list[str]:
    """`name: fragment` for each fragment of each value that `text` shows."""
    return sorted(
        f"{name}: {piece}"
        for name, value in values.items()
        for piece in fragments(value)
        if piece in text
    )


class Member(User):
    """A deployment's own user model: a subclass, so pydantic checks it is an instance of `User`."""


class Planted(Exception):
    """Raised inside the instance check pydantic asks of a `Member`."""


@contextmanager
def planted_in_the_user_check() -> Generator[list[str], None, None]:
    """Make pydantic's model metaclass raise when asked about a `Member`; yield what it was asked."""
    metaclass = type(User)
    original = cast("Callable[[type, object], bool]", vars(metaclass)["__instancecheck__"])
    fired: list[str] = []

    def check(cls: type, instance: object) -> bool:
        if type(instance) is Member:
            fired.append(cls.__name__)
            raise Planted("planted in the user model's instance check")
        return original(cls, instance)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(metaclass, "__instancecheck__", check)
        yield fired


@dataclass
class Row:
    verifier: Any
    connection: HTTPConnection
    owner: str


def _cookie() -> Row:
    user = StoredUser(id=USER_ID, payload={"id": USER_ID, "email": EMAIL})
    record = StoredSession(
        token=TOKEN,
        user_id=USER_ID,
        expires_at=FAR_FUTURE,
        payload={"id": "s1", "userId": USER_ID, "token": TOKEN},
        user=user,
    )
    verifier = CookieVerifier(
        secret=SECRET, store=Store(session=record), csrf=DISABLED, secure_cookies=False
    )
    return Row(verifier, request(cookies=[f"{COOKIE_NAME}={signed(TOKEN)}"]), "CookieVerifier")


def _remote() -> Row:
    document = remote_fixtures.document(token=TOKEN, user_id=USER_ID, email=EMAIL)
    transport = ScriptedTransport(json_reply(document))
    verifier = remote_fixtures.verifier(transport, secret=remote_fixtures.SECRET)
    cookie = remote_fixtures.sign(TOKEN)
    return Row(verifier, remote_fixtures.with_cookie(cookie), "RemoteVerifier")


def _bearer() -> Row:
    issued = int((datetime.now(timezone.utc) - timedelta(minutes=1)).timestamp())
    token = SIGNER.sign(claims(issued_at=issued, subject=USER_ID, email=EMAIL))
    verifier = jwt_verifier(json_reply(KEY_SET))
    return Row(verifier, request(authorization=f"Bearer {token}"), "JwtVerifier")


ROWS: dict[str, Callable[[], Row]] = {
    "cookie, a store of your own": _cookie,
    "remote": _remote,
    "bearer": _bearer,
}


@pytest.mark.anyio
@pytest.mark.parametrize("row", list(ROWS))
async def test_a_session_refused_while_built_is_logged_without_the_users_values(row: str) -> None:
    built = ROWS[row]()
    resolve = resolver_of(BetterAuth(verifiers=[built.verifier]).current_session(user_model=Member))

    with (
        capturing() as records,
        planted_in_the_user_check() as fired,
        pytest.raises(InvalidCredential),
    ):
        await resolve(built.connection)

    assert fired, "the planted error never fired: the row proves nothing"
    logged = [record for record in records if record.getMessage() == f"{built.owner}.verify raised"]
    assert len(logged) == 1, [record.getMessage() for record in records]
    text = FORMATTER.format(logged[0])
    assert "ValidationError" in text
    assert shown(text, {"id": USER_ID, "email": EMAIL, "token": TOKEN}) == []


def test_the_detector_finds_a_prefix_and_a_suffix() -> None:
    """The instrument: pydantic keeps the start and the end of a value and drops its middle."""
    text = f"input_value=Member(id='{USER_ID[:14]}...{EMAIL[-9:]}')"

    assert set(shown(text, {"id": USER_ID, "email": EMAIL})) == {
        f"email: {EMAIL[-6:]}",
        f"email: {EMAIL[-8:]}",
        f"id: {USER_ID[:6]}",
        f"id: {USER_ID[:8]}",
        f"id: {USER_ID[:12]}",
    }


# ---------------------------------------------------------------- by unit


class Other(BaseModel):
    id: str = USER_ID


def _base(**overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "user": User(id=USER_ID, email=EMAIL),
        "expires_at": FAR_FUTURE,
        "raw": {"token": TOKEN},
    }
    fields.update(overrides)
    return fields


WRONG: dict[str, Callable[[], dict[str, Any]]] = {
    "user, another model": lambda: _base(user=Other()),
    "user, a dict with a bad id": lambda: _base(user={"id": f"   \x00{USER_ID}", "email": EMAIL}),
    "raw, a list": lambda: _base(raw=[TOKEN, USER_ID]),
    "cookie, a bad pair": lambda: _base(cookie=(TOKEN, SecretStr(TOKEN), USER_ID)),
    "id, a number": lambda: _base(id=1234567890123456),
}
BUILDERS: dict[str, Callable[..., object]] = {
    "Session": Session,
    "Session[Member]": Session[Member],
}


@pytest.mark.parametrize("builder", list(BUILDERS))
@pytest.mark.parametrize("wrong", list(WRONG))
def test_a_wrong_field_is_refused_without_its_input_in_the_message(
    wrong: str, builder: str
) -> None:
    with pytest.raises(ValidationError) as caught:
        BUILDERS[builder](**WRONG[wrong]())

    message = str(caught.value)
    assert "input_value" not in message
    assert "input_type" not in message
    assert shown(message, {"id": USER_ID, "email": EMAIL, "token": TOKEN}) == []


def test_the_message_still_names_the_field_and_the_error_type() -> None:
    with pytest.raises(ValidationError) as caught:
        Session(**_base(raw=[TOKEN]))

    assert "raw" in str(caught.value)
    assert "dict_type" in str(caught.value)
