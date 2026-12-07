"""The user a verifier was answered leaves no library frame when the verifier refuses or fails.

The frame tables (`test_refusal_frames_cookie.py`, `test_remote_answer_frames.py` and the rest)
now carry `tests/user_half.py`'s needles. These rows are the ones they do not have: a store that
does not embed the user, so `CookieVerifier` asks for it by id and then refuses or fails over it;
a `now=` seam that raises at the ban check, after the user was read; and a user model whose own
validator raises, walked three ways: on what `verify` raises when called directly, on the
traceback the dispatcher logs, and at `emit`, while that log call is still running.

A validator of the application's own that raises leaves pydantic's `model_validate` frame on the
traceback, holding the payload it was validating: a third party's frame, outside the promise, so
each such row names it as its only holder rather than asserting nothing. Every row also asserts
the session token is in no library frame. Rows are parametrized by label, and the helpers return
names, never values.
"""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import field_validator

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    CookieVerifier,
    CsrfDisabled,
    InvalidCredential,
    SessionRevoked,
    StoredSession,
    StoredUser,
    User,
)
from tests import remote_fixtures
from tests.emit_frames import library_frames, watching
from tests.fakes import resolver_of
from tests.log_hygiene import capturing
from tests.refusal_frames import (
    COOKIE_NAME,
    COOKIE_VALUE,
    SECRET,
    TOKEN,
    Store,
    Unparsable,
    holding,
    request,
    stored_session,
)
from tests.transports import json_reply
from tests.user_half import (
    USER_FIELDS,
    USER_NEEDLES,
    carries_the_user,
    library_holders,
    needled_user,
    outside_holders,
)

PYDANTIC_VALIDATING = "main.py:model_validate.obj"
"""Pydantic's frame, holding the payload while the application's validator raises: outside."""

FAR = datetime.now(timezone.utc) + timedelta(days=1)


class ModelBroke(RuntimeError):
    """What the application's validator raises: not a validation error, so it escapes `verify`."""


class ValidatorBreaks(User):
    @field_validator("id", mode="before")
    @classmethod
    def _breaks(cls, value: object) -> object:
        raise ModelBroke("the user model's validator broke")


class SeamBroke(RuntimeError):
    """What a `now=` seam that breaks at its second read raises."""


class BreaksAtTheBan:
    """A `now=` that answers the expiry check and raises at the ban check, its second read."""

    def __init__(self) -> None:
        self.reads = 0

    def __call__(self) -> datetime:
        self.reads += 1
        if self.reads > 1:
            raise SeamBroke("the test clock broke")
        return datetime.now(timezone.utc)


class ByIdStore:
    """A store that does not embed the user: the session, then the user by id, or a failure."""

    def __init__(self, user: StoredUser | None, error: BaseException | None = None) -> None:
        self.session: StoredSession = dataclasses.replace(stored_session(), user=None)
        self.user = user
        self.error = error

    async def fetch_session_by_token(self, token: str) -> StoredSession | None:
        return self.session

    async def fetch_user_by_id(self, user_id: str) -> StoredUser | None:
        if self.error is not None:
            raise self.error
        return self.user


@dataclasses.dataclass(frozen=True)
class Row:
    """One cookie refusal over a user the verifier was answered, and what reaches the app."""

    store: Callable[[], Any]
    refusal: type[BaseException]
    says: str
    model: type[User] = User
    now: Callable[[], Callable[[], datetime]] | None = None
    logged: type[BaseException] | None = None
    outside: tuple[str, ...] = ()
    carries_user: bool = True


def embedded(user: StoredUser) -> Store:
    """The refusal tables' fake store, answering the session with `user` embedded."""
    return Store(session=dataclasses.replace(stored_session(), user=user))


COOKIE_ROWS: dict[str, Row] = {
    "by id, the user is banned": Row(
        lambda: ByIdStore(needled_user(banned=True)), SessionRevoked, "is banned"
    ),
    "by id, a user the model cannot parse": Row(
        lambda: ByIdStore(needled_user()), InvalidCredential, "payload rejected", Unparsable
    ),
    "by id, the user lookup raises": Row(
        lambda: ByIdStore(None, RuntimeError("the database is gone")),
        AuthServiceUnavailable,
        "could not complete",
        carries_user=False,
    ),
    "by id, a user model whose validator raises": Row(
        lambda: ByIdStore(needled_user()),
        InvalidCredential,
        "ModelBroke escaped CookieVerifier.verify",
        ValidatorBreaks,
        logged=ModelBroke,
        outside=(PYDANTIC_VALIDATING,),
    ),
    "a user model whose validator raises": Row(
        lambda: embedded(needled_user()),
        InvalidCredential,
        "ModelBroke escaped CookieVerifier.verify",
        ValidatorBreaks,
        logged=ModelBroke,
        outside=(PYDANTIC_VALIDATING,),
    ),
    "a now= that raises at the ban check": Row(
        lambda: embedded(needled_user(banned=True, ban_expires=FAR)),
        InvalidCredential,
        "SeamBroke escaped CookieVerifier.verify",
        now=BreaksAtTheBan,
        logged=SeamBroke,
    ),
}


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def cookie_verifier(row: Row, store: Any) -> CookieVerifier:
    options: dict[str, Any] = {} if row.now is None else {"now": row.now()}
    return CookieVerifier(
        secret=SECRET,
        store=store,
        csrf=CsrfDisabled(reason="these rows are about the user half, not cross-site requests"),
        secure_cookies=False,
        **options,
    )


def stored_user_of(store: Any) -> StoredUser | None:
    if isinstance(store, ByIdStore):
        return store.user
    session = store.session
    return None if session is None else session.user


def logged(records: list[logging.LogRecord]) -> list[BaseException]:
    return [
        record.exc_info[1]
        for record in records
        if record.exc_info is not None and record.exc_info[1] is not None
    ]


def token_holders(exc: BaseException, ignore: list[object]) -> list[str]:
    return [where for where in holding(exc, TOKEN, ignore=ignore) if ".py:" in where]


async def received(resolve: Callable[..., Any], connection: object) -> BaseException:
    try:
        await resolve(connection)
    except Exception as exc:  # noqa: BLE001 - every row asserts what was raised
        return exc
    raise AssertionError("the request was not refused")


# ---------------------------------------------------------------- cookie mode


@pytest.mark.parametrize("label", list(COOKIE_ROWS))
def test_every_cookie_row_carries_the_user_or_says_why_not(label: str) -> None:
    row = COOKIE_ROWS[label]

    assert carries_the_user(stored_user_of(row.store())) is row.carries_user


@pytest.mark.anyio
@pytest.mark.parametrize("label", list(COOKIE_ROWS))
async def test_the_user_is_in_no_library_frame_of_a_cookie_refusal(
    label: str, records: list[logging.LogRecord]
) -> None:
    row = COOKIE_ROWS[label]
    store = row.store()
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    resolve = resolver_of(
        BetterAuth(verifiers=[cookie_verifier(row, store)]).current_session(user_model=row.model)
    )
    ignore: list[object] = [connection, store]

    with watching(tuple(USER_NEEDLES.values()), ignore=ignore) as seen:
        exc = await received(resolve, connection)

    assert type(exc) is row.refusal
    assert row.says in str(getattr(exc, "reason", exc))
    escaped = logged(records)
    assert [type(each) for each in escaped] == ([] if row.logged is None else [row.logged])
    assert (library_holders(exc, ignore), outside_holders(exc, ignore)) == ([], [])
    assert [library_holders(each, ignore) for each in escaped] == [[] for _ in escaped]
    assert [outside_holders(each, ignore) for each in escaped] == [
        list(row.outside) for _ in escaped
    ]
    assert [each.held for each in seen if each.logged is not None] == [row.outside for _ in escaped]
    assert [token_holders(each, ignore) for each in [exc, *escaped]] == [[]] * (1 + len(escaped))


# ---------------------------------------------------------------- called directly


def _remote() -> tuple[Any, Any, list[object]]:
    upstream = remote_fixtures.RecordingTransport(
        json_reply(remote_fixtures.document(**USER_FIELDS))
    )
    connection = remote_fixtures.with_cookie()
    return remote_fixtures.verifier(upstream), connection, [upstream, connection]


def _cookie() -> tuple[Any, Any, list[object]]:
    store = embedded(needled_user())
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    row = COOKIE_ROWS["a user model whose validator raises"]
    return cookie_verifier(row, store), connection, [store, connection]


DIRECT: dict[str, Callable[[], tuple[Any, Any, list[object]]]] = {
    "CookieVerifier": _cookie,
    "RemoteVerifier": _remote,
}


@pytest.mark.anyio
@pytest.mark.parametrize("owner", list(DIRECT))
async def test_a_validator_that_raises_leaves_the_user_only_in_pydantic_s_frame(
    owner: str,
) -> None:
    """What `verify` raises, called as a custom dispatcher or a test would call it: the model's
    own exception, as itself, with every frame it passed through on its traceback."""
    verifier, connection, ignore = DIRECT[owner]()
    credential = verifier.extract(connection)
    assert credential is not None

    with pytest.raises(ModelBroke) as caught:
        await verifier.verify(credential, ValidatorBreaks)

    assert "parsing.py:parse_user" in library_frames(caught.value)
    assert library_holders(caught.value, [*ignore, credential]) == []
    assert outside_holders(caught.value, [*ignore, credential]) == [PYDANTIC_VALIDATING]
