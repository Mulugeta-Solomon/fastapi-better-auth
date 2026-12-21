"""What this library hands the validation library: an exact `dict`, never a stored row's own type.

A stored row reaches pydantic twice on every authentication: the user row, which `parse_user`
validates into the application's user model, and the session row, which becomes `Session.raw`.
The library's own calls hand each on as an exact `dict`, so pydantic asks no instance check of a
row the library hands it. An application that validates `record.payload` or `session.raw` with
a model of its own hands pydantic the read-only mapping itself; these rows are not about that.
The user model therefore receives a `dict`, which the last two tests pin.

Each row here runs one authentication through a shipped verifier (cookie over each store the unit
suite can run, remote, bearer) with `abc.ABCMeta.__instancecheck__` replaced. The replacement
records every (ABC, type) pair it is asked, and raises when the instance's exact type is one of
`ROW_TYPES`: `mappingproxy`, a stored record's `payload` and `Session.raw`. Asked of anything
else, it answers as the original does. Then: the fault fired 0 times, `sys.unraisablehook` was
never called, and the outcome is the one the same authentication has with no fault planted. The
pairs recorded are in every assertion message, so a new one names itself.
"""

from __future__ import annotations

import abc
import gc
import pathlib
import sys
from collections.abc import AsyncIterator, Callable, Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any, cast

import pytest
from pydantic import ConfigDict, model_validator
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    BetterAuth,
    CookieVerifier,
    CsrfDisabled,
    RedisSessionStore,
    Session,
    StoredSession,
    StoredUser,
    User,
    parse_user,
)
from tests import cookies, remote_fixtures
from tests.fakes import resolver_of
from tests.refusal_frames import (
    COOKIE_NAME,
    COOKIE_VALUE,
    KEY_SET,
    SECRET,
    SIGNER,
    Store,
    jwt_verifier,
    request,
    stored_session,
)
from tests.stores import TOKEN as STORED_TOKEN
from tests.stores import RecordingRedis, StoreFixture, stored
from tests.tokens import claims
from tests.transports import ScriptedTransport, json_reply

DISABLED = CsrfDisabled(reason="these rows are about what pydantic is handed, not CSRF")
FAR_FUTURE = datetime(2999, 1, 1, tzinfo=timezone.utc)


def _row_types() -> frozenset[type]:
    """The exact types a stored row is held in, read from the objects the library builds."""
    user = StoredUser(id="u1", payload={"id": "u1"})
    record = StoredSession(
        token="t", user_id="u1", expires_at=FAR_FUTURE, payload={"id": "s1"}, user=user
    )
    session = Session(user=User(id="u1"), expires_at=None, raw={"id": "s1"})
    return frozenset(
        {MappingProxyType, type(user.payload), type(record.payload), type(session.raw)}
    )


ROW_TYPES = _row_types()


class Planted(Exception):
    """What the replaced instance check raises when it is asked of a stored row."""


@dataclass
class Fault:
    """What the replaced instance check was asked, how often it raised, and what was unraisable."""

    pairs: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    fired: int = 0
    unraisable: list[str] = field(default_factory=list[str])

    def seen(self) -> str:
        return "\n".join(
            f"  {abc_name} asked of {kind}" for abc_name, kind in sorted(set(self.pairs))
        )


@contextmanager
def planted() -> Generator[Fault, None, None]:
    fault = Fault()
    original = abc.ABCMeta.__instancecheck__

    def check(cls: abc.ABCMeta, instance: object) -> bool:
        kind: type[object] = type(instance)
        fault.pairs.append((cls.__qualname__, f"{kind.__module__}.{kind.__qualname__}"))
        if kind in ROW_TYPES:
            fault.fired += 1
            raise Planted("planted in the instance check")
        return original(cls, instance)

    def hook(unraisable: Any) -> None:
        fault.unraisable.append(
            f"{unraisable.exc_type.__name__} on a {type(unraisable.object).__name__}"
        )

    gc.collect()  # an earlier test's garbage is not this row's unraisable error
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(abc.ABCMeta, "__instancecheck__", check)
        patch.setattr(sys, "unraisablehook", hook)
        yield fault


class FromAttributes(User):
    """A user model that also reads attributes, which takes pydantic down another path."""

    model_config = ConfigDict(from_attributes=True)


@dataclass
class Built:
    verifier: Any
    connection: HTTPConnection
    model: type[User] = User


def _cookie_over(store: Any) -> Built:
    verifier = CookieVerifier(
        secret=cookies.SECRET, store=store, csrf=DISABLED, secure_cookies=False
    )
    return Built(verifier, cookies.http(cookie=f"{cookies.COOKIE}={cookies.sign(STORED_TOKEN)}"))


def _own_store(model: type[User] = User) -> Built:
    store = Store(session=stored_session())
    verifier = CookieVerifier(secret=SECRET, store=store, csrf=DISABLED, secure_cookies=False)
    return Built(verifier, request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"]), model)


def _redis() -> Built:
    return _cookie_over(RedisSessionStore(client=RecordingRedis({STORED_TOKEN: stored()})))


def _remote() -> Built:
    transport = ScriptedTransport(json_reply(remote_fixtures.document()))
    verifier = remote_fixtures.verifier(transport, secret=remote_fixtures.SECRET)
    return Built(verifier, remote_fixtures.with_cookie())


def _bearer() -> Callable[[], Built]:
    """The token is minted once, so both builds present the same one: its claims carry the second
    it was minted in, and two mintings a second apart verify to two different sessions."""
    issued = int((datetime.now(timezone.utc) - timedelta(minutes=1)).timestamp())
    token = SIGNER.sign(claims(issued_at=issued))
    return lambda: Built(
        jwt_verifier(json_reply(KEY_SET)), request(authorization=f"Bearer {token}")
    )


ROWS: dict[str, Callable[[], Callable[[], Built]]] = {
    "cookie, a store of your own": lambda: _own_store,
    "cookie, a store of your own, a from_attributes user model": lambda: (
        lambda: _own_store(FromAttributes)
    ),
    "cookie, RedisSessionStore": lambda: _redis,
    "remote": lambda: _remote,
    "bearer": _bearer,
}
"""Each row's builder, made once per test; the builder is called once without the fault and once
with it."""


async def outcome(built: Built) -> object:
    resolve = resolver_of(
        BetterAuth(verifiers=[built.verifier]).current_session(user_model=built.model)
    )
    try:
        result: object = await resolve(built.connection)
    except Exception as error:  # noqa: BLE001 - the row compares whatever the request ended in
        return error
    return result


def described(result: object) -> object:
    """A session as itself, which compares by value; an error by its type and reason."""
    if isinstance(result, Session):
        return cast("object", result)
    return (type(result).__name__, getattr(result, "reason", str(result)))


async def assert_handed_no_row(build: Callable[[], Built]) -> None:
    """One authentication with no fault, then the same on a fresh build with the fault planted.

    A fresh build each time, so no cache a verifier keeps answers the second request.
    """
    unfaulted = await outcome(build())
    expected = described(unfaulted)
    assert isinstance(unfaulted, Session), f"the row did not authenticate: {expected}"

    with planted() as fault:
        got = await outcome(build())

    seen = fault.seen()
    assert fault.fired == 0, f"an instance check was asked of a stored row:\n{seen}"
    assert fault.unraisable == [], f"unraisable: {fault.unraisable}\n{seen}"
    assert described(got) == expected, f"the outcome changed:\n{seen}"


@pytest.mark.anyio
@pytest.mark.parametrize("row", list(ROWS))
async def test_an_authentication_hands_pydantic_no_stored_row(row: str) -> None:
    await assert_handed_no_row(ROWS[row]())


@pytest.mark.anyio
async def test_the_sync_sql_store_hands_pydantic_no_stored_row(tmp_path: pathlib.Path) -> None:
    fixture = StoreFixture(tmp_path, "sync")
    try:
        await assert_handed_no_row(lambda: _cookie_over(fixture()[0]))
    finally:
        await fixture.aclose()


class TestTheAsyncSqlStore:
    @pytest.fixture
    def anyio_backend(self) -> str:
        """aiosqlite is an asyncio driver; there is no trio leg of this row to run."""
        return "asyncio"

    @pytest.fixture
    async def fixture(self, tmp_path: pathlib.Path) -> AsyncIterator[StoreFixture]:
        built = StoreFixture(tmp_path, "async")
        yield built
        await built.aclose()

    @pytest.mark.anyio
    async def test_an_authentication_hands_pydantic_no_stored_row(
        self, fixture: StoreFixture
    ) -> None:
        await assert_handed_no_row(lambda: _cookie_over(fixture()[0]))


def test_the_fault_fires_for_each_row_type_and_answers_for_anything_else() -> None:
    """The instrument: asked of a stored row it raises and counts; asked of a plain `dict`, or of
    a type that is no row, it answers as the original would."""
    record = StoredSession(token="t", user_id="u1", expires_at=FAR_FUTURE, payload={"id": "s1"})
    session = Session(user=User(id="u1"), expires_at=None, raw={"id": "s1"})
    rows: list[object] = [MappingProxyType({}), record.payload, session.raw]
    plain = cast("object", {})

    with planted() as fault:
        refused = 0
        for row in rows:
            try:
                isinstance(row, Mapping)
            except Planted:
                refused += 1
        answers = (isinstance(plain, Mapping), isinstance(FAR_FUTURE, Mapping))

    assert (refused, fault.fired) == (3, 3)
    assert answers == (True, False)
    assert ("Mapping", "builtins.dict") in fault.pairs


def _session_over_another_raw(raw: Mapping[str, Any]) -> object:
    return Session(user=User(id="u1"), expires_at=None, raw=raw)


HANDS_ON: dict[str, Callable[[Mapping[str, Any]], object]] = {
    "Session(raw=...)": _session_over_another_raw,
    "parse_user": lambda raw: parse_user(User, raw),
}


@pytest.mark.parametrize("call", list(HANDS_ON))
def test_a_session_raw_handed_on_is_read_as_a_dict(call: str) -> None:
    other = Session(user=User(id="u1"), expires_at=None, raw={"id": "s1", "userId": "u1"})

    with planted() as fault:
        HANDS_ON[call](other.raw)

    assert fault.fired == 0, fault.seen()
    assert fault.unraisable == [], fault.seen()


# ---------------------------------------------------------------- what the user model receives


class StrictMember(User):
    """A user model in strict mode, which takes a mapping only as an exact `dict`."""

    model_config = ConfigDict(strict=True)


SEEN_BEFORE: list[type] = []


class Inspecting(User):
    """A user model whose own before-validator records the type of what it was handed."""

    @model_validator(mode="before")
    @classmethod
    def record(cls, data: object) -> object:
        SEEN_BEFORE.append(type(data))
        return data


@pytest.mark.anyio
async def test_a_strict_user_model_parses_a_stored_row() -> None:
    session = await outcome(_own_store(StrictMember))

    assert isinstance(session, Session)
    assert type(cast("Session[User]", session).user) is StrictMember


@pytest.mark.anyio
async def test_a_user_models_before_validator_is_handed_a_dict() -> None:
    SEEN_BEFORE.clear()

    session = await outcome(_own_store(Inspecting))

    assert isinstance(session, Session)
    assert SEEN_BEFORE == [dict]
