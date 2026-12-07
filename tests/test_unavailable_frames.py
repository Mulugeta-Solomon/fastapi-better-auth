"""D-094 for the converted refusal: no frame the 503 carries holds a raw credential.

The 503 is a new object raised from the dispatcher's own frame, inside the `finally` that scrubs
the credential, and `from None`, so it links back to nothing the verifier raised. Walked with the
same instrument as every other refusal, through the resolver FastAPI itself awaits.
"""

from __future__ import annotations

import dataclasses
import inspect
import time
from collections.abc import Callable
from types import FrameType
from typing import Any

import anyio
import anyio.to_thread
import pytest
from exceptiongroup import ExceptionGroup

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    CookieVerifier,
    CsrfDisabled,
    Session,
    User,
)
from fastapi_better_auth._internal.unavailable import AuthServiceUnavailable503
from tests.emit_frames import library_frames
from tests.fakes import resolver_of
from tests.refusal_frames import (
    COOKIE_NAME,
    COOKIE_VALUE,
    SECRET,
    SIGNER,
    TOKEN,
    Store,
    claims,
    holding,
    jwt_verifier,
    request,
    stored_session,
)
from tests.unavailable_support import RaisingVerifier
from tests.user_half import (
    carries_the_user,
    library_holders,
    needled_user,
    outside_holders,
    with_needled_user,
)

OPT_IN: dict[str, Any] = {"unavailable_status": 503, "unavailable_retry_after": 7}
LATE = 0.06
"""How long the late user answer takes: three times the deadline its row configures."""


async def refused_with(verifier: Any, connection: Any, **settings: Any) -> BaseException:
    auth = BetterAuth(verifiers=[verifier], **settings)
    resolve = resolver_of(auth.current_session())
    with pytest.raises(AuthServiceUnavailable) as caught:
        await resolve(connection)
    return caught.value


@pytest.mark.anyio
@pytest.mark.parametrize("needle", [TOKEN, COOKIE_VALUE], ids=["token", "cookie-value"])
async def test_the_mode_a_503_holds_no_cookie_material(needle: str) -> None:
    store = Store(error=RuntimeError("the database is gone"))
    verifier = CookieVerifier(
        secret=SECRET,
        store=store,
        csrf=CsrfDisabled(reason="this row is not about cross-site request forgery"),
        secure_cookies=False,
    )
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])

    error = await refused_with(verifier, connection, **OPT_IN)

    assert isinstance(error, AuthServiceUnavailable503)
    assert holding(error, needle, ignore=[connection, store]) == []


@pytest.mark.anyio
async def test_the_mode_b_503_holds_no_token() -> None:
    token = SIGNER.sign(claims())
    connection = request(authorization=f"Bearer {token}")

    error = await refused_with(jwt_verifier(OSError("connection refused")), connection, **OPT_IN)

    assert isinstance(error, AuthServiceUnavailable503)
    assert holding(error, token, ignore=[connection]) == []


@pytest.mark.anyio
@pytest.mark.parametrize("in_task_group", [False, True], ids=["bare", "task-group"])
@pytest.mark.parametrize("settings", [{}, OPT_IN], ids=["default", "opt-in"])
async def test_a_replaced_refusal_holds_no_credential(
    in_task_group: bool, settings: dict[str, Any]
) -> None:
    """Both replacements: the 503 under the opt-in, and the 401 a default bridge rebuilds."""
    credential = "presented-credential-0123456789"

    def foreign() -> AuthServiceUnavailable503:
        return AuthServiceUnavailable503(reason="upstream down", retry_after=99)

    verifier = RaisingVerifier("x-cred", foreign, in_task_group=in_task_group)
    connection = request(x_cred=credential)

    error = await refused_with(verifier, connection, **settings)

    assert holding(error, credential, ignore=[connection]) == []
    assert error.__context__ is None
    assert error.__cause__ is None


@pytest.mark.anyio
@pytest.mark.parametrize("needle", [TOKEN, COOKIE_VALUE], ids=["token", "cookie-value"])
async def test_a_rule_s_converted_refusal_holds_no_cookie_material(needle: str) -> None:
    """Nothing beyond what every rule refusal already carries on `main`.

    The rule frames hold the verified session as a parameter, and its stored payload carries the
    token: true of `NotAuthorized` today, and not this change's to scrub. So the session is
    excluded, with this test's own locals; anything else holding the material, such as the
    replaced refusal riding along on `__context__`, would still be found.
    """
    verifier = CookieVerifier(
        secret=SECRET,
        store=Store(session=stored_session()),
        csrf=CsrfDisabled(reason="this row is not about cross-site request forgery"),
        secure_cookies=False,
    )
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    credential = verifier.extract(connection)
    assert credential is not None
    session = await verifier.verify(credential, User)
    auth = BetterAuth(verifiers=[verifier], **OPT_IN)

    def predicate(_session: Session[User]) -> bool:
        raise AuthServiceUnavailable(reason="the rule's own lookup could not complete")

    gate = auth.require(predicate, reason="calls the store")
    with pytest.raises(AuthServiceUnavailable503) as caught:
        await gate(session=session)

    ignored = [connection, credential, session, needle]
    assert holding(caught.value, needle, ignore=ignored) == []
    assert caught.value.__context__ is None


VERIFIED_SESSION_HOLDERS = ["authz.py:authorized.session", "authz.py:permitted.session"]
"""The rule's own frames, which hold the verified session (its user included) as a parameter:
the product, outside the user-half promise, named so any other holder is still found."""


@pytest.mark.anyio
async def test_a_rule_s_converted_refusal_holds_the_user_only_in_the_rule_s_frames() -> None:
    """The user half, on the same refusal: the verified session is the product, and the frames
    that hand it to a rule hold it. Nothing else may: the replaced refusal included."""
    store = Store(session=with_needled_user(stored_session()))
    verifier = CookieVerifier(
        secret=SECRET,
        store=store,
        csrf=CsrfDisabled(reason="this row is not about cross-site request forgery"),
        secure_cookies=False,
    )
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    credential = verifier.extract(connection)
    assert credential is not None
    session = await verifier.verify(credential, User)
    gate = BetterAuth(verifiers=[verifier], **OPT_IN).require(_store_down, reason="calls the store")

    with pytest.raises(AuthServiceUnavailable503) as caught:
        await gate(session=session)

    assert carries_the_user(session.user.model_dump())
    assert library_holders(caught.value, [connection, credential, store]) == (
        VERIFIED_SESSION_HOLDERS
    )


def _store_down(_session: Session[User]) -> bool:
    raise AuthServiceUnavailable(reason="the rule's own lookup could not complete")


class _LateUserStore:
    """The session in time, without its user; the user after the verifier's deadline."""

    async def fetch_session_by_token(self, token: str) -> Any:
        return dataclasses.replace(stored_session(), user=None)

    async def fetch_user_by_id(self, user_id: str) -> Any:
        await anyio.to_thread.run_sync(time.sleep, LATE)
        return needled_user()


def _late_user_verifier(store: _LateUserStore) -> CookieVerifier:
    return CookieVerifier(
        secret=SECRET,
        store=store,
        csrf=CsrfDisabled(reason="this row is not about cross-site request forgery"),
        secure_cookies=False,
        lookup_timeout=LATE / 3,
    )


@pytest.mark.anyio
async def test_the_mode_a_503_over_a_late_user_answer_holds_no_user() -> None:
    """A new object raised `from None`, with no frame of the by-id lookup on it: this row cannot
    see what that frame holds, and pins only that the 503 carries none of it. The frame's own
    drop is the next row's."""
    store = _LateUserStore()
    verifier = _late_user_verifier(store)
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])

    error = await refused_with(verifier, connection, **OPT_IN)

    assert isinstance(error, AuthServiceUnavailable503)
    assert library_holders(error, [connection, store]) == []
    assert outside_holders(error, [connection, store]) == []


@pytest.mark.anyio
async def test_the_verifier_s_overrun_refusal_over_a_late_user_answer_holds_no_user() -> None:
    """The refusal the 503 replaces, as the verifier raises it: `_looked_up_user` is on its
    traceback, having been answered the user after its deadline, and keeps none of it."""
    store = _LateUserStore()
    verifier = _late_user_verifier(store)
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    credential = verifier.extract(connection)
    assert credential is not None

    with pytest.raises(AuthServiceUnavailable) as caught:
        await verifier.verify(credential, User)

    ignore: list[object] = [connection, credential, store]
    assert "did not answer within" in caught.value.reason
    assert "cookie_verifier.py:_looked_up_user" in library_frames(caught.value)
    assert library_holders(caught.value, ignore) == []
    assert outside_holders(caught.value, ignore) == []


GROUPED_CREDENTIAL = "regrouped-credential-0123456789"


class Regrouping:
    """A third party's verifier: it catches its own refusal and raises it again inside a
    single-leaf group, so the leaf's traceback holds this `verify` frame, credential and all.
    It does not scrub: a third party's verifier is not the bridge's to scrub."""

    credential_source = "header:x-cred"

    def __init__(self, refusal: Callable[[], AuthServiceUnavailable]) -> None:
        self.refusal = refusal

    def extract(self, connection: Any) -> str | None:
        return connection.headers.get("x-cred")

    async def verify(self, credential: str, user_model: type[User]) -> Session[User]:
        try:
            raise self.refusal()
        except AuthServiceUnavailable as caught:
            raise ExceptionGroup("one leaf", [caught]) from None


def plain() -> AuthServiceUnavailable:
    return AuthServiceUnavailable(reason="upstream down")


def foreign() -> AuthServiceUnavailable:
    return AuthServiceUnavailable503(reason="upstream down", retry_after=99)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("refusal", "settings"),
    [(plain, OPT_IN), (foreign, {})],
    ids=["opt-in-replaces-the-leaf", "default-rebuilds-the-503-form"],
)
async def test_a_replaced_grouped_leaf_is_not_reachable_from_the_refusal(
    refusal: Callable[[], AuthServiceUnavailable], settings: dict[str, Any]
) -> None:
    """A replaced refusal must not reach the leaf it replaced, by any path: the leaf's traceback
    holds the third party's frame, and that frame holds the credential."""
    connection = request(x_cred=GROUPED_CREDENTIAL)

    error = await refused_with(Regrouping(refusal), connection, **settings)

    assert holding(error, GROUPED_CREDENTIAL, ignore=[connection]) == []


@pytest.mark.anyio
async def test_a_leaf_left_alone_is_raised_as_itself_with_the_verifier_s_own_frames() -> None:
    """Not claimed: a refusal the policy leaves alone is the leaf itself, as on `main`, and its
    traceback holds the custom verifier's frames. Those are the verifier's to scrub. The bridge's
    own frames hold nothing."""
    connection = request(x_cred=GROUPED_CREDENTIAL)

    error = await refused_with(Regrouping(plain), connection)

    holders = holding(error, GROUPED_CREDENTIAL, ignore=[connection])
    assert type(error) is AuthServiceUnavailable
    assert holders == ["test_unavailable_frames.py:verify.credential"]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("refusal", "settings"),
    [(plain, OPT_IN), (foreign, {})],
    ids=["opt-in-replaces-the-leaf", "default-rebuilds-the-503-form"],
)
async def test_after_a_replacement_the_dispatcher_frame_holds_no_refusal_and_no_live_frame(
    refusal: Callable[[], AuthServiceUnavailable], settings: dict[str, Any]
) -> None:
    """What `_verified` keeps once it has raised the replacement, read off its own frame."""
    error = await refused_with(Regrouping(refusal), request(x_cred=GROUPED_CREDENTIAL), **settings)

    frames: list[FrameType] = []
    traceback = error.__traceback__
    while traceback:
        frames.append(traceback.tb_frame)
        traceback = traceback.tb_next
    (verified,) = [frame for frame in frames if frame.f_code.co_name == "_verified"]
    kept: dict[str, Any] = dict(verified.f_locals)

    assert kept["failure"] is None, "the dispatcher frame still keeps the refusal it raised"
    assert kept["credential"] is None
    assert not any(isinstance(value, BaseException) for value in kept.values())
    assert inspect.iscoroutine(kept["answer"])
    assert kept["answer"].cr_frame is None, "the verifier's coroutine still holds its frame"
