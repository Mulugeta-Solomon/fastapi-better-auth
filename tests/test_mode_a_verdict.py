"""`bridge_accepts` (tests/e2e/mode_a.py): Mode A's verdict on one cookie, the live cases' instrument.

Every case in `test_redis_revoke_ban_live.py` compares this bool with upstream's answer, so it is
proven here against the cookie lane's fake store and golden-vector signer: only a revocation is a
refusal, every other failure propagates, and none of the three verdicts the live cases read logs a
warning, since those cases assert that nothing did.
"""

from __future__ import annotations

import logging
import urllib.parse
from typing import Any

import pytest

from fastapi_better_auth import AuthServiceUnavailable, InvalidCredential, SessionExpired
from tests.cookies import (
    CAPTURED_TOKEN,
    FAR_PAST,
    FakeStore,
    stored_session,
    stored_user,
    verifier,
)
from tests.cookies import sign as signed
from tests.e2e.mode_a import bridge_accepts

LIBRARY_LOGGER = "fastapi_better_auth"
WRONG_KEY = b"not-the-key-the-verifier-holds"


def cookie(secret: bytes = b"") -> str:
    """The value as a live sign-in sets it: URL-encoded, as `httpx` hands it back."""
    return urllib.parse.quote(signed(CAPTURED_TOKEN, secret))


def store_with(**session: Any) -> FakeStore:
    return FakeStore(sessions={CAPTURED_TOKEN: stored_session(CAPTURED_TOKEN, **session)})


@pytest.mark.anyio
async def test_a_stored_session_is_accepted(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
        accepted = await bridge_accepts(verifier(store=store_with()), cookie())

    assert accepted
    assert caplog.records == []


@pytest.mark.anyio
async def test_a_session_the_store_does_not_hold_is_refused(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
        accepted = await bridge_accepts(verifier(store=FakeStore()), cookie())

    assert not accepted
    assert caplog.records == []


@pytest.mark.anyio
async def test_a_banned_user_is_refused(caplog: pytest.LogCaptureFixture) -> None:
    store = store_with(user=stored_user(banned=True))

    with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
        accepted = await bridge_accepts(verifier(store=store), cookie())

    assert not accepted
    assert caplog.records == []


@pytest.mark.anyio
async def test_an_expired_session_is_not_a_revocation() -> None:
    with pytest.raises(SessionExpired):
        await bridge_accepts(verifier(store=store_with(expires_at=FAR_PAST)), cookie())


@pytest.mark.anyio
async def test_a_signature_from_another_secret_is_not_a_revocation() -> None:
    with pytest.raises(InvalidCredential):
        await bridge_accepts(verifier(store=store_with()), cookie(WRONG_KEY))


@pytest.mark.anyio
async def test_a_store_that_fails_is_not_a_revocation() -> None:
    store = FakeStore(session_error=ConnectionError("the store is down"))

    with pytest.raises(AuthServiceUnavailable):
        await bridge_accepts(verifier(store=store), cookie())


@pytest.mark.anyio
async def test_a_verifier_that_reads_another_name_fails_the_case() -> None:
    """The instrument's own precondition: it sends the plain name the harness sets, and a
    verifier that reads no cookie at all fails the case rather than counting as a refusal."""
    with pytest.raises(AssertionError, match="did not read the session cookie"):
        await bridge_accepts(verifier(secure_cookies=True), cookie())
