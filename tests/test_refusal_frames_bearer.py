"""D-094 walked for Mode B, and for the dispatcher refusal that needs both modes at once.

The bearer matrix is the mirror of the cookie one: every refusal `JwtVerifier` can produce, driven
through the resolver FastAPI awaits, with every frame of the resulting exception walked for the
raw token. `TestAmbiguousCredentials` is the one refusal neither verifier raises - the dispatcher
does, before either is asked to verify - so the only library frames on that traceback are
`_authenticate`'s own, holding the cookie credential and the bearer token side by side (D-180).

`TestBearerRefusalsHoldNoUser` is the same matrix for the user half: every token's claims carry
`tests/user_half.py`'s email and name, and four more rows refuse after the decode, where the
claims are bound in this library's frames. A validator of the application's own that raises is
walked on what `verify` raises and on the traceback the dispatcher logs.

The instrument itself is proven in `test_refusal_frames_cookie.py`; both files walk the one in
`tests/refusal_frames.py`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import field_validator

from fastapi_better_auth import AmbiguousCredentials, InvalidCredential, User
from fastapi_better_auth._internal.jwt_verifier import (
    _session,  # pyright: ignore[reportPrivateUsage]
)
from tests.emit_frames import library_frames, watching
from tests.log_hygiene import capturing
from tests.refusal_frames import (
    BEARER_ROWS,
    COOKIE_VALUE,
    KEY_SET,
    SIGNER,
    TOKEN,
    Unparsable,
    ambiguous_row,
    bearer_row,
    holding,
    jwt_verifier,
    refused,
    refused_by,
    request,
)
from tests.tokens import GOLDEN_KID, GOLDEN_TOKEN, LIFETIME, claims, payload_of, tampered
from tests.transports import json_reply
from tests.user_half import (
    USER_FIELDS,
    USER_NEEDLES,
    carries_the_user,
    library_holders,
    outside_holders,
)


class TestBearerRefusals:
    @pytest.mark.anyio
    @pytest.mark.parametrize("label", BEARER_ROWS)
    async def test_no_frame_holds_the_token(self, label: str) -> None:
        verifier, token = bearer_row(label)
        connection = request(authorization=f"Bearer {token}")

        error = await refused(verifier, connection)

        assert holding(error, token, ignore=[connection]) == []


class TestAmbiguousCredentials:
    """A cookie and a bearer token on one request. `_authenticate` refuses the *shape* of the
    request, so nothing is verified and no per-mode scrub runs at all: the two credentials sit in
    `presented`, and the last one extracted sits in `credential`, in the frame that raises."""

    @pytest.mark.anyio
    async def test_two_credentials_are_the_dispatcher_s_own_refusal(self) -> None:
        verifiers, connection, _store = ambiguous_row()

        error = await refused_by(verifiers, connection)

        assert isinstance(error, AmbiguousCredentials)

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "needle", ["session token", "whole cookie value", "bearer token"], ids=str
    )
    async def test_no_frame_holds_either_credential(self, needle: str) -> None:
        """All three, because the frame carries all three: the cookie credential holds the token
        and the signature that makes it usable, and the bearer token is a credential in its own
        right that this refusal never gave any verifier the chance to scrub."""
        verifiers, connection, store = ambiguous_row()
        wanted = {
            "session token": TOKEN,
            "whole cookie value": COOKIE_VALUE,
            "bearer token": GOLDEN_TOKEN,
        }[needle]

        error = await refused_by(verifiers, connection)

        assert holding(error, wanted, ignore=[connection, store]) == []


# ---------------------------------------------------------------- the decoded claims

PYDANTIC_VALIDATING = "main.py:model_validate.obj"
"""Pydantic's frame, holding the payload while the application's validator raises: outside."""


def needled_token(
    *, kid: str | None = None, expired: bool = False, lifetime: int = LIFETIME, **over: Any
) -> str:
    """A token signed by the rows' key, its claims carrying the user half's email and name."""
    issued = datetime.now(timezone.utc) - (timedelta(hours=2) if expired else timedelta(minutes=1))
    payload = claims(issued_at=int(issued.timestamp()), lifetime=lifetime, **USER_FIELDS)
    payload.update(over)
    return SIGNER.sign(payload, headers=None if kid is None else {"kid": kid})


@dataclass(frozen=True)
class Claimed:
    """One bearer refusal whose token carries the user, and where it is decided."""

    answer: Callable[[], Any]
    token: Callable[[], str]
    says: str
    model: type[User] = User


CLAIMED: dict[str, Claimed] = {
    # The four rows above, refused at or before the decode: no library frame binds the claims.
    "malformed": Claimed(lambda: json_reply(KEY_SET), lambda: "two.segments", "three"),
    "unknown kid, unreachable key set": Claimed(
        lambda: RuntimeError("the key set host is gone"),
        lambda: needled_token(kid=GOLDEN_KID),
        "jwks fetch failed",
    ),
    "bad signature": Claimed(
        lambda: json_reply(KEY_SET), lambda: tampered(needled_token()), "token rejected"
    ),
    "expired": Claimed(
        lambda: json_reply(KEY_SET), lambda: needled_token(expired=True), "token expired"
    ),
    # Decoded, then refused: the claims are bound in this library's frames.
    "sub identifies nobody": Claimed(
        lambda: json_reply(KEY_SET), lambda: needled_token(sub=" "), "sub identifies nobody"
    ),
    "nbf is not a number": Claimed(
        lambda: json_reply(KEY_SET), lambda: needled_token(nbf=True), "nbf is not a usable"
    ),
    "a lifetime over the ceiling": Claimed(
        lambda: json_reply(KEY_SET), lambda: needled_token(lifetime=10**6), "exceeds the"
    ),
    "a user the model cannot parse": Claimed(
        lambda: json_reply(KEY_SET), lambda: needled_token(), "payload rejected", Unparsable
    ),
}

NO_USER = {"malformed": "two segments are not a token, so there are no claims to carry a user"}

_AT_THE_DECODE = (
    "refused at or before the decode, so no library frame has bound the claims: a guard against"
    " a change that would decode or read them earlier, not a proof of any drop"
)

GUARDS = {
    "malformed": _AT_THE_DECODE,
    "unknown kid, unreachable key set": _AT_THE_DECODE,
    "bad signature": _AT_THE_DECODE,
    "expired": _AT_THE_DECODE,
}
"""The rows kept as guards and counted in no tally of rows that prove a drop. Nothing short of
reordering the verifier gives one a reason to fail: PyJWT decodes an expired token's claims in
its own frames, which are outside."""

PROOFS = {
    "sub identifies nobody": "`_check_subject` and `verify` drop the claims",
    "nbf is not a number": "`_check_not_before` and `verify` drop the claims",
    "a lifetime over the ceiling": "`_check_lifetime` and `verify` drop the claims",
    "a user the model cannot parse": "`parse_user`, `_session` and `verify` drop the claims",
}
"""The rows that refuse once the claims are bound in this library's frames."""


class TestBearerRefusalsHoldNoUser:
    """In bearer mode the claims are the user half: inside the token they are the credential's,
    which its own scrub removes; decoded, they are this library's to drop."""

    def test_every_row_is_a_guard_or_a_proof(self) -> None:
        assert sorted([*GUARDS, *PROOFS]) == sorted(CLAIMED)

    @pytest.mark.parametrize("label", list(CLAIMED))
    def test_every_row_carries_the_user_or_says_why_not(self, label: str) -> None:
        token = CLAIMED[label].token()
        carried = label not in NO_USER and carries_the_user(payload_of(token))

        assert carried is (label not in NO_USER)

    @pytest.mark.anyio
    @pytest.mark.parametrize("label", list(CLAIMED))
    async def test_no_frame_holds_the_user_or_the_token(self, label: str) -> None:
        row = CLAIMED[label]
        token = row.token()
        connection = request(authorization=f"Bearer {token}")

        error = await refused(jwt_verifier(row.answer()), connection, model=row.model)

        assert row.says in str(getattr(error, "reason", error))
        assert (library_holders(error, [connection]), outside_holders(error, [connection])) == (
            [],
            [],
        )
        assert holding(error, token, ignore=[connection]) == []


class ModelBroke(RuntimeError):
    """What the application's validator raises: not a validation error, so it escapes `verify`."""


class ValidatorBreaks(User):
    @field_validator("id", mode="before")
    @classmethod
    def _breaks(cls, value: object) -> object:
        raise ModelBroke("the user model's validator broke")


@pytest.mark.anyio
async def test_a_validator_that_raises_leaves_the_claims_only_in_pydantic_s_frame() -> None:
    """Called directly, so what `verify` raises is the model's own exception, as itself."""
    verifier = jwt_verifier(json_reply(KEY_SET))
    token = needled_token()

    with pytest.raises(ModelBroke) as caught:
        await verifier.verify(token, ValidatorBreaks)

    assert "parsing.py:parse_user" in library_frames(caught.value)
    assert library_holders(caught.value) == []
    assert outside_holders(caught.value) == [PYDANTIC_VALIDATING]


@pytest.mark.anyio
async def test_the_logged_traceback_holds_the_claims_only_in_pydantic_s_frame() -> None:
    """The uniform 401 carries nothing; the traceback the dispatcher logs, read at `emit` and
    after, holds the claims only where pydantic validated them."""
    connection = request(authorization=f"Bearer {needled_token()}")
    ignore: list[object] = [connection]

    with capturing() as records, watching(tuple(USER_NEEDLES.values()), ignore=ignore) as seen:
        error = await refused(jwt_verifier(json_reply(KEY_SET)), connection, model=ValidatorBreaks)
    escaped = [record.exc_info[1] for record in records if record.exc_info is not None]

    assert type(error) is InvalidCredential
    assert library_holders(error, ignore) == []
    assert [type(each) for each in escaped] == [ModelBroke]
    assert [library_holders(each, ignore) for each in escaped if each is not None] == [[]]
    assert [outside_holders(each, ignore) for each in escaped if each is not None] == [
        [PYDANTIC_VALIDATING]
    ]
    assert [each.held for each in seen if each.logged is not None] == [(PYDANTIC_VALIDATING,)]


# ---------------------------------------------------------------- `_session`, called directly

UNDATEABLE_EXP = 1e20
"""A finite number no `datetime` holds. The verifier's lifetime ceiling keeps it out of a verified
token, so only a direct call reaches `_expiry` with it."""

OUT_OF_RANGE = (OSError, OverflowError, ValueError)
"""What `datetime.fromtimestamp` raises for it: `OverflowError` on this Windows machine at 1e20,
`OSError` nearer the edge, and the platform decides elsewhere."""


def undateable_claims() -> dict[str, Any]:
    return {**claims(exp=UNDATEABLE_EXP), **USER_FIELDS}


class UnreadableId(dict[str, Any]):
    """Claims whose read of `id` raises: the one way `_identified` can fail, called directly."""

    def get(self, key: str, default: Any = None) -> Any:
        if key == "id":
            raise LookupError("the claims could not be read")
        return super().get(key, default)


class TestTheSessionBuild:
    """`_session` turns verified claims into the session: `parse_user` first, as on `main`, then
    `_expiry`. Whatever either raises, no library frame keeps the claims."""

    def test_the_claims_carry_the_user(self) -> None:
        assert carries_the_user(undateable_claims())
        assert carries_the_user(UnreadableId(undateable_claims()))

    def test_a_refused_payload_wins_over_an_expiry_no_date_holds(self) -> None:
        with pytest.raises(InvalidCredential) as caught:
            _session(undateable_claims(), Unparsable)

        assert "payload rejected" in caught.value.reason
        assert library_holders(caught.value) == []

    def test_an_expiry_that_raises_leaves_the_user_in_no_frame(self) -> None:
        with pytest.raises(OUT_OF_RANGE) as caught:
            _session(undateable_claims(), User)

        assert "jwt_verifier.py:_expiry" in library_frames(caught.value)
        assert (library_holders(caught.value), outside_holders(caught.value)) == ([], [])

    def test_claims_whose_read_raises_leave_the_user_in_no_frame(self) -> None:
        """The fake's own `get` holds itself: the test's frame, outside, named."""
        with pytest.raises(LookupError) as caught:
            _session(UnreadableId(undateable_claims()), User)

        assert "jwt_verifier.py:_identified" in library_frames(caught.value)
        assert (library_holders(caught.value), outside_holders(caught.value)) == (
            [],
            ["test_refusal_frames_bearer.py:get.self"],
        )
