"""Mode A's verdict on one live cookie, as the bool the Redis differentials compare with upstream.

Only a revocation is a refusal: `SessionRevoked`, which is a session the store does not hold, a
revoked one, or a banned user. An expired session, a bad signature or a store that fails raises,
so none of them can pass for upstream's `null`. The verdict is a bool, so an assertion on it has
`True` or `False` for its operand and never the cookie. Under `CI` the hook in `conftest.py` also
drops the cookie from the argument lines of a failing test, but not from an operand line, so callers
bind the verdict to a bare name before they assert it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi_better_auth import SessionRevoked, User
from tests.fakes import connection

from .conftest import SESSION_COOKIE

if TYPE_CHECKING:
    from fastapi_better_auth import CookieVerifier


async def bridge_accepts(verifier: CookieVerifier, cookie: str) -> bool:
    """Whether `verifier` accepts this cookie value, sent under the harness's plain cookie name."""
    credential = verifier.extract(connection(cookie=f"{SESSION_COOKIE}={cookie}"))
    assert credential is not None, "the verifier did not read the session cookie"
    try:
        await verifier.verify(credential, User)
    except SessionRevoked:
        return False
    return True
