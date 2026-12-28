"""What `get-session` answers, and which cookies it sets, for a cookie that names no session.

The token here is made up for each request and is in no database. Sent in a cookie under the name
the server reads, with a signature made with the server's secret, it is looked up, not found, and
the server clears the cookie: a `Set-Cookie` with an empty value and `Max-Age=0`. With another
signature, or under another name, the server reads no session cookie at all and sets nothing. The
body is `null` every time, so only `Set-Cookie` tells the two apart.

`auth-custom-session` runs the `customSession` plugin, which answers in the place of `get-session`.
Whether the plugin passes on the cookies that go with a `null` differs by version, so that server is
asked for its version.

Each case that finds nothing set also sends the same token in the form the server does clear.
Every request has the two query parameters Mode C sends and a raw `Cookie` header, because a client's
cookie jar returns no `Secure` cookie over http. Cookie names may be printed, a value never is.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import string
import urllib.parse
from dataclasses import dataclass
from typing import Any, Final, cast

import httpx
import pytest

from tests.skips import unimportable

from .conftest import HARNESS_SECRET, SEED_EMAIL, SEED_PASSWORD, SESSION_COOKIE, sign_in
from .null_body import is_null_body
from .response_note import response_note
from .set_cookie import SetCookie, parse_set_cookie

try:
    # The helper imports the library's errors and SQLAlchemy, which an old published wheel lacks.
    from .kept_sessions import Version, server_version
except ImportError as exc:
    unimportable(exc, predates="this build of fastapi-better-auth-bridge predates kept_sessions.py")

pytestmark = pytest.mark.e2e

FRESH_READ: Final = {"disableCookieCache": "true", "disableRefresh": "true"}
TOKEN_ALPHABET: Final = string.ascii_letters + string.digits
TOKEN_LENGTH: Final = 32
ANOTHER_SECRET: Final = "a-secret-no-harness-server-was-given"
PREFIXED_COOKIE: Final = "harness.session_token"
SECURE: Final = "__Secure-"
SESSION_COOKIES: Final = (
    SESSION_COOKIE,
    f"{SECURE}{SESSION_COOKIE}",
    PREFIXED_COOKIE,
    f"{SECURE}{PREFIXED_COOKIE}",
)
"""The default and the `harness` prefix, each without and with `__Secure-`."""

PASSED_ON_FROM: Final[Version] = (1, 7, 8)
"""From here `customSession` passes on the cookies that go with a `null`. The canary runs 1.7.6 and
1.7.28 on either side of it, so the exact patch is read from upstream and not run."""


@dataclass(frozen=True)
class Server:
    base: str
    cookie_name: str
    """The one session cookie this server reads and sets."""


SERVERS: Final = {
    "default": ("harness", SESSION_COOKIE),
    "redis": ("redis_harness", SESSION_COOKIE),
    "signed-bearer-only": ("strict_harness", SESSION_COOKIE),
    "prefix-and-secure-name": ("cookies_harness", f"{SECURE}{PREFIXED_COOKIE}"),
}
"""Each server's fixture and the name of its session cookie."""


@pytest.fixture(params=tuple(SERVERS), ids=tuple(SERVERS))
def server(request: pytest.FixtureRequest) -> Server:
    fixture, cookie_name = SERVERS[cast("str", request.param)]
    return Server(cast("str", request.getfixturevalue(fixture)), cookie_name)


@dataclass(frozen=True)
class Answer:
    """What a `200` from get-session said. Names only: a cookie's value is a credential."""

    null: bool
    names: frozenset[str]
    """Every cookie it set."""
    cleared: frozenset[str]
    """Those it set to nothing, with `Max-Age=0`."""


SETS_NOTHING: Final = Answer(null=True, names=frozenset(), cleared=frozenset())


def made_up_token() -> str:
    return "".join(secrets.choice(TOKEN_ALPHABET) for _ in range(TOKEN_LENGTH))


def signed(token: str, secret: str = HARNESS_SECRET) -> str:
    """The cookie value Better Auth would set for `token`: signed, then percent-encoded."""
    digest = hmac.new(secret.encode(), token.encode(), hashlib.sha256).digest()
    return urllib.parse.quote(f"{token}.{base64.b64encode(digest).decode()}", safe="")


def is_cleared(cookie: SetCookie) -> bool:
    return cookie.value == "" and cookie.attribute("max-age") == "0"


def get_session(base: str, headers: dict[str, str]) -> httpx.Response:
    resp = httpx.get(f"{base}/api/auth/get-session", params=FRESH_READ, headers=headers)
    assert resp.status_code == 200, response_note(resp)
    return resp


def answer(base: str, headers: dict[str, str] | None = None) -> Answer:
    resp = get_session(base, headers or {})
    cookies = [parse_set_cookie(header) for header in resp.headers.get_list("set-cookie")]
    return Answer(
        null=is_null_body(resp.text),
        names=frozenset(cookie.name for cookie in cookies),
        cleared=frozenset(cookie.name for cookie in cookies if is_cleared(cookie)),
    )


def answer_to_cookie(base: str, name: str, value: str) -> Answer:
    return answer(base, {"Cookie": f"{name}={value}"})


class TestTheServersOwnAnswer:
    def test_a_request_with_no_credential_sets_nothing(self, server: Server) -> None:
        bare = answer(server.base)

        assert bare == SETS_NOTHING

    def test_a_signed_cookie_of_no_session_is_cleared(self, server: Server) -> None:
        found = answer_to_cookie(server.base, server.cookie_name, signed(made_up_token()))

        assert found.null
        assert server.cookie_name in found.cleared

    def test_a_cookie_signed_with_another_secret_sets_nothing(self, server: Server) -> None:
        token = made_up_token()

        wrong = answer_to_cookie(server.base, server.cookie_name, signed(token, ANOTHER_SECRET))
        right = answer_to_cookie(server.base, server.cookie_name, signed(token))

        assert wrong == SETS_NOTHING
        assert server.cookie_name in right.cleared, "the control: this token's cookie is cleared"

    def test_a_signed_cookie_under_another_name_sets_nothing(self, server: Server) -> None:
        """The three names this server does not read: the other prefix, and `__Secure-` where it
        does not belong or left out where it does."""
        value = signed(made_up_token())
        others = [name for name in SESSION_COOKIES if name != server.cookie_name]

        found = {name: answer_to_cookie(server.base, name, value) for name in others}
        right = answer_to_cookie(server.base, server.cookie_name, value)

        assert len(others) == len(SESSION_COOKIES) - 1
        assert found == dict.fromkeys(others, SETS_NOTHING)
        assert server.cookie_name in right.cleared, "the control: this value is cleared"


class TestTheCustomSessionPlugin:
    """The same requests to the server where `customSession` answers."""

    def test_the_plugin_writes_the_answer_for_a_live_session(
        self, custom_session_harness: str
    ) -> None:
        """The control for this class: the plugin is on, and this server reads the default name."""
        cookie = sign_in(custom_session_harness, SEED_EMAIL, SEED_PASSWORD)

        resp = get_session(custom_session_harness, {"Cookie": f"{SESSION_COOKIE}={cookie}"})
        body: Any = json.loads(resp.text)
        answered = isinstance(body, dict)
        customised = answered and cast("dict[str, Any]", body).get("customised") is True

        assert answered, "get-session answered no session to a cookie from its own sign-in"
        assert customised, "the answer is not the customSession plugin's"

    @pytest.mark.parametrize("sent", ["cookie", "bearer"])
    def test_a_token_of_no_session_is_answered_as_the_version_does(
        self, custom_session_harness: str, sent: str
    ) -> None:
        """A signed cookie, and an unsigned bearer token, which the bearer plugin at its default
        turns into the same cookie. Both are `null`; the cleared cookie comes with it from
        `PASSED_ON_FROM`, and before it no cookie does."""
        token = made_up_token()
        headers = (
            {"Cookie": f"{SESSION_COOKIE}={signed(token)}"}
            if sent == "cookie"
            else {"Authorization": f"Bearer {token}"}
        )
        version = server_version(custom_session_harness)
        named = "better-auth " + ".".join(str(part) for part in version)

        found = answer(custom_session_harness, headers)

        assert found.null, named
        if version >= PASSED_ON_FROM:
            assert SESSION_COOKIE in found.cleared, f"{named} cleared no session cookie"
        else:
            assert found == SETS_NOTHING, f"{named} set a cookie beside its null"

    def test_what_it_cannot_read_sets_nothing_on_every_version(
        self, custom_session_harness: str
    ) -> None:
        bare = answer(custom_session_harness)
        wrong = answer_to_cookie(
            custom_session_harness, SESSION_COOKIE, signed(made_up_token(), ANOTHER_SECRET)
        )

        assert bare == SETS_NOTHING
        assert wrong == SETS_NOTHING
