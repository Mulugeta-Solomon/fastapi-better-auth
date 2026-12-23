"""A cookie value with one badly formed percent-escape is read as it arrived, in both cookie modes.

Better Auth decodes a cookie value whole or not at all: `decodeURIComponent` throws on a `%` that
two hex digits do not follow, and its reader then keeps the value as it came. This library reads the
value the same way, so its local signature check and what a remembered null answer is about go by the
same text as the auth server's. Bytes that are not UTF-8 are refused here, beside such an escape too.

`read_as_better_auth` below is written out from better-call's `tryDecode` rather than borrowed from
`urllib`, whose decoder is the one that differs. Other encodings of a value are
`test_remote_remembered_value.py`.
"""

from __future__ import annotations

from typing import Any

import pytest

from fastapi_better_auth import BetterAuth, InvalidCredential
from fastapi_better_auth._internal import cookie_parsing
from fastapi_better_auth._internal.cookie_parsing import unquoted_strictly
from tests import cookies
from tests.fakes import client, session_app
from tests.refusal_frames import holding
from tests.remote_fixtures import SECRET, document, sign, verifier
from tests.test_remote_remembered_value import BetterAuthServer, statuses
from tests.transports import Reply, json_reply

TOKEN = "tok%zPLANTEDsessionToken00000001"
"""A token only an application that mints its own can have: Better Auth's are letters and digits."""

HEX = "0123456789abcdefABCDEF"
NULL = Reply(b"null")

both_ways = pytest.mark.parametrize(
    "configured", [{"secret": SECRET}, {}], ids=["with a secret", "without"]
)


def proper(value: str) -> str:
    """Every `%` of the value escaped, which is the least a sender has to do."""
    return value.replace("%", "%25")


def half_escaped(value: str) -> str:
    """The first character escaped and the token's own `%` left bare."""
    return f"%{ord(value[0]):02X}{value[1:]}"


def read_as_better_auth(text: str) -> str:
    """better-call's `tryDecode`: `decodeURIComponent`, or the text as it came if that throws."""
    read = bytearray()
    at = 0
    while at < len(text):
        if text[at] != "%":
            read += text[at].encode()
            at += 1
            continue
        digits = text[at + 1 : at + 3]
        if len(digits) != 2 or any(digit not in HEX for digit in digits):
            return text
        read.append(int(digits, 16))
        at += 3
    try:
        return read.decode()
    except UnicodeDecodeError:
        return text


class WholeOrNotAtAll(BetterAuthServer):
    """`get-session` for the tokens in `live`, reading the cookie with `read_as_better_auth`."""

    def reading(self, cookie: str) -> Reply:
        value = read_as_better_auth(cookie.partition("=")[2])
        token = value.rpartition(".")[0]
        known = token in self.live and value == sign(token)
        return json_reply(document(token=token)) if known else NULL


def built(upstream: WholeOrNotAtAll, backend: str, **kwargs: Any) -> Any:
    made = verifier(upstream, **kwargs)
    return client(session_app(BetterAuth(verifiers=[made])), backend), made


# ---------------------------------------------------------------- the remote mode


@both_ways
def test_a_null_about_a_badly_escaped_value_leaves_the_proper_one_alone(
    configured: dict[str, Any], client_backend: str
) -> None:
    browser, _ = built(WholeOrNotAtAll(TOKEN), client_backend, **configured)

    with browser:
        assert statuses(browser, [half_escaped(sign(TOKEN))]) == {401}
        assert statuses(browser, [proper(sign(TOKEN))]) == {200}


def test_with_a_secret_a_badly_escaped_value_costs_no_call(client_backend: str) -> None:
    """The signature is checked over the text the auth server would read, and it is not its own."""
    upstream = WholeOrNotAtAll(TOKEN)
    browser, made = built(upstream, client_backend, secret=SECRET)

    with browser:
        assert statuses(browser, [half_escaped(sign(TOKEN))]) == {401}

    assert upstream.calls == 0
    assert made.remembered == 0


@both_ways
def test_a_value_sent_with_its_own_bare_percent_is_served(
    configured: dict[str, Any], client_backend: str
) -> None:
    upstream = WholeOrNotAtAll(TOKEN)
    browser, _ = built(upstream, client_backend, **configured)

    with browser:
        assert statuses(browser, [sign(TOKEN)]) == {200}

    assert upstream.calls == 1


# ---------------------------------------------------------------- the cookie mode


def cookie_mode(token: str) -> tuple[Any, cookies.FakeStore]:
    store = cookies.FakeStore(sessions={token: cookies.stored_session(token)})
    return cookies.verifier(store=store), store


@pytest.mark.anyio
@pytest.mark.parametrize("send", [str, proper], ids=["with its bare percent", "escaped"])
async def test_the_cookie_mode_serves_what_the_auth_server_reads(send: Any) -> None:
    made, store = cookie_mode(TOKEN)

    session = await cookies.run(
        made, cookies.http(cookie=f"{cookies.COOKIE}={send(cookies.sign(TOKEN))}")
    )

    assert session is not None
    assert store.session_calls == [TOKEN]


@pytest.mark.anyio
async def test_the_cookie_mode_refuses_a_badly_escaped_value_before_the_store() -> None:
    made, store = cookie_mode(TOKEN)
    value = half_escaped(cookies.sign(TOKEN))

    with pytest.raises(InvalidCredential) as caught:
        await cookies.run(made, cookies.http(cookie=f"{cookies.COOKIE}={value}"))

    assert "verifies against no configured secret" in caught.value.reason
    assert store.session_calls == []


@pytest.mark.anyio
async def test_an_escape_that_is_part_of_the_token_is_read_as_it_came_beside_a_bad_one() -> None:
    token = "tok%41%zPLANTEDsessionToken0001"
    made, store = cookie_mode(token)

    session = await cookies.run(
        made, cookies.http(cookie=f"{cookies.COOKIE}={cookies.sign(token)}")
    )

    assert session is not None
    assert store.session_calls == [token]


# ---------------------------------------------------------------- the decoder


BAD = [
    "%",
    "%4",
    "%z",
    "%4z",
    "%z4",
    "%%41",
    "% 41",
    "%+1",
    "%-1",
    "%0x",
    "%\uff14\uff11",
    "%\xb2\xb2",
]


@pytest.mark.parametrize("bad", BAD, ids=ascii)
@pytest.mark.parametrize("shape", ["{}", "%41{}", "{}%41", "%41{}%41", "a{}-b"])
def test_one_bad_escape_leaves_the_whole_value_as_it_came(bad: str, shape: str) -> None:
    value = shape.format(bad)

    assert unquoted_strictly(value) == value
    assert read_as_better_auth(value) == value


@pytest.mark.parametrize(
    ("value", "read"),
    [
        ("plain", "plain"),
        ("", ""),
        ("%41%61", "Aa"),
        ("%2e%2E", ".."),
        ("%25z", "%z"),
        ("%2541", "%41"),
        ("%C3%A9%c3%a9", "\xe9\xe9"),
        ("%F0%9F%98%80", "\U0001f600"),
    ],
)
def test_a_value_with_no_bad_escape_is_decoded_once(value: str, read: str) -> None:
    assert unquoted_strictly(value) == read
    assert read_as_better_auth(value) == read


@pytest.mark.parametrize("value", ["%FF", "a%C3", "%ED%A0%80", "%FF%z", "%z%FF", "%C3%"])
def test_bytes_that_are_not_utf_8_are_refused_beside_a_bad_escape_too(value: str) -> None:
    assert unquoted_strictly(value) is None


def test_an_error_while_looking_for_a_bad_escape_leaves_no_value_in_the_decoder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Broken:
        def search(self, text: str) -> None:
            del text
            raise RuntimeError("the search broke")

    monkeypatch.setattr(cookie_parsing, "BAD_ESCAPE", Broken())
    escaped, plain = "%70lanted-session-value", "planted-session-value"

    with pytest.raises(RuntimeError) as caught:
        unquoted_strictly(escaped)

    for needle in (escaped, plain):
        left = holding(caught.value, needle)
        assert [each for each in left if each.startswith("cookie_parsing.py")] == []
