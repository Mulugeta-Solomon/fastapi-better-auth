"""What a remembered `200 + null` answer is about: the decoded cookie, however it was encoded.

Better Auth percent-decodes a cookie before it reads the token and the signature, and so does the
local signature check. A `RemoteVerifier` remembers a null answer the same way: the entry is the
whole decoded value's, token and signature together, whether or not a secret is configured.

All but one of these tests drive a real FastAPI application. `BetterAuthServer` is a
small stand-in for Better Auth: it decodes the forwarded cookie, compares the signature with the one
its single secret makes, and answers a session document for a live token and `null` for anything
else. It accepts one base64 text of a signature, where Better Auth accepts every text of its bytes. The cache on its own is
`test_negative_cache.py`.
"""

from __future__ import annotations

import base64
import urllib.parse
from typing import Any

import pytest
from fastapi.testclient import TestClient

from fastapi_better_auth import BetterAuth, SharedSecret
from fastapi_better_auth._internal import remote_verifier
from fastapi_better_auth._internal.reasons import fingerprint
from fastapi_better_auth._internal.remote_verifier import RemoteVerifier
from tests.fakes import client, session_app
from tests.refusal_frames import refused
from tests.remote_fixtures import (
    COOKIE_NAME,
    COOKIE_VALUE,
    OTHER_VALUE,
    SECRET,
    SECRET_VALUE,
    TOKEN,
    RecordingTransport,
    document,
    sign,
    verifier,
    with_cookie,
)
from tests.transports import Reply, json_reply

NULL = Reply(b"null")
OTHER_TOKEN = "Kq3TnV8yRb5XwZ1cLd7Gf0HsJm2PaE9u"

CONFIGURED: dict[str, dict[str, Any]] = {"with a secret": {"secret": SECRET}, "without": {}}
both_ways = pytest.mark.parametrize("configured", CONFIGURED.values(), ids=list(CONFIGURED))


class BetterAuthServer(RecordingTransport):
    """`get-session` for the tokens in `live`: the forwarded cookie decoded, then compared whole with
    the one text this server would have signed."""

    def __init__(self, *live: str) -> None:
        super().__init__(NULL)
        self.live = set(live)

    def reading(self, cookie: str) -> Reply:
        value = urllib.parse.unquote(cookie.partition("=")[2])
        token, _, _ = value.rpartition(".")
        known = token in self.live and value == sign(token)
        return json_reply(document(token=token)) if known else NULL

    async def get(self, url: str, *, headers: Any = None, max_bytes: int) -> Any:
        self.answers = [self.reading(headers["cookie"])]
        return await super().get(url, headers=headers, max_bytes=max_bytes)


def spellings(value: str, count: int | None = None) -> list[str]:
    """Different cookie values that all decode to `value`, or the first `count` of them.

    First come sets of characters percent-encoded together: all of them, the separator alone, every
    other one, the whole token, one from each part. Then every single character of the value in its
    turn. Each is in either case of hex. None is `value` itself, so the first one asked about is not
    yet in the form it is remembered in.
    """
    dot, every = value.rindex("."), range(len(value))
    together = [{*every}, {dot}, {*every[::2]}, {*every[:dot]}, {0, dot // 2, dot, len(value) - 1}]
    found: dict[str, set[int]] = {}
    for chosen in (*together, *({each} for each in every)):
        for form in ("%{:02X}", "%{:02x}"):
            spelled = "".join(
                form.format(ord(c)) if i in chosen else c for i, c in enumerate(value)
            )
            found.setdefault(spelled, chosen)
    kept = list(found)[:count]
    assert count is None or len(kept) == count
    assert value not in kept
    assert {urllib.parse.unquote(each) for each in kept} == {value}
    assert {*every[: dot + 1]} <= set[int]().union(*(found[each] for each in kept)), (
        "a character of the token or the separator is never encoded"
    )
    return kept


def built(upstream: RecordingTransport, backend: str, **kwargs: Any) -> tuple[Any, RemoteVerifier]:
    made = verifier(upstream, **kwargs)
    return client(session_app(BetterAuth(verifiers=[made])), backend), made


def statuses(browser: TestClient, values: list[str]) -> set[int]:
    return {
        browser.get("/required", headers={"cookie": f"{COOKIE_NAME}={value}"}).status_code
        for value in values
    }


# ---------------------------------------------------------------- one value, one entry


@both_ways
def test_every_encoding_of_one_dead_value_costs_one_call(
    configured: dict[str, Any], client_backend: str
) -> None:
    upstream = BetterAuthServer()
    browser, made = built(upstream, client_backend, **configured)

    with browser:
        assert statuses(browser, [*spellings(COOKIE_VALUE), COOKIE_VALUE]) == {401}

    assert upstream.calls == 1
    assert made.remembered == 1


@both_ways
def test_a_live_value_is_never_remembered_and_is_one_entry_once_it_has_ended(
    configured: dict[str, Any], client_backend: str
) -> None:
    upstream = BetterAuthServer(TOKEN)
    browser, made = built(upstream, client_backend, **configured)

    values = spellings(COOKIE_VALUE)

    with browser:
        assert statuses(browser, values) == {200}
        assert upstream.calls == len(values), "a live session is asked about every time"
        assert made.remembered == 0

        upstream.live.clear()
        assert statuses(browser, values) == {401}

    assert upstream.calls == len(values) + 1
    assert made.remembered == 1


@pytest.mark.anyio
@both_ways
async def test_a_remembered_value_is_refused_as_the_first_one_was(
    configured: dict[str, Any],
) -> None:
    upstream = BetterAuthServer()
    made = verifier(upstream, **configured)

    refusals = [await refused(made, with_cookie(value)) for value in spellings(COOKIE_VALUE, 3)]

    assert upstream.calls == 1
    assert len({(type(each), str(getattr(each, "reason", None))) for each in refusals}) == 1
    assert fingerprint(TOKEN) in getattr(refusals[0], "reason", "")


# ---------------------------------------------------------------- two values, two entries


@both_ways
def test_two_tokens_are_two_entries(configured: dict[str, Any], client_backend: str) -> None:
    upstream = BetterAuthServer()
    browser, made = built(upstream, client_backend, **configured)

    with browser:
        for _ in range(2):
            assert statuses(browser, [sign(TOKEN), sign(OTHER_TOKEN)]) == {401}

    assert upstream.calls == 2
    assert made.remembered == 2


@both_ways
def test_a_dead_token_does_not_refuse_a_live_one(
    configured: dict[str, Any], client_backend: str
) -> None:
    upstream = BetterAuthServer(TOKEN)
    browser, _ = built(upstream, client_backend, **configured)

    with browser:
        assert statuses(browser, [sign(OTHER_TOKEN)]) == {401}
        assert statuses(browser, [sign(TOKEN)]) == {200}


def test_without_a_secret_a_token_under_another_signature_is_asked_about(
    client_backend: str,
) -> None:
    """Nobody here has checked a signature, so a null answer about one says nothing about a cookie
    that carries another for the same token."""
    upstream = BetterAuthServer(TOKEN)
    browser, made = built(upstream, client_backend)

    with browser:
        assert statuses(browser, spellings(sign(TOKEN, OTHER_VALUE))) == {401}
        assert (upstream.calls, made.remembered) == (1, 1)
        assert statuses(browser, [COOKIE_VALUE]) == {200}

    assert upstream.calls == 2


def test_without_a_secret_another_token_under_the_same_signature_is_asked_about(
    client_backend: str,
) -> None:
    """The token is in the entry too: a null about one says nothing about another."""
    upstream = BetterAuthServer()
    browser, made = built(upstream, client_backend)
    signature = COOKIE_VALUE.rpartition(".")[2]

    with browser:
        assert statuses(browser, [COOKIE_VALUE, f"{OTHER_TOKEN}.{signature}"]) == {401}

    assert upstream.calls == 2
    assert made.remembered == 2


# ---------------------------------------------------------------- what the keyring settles first


def test_a_null_about_an_older_secrets_signature_leaves_the_live_cookie_alone(
    client_backend: str,
) -> None:
    """The keyring accepts either secret and the auth server reads only its current one, so a null
    can be about the signature: it says nothing about the same token signed with the other."""
    upstream = BetterAuthServer(TOKEN)
    keyring = [SharedSecret(SECRET_VALUE), SharedSecret(OTHER_VALUE)]
    browser, made = built(upstream, client_backend, secrets=keyring)

    with browser:
        assert statuses(browser, [COOKIE_VALUE]) == {200}
        assert statuses(browser, spellings(sign(TOKEN, OTHER_VALUE))) == {401}
        assert (upstream.calls, made.remembered) == (2, 1)
        assert statuses(browser, [COOKIE_VALUE]) == {200}

    assert upstream.calls == 3


def test_a_signature_that_only_decodes_to_the_same_bytes_is_refused_with_no_call(
    client_backend: str,
) -> None:
    """32 bytes leave two spare bits in the last base64 character before the padding, so four texts
    decode alike. The keyring compares the text, and only the one Better Auth writes matches."""
    token, _, signature = COOKIE_VALUE.rpartition(".")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    at = alphabet.index(signature[-2])
    aliases = [f"{signature[:-2]}{alphabet[at + spare]}=" for spare in (1, 2, 3)]
    assert {base64.b64decode(each) for each in aliases} == {base64.b64decode(signature)}
    upstream = BetterAuthServer(TOKEN)
    browser, made = built(upstream, client_backend, secret=SECRET)

    with browser:
        assert statuses(browser, [f"{token}.{each}" for each in aliases]) == {401}

    assert upstream.calls == 0
    assert made.remembered == 0


# ---------------------------------------------------------------- the work it takes


@pytest.mark.parametrize("requests", [1, 2], ids=["asked", "remembered"])
def test_the_verifier_calls_its_decoder_once_a_request_without_a_secret(
    requests: int, client_backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Counts the calls to `unquoted_strictly` from `remote_verifier.py`, and no other decoding: the
    entry is made from what the structural step got from that one call."""
    decoded: list[None] = []
    real = remote_verifier.unquoted_strictly

    def counting(material: str) -> str | None:
        decoded.append(None)
        return real(material)

    monkeypatch.setattr(remote_verifier, "unquoted_strictly", counting)
    browser, _ = built(BetterAuthServer(), client_backend)

    with browser:
        assert statuses(browser, [COOKIE_VALUE] * requests) == {401}

    assert len(decoded) == requests
