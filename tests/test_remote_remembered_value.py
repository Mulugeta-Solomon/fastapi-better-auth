"""What a remembered `200 + null` answer is about: the decoded cookie, however it was encoded.

Better Auth percent-decodes a cookie before it reads the token and the signature, and so does the
local signature check. A `RemoteVerifier` remembers a null answer the same way. With a secret
configured, the entry is the token's, because the keyring has verified its signature. Without one,
it is the decoded value's, token and signature together, because nobody here has checked that the
two belong together.

All but one of these tests drive a real FastAPI application. `BetterAuthServer` answers the way
Better Auth does: it decodes the forwarded cookie, checks the signature against its one secret, and
answers a session document for a live token and `null` for anything else. The cache on its own is
`test_negative_cache.py`.
"""

from __future__ import annotations

import base64
import itertools
import urllib.parse
from collections.abc import Iterator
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
SPELLINGS = 40

CONFIGURED: dict[str, dict[str, Any]] = {"with a secret": {"secret": SECRET}, "without": {}}
both_ways = pytest.mark.parametrize("configured", CONFIGURED.values(), ids=list(CONFIGURED))


class BetterAuthServer(RecordingTransport):
    """`get-session` for the tokens in `live`, reading the forwarded cookie as Better Auth does."""

    def __init__(self, *live: str) -> None:
        super().__init__(NULL)
        self.live = set(live)

    async def get(self, url: str, *, headers: Any = None, max_bytes: int) -> Any:
        value = headers["cookie"].partition("=")[2]
        token, _, _ = urllib.parse.unquote(value).rpartition(".")
        known = token in self.live and urllib.parse.unquote(value) == sign(token)
        self.answers = [json_reply(document(token=token)) if known else NULL]
        return await super().get(url, headers=headers, max_bytes=max_bytes)


def spellings(value: str, count: int = SPELLINGS) -> list[str]:
    """`count` different cookie values that all decode to `value`: each percent-encodes another
    set of its characters, the separator and the signature's included, in either case of hex."""

    def every() -> Iterator[str]:
        for size in range(len(value)):
            for chosen in itertools.combinations(range(len(value) - 1, -1, -1), size):
                for form in ("%{:02X}", "%{:02x}"):
                    yield "".join(
                        form.format(ord(c)) if i in chosen else c for i, c in enumerate(value)
                    )

    found: list[str] = []
    for each in every():
        if each not in found:
            found.append(each)
        if len(found) == count:
            break
    assert len(found) == count
    assert {urllib.parse.unquote(each) for each in found} == {value}
    return found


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
        assert statuses(browser, spellings(COOKIE_VALUE)) == {401}

    assert upstream.calls == 1
    assert made.remembered == 1


@both_ways
def test_a_live_value_is_never_remembered_and_is_one_entry_once_it_has_ended(
    configured: dict[str, Any], client_backend: str
) -> None:
    upstream = BetterAuthServer(TOKEN)
    browser, made = built(upstream, client_backend, **configured)

    with browser:
        assert statuses(browser, spellings(COOKIE_VALUE)) == {200}
        assert upstream.calls == SPELLINGS, "a live session is asked about every time"
        assert made.remembered == 0

        upstream.live.clear()
        assert statuses(browser, spellings(COOKIE_VALUE)) == {401}

    assert upstream.calls == SPELLINGS + 1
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


# ---------------------------------------------------------------- what the keyring settles first


def test_a_token_the_keyring_verified_is_one_entry_whichever_secret_signed_it(
    client_backend: str,
) -> None:
    upstream = BetterAuthServer()
    keyring = [SharedSecret(SECRET_VALUE), SharedSecret(OTHER_VALUE)]
    browser, made = built(upstream, client_backend, secrets=keyring)

    with browser:
        values = [*spellings(sign(TOKEN), 4), *spellings(sign(TOKEN, OTHER_VALUE), 4)]
        assert statuses(browser, values) == {401}

    assert upstream.calls == 1
    assert made.remembered == 1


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


@pytest.mark.parametrize(
    ("configured", "subject", "verified"),
    [({"secret": SECRET}, TOKEN, True), ({}, COOKIE_VALUE, False)],
    ids=["with a secret", "without"],
)
def test_the_entry_is_of_the_kind_the_keyring_makes_it(
    configured: dict[str, Any], subject: str, verified: bool, client_backend: str
) -> None:
    browser, made = built(BetterAuthServer(), client_backend, **configured)

    with browser:
        assert statuses(browser, spellings(COOKIE_VALUE, 2)) == {401}

    entries = made._cache  # pyright: ignore[reportPrivateUsage]
    assert entries.holds(subject, verified=verified)
    assert not entries.holds(subject, verified=not verified)


# ---------------------------------------------------------------- the work it takes


@pytest.mark.parametrize("requests", [1, 2], ids=["asked", "remembered"])
def test_the_structural_step_is_the_only_decoding_without_a_secret(
    requests: int, client_backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The entry is made from what the structural step already decoded: no second decoding."""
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
