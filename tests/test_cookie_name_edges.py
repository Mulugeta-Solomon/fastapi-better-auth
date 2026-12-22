"""A cookie whose name only resembles the configured one is another cookie, and it is never read.

A browser enforces `__Host-` and `__Secure-`, in any letter case, on a name that begins with one of
them, and it trims only spaces and tabs from a name. `\\xa0__Host-x` therefore has no prefix to a
browser: a sibling subdomain may set it with a `Domain`, and the browser sends it back with the byte
in place. Python's `str.strip()` counts that byte as whitespace, and nine others that a latin-1
header can carry, so a parser that trims with it reads the unprotected cookie as the protected one.

The same holds for a name that only a decoder, a case-folder or an unquoter would take for the
configured one: a browser never treats two such names as one cookie, so neither does a verifier.

Each rule here runs through both cookie verifiers, by their own `extract` and `verify`, and a name
that is not read in a real FastAPI app too, with the header's raw bytes placed in the ASGI scope as
a server places them. Presence is asserted, not only the refusal: a request refused for an odd name
would let the sibling that planted it lock a signed-in user out.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from fastapi import FastAPI
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    BetterAuth,
    CookieVerifier,
    InvalidCredential,
    RemoteVerifier,
    Session,
    User,
)
from tests import cookies, remote_fixtures
from tests.fakes import session_app
from tests.transports import json_reply

BASE = "better-auth.session_token"
POSTURES: dict[str, dict[str, Any]] = {
    "host": {"secure_cookies": True, "secure_prefix": "__Host-"},
    "secure": {"secure_cookies": True, "secure_prefix": "__Secure-"},
    "plain": {"secure_cookies": False},
}
NAMES = {"host": f"__Host-{BASE}", "secure": f"__Secure-{BASE}", "plain": BASE}

ODD_BYTES = [bytes([code]) for code in range(256) if bytes([code]) not in (b" ", b"\t", b";", b"=")]
"""Every byte that can stand at a name's edge and still be part of the name."""
PYTHON_WHITESPACE = [byte for byte in ODD_BYTES if byte.decode("latin-1").isspace()]
"""Those among them that `str.strip()` would remove from a header decoded as latin-1."""

Answer = tuple[int, list[tuple[bytes, bytes]], bytes]


@dataclass(frozen=True)
class Lane:
    """One verifier that accepts `value` under `name`, and any other genuine cookie: `planted`."""

    verifier: CookieVerifier | RemoteVerifier
    name: bytes
    value: bytes
    planted: bytes
    upstream: remote_fixtures.RecordingTransport

    def app(self) -> FastAPI:
        return session_app(BetterAuth(verifiers=[self.verifier]))


def lane_for(mode: str, posture: str) -> Lane:
    upstream = remote_fixtures.RecordingTransport(json_reply(remote_fixtures.document()))
    settings, name = POSTURES[posture], NAMES[posture].encode()
    if mode == "cookie":
        return Lane(
            verifier=cookies.verifier(**settings),
            name=name,
            value=cookies.sign(cookies.CAPTURED_TOKEN).encode(),
            planted=cookies.sign(cookies.DOTTED_TOKEN).encode(),
            upstream=upstream,
        )
    return Lane(
        verifier=remote_fixtures.verifier(upstream, **settings),
        name=name,
        value=remote_fixtures.COOKIE_VALUE.encode(),
        planted=remote_fixtures.sign("another-genuine-session-token").encode(),
        upstream=upstream,
    )


@pytest.fixture(params=["cookie", "remote"])
def mode(request: pytest.FixtureRequest) -> str:
    return request.param


@pytest.fixture(params=list(POSTURES))
def lane(mode: str, request: pytest.FixtureRequest) -> Lane:
    return lane_for(mode, request.param)


def scope(header: bytes | None, path: str = "/x") -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"api.example.com")]
        + ([] if header is None else [(b"cookie", header)]),
        "client": ("127.0.0.1", 1),
        "server": ("api.example.com", 443),
    }


async def verified(lane: Lane, header: bytes) -> Session[User] | None:
    """The session `extract` then `verify` builds, or `None` when `extract` found no credential."""
    credential = lane.verifier.extract(HTTPConnection(scope(header)))
    return None if credential is None else await lane.verifier.verify(credential, User)


async def outcome(lane: Lane, header: bytes) -> str:
    try:
        return "absent" if await verified(lane, header) is None else "accepted"
    except InvalidCredential:
        return "refused"


async def answer(app: FastAPI, path: str, header: bytes | None) -> Answer:
    sent: list[Any] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Any) -> None:
        sent.append(message)

    await app(scope(header, path), receive, send)
    body = b"".join(message.get("body", b"") for message in sent[1:])
    return sent[0]["status"], sorted(sent[0]["headers"]), body


def at_edge(name: bytes, edge: str, byte: bytes) -> bytes:
    return byte + name if edge == "before" else name + byte


def test_the_bytes_python_trims_and_a_browser_does_not_are_among_those_swept() -> None:
    assert len(ODD_BYTES) == 252
    assert b"".join(PYTHON_WHITESPACE) == b"\n\x0b\x0c\r\x1c\x1d\x1e\x1f\x85\xa0"


# ---------------------------------------------------------------- an odd name alone


@pytest.mark.anyio
@pytest.mark.parametrize("edge", ["before", "behind"])
@pytest.mark.parametrize("chunk", [b"", b".0"], ids=["whole", "chunk"])
async def test_a_name_with_any_other_byte_at_its_edge_is_not_extracted(
    lane: Lane, chunk: bytes, edge: str
) -> None:
    name = lane.name + chunk
    assert await outcome(lane, name + b"=" + lane.value) == "accepted"
    lane.upstream.sent.clear()

    outcomes = {
        byte: await outcome(lane, at_edge(name, edge, byte) + b"=" + lane.value)
        for byte in ODD_BYTES
    }

    assert {byte: found for byte, found in outcomes.items() if found != "absent"} == {}
    assert lane.upstream.sent == []


@pytest.mark.anyio
@pytest.mark.parametrize("edge", ["before", "behind"])
@pytest.mark.parametrize("chunk", [b"", b".0"], ids=["whole", "chunk"])
async def test_an_app_answers_an_odd_name_as_it_answers_no_cookie(
    lane: Lane, chunk: bytes, edge: str
) -> None:
    """On `/required` absent and refused look the same, by design; `/optional` tells them apart."""
    app, name = lane.app(), lane.name + chunk
    real, malformed = name + b"=" + lane.value, name + b"=malformed"
    without = {path: await answer(app, path, None) for path in ("/required", "/optional")}
    assert [status for status, _, _ in without.values()] == [401, 200]
    assert (await answer(app, "/optional", real))[2] != without["/optional"][2]
    assert (await answer(app, "/optional", malformed))[0] == 401
    lane.upstream.sent.clear()

    different: list[tuple[str, bytes, int]] = []
    for path, expected in without.items():
        for byte in ODD_BYTES:
            header = at_edge(name, edge, byte) + b"=" + lane.value
            answered = await answer(app, path, header)
            if answered != expected:
                different.append((path, byte, answered[0]))

    assert different == []
    assert lane.upstream.sent == []


# ---------------------------------------------------------------- an odd name beside the real one


def beside(lane: Lane, real: bytes, odd: bytes) -> list[tuple[bytes, bytes]]:
    """`(odd name, header)`: the real cookie and a planted one, each byte, edge and order."""
    own = lane.name + real + b"=" + lane.value
    headers: list[tuple[bytes, bytes]] = []
    for byte in [*PYTHON_WHITESPACE, b"\x00", b"x", b"\xff"]:
        for edge in ("before", "behind"):
            name = at_edge(lane.name + odd, edge, byte)
            planted = name + b"=" + lane.planted
            headers.append((name, own + b"; " + planted))
            headers.append((name, planted + b"; " + own))
    return headers


@pytest.mark.anyio
@pytest.mark.parametrize("odd", [b"", b".0", b".1"], ids=["odd-whole", "odd-.0", "odd-.1"])
@pytest.mark.parametrize("real", [b"", b".0"], ids=["real-whole", "real-.0"])
async def test_the_real_cookie_beside_an_odd_one_is_accepted_as_if_alone(
    lane: Lane, real: bytes, odd: bytes
) -> None:
    app = lane.app()
    own = lane.name + real + b"=" + lane.value
    alone = await answer(app, "/required", own)
    assert alone[0] == 200
    lane.upstream.sent.clear()

    refused: list[bytes] = []
    for name, header in beside(lane, real, odd):
        if await outcome(lane, header) != "accepted":
            refused.append(name)
            continue
        session = await verified(lane, header)
        assert session is not None and session.cookie is not None
        assert session.cookie[0].encode() == lane.name
        assert session.cookie[1].get_secret_value().encode() == lane.value
        assert await answer(app, "/required", header) == alone

    assert refused == []
    forwarded = {None if sent is None else sent["cookie"].encode() for sent in lane.upstream.sent}
    assert forwarded <= {lane.name + b"=" + lane.value}


# ---------------------------------------------------------------- a name that only resembles ours


def lookalikes(name: bytes) -> dict[str, bytes]:
    """Names that decoding, case-folding or unquoting would turn into `name`, by what differs."""
    first = b"%5F%5F" + name[2:] if name.startswith(b"__") else b"%62" + name[1:]
    found = {
        "first character percent-encoded": first,
        "inner character percent-encoded": name.replace(b"session_token", b"session%5Ftoken"),
        "suffix in upper case": name.replace(b"session_token", b"SESSION_TOKEN"),
        "double-quoted": b'"' + name + b'"',
    }
    prefix, base, chunk = name.partition(BASE.encode())
    if prefix:
        found["prefix in upper case"] = prefix.upper() + base + chunk
        found["prefix in lower case"] = prefix.lower() + base + chunk
    assert name not in found.values()
    return found


@pytest.mark.anyio
@pytest.mark.parametrize("chunk", [b"", b".0"], ids=["whole", "chunk"])
async def test_a_name_is_compared_as_it_is_and_never_decoded_folded_or_unquoted(
    lane: Lane, chunk: bytes
) -> None:
    app = lane.app()
    without = await answer(app, "/optional", None)
    outcomes: dict[str, str] = {}
    for what, name in lookalikes(lane.name + chunk).items():
        header = name + b"=" + lane.value
        outcomes[what] = await outcome(lane, header)
        assert await answer(app, "/optional", header) == without, what

    assert outcomes == dict.fromkeys(outcomes, "absent")
    assert lane.upstream.sent == []


@pytest.mark.anyio
@pytest.mark.parametrize("chunk", [b"", b".0"], ids=["whole", "chunk"])
async def test_the_real_cookie_beside_one_that_resembles_it_is_accepted(
    lane: Lane, chunk: bytes
) -> None:
    own = lane.name + b"=" + lane.value
    outcomes: dict[tuple[str, str], str] = {}
    for what, name in lookalikes(lane.name + chunk).items():
        planted = name + b"=" + lane.planted
        outcomes[what, "last"] = await outcome(lane, own + b"; " + planted)
        outcomes[what, "first"] = await outcome(lane, planted + b"; " + own)

    assert outcomes == dict.fromkeys(outcomes, "accepted")
    forwarded = {None if sent is None else sent["cookie"].encode() for sent in lane.upstream.sent}
    assert forwarded <= {own}


# ---------------------------------------------------------------- spaces and tabs


@pytest.mark.anyio
@pytest.mark.parametrize("pad", [b" ", b"\t", b" \t ", b"\t \t"], ids=repr)
@pytest.mark.parametrize("edge", ["before", "behind"])
@pytest.mark.parametrize("chunk", [b"", b".0"], ids=["whole", "chunk"])
async def test_spaces_and_tabs_around_the_name_are_still_trimmed(
    lane: Lane, chunk: bytes, edge: str, pad: bytes
) -> None:
    name = at_edge(lane.name + chunk, edge, pad)
    for header in (name + b"=" + lane.value, b"theme=dark;" + name + b"=" + lane.value):
        session = await verified(lane, header)

        assert session is not None and session.cookie is not None
        assert session.cookie[0].encode() == lane.name


@pytest.mark.anyio
@pytest.mark.parametrize("pad", [b" ", b"\t"], ids=repr)
@pytest.mark.parametrize("edge", ["before", "behind"])
async def test_a_name_padded_with_a_space_or_a_tab_is_still_a_duplicate(
    lane: Lane, edge: str, pad: bytes
) -> None:
    padded = at_edge(lane.name, edge, pad) + b"=" + lane.planted

    with pytest.raises(InvalidCredential) as caught:
        await verified(lane, lane.name + b"=" + lane.value + b";" + padded)

    assert "more than once" in caught.value.reason
