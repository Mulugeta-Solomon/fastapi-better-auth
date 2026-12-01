"""What a failing live assertion may say about a response: the status, and upstream's error code.

A live test that asserts `resp.status_code == 200` used to print `resp.text` as its message. On a
public CI log that is an error body, or, on a 2xx a sign-in answers, a body with a session token.
`response_note` is the one thing those messages carry now: the status, and for 400 and above the
`code` Better Auth puts at the top level of its error body when it is an upper-case identifier. It
reads nothing else, never a header, so the marker planted in every other part of each response here
must never come back.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from tests.e2e.response_note import NO_CODE_READ, response_note
from tests.fakes import TestClient

MARKER = "wp64-body-text"
"""Planted wherever a response could leak from; a note that carries it carried a body or a header."""
FIRST_ERROR_STATUS = 400
LONGEST_CODE = 64


class Answer:
    """A response as far as `response_note` reads one: a status and a body text, nothing more."""

    def __init__(self, status_code: int, text: str) -> None:
        self.status_code = status_code
        self.text = text


class UnreadableBody:
    """A response whose body must not be touched: reading it raises."""

    status_code = 200

    @property
    def text(self) -> str:
        raise AssertionError("the note read the body of a response below 400")


def answer(status: int, body: Any) -> Answer:
    return Answer(status, json.dumps(body))


@pytest.mark.parametrize("status", [100, 200, 201, 204, 302, 399])
def test_below_400_it_is_the_status_alone_whatever_the_body_is(status: int) -> None:
    sign_in_body = {"token": MARKER, "code": "NOT_AN_ERROR", "user": {"id": MARKER}}

    assert response_note(answer(status, sign_in_body)) == f"status {status}"


def test_below_400_it_never_reads_the_body() -> None:
    assert response_note(UnreadableBody()) == "status 200"


@pytest.mark.parametrize("status", [FIRST_ERROR_STATUS, 403, 429, 500, 503, 599])
def test_from_400_it_adds_upstreams_code(status: int) -> None:
    body = {"code": "INVALID_ORIGIN", "message": MARKER}

    assert response_note(answer(status, body)) == f"status {status}, code INVALID_ORIGIN"


@pytest.mark.parametrize(
    "code",
    ["A", "MISSING_OR_NULL_ORIGIN", "E2E_404", "A" + "B" * (LONGEST_CODE - 1)],
    ids=["one letter", "upstream's own", "digits", "64 characters"],
)
def test_a_code_that_is_an_upper_case_identifier_is_carried(code: str) -> None:
    assert response_note(answer(403, {"code": code})) == f"status 403, code {code}"


@pytest.mark.parametrize(
    "code",
    [
        "invalid_origin",
        "Invalid_Origin",
        "1_INVALID",
        "_INVALID",
        "INVALID-ORIGIN",
        "INVALID ORIGIN",
        "INVALID\n",
        "",
        "A" + "B" * LONGEST_CODE,
        MARKER,
        123,
        True,
        None,
        ["INVALID_ORIGIN"],
        {"INVALID": "ORIGIN"},
    ],
    ids=[
        "lower case",
        "mixed case",
        "starts with a digit",
        "starts with an underscore",
        "hyphen",
        "space",
        "trailing newline",
        "empty",
        "65 characters",
        "a word that is not a code",
        "a number",
        "a bool",
        "null",
        "a list",
        "an object",
    ],
)
def test_a_code_that_is_not_an_upper_case_identifier_is_not_carried(code: Any) -> None:
    note = response_note(answer(403, {"code": code, "message": MARKER}))

    assert note == f"status 403, {NO_CODE_READ}"


def test_a_code_that_is_not_at_the_top_level_is_not_carried() -> None:
    nested = {"error": {"code": "INVALID_ORIGIN"}, "details": [{"code": "OTHER"}]}

    assert response_note(answer(500, nested)) == f"status 500, {NO_CODE_READ}"


@pytest.mark.parametrize(
    "body",
    [[{"code": "INVALID_ORIGIN"}], "INVALID_ORIGIN", 403, None, True, {}, {"message": MARKER}],
    ids=["a list", "a string", "a number", "null", "a bool", "an empty object", "no code field"],
)
def test_a_body_that_is_not_an_object_with_a_code_gives_the_fixed_phrase(body: Any) -> None:
    assert response_note(answer(502, body)) == f"status 502, {NO_CODE_READ}"


@pytest.mark.parametrize(
    "text",
    ["", "   ", f"<html>{MARKER}</html>", f'{{"code": "INVALID_ORIGIN", "{MARKER}"', "\xff\xfe"],
    ids=["empty", "blank", "html", "truncated json", "binary"],
)
def test_a_body_that_is_not_json_gives_the_fixed_phrase(text: str) -> None:
    note = response_note(Answer(500, text))

    assert note == f"status 500, {NO_CODE_READ}"


def test_a_body_the_json_parser_gives_up_on_gives_the_fixed_phrase(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """By construction, as `tests/test_jwks_client.py` does it, so it holds on every interpreter:
    a body nested past the scanner's limit makes `json.loads` raise `RecursionError`."""

    def exhausted(_text: str) -> object:
        raise RecursionError("maximum recursion depth exceeded while decoding a JSON array")

    monkeypatch.setattr(json, "loads", exhausted)

    assert response_note(Answer(500, "[]")) == f"status 500, {NO_CODE_READ}"


def test_the_note_never_carries_any_other_part_of_the_body() -> None:
    body = {"code": "INVALID_ORIGIN", "message": MARKER, "token": MARKER, "extra": [MARKER]}

    assert MARKER not in response_note(answer(401, body))


def test_an_httpx_response_is_read_and_its_headers_are_not() -> None:
    headers = {"x-leak": MARKER, "set-cookie": f"better-auth.session_token={MARKER}"}
    response = httpx.Response(
        403, json={"code": "INVALID_ORIGIN", "message": MARKER}, headers=headers
    )

    assert response_note(response) == "status 403, code INVALID_ORIGIN"


def test_an_httpx_success_with_a_token_body_and_a_cookie_is_the_status_alone() -> None:
    headers = {"set-cookie": f"better-auth.session_token={MARKER}"}
    response = httpx.Response(200, json={"token": MARKER}, headers=headers)

    assert response_note(response) == "status 200"


def test_a_starlette_test_client_response_is_read_the_same_way() -> None:
    def refuse(_request: Request) -> Response:
        return JSONResponse(
            {"code": "FORBIDDEN", "message": MARKER}, status_code=403, headers={"x-leak": MARKER}
        )

    with TestClient(Starlette(routes=[Route("/", refuse)])) as client:
        response = client.get("/")

    assert response_note(response) == "status 403, code FORBIDDEN"
