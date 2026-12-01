"""What a failing live assertion says about a response: its status, and upstream's error code.

`assert resp.status_code == 200, resp.text` prints the body into the CI log of a public repository:
an error body on a 4xx or 5xx, and on a 2xx a sign-in answers, a body with a session token. The
message is now `response_note(resp)`.

- Below 400 it is the status alone, whatever the body holds, and the body is not read.
- From 400 it adds `code`, the one field a red canary leg needs when Better Auth changes an error,
  when the body is a JSON object whose top-level `code` is a string that fully matches
  `[A-Z][A-Z0-9_]{0,63}`; otherwise a fixed phrase says none could be read.
- Never any other part of the body, and never a header.

Standard library only: `conftest.py` imports it, so it must import on the 0.1.0 wheel.
"""

from __future__ import annotations

import json
import re
from typing import Protocol, cast

FIRST_ERROR_STATUS = 400
CODE_PATTERN = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
NO_CODE_READ = "no error code could be read"


class Answer(Protocol):
    """What is read of a response: `httpx.Response` and Starlette's test-client response both fit."""

    @property
    def status_code(self) -> int: ...

    @property
    def text(self) -> str: ...


def error_code(text: str) -> str | None:
    """The top-level `code` of a JSON error body, when it is an upper-case identifier."""
    try:
        body: object = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(body, dict):
        return None
    code = cast("dict[str, object]", body).get("code")
    if isinstance(code, str) and CODE_PATTERN.fullmatch(code):
        return code
    return None


def response_note(response: Answer) -> str:
    """The status of `response`, and from 400 up its error code or a phrase saying none was read."""
    status = response.status_code
    if status < FIRST_ERROR_STATUS:
        return f"status {status}"
    code = error_code(response.text)
    detail = NO_CODE_READ if code is None else f"code {code}"
    return f"status {status}, {detail}"
