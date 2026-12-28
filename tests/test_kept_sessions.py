"""The instruments of `tests/e2e/test_kept_sessions_live.py`, asked of fakes.

The live cases hold `docs/stores.md` to a running server, so each instrument has to be able to say
both things: a version table with a boundary on the wrong side, a row reading that called every
move "the session ended", or a verdict that read an outage as a refusal would pass on any server.
"""

from __future__ import annotations

import contextlib
import datetime as dt
from collections.abc import AsyncGenerator
from typing import TYPE_CHECKING, Any, cast

import httpx
import pytest

from fastapi_better_auth import AuthServiceUnavailable, InvalidCredential, SessionRevoked
from tests.cookies import (
    CAPTURED_TOKEN,
    FAR_PAST,
    FakeStore,
    stored_session,
    stored_user,
    verifier,
)
from tests.cookies import sign as signed
from tests.e2e import kept_sessions
from tests.remote_fixtures import COOKIE_VALUE, document
from tests.remote_fixtures import verifier as remote_verifier
from tests.transports import ScriptedTransport, json_reply

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncEngine

BASE = "http://harness.invalid"
SIGNED_IN = dt.datetime(2030, 1, 8, 12, 0, tzinfo=dt.timezone.utc)
"""An expiry a week ahead of the end below, as sign-in leaves it."""
BEFORE = dt.datetime(2030, 1, 1, 12, 0, tzinfo=dt.timezone.utc)
AFTER = BEFORE + dt.timedelta(milliseconds=200)
SECOND = dt.timedelta(seconds=1)
MILLISECOND = dt.timedelta(milliseconds=1)


# ---------------------------------------------------------------- what the page says, by version


@pytest.mark.parametrize(
    ("version", "row", "sql_store", "remote"),
    [
        ((1, 5, 5), kept_sessions.UNCHANGED, True, True),
        ((1, 5, 6), kept_sessions.UNCHANGED, True, False),
        ((1, 6, 30), kept_sessions.UNCHANGED, True, False),
        ((1, 6, 35), kept_sessions.UNCHANGED, True, False),
        ((1, 7, 0), kept_sessions.ENDED, False, False),
        ((1, 7, 32), kept_sessions.ENDED, False, False),
        ((1, 8, 0), kept_sessions.ENDED, False, False),
        ((2, 0, 0), kept_sessions.ENDED, False, False),
    ],
    ids=["1.5.5", "1.5.6", "1.6.30", "1.6.35", "1.7.0", "1.7.32", "1.8.0", "2.0.0"],
)
def test_each_version_is_held_to_what_the_page_says_of_it(
    version: tuple[int, int, int], row: str, sql_store: bool, remote: bool
) -> None:
    promised = kept_sessions.promised(version)

    assert promised.row == row
    assert promised.sql_store_accepts is sql_store
    assert promised.upstream_accepts is remote


@pytest.mark.parametrize(
    ("text", "version"),
    [
        ("1.6.30", (1, 6, 30)),
        ("1.7.0", (1, 7, 0)),
        ("1.8.0-beta.13", (1, 8, 0)),
        ("10.0.1", (10, 0, 1)),
    ],
)
def test_a_version_is_read_as_its_three_numbers(text: str, version: tuple[int, int, int]) -> None:
    assert kept_sessions.parsed_version(text) == version


@pytest.mark.parametrize(
    "text",
    [None, 17, "", "latest", "1.7", "v1.7.0", "1.7.0\n", "1.7.x", "1234567.0.0", "1.7.0-"],
    ids=repr,
)
def test_an_unreadable_version_is_refused_and_chooses_no_branch(text: object) -> None:
    with pytest.raises(ValueError, match="better-auth version"):
        kept_sessions.parsed_version(text)


def answering(monkeypatch: pytest.MonkeyPatch, status: int, body: object) -> list[str]:
    asked: list[str] = []

    def get(url: str, **_: Any) -> httpx.Response:
        asked.append(url)
        return httpx.Response(status, json=body)

    monkeypatch.setattr(httpx, "get", get)
    return asked


def test_the_version_is_the_one_the_server_itself_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = answering(monkeypatch, 200, {"betterAuth": "1.6.30"})

    version = kept_sessions.server_version(BASE)

    assert version == (1, 6, 30)
    assert asked == [f"{BASE}/version"]


@pytest.mark.parametrize(
    ("status", "body"),
    [(404, {}), (200, {}), (200, ["1.7.0"]), (200, {"betterAuth": "latest"})],
    ids=["no-route", "no-field", "not-an-object", "a-tag"],
)
def test_a_server_that_names_no_version_fails_the_case(
    monkeypatch: pytest.MonkeyPatch, status: int, body: object
) -> None:
    answering(monkeypatch, status, body)

    with pytest.raises((AssertionError, ValueError)):
        kept_sessions.server_version(BASE)


# ---------------------------------------------------------------- the row


@pytest.mark.parametrize(
    "kept",
    [
        BEFORE - SECOND,
        BEFORE - MILLISECOND,
        BEFORE,
        BEFORE + 100 * MILLISECOND,
        AFTER,
        AFTER + SECOND,
    ],
    ids=["slack-early", "millisecond-early", "at-before", "between", "at-after", "slack-late"],
)
def test_an_expiry_inside_the_end_reads_as_the_moment_the_session_ended(kept: dt.datetime) -> None:
    assert kept_sessions.row_fate(SIGNED_IN, kept, BEFORE, AFTER) == kept_sessions.ENDED


def test_an_expiry_nothing_wrote_reads_as_left_as_it_was() -> None:
    fate = kept_sessions.row_fate(SIGNED_IN, SIGNED_IN, BEFORE, AFTER)

    assert fate == kept_sessions.UNCHANGED


@pytest.mark.parametrize(
    "kept",
    [
        BEFORE - SECOND - MILLISECOND,
        AFTER + SECOND + MILLISECOND,
        SIGNED_IN + MILLISECOND,
        SIGNED_IN - dt.timedelta(days=1),
        BEFORE - dt.timedelta(days=30),
    ],
    ids=["too-early", "too-late", "pushed-out", "cut-short", "long-past"],
)
def test_any_other_expiry_is_neither(kept: dt.datetime) -> None:
    fate = kept_sessions.row_fate(SIGNED_IN, kept, BEFORE, AFTER)

    assert fate not in (kept_sessions.ENDED, kept_sessions.UNCHANGED)
    assert str(kept - SIGNED_IN) in fate


class Rows:
    """The calls the two row readers make on an engine: `connect`, `execute`, `scalars().all()`."""

    def __init__(self, *values: object) -> None:
        self.values = list(values)
        self.asked: list[tuple[str, dict[str, object] | None]] = []

    @contextlib.asynccontextmanager
    async def connect(self) -> AsyncGenerator[Rows]:
        yield self

    async def execute(self, statement: object, params: dict[str, object] | None = None) -> Rows:
        self.asked.append((str(statement), params))
        return self

    def scalars(self) -> Rows:
        return self

    def all(self) -> list[object]:
        return self.values

    def as_engine(self) -> AsyncEngine:
        return cast("AsyncEngine", self)


@pytest.mark.anyio
async def test_the_rows_expiry_is_read_by_its_token() -> None:
    rows = Rows(SIGNED_IN)

    found = await kept_sessions.kept_expiry(rows.as_engine(), "a-token")

    assert found == SIGNED_IN
    assert rows.asked == [(kept_sessions.EXPIRY, {"token": "a-token"})]


@pytest.mark.anyio
async def test_a_row_that_is_gone_answers_none() -> None:
    assert await kept_sessions.kept_expiry(Rows().as_engine(), "a-token") is None


@pytest.mark.anyio
@pytest.mark.parametrize(
    "values",
    [(SIGNED_IN, SIGNED_IN), (SIGNED_IN.replace(tzinfo=None),), (None,)],
    ids=["two-rows", "no-zone", "null"],
)
async def test_an_expiry_that_cannot_be_compared_fails_the_case(
    values: tuple[object, ...],
) -> None:
    with pytest.raises(AssertionError):
        await kept_sessions.kept_expiry(Rows(*values).as_engine(), "a-token")


@pytest.mark.anyio
async def test_the_time_is_the_databases_own() -> None:
    rows = Rows(BEFORE)

    now = await kept_sessions.database_now(rows.as_engine())

    assert now == BEFORE
    assert rows.asked == [("SELECT clock_timestamp()", None)]


# ---------------------------------------------------------------- the SQL store's verdict


def cookie() -> str:
    return signed(CAPTURED_TOKEN, b"")


def store_with(**session: Any) -> FakeStore:
    return FakeStore(sessions={CAPTURED_TOKEN: stored_session(CAPTURED_TOKEN, **session)})


@pytest.mark.anyio
async def test_a_live_row_is_accepted() -> None:
    assert await kept_sessions.sql_store_accepts(verifier(store=store_with()), cookie())


@pytest.mark.anyio
async def test_a_row_whose_expiry_passed_is_refused() -> None:
    store = store_with(expires_at=FAR_PAST)

    assert not await kept_sessions.sql_store_accepts(verifier(store=store), cookie())


@pytest.mark.anyio
async def test_a_row_that_is_gone_is_not_the_refusal_this_reads() -> None:
    """The case is about a row that was kept: a miss means something else happened to it."""
    with pytest.raises(SessionRevoked):
        await kept_sessions.sql_store_accepts(verifier(store=FakeStore()), cookie())


@pytest.mark.anyio
async def test_a_banned_user_is_not_the_refusal_this_reads() -> None:
    store = store_with(user=stored_user(banned=True))

    with pytest.raises(SessionRevoked):
        await kept_sessions.sql_store_accepts(verifier(store=store), cookie())


# ---------------------------------------------------------------- the remote verifier's verdict


def upstream(body: object = None, status: int = 200) -> ScriptedTransport:
    return ScriptedTransport(json_reply(body, status=status))


@pytest.mark.anyio
async def test_a_session_upstream_answers_is_accepted() -> None:
    transport = upstream(document())

    assert await kept_sessions.remote_accepts(remote_verifier(transport), COOKIE_VALUE)


@pytest.mark.anyio
async def test_upstreams_null_is_a_refusal() -> None:
    transport = upstream(None)

    assert not await kept_sessions.remote_accepts(remote_verifier(transport), COOKIE_VALUE)


@pytest.mark.anyio
async def test_an_upstream_that_fails_is_not_a_refusal() -> None:
    transport = upstream({"code": "BROKEN"}, status=500)

    with pytest.raises(AuthServiceUnavailable):
        await kept_sessions.remote_accepts(remote_verifier(transport), COOKIE_VALUE)


@pytest.mark.anyio
async def test_an_answer_for_another_session_is_not_upstreams_null() -> None:
    transport = upstream(document(token="someoneElsesToken"))

    with pytest.raises(InvalidCredential):
        await kept_sessions.remote_accepts(remote_verifier(transport), COOKIE_VALUE)


# ---------------------------------------------------------------- ending a session


class Posts:
    """Every POST the enders make, and the status each path answers."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, **refuse: int) -> None:
        self.sent: list[tuple[str, object, object]] = []
        self.refuse = {path.replace("_", "-"): status for path, status in refuse.items()}
        monkeypatch.setattr(httpx, "post", self.post)

    def post(self, url: str, **request: Any) -> httpx.Response:
        path = url.removeprefix(f"{BASE}/api/auth/")
        self.sent.append((path, request.get("json"), request.get("cookies")))
        assert request.get("headers") == {"Origin": BASE}
        headers: dict[str, str] = {}
        if path == "sign-in/email":
            headers["set-cookie"] = "better-auth.session_token=keeper; Path=/"
        return httpx.Response(
            self.refuse.get(path, 200),
            json={},
            headers=headers,
            request=httpx.Request("POST", url),
        )


def session_cookie(value: str) -> dict[str, str]:
    return {"better-auth.session_token": value}


ENDED_SESSION = kept_sessions.Session(email="a@example.com", cookie="mine", token="my-token")


def test_signing_out_is_sent_from_the_session_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    posts = Posts(monkeypatch)

    kept_sessions.ENDS["sign-out"](BASE, ENDED_SESSION)

    assert posts.sent == [("sign-out", {}, session_cookie("mine"))]


def test_revoke_session_names_the_session_from_a_second_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    posts = Posts(monkeypatch)

    kept_sessions.ENDS["revoke-session"](BASE, ENDED_SESSION)

    assert [path for path, _, _ in posts.sent] == ["sign-in/email", "revoke-session", "sign-out"]
    assert posts.sent[1] == ("revoke-session", {"token": "my-token"}, session_cookie("keeper"))
    assert posts.sent[2][2] == session_cookie("keeper")


def test_revoke_sessions_is_sent_from_the_session_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    posts = Posts(monkeypatch)

    kept_sessions.ENDS["revoke-sessions"](BASE, ENDED_SESSION)

    assert posts.sent == [("revoke-sessions", {}, session_cookie("mine"))]


def test_a_sibling_ends_the_session_with_all_the_user_s_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The request carries the second session only, so a server that ended nothing but its caller
    leaves the session under test alive, and the live case fails."""
    posts = Posts(monkeypatch)

    kept_sessions.ENDS["revoke-sessions, by a sibling"](BASE, ENDED_SESSION)

    assert [path for path, _, _ in posts.sent] == ["sign-in/email", "revoke-sessions"]
    assert posts.sent[1] == ("revoke-sessions", {}, session_cookie("keeper"))


@pytest.mark.parametrize(
    ("end", "path"),
    [
        ("sign-out", "sign_out"),
        ("revoke-session", "revoke_session"),
        ("revoke-sessions", "revoke_sessions"),
        ("revoke-sessions, by a sibling", "revoke_sessions"),
    ],
)
def test_a_refused_end_fails_the_case(monkeypatch: pytest.MonkeyPatch, end: str, path: str) -> None:
    Posts(monkeypatch, **{path: 403})

    with pytest.raises(AssertionError):
        kept_sessions.ENDS[end](BASE, ENDED_SESSION)


def test_a_session_shows_neither_its_cookie_nor_its_token() -> None:
    shown = repr(ENDED_SESSION)

    assert "mine" not in shown
    assert "my-token" not in shown
