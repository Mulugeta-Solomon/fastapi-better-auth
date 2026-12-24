"""A session stored as another zone's local time, and the one line a SQL store says about it.

Better Auth's SQL adapter can write the local time of the server it runs on into a column that
keeps no time zone, and a store reads such a value as UTC. Ahead of UTC, every stored time then
lies in the future by the server's offset: an expired session is accepted for that many hours.
The stores cannot tell what was meant, so they refuse nobody. What they can see is a session
created in the future, and each store says so once.

`written` is what such a server stores: the true instant moved by its offset, with no zone. No
case here depends on this machine's own time zone. The two cases that go through an application run
on the real clock; every other one freezes the store's own (`stored_times.wall_clock`).
"""

from __future__ import annotations

import asyncio
import logging
import pathlib
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI
from sqlalchemy.dialects.sqlite import DATETIME as SQLITE_DATETIME

from fastapi_better_auth import (
    BetterAuth,
    Session,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
    User,
)
from tests.cookies import COOKIE, sign
from tests.deadlines import LONG, verifier
from tests.emit_frames import Looking, walked
from tests.log_hygiene import (
    LIBRARY_LOGGER,
    assert_no_leak,
    broken_log_filter,
    capturing,
    manifest_site,
    rendered,
)
from tests.stores import EXPIRES_AT, SESSION_ID, SESSION_ROW, TOKEN, USER_ID, USER_ROW, StoreFixture
from tests.user_half import USER_FIELDS, library_holders, outside_holders

Store = SqlAlchemySessionStore | SyncStoreAdapter

SITE = manifest_site("a stored session's createdAt has no time zone")
CLOCK = "fastapi_better_auth._internal.stores.stored_times.wall_clock"
INSTANT = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
"""The frozen instant, and when the seeded session was created. The seed never expires."""
OTHER_TOKEN = "another-session-token-0123456789"
NINE_HOURS = timedelta(hours=9)
HALF_AN_HOUR = timedelta(minutes=30)

CASES = {
    "async-asyncio": ("async", "asyncio"),
    "sync-asyncio": ("sync", "asyncio"),
    "sync-trio": ("sync", "trio"),
}
"""aiosqlite is an asyncio driver, so the async store has no trio leg."""


@pytest.fixture(params=list(CASES))
def case(request: pytest.FixtureRequest) -> str:
    value = request.param
    assert isinstance(value, str)
    return value


@pytest.fixture
def anyio_backend(case: str) -> str:
    return CASES[case][1]


@pytest.fixture
async def build(tmp_path: pathlib.Path, case: str) -> AsyncIterator[StoreFixture]:
    fixture = StoreFixture(tmp_path, CASES[case][0])
    yield fixture
    await fixture.aclose()


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


@pytest.fixture
def frozen(monkeypatch: pytest.MonkeyPatch) -> datetime:
    """The stores' own clock, stopped at the instant the seeded session was created."""
    monkeypatch.setattr(CLOCK, lambda: INSTANT)
    return INSTANT


def written(moment: datetime, ahead: timedelta) -> datetime:
    """What a server `ahead` of UTC stores for `moment`, as the fixture seeds it: its own wall
    clock's digits, which `tests/stores.py` writes into a column that keeps no zone."""
    return moment + ahead


def created(ahead: timedelta) -> dict[str, Any]:
    """The schema keywords for the seeded live session, created now by a server `ahead` of UTC."""
    return {"sessions": ({**SESSION_ROW, "createdAt": written(INSTANT, ahead)},)}


def said(records: list[logging.LogRecord]) -> list[logging.LogRecord]:
    return [r for r in records if r.name == LIBRARY_LOGGER and r.msg == SITE.template]


# ---------------------------------------------------------------- through an application


def application(store: Store) -> FastAPI:
    current = BetterAuth(verifiers=[verifier(store, lookup_timeout=LONG)]).current_session()
    app = FastAPI()

    @app.get("/me")
    async def me(session: Session[User] = Depends(current)) -> dict[str, str]:
        return {
            "user": session.user.id,
            "session": str(session.id),
            "expires": str(session.expires_at),
        }

    return app


async def asked(app: FastAPI) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.example.com") as http:
        return await http.get("/me", headers={"cookie": f"{COOKIE}={sign(TOKEN)}"})


@pytest.mark.anyio
async def test_a_session_that_expired_an_hour_ago_is_still_accepted_and_now_it_is_said(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    """Signed in two hours ago for one hour, on a server nine hours ahead of UTC. The expiry reads
    as eight hours from now, so the request is answered; refusing would lock out every user of a
    deployment that starts today. The real clock, so the margins are hours."""
    now = datetime.now(timezone.utc)
    store, _ = build(
        sessions=(
            {
                **SESSION_ROW,
                "createdAt": written(now - timedelta(hours=2), NINE_HOURS),
                "updatedAt": written(now - timedelta(hours=2), NINE_HOURS),
                "expiresAt": written(now - timedelta(hours=1), NINE_HOURS),
            },
        )
    )

    answer = await asked(application(store))

    assert answer.status_code == 200
    assert answer.json()["user"] == USER_ID
    assert len(said(records)) == 1


@pytest.mark.anyio
async def test_the_same_session_written_in_utc_is_refused_and_nothing_is_said(
    build: StoreFixture, records: list[logging.LogRecord]
) -> None:
    """The control: the server runs with TZ=UTC, and the hour that passed counts."""
    now = datetime.now(timezone.utc)
    store, _ = build(
        sessions=(
            {
                **SESSION_ROW,
                "createdAt": now - timedelta(hours=2),
                "expiresAt": now - timedelta(hours=1),
            },
        )
    )

    answer = await asked(application(store))

    assert answer.status_code == 401
    assert said(records) == []


class Raising(logging.Filter):
    """A deployment's broken log filter, keeping the template of each line it raised on."""

    def __init__(self) -> None:
        super().__init__()
        self.met: list[str] = []

    def filter(self, record: logging.LogRecord) -> bool:
        self.met.append(str(record.msg))
        raise RuntimeError("a deployment's log filter is broken")


@pytest.mark.anyio
async def test_a_log_filter_that_raises_on_the_line_changes_no_answer(
    build: StoreFixture, frozen: datetime
) -> None:
    """Reporting may not change the answer: the first user a store reads is let in as the next
    one is, with the session a working filter gives. The line is not tried again."""
    expected = await asked(application(build(**created(NINE_HOURS))[0]))
    app = application(build(**created(NINE_HOURS))[0])
    broken = Raising()
    library = logging.getLogger(LIBRARY_LOGGER)

    library.addFilter(broken)
    try:
        answers = [await asked(app) for _ in range(2)]
    finally:
        library.removeFilter(broken)

    assert expected.status_code == 200
    assert [(answer.status_code, answer.json()) for answer in answers] == [
        (200, expected.json()),
        (200, expected.json()),
    ]
    assert broken.met == [SITE.template]


# ---------------------------------------------------------------- when it is said


@pytest.mark.anyio
@pytest.mark.parametrize(
    "ahead",
    [NINE_HOURS, timedelta(minutes=31), HALF_AN_HOUR + timedelta(microseconds=1)],
    ids=["nine hours", "31 minutes", "just past half an hour"],
)
async def test_a_session_created_in_the_future_is_said(
    build: StoreFixture,
    frozen: datetime,
    ahead: timedelta,
    records: list[logging.LogRecord],
) -> None:
    store, _ = build(**created(ahead))

    assert await store.fetch_session_by_token(TOKEN) is not None

    assert len(said(records)) == 1


@pytest.mark.anyio
@pytest.mark.parametrize(
    "ahead",
    [HALF_AN_HOUR, timedelta(0), -timedelta(minutes=31), -NINE_HOURS],
    ids=["exactly half an hour", "UTC", "31 minutes behind", "nine hours behind"],
)
async def test_a_session_not_more_than_half_an_hour_ahead_is_not(
    build: StoreFixture,
    frozen: datetime,
    ahead: timedelta,
    records: list[logging.LogRecord],
) -> None:
    store, _ = build(**created(ahead))

    assert await store.fetch_session_by_token(TOKEN) is not None

    assert said(records) == []


UNSEEN: dict[str, dict[str, Any]] = {
    "no createdAt column": {**created(NINE_HOURS), "drop_session_columns": ("createdAt",)},
    "a null createdAt": {
        "sessions": ({**SESSION_ROW, "createdAt": None},),
        "relax_session_columns": ("createdAt",),
    },
    "the user's createdAt and not the session's": {
        **created(timedelta(0)),
        "users": ({**USER_ROW, "createdAt": written(INSTANT, NINE_HOURS)},),
    },
    "the session's updatedAt and not its createdAt": {
        "sessions": (
            {**SESSION_ROW, "createdAt": INSTANT, "updatedAt": written(INSTANT, NINE_HOURS)},
        ),
    },
}


@pytest.mark.anyio
@pytest.mark.parametrize("schema", list(UNSEEN))
async def test_a_row_with_no_created_at_to_read_says_nothing(
    build: StoreFixture, frozen: datetime, schema: str, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**UNSEEN[schema])

    assert await store.fetch_session_by_token(TOKEN) is not None

    assert said(records) == []


@pytest.mark.anyio
async def test_a_row_the_store_refuses_says_only_why(
    build: StoreFixture, frozen: datetime, records: list[logging.LogRecord]
) -> None:
    row = {**SESSION_ROW, "createdAt": written(INSTANT, NINE_HOURS), "expiresAt": None}
    store, _ = build(sessions=(row,), relax_session_columns=("expiresAt",))

    assert await store.fetch_session_by_token(TOKEN) is None

    ours = [record.msg for record in records if record.name == LIBRARY_LOGGER]
    assert ours == [manifest_site("stored %s is unusable").template]


FOLDED = TOKEN.swapcase()
"""Another token, which a case-insensitive token column finds the seeded row under."""


@pytest.mark.anyio
async def test_a_row_found_under_another_token_says_only_that(
    build: StoreFixture, frozen: datetime, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**created(NINE_HOURS), token_collation="NOCASE")

    assert await store.fetch_session_by_token(FOLDED) is None

    ours = [record.msg for record in records if record.name == LIBRARY_LOGGER]
    assert ours == [manifest_site("stored %s is unusable").template]


@pytest.mark.anyio
async def test_that_refusal_raising_leaves_nothing_of_the_row_in_a_library_frame(
    build: StoreFixture, frozen: datetime
) -> None:
    """The refusal made after every field was read: a broken log filter raises out of the lookup,
    and no library frame holds either token, an id, the user, or a time as the row or the record
    has it."""
    store, _ = build(
        **created(NINE_HOURS),
        users=({**USER_ROW, **USER_FIELDS},),
        token_collation="NOCASE",
    )
    await store.connect()

    with broken_log_filter(), pytest.raises(RuntimeError) as caught:
        await store.fetch_session_by_token(FOLDED)

    moments = (EXPIRES_AT, written(INSTANT, NINE_HOURS))
    times = [repr(shape) for m in moments for shape in (m, m.replace(tzinfo=None))]
    seen = walked(caught.value, Looking((TOKEN, FOLDED, SESSION_ID, USER_ID, *times)))
    assert str(caught.value) == "a deployment's log filter is broken"
    assert "sqlalchemy_core.py:session_from" in seen.library_frames
    assert "diagnostics.py:unusable" in seen.library_frames
    assert (seen.held_in_library, seen.shown.in_library) == ((), ())
    assert (library_holders(caught.value), outside_holders(caught.value)) == ([], [])


# ---------------------------------------------------------------- what the driver hands over

ZONE = timezone(timedelta(0), "a driver's own")


class NoOffset(tzinfo):
    """A zone that answers no offset: the value is unreadable, not without a zone."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return None


HANDED: dict[str, tuple[Callable[[datetime], object], object]] = {
    "with a zone": (lambda read: read.replace(tzinfo=ZONE), ZONE),
    "with a zone that answers no offset": (lambda read: read.replace(tzinfo=NoOffset()), None),
    "as text": (lambda read: read.isoformat(), timezone.utc),
}
"""What the driver makes of the stored `createdAt`, and the zone it then has in the payload
(`None`: the payload holds no moment at all)."""


@pytest.mark.anyio
@pytest.mark.parametrize("handed", list(HANDED))
async def test_only_a_datetime_without_a_zone_is_judged(
    build: StoreFixture,
    frozen: datetime,
    handed: str,
    records: list[logging.LogRecord],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each value is nine hours ahead. SQLite never hands one over in these shapes, so they are
    made where a driver's value enters SQLAlchemy, for the one seeded instant."""
    make, zone = HANDED[handed]
    stored = written(INSTANT, NINE_HOURS)
    made: list[object] = []
    original = SQLITE_DATETIME.result_processor

    def result_processor(self_: Any, dialect: Any, coltype: Any) -> Any:
        base = original(self_, dialect, coltype)
        assert base is not None

        def process(value: Any) -> object:
            read: Any = base(value)
            if read != stored.replace(tzinfo=None):
                return read
            made.append(make(read))
            return made[-1]

        return process

    monkeypatch.setattr(SQLITE_DATETIME, "result_processor", result_processor)
    store, _ = build(**created(NINE_HOURS))

    found = await store.fetch_session_by_token(TOKEN)

    assert found is not None
    assert len(made) == 1, "the driver's value was not the one under test"
    moment = found.payload["createdAt"]
    assert (moment.tzinfo if isinstance(moment, datetime) else moment) is zone
    assert said(records) == []


# ---------------------------------------------------------------- how often, and what it changes


@pytest.mark.anyio
async def test_it_is_said_once_by_a_store_and_the_answer_is_the_same_after(
    build: StoreFixture, frozen: datetime, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**created(NINE_HOURS))

    found = [await store.fetch_session_by_token(TOKEN) for _ in range(5)]

    assert len(said(records)) == 1
    assert found[0] is not None
    assert found[0].payload["createdAt"] == written(INSTANT, NINE_HOURS)
    assert all(later == found[0] for later in found[1:])


@pytest.mark.anyio
async def test_an_ordinary_session_first_does_not_use_the_line_up(
    build: StoreFixture, frozen: datetime, records: list[logging.LogRecord]
) -> None:
    """A deployment's older sessions are not in the future: they come first, and say nothing."""
    later = {
        **SESSION_ROW,
        "id": "second-session",
        "token": OTHER_TOKEN,
        "createdAt": written(INSTANT, NINE_HOURS),
    }
    store, _ = build(sessions=({**SESSION_ROW, "createdAt": INSTANT}, later))

    assert await store.fetch_session_by_token(TOKEN) is not None
    before = len(said(records))
    assert await store.fetch_session_by_token(OTHER_TOKEN) is not None

    assert (before, len(said(records))) == (0, 1)


@pytest.mark.anyio
async def test_each_store_says_it_for_itself(
    build: StoreFixture, frozen: datetime, records: list[logging.LogRecord]
) -> None:
    stores = [build(**created(NINE_HOURS))[0] for _ in range(2)]

    for store in [*stores, *stores]:
        assert await store.fetch_session_by_token(TOKEN) is not None

    assert len(said(records)) == 2


@pytest.mark.anyio
@pytest.mark.parametrize("case", ["async-asyncio", "sync-asyncio"], indirect=True)
async def test_lookups_at_the_same_time_say_it_once(
    build: StoreFixture, frozen: datetime, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**created(NINE_HOURS))

    found = await asyncio.gather(*(store.fetch_session_by_token(TOKEN) for _ in range(20)))

    assert None not in found
    assert len(said(records)) == 1


# ---------------------------------------------------------------- what it carries


@pytest.mark.anyio
async def test_the_line_carries_nothing_from_the_row(
    build: StoreFixture, frozen: datetime, records: list[logging.LogRecord]
) -> None:
    store, _ = build(**created(NINE_HOURS))

    await store.fetch_session_by_token(TOKEN)

    (line,) = said(records)
    assert (line.levelname, line.args, line.exc_info) == ("WARNING", (30,), None)
    assert_no_leak([line], TOKEN, USER_ID, SESSION_ID)
    assert not [part for part in ("2026", "21:00", "2999") if part in rendered([line])]


def test_the_section_the_line_names_is_on_the_page_it_names() -> None:
    page = pathlib.Path(__file__).resolve().parents[1] / "docs" / "stores.md"

    assert SITE.template.endswith('See "Stored times" in docs/stores.md.')
    assert "### Stored times" in page.read_text(encoding="utf-8").splitlines()
