"""A stored moment whose `tzinfo` answers no offset is unreadable, and nobody is let in by it.

A `datetime` can carry a `tzinfo` that is not `None` and still have no offset: its `utcoffset()`
returns `None`, or raises (the base `tzinfo` raises `NotImplementedError`). The shipped stores
read moments with `as_moment`, and the records check them with `require_aware`; when the two
disagreed, such a value passed the store's check and made the record's constructor raise, so a
lookup that should have been a miss ended in an exception carrying the stored row. Both now ask
one question - does this moment have a usable offset - and the stores answer a miss with a
WARNING naming the field.

No real driver is known to hand back such a value. The SQL rows fake it where a driver's value
enters SQLAlchemy - the SQLite `DATETIME` result processor - for one seeded instant, and leave
every other value and every line of the library alone. The document parser is handed the value
directly: JSON cannot carry a `datetime`, so Redis and remote mode cannot reach it.
"""

from __future__ import annotations

import logging
import pathlib
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any, cast

import pytest
from sqlalchemy.dialects.sqlite import DATETIME as SQLITE_DATETIME

from fastapi_better_auth import (
    CookieVerifier,
    CsrfDisabled,
    SessionRevoked,
    SqlAlchemySessionStore,
    StoredSession,
    StoredUser,
    SyncStoreAdapter,
)
from fastapi_better_auth._internal.stores.records import require_aware
from fastapi_better_auth._internal.stores.revocation import Verdict, created_ms, judge
from fastapi_better_auth._internal.stores.session_document import parse_session_document
from fastapi_better_auth._internal.stores.upstream import as_moment
from tests.refusal_frames import COOKIE_NAME, SECRET, refused, request, signed
from tests.stores import (
    EXPIRES_AT,
    FLAVOURS,
    NOW,
    SESSION_ROW,
    TOKEN,
    USER_ID,
    USER_ROW,
    StoreFixture,
    wire_session,
    wire_user,
)

LIBRARY_LOGGER = "fastapi_better_auth"
BAN_UNTIL = datetime(2998, 6, 1, 12, 0, tzinfo=timezone.utc)
"""The seeded `banExpires`: in the future, and distinct from every other seeded moment."""


class NoOffset(tzinfo):
    """A `tzinfo` that answers no offset: legal for a `datetime`, and no clock at all."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return None


class WrongOffset(tzinfo):
    """A `tzinfo` whose `utcoffset()` answers something that is not a `timedelta`."""

    def utcoffset(self, dt: datetime | None) -> Any:
        return "+00:00"


class OutOfMemory(tzinfo):
    """A `tzinfo` whose `utcoffset()` runs out of memory: a fault, not a zone with no offset."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        raise MemoryError


def zone_of(kind: str) -> tzinfo:
    if kind == "returns None":
        return NoOffset()
    if kind == "raises":
        return tzinfo()  # the base class: its utcoffset() raises NotImplementedError
    raise AssertionError(f"unknown zone {kind!r}")  # pragma: no cover - a typo in the matrix


ZONES = ("returns None", "raises")
BANNED = (False, None, True)
FIELDS = ("expiresAt", "banExpires")


def in_zone(moment: datetime, kind: str) -> datetime:
    return moment.replace(tzinfo=zone_of(kind))


def messages(caplog: pytest.LogCaptureFixture) -> list[str]:
    """Each library record as `LEVEL text`, the trailing fingerprint cut off."""
    return [
        f"{record.levelname} {record.getMessage().rsplit(' [', 1)[0]}"
        for record in caplog.records
        if record.name == LIBRARY_LOGGER
    ]


def unusable(kind: str, why: str) -> str:
    return f"WARNING stored {kind} is unusable ({why}); answering a miss"


# ---------------------------------------------------------------- the one predicate


class TestTheMomentCheck:
    @pytest.mark.parametrize("kind", ZONES)
    def test_as_moment_refuses_a_datetime_whose_zone_answers_no_offset(self, kind: str) -> None:
        """Never read as UTC: that is the one reading that could let in a refused session."""
        assert as_moment(in_zone(EXPIRES_AT, kind)) is None

    def test_as_moment_refuses_an_offset_that_is_not_a_timedelta(self) -> None:
        """The predicate is `datetime.utcoffset()`, which checks the answer's type and range."""
        assert as_moment(EXPIRES_AT.replace(tzinfo=WrongOffset())) is None

    def test_a_memory_failure_inside_utcoffset_is_not_read_as_no_offset(self) -> None:
        """Propagated, not turned into "unreadable": a store would answer a miss and warn about
        a value, and a custom store's record would be refused as naive, for what is a fault."""
        with pytest.raises(MemoryError):
            as_moment(EXPIRES_AT.replace(tzinfo=OutOfMemory()))
        with pytest.raises(MemoryError):
            require_aware("expires_at", EXPIRES_AT.replace(tzinfo=OutOfMemory()))

    def test_as_moment_still_reads_a_naive_value_as_utc(self) -> None:
        naive = EXPIRES_AT.replace(tzinfo=None)

        assert as_moment(naive) == EXPIRES_AT
        assert as_moment(EXPIRES_AT) is EXPIRES_AT

    @pytest.mark.parametrize("kind", [*ZONES, "wrong type"])
    def test_require_aware_refuses_every_zone_with_no_usable_offset(self, kind: str) -> None:
        """The record's own contract, for a custom store's value: the `NAIVE` `ValueError`, and
        nothing chained to it - a `utcoffset()` that raised is not on the error."""
        zone = WrongOffset() if kind == "wrong type" else zone_of(kind)

        with pytest.raises(ValueError, match="timezone-aware") as caught:
            require_aware("expires_at", EXPIRES_AT.replace(tzinfo=zone))

        assert caught.value.__context__ is None
        assert caught.value.__cause__ is None

    @pytest.mark.parametrize("kind", ZONES)
    def test_both_records_raise_the_naive_error_for_a_zone_with_no_offset(self, kind: str) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            StoredSession(
                token=TOKEN, user_id=USER_ID, expires_at=in_zone(EXPIRES_AT, kind), payload={}
            )
        with pytest.raises(ValueError, match="timezone-aware"):
            StoredUser(id=USER_ID, payload={}, ban_expires=in_zone(BAN_UNTIL, kind))


# ---------------------------------------------------------------- the revocation comparison

NO_USABLE_OFFSET = (*ZONES, "wrong type")
NOW_MS = int(NOW.timestamp()) * 1000
WATERMARK_AFTER_NOW = str(NOW_MS + 60_000).encode("ascii")
WATERMARK_BEFORE_NOW = str(NOW_MS - 60_000).encode("ascii")


def zone_for(kind: str) -> tzinfo:
    return WrongOffset() if kind == "wrong type" else zone_of(kind)


class TestTheRevocationComparison:
    """`created_ms` reads a session's `createdAt` for the watermark comparison; a moment whose zone
    gives no offset is unreadable there too, and a revocation this library cannot read against is
    refused, not skipped."""

    def test_a_readable_created_at_is_its_epoch_milliseconds(self) -> None:
        assert created_ms(NOW) == NOW_MS

    @pytest.mark.parametrize("kind", NO_USABLE_OFFSET)
    def test_created_ms_is_none_for_a_zone_that_answers_no_offset(self, kind: str) -> None:
        assert created_ms(NOW.replace(tzinfo=zone_for(kind))) is None

    @pytest.mark.parametrize("kind", NO_USABLE_OFFSET)
    def test_a_user_with_a_watermark_is_refused_for_a_created_at_with_no_offset(
        self, kind: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        session = {"createdAt": NOW.replace(tzinfo=zone_for(kind))}

        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            verdict = judge(WATERMARK_AFTER_NOW, session, "subject")

        assert verdict is Verdict.UNREADABLE
        assert messages(caplog) == [
            unusable(
                "session",
                "its user has a revocation watermark and its createdAt is missing or unreadable",
            )
        ]

    @pytest.mark.parametrize(
        ("watermark", "verdict"),
        [(WATERMARK_AFTER_NOW, Verdict.REVOKED), (WATERMARK_BEFORE_NOW, Verdict.STANDING)],
    )
    def test_a_readable_created_at_is_still_compared(
        self, watermark: bytes, verdict: Verdict
    ) -> None:
        """The control: the same call with a zone that answers an offset decides as it did."""
        assert judge(watermark, {"createdAt": NOW}, "subject") is verdict


# ---------------------------------------------------------------- the document parser


def document(field: str, kind: str, banned: bool | None) -> dict[str, Any]:
    session = wire_session()
    user = wire_user(banned=banned, banExpires=None)
    if field == "expiresAt":
        session["expiresAt"] = in_zone(EXPIRES_AT, kind)
    else:
        user["banExpires"] = in_zone(BAN_UNTIL, kind)
    return {"session": session, "user": user}


class TestTheDocumentParser:
    @pytest.mark.parametrize("banned", BANNED)
    @pytest.mark.parametrize("kind", ZONES)
    @pytest.mark.parametrize("field", FIELDS)
    def test_a_moment_with_no_offset_is_a_miss_and_logs_the_lines_that_name_it(
        self, field: str, kind: str, banned: bool | None, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            assert parse_session_document(document(field, kind, banned), TOKEN) is None

        if field == "expiresAt":
            assert messages(caplog) == [unusable("session", "its expiresAt is not a date")]
        else:
            # The user half's own line names the field; the session's line follows it, as it
            # does for every user half the parser refuses.
            assert messages(caplog) == [
                unusable("user", "its banExpires is not a date"),
                unusable("session", "a value it must carry is missing or unreadable"),
            ]

    def test_an_expiry_that_is_no_date_at_all_is_named_too(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """What Redis and remote mode can actually carry: a string that is not a date."""
        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            found = parse_session_document(
                {"session": wire_session(expiresAt="soon"), "user": wire_user()}, TOKEN
            )

        assert found is None
        assert messages(caplog) == [unusable("session", "its expiresAt is not a date")]

    def test_a_missing_expiry_keeps_the_line_it_had(self, caplog: pytest.LogCaptureFixture) -> None:
        session = wire_session()
        del session["expiresAt"]

        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            assert parse_session_document({"session": session, "user": wire_user()}, TOKEN) is None

        assert messages(caplog) == [
            unusable("session", "a value it must carry is missing or unreadable")
        ]


# ---------------------------------------------------------------- the SQL stores


Store = SqlAlchemySessionStore | SyncStoreAdapter
Seed = Callable[..., Store]


@pytest.fixture
def anyio_backend() -> str:
    """aiosqlite is an asyncio driver; there is no trio leg of this suite to run."""
    return "asyncio"


@pytest.fixture(params=FLAVOURS)
def flavour(request: pytest.FixtureRequest) -> str:
    return cast("str", request.param)


@pytest.fixture
async def seeded(tmp_path: pathlib.Path, flavour: str) -> AsyncIterator[Seed]:
    build = StoreFixture(tmp_path, flavour)

    def factory(**schema: Any) -> Store:
        store, _ = build(**schema)
        return store

    yield factory
    await build.aclose()


class FakedDriver:
    """SQLite's `DATETIME` reader, answering one seeded instant in a zone with no offset."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.faked: dict[datetime, tzinfo] = {}
        original = SQLITE_DATETIME.result_processor

        def result_processor(self_: Any, dialect: Any, coltype: Any) -> Any:
            base = original(self_, dialect, coltype)

            def process(value: Any) -> Any:
                read: object = base(value) if base is not None else value
                if not isinstance(read, datetime):
                    return read
                zone = self.faked.get(read)
                return read if zone is None else read.replace(tzinfo=zone)

            return process

        monkeypatch.setattr(SQLITE_DATETIME, "result_processor", result_processor)

    def answer(self, moment: datetime, kind: str) -> None:
        self.answer_in(moment, zone_of(kind))

    def answer_in(self, moment: datetime, zone: tzinfo) -> None:
        self.faked[moment.astimezone(timezone.utc).replace(tzinfo=None)] = zone


class MarkedUtc(tzinfo):
    """UTC under another class, so a test can tell the faked value from every other one."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return timedelta(0)

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None


@pytest.fixture
def driver(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakedDriver]:
    yield FakedDriver(monkeypatch)


def rows(banned: bool | None) -> dict[str, Any]:
    return {
        "sessions": ({**SESSION_ROW, "expiresAt": EXPIRES_AT},),
        "users": ({**USER_ROW, "banned": banned, "banExpires": BAN_UNTIL},),
    }


STAMPS: dict[tuple[str, str], datetime] = {
    ("session", "createdAt"): datetime(2026, 8, 1, 1, 0, tzinfo=timezone.utc),
    ("session", "updatedAt"): datetime(2026, 8, 2, 2, 0, tzinfo=timezone.utc),
    ("user", "createdAt"): datetime(2026, 8, 3, 3, 0, tzinfo=timezone.utc),
    ("user", "updatedAt"): datetime(2026, 8, 4, 4, 0, tzinfo=timezone.utc),
}
"""One instant for each `createdAt` and `updatedAt` on the two rows, so a row fakes one of them
(`FakedDriver` answers by instant) and a wrong key shows."""
FAKED: dict[str, list[tuple[str, str]]] = {
    **{f"{table} {key}": [(table, key)] for table, key in STAMPS},
    "all four": list(STAMPS),
}


def stamped(row: Mapping[str, Any], table: str) -> dict[str, Any]:
    return {**row, "createdAt": STAMPS[table, "createdAt"], "updatedAt": STAMPS[table, "updatedAt"]}


def verifier_over(store: Store) -> CookieVerifier:
    return CookieVerifier(
        secret=SECRET,
        store=store,
        csrf=CsrfDisabled(reason="these rows are about a stored moment, not CSRF"),
        secure_cookies=False,
    )


def cookie_request() -> Any:
    return request(cookies=[f"{COOKIE_NAME}={signed(TOKEN)}"])


SESSION_LINE = {
    "expiresAt": [unusable("session", "expiresAt is null, blank or unreadable")],
    "banExpires": [
        unusable("user", "its banExpires is not a date"),
        unusable("session", "its user row is null, blank or unreadable"),
    ],
}


class TestTheSqlStores:
    @pytest.mark.anyio
    async def test_the_fake_reaches_the_record_and_nothing_else(
        self, seeded: Seed, driver: FakedDriver
    ) -> None:
        """The instrument first: the faked instant arrives in its zone, every other as it was."""
        store = seeded(**rows(True))
        driver.answer_in(BAN_UNTIL, MarkedUtc())

        found = await store.fetch_session_by_token(TOKEN)

        assert found is not None
        assert found.user is not None
        assert found.user.ban_expires is not None
        assert isinstance(found.user.ban_expires.tzinfo, MarkedUtc)
        assert not isinstance(found.expires_at.tzinfo, MarkedUtc)

    @pytest.mark.anyio
    @pytest.mark.parametrize("banned", BANNED)
    @pytest.mark.parametrize("kind", ZONES)
    @pytest.mark.parametrize("field", FIELDS)
    async def test_a_lookup_by_token_is_a_miss_and_logs_the_lines_for_the_field(
        self,
        seeded: Seed,
        driver: FakedDriver,
        field: str,
        kind: str,
        banned: bool | None,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        store = seeded(**rows(banned))
        driver.answer(EXPIRES_AT if field == "expiresAt" else BAN_UNTIL, kind)

        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            found = await store.fetch_session_by_token(TOKEN)

        assert found is None
        assert messages(caplog) == SESSION_LINE[field]

    @pytest.mark.anyio
    @pytest.mark.parametrize("banned", BANNED)
    @pytest.mark.parametrize("kind", ZONES)
    async def test_a_lookup_by_id_is_a_miss_with_one_warning_naming_the_field(
        self,
        seeded: Seed,
        driver: FakedDriver,
        kind: str,
        banned: bool | None,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        store = seeded(**rows(banned))
        driver.answer(BAN_UNTIL, kind)

        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            found = await store.fetch_user_by_id(USER_ID)

        assert found is None
        assert messages(caplog) == [unusable("user", "its banExpires is not a date")]

    @pytest.mark.anyio
    @pytest.mark.parametrize("banned", BANNED)
    @pytest.mark.parametrize("kind", ZONES)
    @pytest.mark.parametrize("field", FIELDS)
    async def test_on_a_request_it_is_the_refusal_a_missing_expiry_gets(
        self,
        seeded: Seed,
        driver: FakedDriver,
        field: str,
        kind: str,
        banned: bool | None,
    ) -> None:
        """Refused, banned or not: the same class and reason as a session row with no expiry."""
        baseline = await refused(
            verifier_over(
                seeded(
                    relax_session_columns=("expiresAt",),
                    sessions=({**SESSION_ROW, "expiresAt": None},),
                )
            ),
            cookie_request(),
        )
        store = seeded(**rows(banned))
        driver.answer(EXPIRES_AT if field == "expiresAt" else BAN_UNTIL, kind)

        refusal = await refused(verifier_over(store), cookie_request())

        assert type(baseline) is SessionRevoked
        assert type(refusal) is SessionRevoked
        baseline_reason = getattr(baseline, "reason", None)
        assert isinstance(baseline_reason, str)
        assert baseline_reason != "", "the baseline carries no reason to compare"
        assert getattr(refusal, "reason", None) == baseline_reason

    @pytest.mark.anyio
    @pytest.mark.parametrize("banned", BANNED)
    async def test_a_readable_ban_expiry_still_decides_as_it_did(
        self, seeded: Seed, banned: bool | None
    ) -> None:
        """The control: the same rows with no fake are a record carrying the seeded ban."""
        store = seeded(**rows(banned))

        found = await store.fetch_session_by_token(TOKEN)

        assert found is not None
        assert found.user is not None
        assert found.user.banned is banned
        assert found.user.ban_expires == BAN_UNTIL

    @pytest.mark.anyio
    @pytest.mark.parametrize("kind", ZONES)
    @pytest.mark.parametrize("faked", list(FAKED))
    async def test_a_created_or_updated_moment_with_no_offset_is_none_in_the_payload(
        self,
        seeded: Seed,
        driver: FakedDriver,
        faked: str,
        kind: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Not a miss and not a warning: the key reaches the payload as `None`, and each other
        stamp, on either row, reaches it as it was seeded."""
        store = seeded(
            sessions=(stamped(SESSION_ROW, "session"),), users=(stamped(USER_ROW, "user"),)
        )
        unreadable = FAKED[faked]
        for which in unreadable:
            driver.answer(STAMPS[which], kind)

        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            found = await store.fetch_session_by_token(TOKEN)

        assert found is not None
        assert found.user is not None
        payloads = {"session": found.payload, "user": found.user.payload}
        for which, moment in STAMPS.items():
            table, key = which
            assert payloads[table][key] == (None if which in unreadable else moment), which
        assert messages(caplog) == []

    @pytest.mark.anyio
    @pytest.mark.parametrize("kind", ZONES)
    async def test_a_lookup_by_id_gives_the_same_none_for_the_user_row(
        self, seeded: Seed, driver: FakedDriver, kind: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        store = seeded(
            sessions=(stamped(SESSION_ROW, "session"),), users=(stamped(USER_ROW, "user"),)
        )
        driver.answer(STAMPS["user", "createdAt"], kind)
        driver.answer(STAMPS["user", "updatedAt"], kind)

        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            found = await store.fetch_user_by_id(USER_ID)

        assert found is not None
        assert found.payload["createdAt"] is None
        assert found.payload["updatedAt"] is None
        assert messages(caplog) == []

    @pytest.mark.anyio
    async def test_a_schema_without_the_admin_columns_reads_as_it_did(
        self, seeded: Seed, caplog: pytest.LogCaptureFixture
    ) -> None:
        store = seeded(admin=False)

        with caplog.at_level(logging.WARNING, logger=LIBRARY_LOGGER):
            found = await store.fetch_session_by_token(TOKEN)

        assert found is not None
        assert found.user is not None
        assert found.user.ban_expires is None
        assert messages(caplog) == []
