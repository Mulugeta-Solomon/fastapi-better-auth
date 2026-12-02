"""`tests/e2e/id_modes.py`, offline: the other spellings the id-mode live tests look a user up by.

Each spelling must be another way of writing the *same* id, so that a store which parsed it
leniently (`int(" 7")`, `uuid.UUID("{...}")`) would find the row, so a live lookup that sent no
statement for it proves the bridge refused the spelling, not that the database had no such row. The
out-of-range integers are the other half: no int4 or int64 column holds them, and no statement is
sent for either.

The library's private names are imported below with no guard, on purpose. The live modules import
the same names inside a guard that reads a missing library name as "this build predates the
feature" and skips the module on every leg, so a rename nobody noticed would skip them for good.
Imported here, in the unit lane, it is a collection error instead.
"""

from __future__ import annotations

import pathlib
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest

from fastapi_better_auth._internal.stores import sqlalchemy_core
from fastapi_better_auth._internal.stores.sql_ids import IdKind
from fastapi_better_auth._internal.stores.sqlalchemy_core import SESSION_IDS, USER_IDS
from tests.e2e.id_modes import (
    BRIDGE_ID_COLUMNS,
    DATA_TYPES,
    ID_MODES,
    INT4_MAX,
    INT64_MAX,
    OUT_OF_RANGE,
    UNUSED_IDS,
    Lookup,
    counted_lookup,
    is_canonical,
    kind_for,
    other_spellings,
)
from tests.stores import FLAVOURS, StoreFixture
from tests.test_sqlalchemy_store_ids import serial_schema

SERIAL_ID = "7"
UUID_ID = "3f2b8c4e-9a1d-4c7e-8b5f-0d6e2a9c1b7f"
DIGITS_ONLY_UUID = "12345678-1234-4234-8234-123456789012"
"""A uuid with no hex letter in it: upper-casing it changes nothing."""
ARABIC_INDIC_SEVEN = "\N{ARABIC-INDIC DIGIT SEVEN}"
"""`str.isdigit()` and `int()` accept it; it is not an ASCII digit."""


def lenient_spellings(mode: str, canonical: str) -> list[str]:
    return [
        spelling for spelling in other_spellings(mode, canonical) if spelling not in OUT_OF_RANGE
    ]


def test_the_modes_are_the_two_the_harness_runs() -> None:
    assert ID_MODES == ("serial", "uuid")
    assert DATA_TYPES == {"serial": "integer", "uuid": "uuid"}


@pytest.mark.parametrize(("mode", "canonical"), [("serial", SERIAL_ID), ("uuid", UUID_ID)])
def test_no_spelling_is_the_canonical_id_and_none_repeats(mode: str, canonical: str) -> None:
    spellings = other_spellings(mode, canonical)

    assert canonical not in spellings
    assert len(set(spellings)) == len(spellings)
    assert set(OUT_OF_RANGE) <= set(spellings)


def test_each_serial_spelling_names_the_same_integer_to_a_lenient_parser() -> None:
    spellings = lenient_spellings("serial", SERIAL_ID)

    assert {"07", " 7", "+7"} <= set(spellings)
    assert all(int(spelling) == int(SERIAL_ID) for spelling in spellings)


def test_each_uuid_spelling_names_the_same_uuid_to_a_lenient_parser() -> None:
    spellings = lenient_spellings("uuid", UUID_ID)

    assert {UUID_ID.upper(), f"{{{UUID_ID}}}"} <= set(spellings)
    assert all(uuid.UUID(spelling) == uuid.UUID(UUID_ID) for spelling in spellings)


def test_the_out_of_range_integers_fit_no_int4_and_no_int64_column() -> None:
    values = sorted(int(spelling) for spelling in OUT_OF_RANGE)

    assert values == [INT4_MAX + 1, INT64_MAX + 1]


def test_a_spelling_that_equals_the_id_is_left_out() -> None:
    """Upper-casing a uuid with no hex letter gives the uuid back; it is not another spelling."""
    spellings = other_spellings("uuid", DIGITS_ONLY_UUID)

    assert DIGITS_ONLY_UUID not in spellings
    assert f"{{{DIGITS_ONLY_UUID}}}" in spellings


def test_an_unknown_mode_is_refused() -> None:
    with pytest.raises(ValueError, match="not an id mode"):
        other_spellings("text", SERIAL_ID)


@pytest.mark.parametrize(
    ("data_type", "kind"),
    [
        ("integer", "integer"),
        ("bigint", "integer"),
        ("smallint", "integer"),
        ("uuid", "uuid"),
        ("text", "text"),
        ("character varying", "text"),
        (None, None),
    ],
)
def test_a_reported_data_type_maps_to_the_kind_the_bridge_names_it(
    data_type: str | None, kind: str | None
) -> None:
    """The bridge's own kinds (`IdKind` values): integer and uuid by family, everything else text.
    A column the database does not report has no kind, so it cannot pass for text."""
    assert kind_for(data_type) == kind


class FakeLog:
    """What `counted_lookup` reads of a statement log: a list of statements, nothing else."""

    def __init__(self, statements: int = 0) -> None:
        self.statements = ["SELECT 1"] * statements


def fetch_sending(log: FakeLog, statements: int, answer: object) -> Callable[[str], Awaitable[Any]]:
    async def fetch(_spelling: str) -> object:
        log.statements.extend(["SELECT 1"] * statements)
        return answer

    return fetch


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.anyio
async def test_a_lookup_counts_only_the_statements_sent_during_it() -> None:
    log = FakeLog(statements=3)

    result = await counted_lookup(fetch_sending(log, 2, object()), log, SERIAL_ID)

    assert result == Lookup(found=True, sent=2)


@pytest.mark.anyio
async def test_a_miss_that_sent_nothing_is_a_miss_with_zero_statements() -> None:
    log = FakeLog()

    result = await counted_lookup(fetch_sending(log, 0, None), log, SERIAL_ID)

    assert result == Lookup(found=False, sent=0)


@pytest.mark.anyio
async def test_a_miss_that_sent_a_query_is_told_from_one_that_did_not() -> None:
    log = FakeLog()

    result = await counted_lookup(fetch_sending(log, 1, None), log, SERIAL_ID)

    assert result == Lookup(found=False, sent=1)


@pytest.mark.parametrize("mode", ID_MODES)
def test_the_id_nobody_has_is_a_well_formed_id(mode: str) -> None:
    """A control that was refused before any statement would show zero sent, and the live test
    would then say nothing about the lookups it is compared with."""
    unused = UNUSED_IDS[mode]

    assert other_spellings(mode, unused)
    if mode == "serial":
        assert unused == str(INT4_MAX)
    else:
        assert str(uuid.UUID(unused)) == unused


@pytest.fixture(params=FLAVOURS)
def flavour(request: pytest.FixtureRequest) -> str:
    kind = request.param
    assert isinstance(kind, str)
    return kind


@pytest.fixture
async def build(tmp_path: pathlib.Path, flavour: str) -> AsyncIterator[StoreFixture]:
    fixture = StoreFixture(tmp_path, flavour)
    yield fixture
    await fixture.aclose()


class TestOnARealStore:
    """The count on SQLite's engines, both flavours. SQLite's integer range is int64, so only the
    int64 overflow is refused here; the Postgres int4 bound is the live lane's."""

    @pytest.mark.anyio
    async def test_a_refused_spelling_sends_nothing_and_a_well_formed_miss_sends_a_query(
        self, build: StoreFixture
    ) -> None:
        store, log = build(**serial_schema())
        assert await store.fetch_user_by_id(SERIAL_ID) is not None

        control = await counted_lookup(store.fetch_user_by_id, log, SERIAL_ID)
        unused = await counted_lookup(store.fetch_user_by_id, log, UNUSED_IDS["serial"])
        refused = {
            spelling: await counted_lookup(store.fetch_user_by_id, log, spelling)
            for spelling in (*lenient_spellings("serial", SERIAL_ID), OUT_OF_RANGE[1])
        }

        assert control.found and control.sent > 0
        assert not unused.found and unused.sent > 0
        assert refused == dict.fromkeys(refused, Lookup(found=False, sent=0))

    @pytest.mark.anyio
    async def test_a_bind_that_parsed_leniently_is_caught_by_the_count_not_the_miss(
        self, build: StoreFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The regression the count exists for: `int("07")` finds row 7, the store's identity
        re-check rejects it, and the lookup still answers a miss. Only the statement gives it away."""
        store, log = build(**serial_schema())
        assert await store.fetch_user_by_id(SERIAL_ID) is not None

        def parse_leniently(_kind: object, candidate: str, *_range: object) -> int:
            return int(candidate)

        monkeypatch.setattr(sqlalchemy_core, "bind_id", parse_leniently)

        result = await counted_lookup(store.fetch_user_by_id, log, f"0{SERIAL_ID}")

        assert not result.found
        assert result.sent > 0


@pytest.mark.parametrize(
    "value", ["0", "7", "10", "123456789", str(INT4_MAX)], ids=lambda value: f"serial-{value}"
)
def test_a_serial_id_is_canonical_when_it_is_the_text_of_an_int4(value: str) -> None:
    assert is_canonical("serial", value)


@pytest.mark.parametrize(
    "value",
    [
        "07",
        "00",
        "+7",
        "-1",
        " 7",
        "7 ",
        "7.0",
        "0x7",
        "7_0",
        ARABIC_INDIC_SEVEN,
        "",
        "abc",
        str(INT4_MAX + 1),
        str(INT64_MAX + 1),
        "9" * 5000,
        7,
        7.0,
        True,
        None,
        b"7",
        UUID_ID,
    ],
    ids=lambda value: repr(value)[:40],
)
def test_a_serial_id_that_is_not_that_text_is_not_canonical(value: object) -> None:
    assert not is_canonical("serial", value)


def test_a_uuid_is_canonical_when_it_is_lowercase_hyphenated() -> None:
    assert is_canonical("uuid", UUID_ID)
    assert is_canonical("uuid", UNUSED_IDS["uuid"])


@pytest.mark.parametrize(
    "value",
    [
        UUID_ID.upper(),
        f"{{{UUID_ID}}}",
        UUID_ID.replace("-", ""),
        f"urn:uuid:{UUID_ID}",
        f" {UUID_ID}",
        "",
        "not-a-uuid",
        SERIAL_ID,
        7,
        None,
        uuid.UUID(UUID_ID),
        UUID_ID.encode(),
    ],
    ids=repr,
)
def test_a_uuid_that_is_not_lowercase_hyphenated_text_is_not_canonical(value: object) -> None:
    """A malformed string is `False`, never an exception, and a `uuid.UUID` object is not text."""
    assert not is_canonical("uuid", value)


def test_an_unknown_mode_is_refused_by_is_canonical() -> None:
    with pytest.raises(ValueError, match="not an id mode"):
        is_canonical("text", SERIAL_ID)


def test_kind_for_answers_only_the_bridges_kinds_one_per_family() -> None:
    families = ("integer", "uuid", "text")

    assert {kind_for(family) for family in families} == {kind.value for kind in IdKind}


def test_the_live_modules_name_exactly_the_id_columns_the_store_reads_a_kind_for() -> None:
    named = {("session", name) for name in SESSION_IDS} | {("user", name) for name in USER_IDS}

    assert named == BRIDGE_ID_COLUMNS
