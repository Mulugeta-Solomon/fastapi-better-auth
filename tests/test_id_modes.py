"""`tests/e2e/id_modes.py`, offline: the other spellings the id-mode live tests look a user up by.

Each spelling must be another way of writing the *same* id, so that a store which parsed it
leniently (`int(" 7")`, `uuid.UUID("{...}")`) would find the row: a live miss on it then proves the
bridge refused the spelling, not that the database had no such row. The out-of-range integers are
the other half: no int4 or int64 column holds them, so on asyncpg binding one is a driver error,
not a miss.
"""

from __future__ import annotations

import uuid

import pytest

from tests.e2e.id_modes import (
    DATA_TYPES,
    ID_MODES,
    INT4_MAX,
    INT64_MAX,
    OUT_OF_RANGE,
    kind_for,
    other_spellings,
)

SERIAL_ID = "7"
UUID_ID = "3f2b8c4e-9a1d-4c7e-8b5f-0d6e2a9c1b7f"
DIGITS_ONLY_UUID = "12345678-1234-4234-8234-123456789012"
"""A uuid with no hex letter in it: upper-casing it changes nothing."""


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
