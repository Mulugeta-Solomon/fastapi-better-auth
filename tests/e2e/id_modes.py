"""The two id modes the harness runs, and the other spellings of one id, for the id-mode live tests.

Under `advanced.database.generateId: "serial"` the migrator makes every id column `integer` (an
int4 identity column), and under `"uuid"` Postgres's own `uuid`. `fetch_user_by_id` must find a
user only by the id's canonical text - what Postgres's `id::text` answers - and read every other
spelling as missing without the driver raising. `other_spellings` builds those from a real id.

Standard library only, so a live module may import it above its published-wheel guard.
`tests/test_id_modes.py` tests it offline.
"""

from __future__ import annotations

ID_MODES = ("serial", "uuid")
DATA_TYPES = {"serial": "integer", "uuid": "uuid"}
"""What `information_schema.columns.data_type` reports for an id column under each mode."""

INT4_MAX = 2**31 - 1
INT64_MAX = 2**63 - 1
OUT_OF_RANGE = (str(INT4_MAX + 1), str(INT64_MAX + 1))
"""Integer text no serial id column holds: one past int4, the column's type, and one past int64.
asyncpg refuses to bind either to an int4 or uuid column, so a miss on asyncpg proves it was never
sent. The synchronous drivers are not known to refuse, so on them a miss shows only that the lookup
does not raise."""

INTEGER_TYPES = frozenset({"smallint", "integer", "bigint"})
UUID_TYPE = "uuid"
TEXT_KIND = "text"


def other_spellings(mode: str, canonical: str) -> tuple[str, ...]:
    """Every other way of writing `canonical` that a lenient parser reads as the same id, then the
    out-of-range integers. A spelling equal to `canonical` (an upper-cased uuid with no hex letter
    in it) is left out: it is the id itself."""
    if mode == "serial":
        lenient = (f"0{canonical}", f" {canonical}", f"+{canonical}", f"{canonical} ")
    elif mode == "uuid":
        lenient = (
            canonical.upper(),
            f"{{{canonical}}}",
            canonical.replace("-", ""),
            f"urn:uuid:{canonical}",
        )
    else:
        raise ValueError(f"{mode!r} is not an id mode: {ID_MODES}")
    return tuple(spelling for spelling in (*lenient, *OUT_OF_RANGE) if spelling != canonical)


def kind_for(data_type: str | None) -> str | None:
    """The kind the bridge gives a column Postgres reports as `data_type` (`IdKind`'s values):
    integer and uuid by family, any other type text. `None` for a column not reported at all."""
    if data_type is None:
        return None
    if data_type in INTEGER_TYPES:
        return "integer"
    if data_type == UUID_TYPE:
        return UUID_TYPE
    return TEXT_KIND
