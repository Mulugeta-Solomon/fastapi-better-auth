"""The read-only mappings a stored row is held in, and the plain `dict` pydantic is handed instead."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any, NoReturn, SupportsIndex, cast

HIDDEN = "<redacted>"


class ReadOnlyMapping(Mapping[str, Any]):
    """A read-only copy of a row, one level deep, whose `repr` and `str` show keys and no value.

    Every value stays readable by key. `keys()`, `values()` and `items()` are the `Mapping`
    views, which print through this `repr`. `.copy()`, `|` and `reversed()` answer as
    `mappingproxy`'s do: a plain `dict`, or the keys last first.
    """

    __slots__ = ("_data",)

    def __init__(self, value: Mapping[str, Any]) -> None:
        self._data: dict[str, Any] = dict(value)

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __reversed__(self) -> Iterator[str]:
        return reversed(self._data)

    def copy(self) -> dict[str, Any]:
        return dict(self._data)

    def __or__(self, other: object) -> dict[str, Any]:
        if not isinstance(other, dict):
            return NotImplemented
        return self._data | other

    def __ror__(self, other: object) -> dict[str, Any]:
        if not isinstance(other, dict):
            return NotImplemented
        return cast("dict[str, Any]", other) | self._data

    def __repr__(self) -> str:
        return "{" + ", ".join(f"{key!r}: {HIDDEN}" for key in self._data) + "}"

    __str__ = __repr__


class FrozenRow(ReadOnlyMapping):
    """`StoredSession.payload` and `StoredUser.payload`. Refuses pickling and copying, as the
    `mappingproxy` it replaces does."""

    __slots__ = ()

    def __reduce_ex__(self, protocol: SupportsIndex, /) -> NoReturn:
        raise TypeError(f"cannot pickle {type(self).__name__!r} object")


def plain(value: Any) -> Any:
    """An exact `dict` copy of one of these mappings, and anything else as it is.

    What pydantic is handed: a `dict` is read as one, with no instance check made on the row. The
    test is on the exact type's MRO, which asks no `__instancecheck__` of anything it is given.
    """
    if ReadOnlyMapping in type(value).__mro__:
        return value.copy()
    return value
