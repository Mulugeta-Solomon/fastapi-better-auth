"""The read-only mappings a stored row is held in, and the plain `dict` pydantic is handed instead."""

from __future__ import annotations

from collections.abc import ItemsView, Iterator, KeysView, Mapping, ValuesView
from typing import Any, NoReturn, SupportsIndex, cast

HIDDEN = "<redacted>"


class _Keys(KeysView[str]):
    """A `dict` view's `reversed()` and `.mapping`, printed through the mapping's own `repr`."""

    __slots__ = ()

    @property
    def mapping(self) -> Mapping[str, Any]:
        return self._mapping

    def __reversed__(self) -> Iterator[str]:
        return reversed(cast("ReadOnlyMapping", self._mapping))


class _Values(ValuesView[Any]):
    __slots__ = ()

    @property
    def mapping(self) -> Mapping[str, Any]:
        return cast("Mapping[str, Any]", self._mapping)

    def __reversed__(self) -> Iterator[Any]:
        held = cast("ReadOnlyMapping", self._mapping)
        return (held[key] for key in reversed(held))


class _Items(ItemsView[str, Any]):
    __slots__ = ()

    @property
    def mapping(self) -> Mapping[str, Any]:
        return self._mapping

    def __reversed__(self) -> Iterator[tuple[str, Any]]:
        held = cast("ReadOnlyMapping", self._mapping)
        return ((key, held[key]) for key in reversed(held))


class ReadOnlyMapping(Mapping[str, Any]):
    """A read-only copy of a row, one level deep, whose `repr` and `str` show keys and no value.

    Every value stays readable by key. `keys()`, `values()` and `items()` print through this
    `repr`, and reverse and name their mapping as a `dict`'s views do. `.copy()`, `|` and
    `reversed()` answer as `mappingproxy`'s do: a plain `dict` (`|` with a `dict`), or the keys
    last first.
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

    def keys(self) -> KeysView[str]:
        return _Keys(self)

    def values(self) -> ValuesView[Any]:
        return _Values(self)

    def items(self) -> ItemsView[str, Any]:
        return _Items(self)

    def copy(self) -> dict[str, Any]:
        return dict(self._data)

    def __or__(self, other: object) -> dict[str, Any]:
        # A `dict` subclass's own `|` runs first and is handed the other side: a copy, never `_data`.
        if not isinstance(other, dict):
            return NotImplemented
        return self.copy() | other

    def __ror__(self, other: object) -> dict[str, Any]:
        if not isinstance(other, dict):
            return NotImplemented
        return cast("dict[str, Any]", other) | self.copy()

    def __ior__(self, other: object) -> NoReturn:
        # Without it, `|=` would fall back to `|` and rebind the name to a `dict`.
        raise TypeError(f"'|=' is not supported by {type(self).__name__}; use '|' instead")

    def __repr__(self) -> str:
        return "{" + ", ".join(f"{key!r}: {HIDDEN}" for key in self._data) + "}"

    __str__ = __repr__


class FrozenRow(ReadOnlyMapping):
    """`StoredSession.payload` and `StoredUser.payload`. Joins with `|` and refuses pickling and
    copying, as the `mappingproxy` it replaces does."""

    __slots__ = ()

    def __or__(self, other: Any) -> Any:
        # As `mappingproxy` does: each side is read as the `dict` it holds and the other operand's
        # own `|` answers. A copy is handed over, never the row's own storage.
        if ReadOnlyMapping in type(other).__mro__:
            if type(other) is not FrozenRow:
                return NotImplemented
            other = other.copy()
        return self.copy() | other

    def __ror__(self, other: Any) -> Any:
        if ReadOnlyMapping in type(other).__mro__:
            return NotImplemented
        return other | self.copy()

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
