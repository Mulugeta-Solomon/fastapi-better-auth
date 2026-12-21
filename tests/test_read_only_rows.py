"""A stored record's `payload` and `Session.raw`: read-only mappings that show keys and no value.

Both reach tracebacks, error reporters and a consumer's own log lines, so `repr()` and `str()` of
either, and of its `keys()`, `values()` and `items()`, name the keys and none of the values. Every
value stays readable by key. What a consumer reads them with is pinned here too: `[]`, `get`,
`in`, `len`, iteration, the three views, equality with a `dict` or another mapping, no mutation,
and a copy one level deep. The two differ on purpose in one way. A record's `payload` refuses
pickling and copying with `TypeError`, as the `mappingproxy` it used to be did, and keeps that
type's `.copy()`, `|` and `reversed()`; `Session.raw` pickles and copies, as it always has, and
gains those three. A `Session` pickled by the released 0.9.1 still loads.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import json
import pickle
from collections import ChainMap, OrderedDict, UserDict, defaultdict
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, cast

import pytest
from pydantic import SecretStr

from fastapi_better_auth import Session, StoredSession, StoredUser, User
from fastapi_better_auth._internal.frozen import plain

TOKEN = "made-up-token-for-a-row-6f1d0c94b2"
EMAIL = "row-owner@example.com"
NESTED: dict[str, Any] = {"plugin": "value-inside-a-nested-map"}
FAR_FUTURE = datetime(2999, 1, 1, tzinfo=timezone.utc)


def row() -> dict[str, Any]:
    return {"id": "s1", "userId": "u1", "token": TOKEN, "email": EMAIL, "nested": NESTED}


VALUES = ("s1", "u1", TOKEN, EMAIL, "value-inside-a-nested-map")


def a_record() -> StoredSession:
    return StoredSession(
        token=TOKEN,
        user_id="u1",
        expires_at=FAR_FUTURE,
        payload=row(),
        user=StoredUser(id="u1", payload=row()),
    )


def a_session() -> Session[User]:
    """The unparametrized `Session` a verifier builds: `Session[User]` is a class pickle cannot
    find by name."""
    return Session(user=User(id="u1"), expires_at=None, raw=row())


PAYLOADS: dict[str, Callable[[], Mapping[str, Any]]] = {
    "a stored session's payload": lambda: a_record().payload,
    "a stored user's payload": lambda: StoredUser(id="u1", payload=row()).payload,
}
EVERY: dict[str, Callable[[], Mapping[str, Any]]] = {
    **PAYLOADS,
    "Session.raw": lambda: a_session().raw,
}


@pytest.fixture(params=list(EVERY))
def mapping(request: pytest.FixtureRequest) -> Mapping[str, Any]:
    return EVERY[str(request.param)]()


@pytest.fixture(params=list(PAYLOADS))
def payload(request: pytest.FixtureRequest) -> Mapping[str, Any]:
    return PAYLOADS[str(request.param)]()


# ---------------------------------------------------------------- printed


RENDERINGS: dict[str, Callable[[Mapping[str, Any]], str]] = {
    "repr": repr,
    "str": str,
    "format": "{}".format,
    "repr of keys()": lambda held: repr(held.keys()),
    "repr of values()": lambda held: repr(held.values()),
    "repr of items()": lambda held: repr(held.items()),
}


@pytest.mark.parametrize("rendering", list(RENDERINGS))
def test_printing_it_shows_the_keys_and_no_value(
    mapping: Mapping[str, Any], rendering: str
) -> None:
    shown = RENDERINGS[rendering](mapping)

    assert [value for value in VALUES if value in shown] == []
    assert [key for key in row() if repr(key) not in shown] == []


def test_printing_a_record_shows_no_value_of_its_row() -> None:
    shown = repr(a_record())

    assert [value for value in (TOKEN, EMAIL) if value in shown] == []


VIEWS: dict[str, Callable[[Mapping[str, Any]], object]] = {
    "keys": lambda held: held.keys(),
    "values": lambda held: held.values(),
    "items": lambda held: held.items(),
}


@pytest.mark.parametrize("show", [repr, str], ids=["repr", "str"])
@pytest.mark.parametrize("view", list(VIEWS))
def test_a_view_shows_no_value_and_says_one_is_hidden(
    mapping: Mapping[str, Any], view: str, show: Callable[[object], str]
) -> None:
    shown = show(VIEWS[view](mapping))

    assert [value for value in (TOKEN, EMAIL) if value in shown] == []
    assert "<redacted>" in shown


# ---------------------------------------------------------------- read


def test_every_value_stays_readable(mapping: Mapping[str, Any]) -> None:
    assert mapping["token"] == TOKEN
    assert mapping.get("email") == EMAIL
    assert mapping.get("absent") is None
    assert mapping.get("absent", "default") == "default"
    assert "token" in mapping
    assert "absent" not in mapping
    assert len(mapping) == len(row())
    assert list(mapping) == list(row())
    assert list(mapping.keys()) == list(row().keys())
    assert list(mapping.values()) == list(row().values())
    assert list(mapping.items()) == list(row().items())
    with pytest.raises(KeyError):
        mapping["absent"]


def test_membership_with_an_unhashable_key_raises_as_a_mappingproxy_does(
    mapping: Mapping[str, Any],
) -> None:
    unhashable: object = []

    with pytest.raises(TypeError):
        _ = unhashable in MappingProxyType(row())
    with pytest.raises(TypeError):
        _ = unhashable in mapping


def test_it_compares_by_value(mapping: Mapping[str, Any]) -> None:
    assert mapping == row()
    assert row() == mapping
    assert mapping == EVERY["Session.raw"]()
    assert mapping == EVERY["a stored user's payload"]()
    assert mapping != {**row(), "token": "another"}
    assert {**row(), "token": "another"} != mapping


def test_it_is_a_mapping_and_no_dict(mapping: Mapping[str, Any]) -> None:
    assert isinstance(mapping, Mapping)
    assert not isinstance(mapping, dict)
    with pytest.raises(TypeError):
        hash(mapping)
    with pytest.raises(TypeError):
        json.dumps(mapping)


def test_it_refuses_every_write(mapping: Mapping[str, Any]) -> None:
    written: Any = mapping
    with pytest.raises(TypeError):
        written["token"] = "another"
    with pytest.raises(TypeError):
        del written["token"]
    with pytest.raises(AttributeError):
        written.update({"token": "another"})
    with pytest.raises(AttributeError):
        written.anything = 1
    assert mapping["token"] == TOKEN


def test_it_is_a_copy_one_level_deep() -> None:
    handed = row()
    for build in (
        lambda: StoredUser(id="u1", payload=handed).payload,
        lambda: Session[User](user=User(id="u1"), expires_at=None, raw=handed).raw,
    ):
        held = build()
        handed["late"] = "added after"
        assert "late" not in held
        assert held["nested"] is NESTED
        del handed["late"]


# ---------------------------------------------------------------- dict operations


def test_copy_answers_a_plain_dict(mapping: Mapping[str, Any]) -> None:
    held: Any = mapping

    copied: object = held.copy()

    assert type(copied) is dict
    assert copied == row()


def test_union_with_a_dict_answers_a_plain_dict(mapping: Mapping[str, Any]) -> None:
    held: Any = mapping

    on_the_left = held | {"extra": 1}
    on_the_right = {"extra": 1} | held

    assert (type(on_the_left), type(on_the_right)) == (dict, dict)
    assert on_the_left == {**row(), "extra": 1}
    assert on_the_right == {"extra": 1, **row()}
    with pytest.raises(TypeError):
        _ = held | EVERY["Session.raw"]()


def test_two_record_payloads_union_to_a_plain_dict(payload: Mapping[str, Any]) -> None:
    """As two `mappingproxy`s did: each side is read as the `dict` it holds."""
    held: Any = payload

    joined = held | StoredUser(id="u1", payload={"extra": 1}).payload

    assert type(joined) is dict
    assert joined == {**row(), "extra": 1}


def test_two_raws_do_not_union() -> None:
    held: Any = a_session().raw

    with pytest.raises(TypeError):
        _ = held | a_session().raw


def test_a_raw_does_not_union_with_a_records_payload(payload: Mapping[str, Any]) -> None:
    held: Any = a_session().raw

    with pytest.raises(TypeError):
        _ = held | payload


class DictOnly:
    """A foreign mapping written as `UserDict` is: its `|` reads a `dict` and nothing else."""

    def __init__(self, held: dict[str, Any]) -> None:
        self.held = held

    def items(self) -> list[tuple[str, Any]]:
        return list(self.held.items())

    def __or__(self, other: Any) -> Any:
        if not isinstance(other, dict):
            return NotImplemented
        return DictOnly({**self.held, **other})

    def __ror__(self, other: Any) -> Any:
        if not isinstance(other, dict):
            return NotImplemented
        return DictOnly({**other, **self.held})


OPERANDS: dict[str, Callable[[], Any]] = {
    "a dict": lambda: {"extra": 1},
    "an OrderedDict": lambda: OrderedDict[str, int]({"extra": 1}),
    "a defaultdict": lambda: defaultdict[str, Any](list, {"extra": 1}),
    "a UserDict": lambda: UserDict({"extra": 1}),
    "a ChainMap": lambda: ChainMap({"extra": 1}),
    "a MappingProxyType": lambda: MappingProxyType({"extra": 1}),
    "a list of pairs": lambda: [("extra", 1)],
    "None": lambda: None,
    "a class that reads only a dict": lambda: DictOnly({"extra": 1}),
}
SIDES: dict[str, Callable[[Any, Any], Any]] = {
    "on the left": lambda held, other: held | other,
    "on the right": lambda held, other: other | held,
}


def joined(join: Callable[[], Any]) -> object:
    """The exception's type, or the result's type and its items in order."""
    try:
        result: Any = join()
    except Exception as error:  # noqa: BLE001 - the row compares whatever the join ended in
        return type(error)
    return type(cast("object", result)), list(result.items())


@pytest.mark.parametrize("side", list(SIDES))
@pytest.mark.parametrize("operand", list(OPERANDS))
def test_a_payload_joins_with_a_foreign_operand_as_a_mappingproxy_does(
    payload: Mapping[str, Any], operand: str, side: str
) -> None:
    join = SIDES[side]
    proxy = MappingProxyType(row())

    expected = joined(lambda: join(proxy, OPERANDS[operand]()))
    got = joined(lambda: join(payload, OPERANDS[operand]()))

    assert got == expected


class Keeper:
    """An operand that keeps what it is handed, then adds a key to it."""

    def __or__(self, other: Any) -> Any:
        return self._keep(other)

    def __ror__(self, other: Any) -> Any:
        return self._keep(other)

    def _keep(self, other: Any) -> Any:
        if not isinstance(other, dict):
            return NotImplemented
        other["added"] = 1
        return {}


@pytest.mark.parametrize("side", list(SIDES))
def test_a_union_hands_the_other_operand_a_copy_and_never_the_rows_own_storage(
    payload: Mapping[str, Any], side: str
) -> None:
    _ = SIDES[side](payload, Keeper())

    assert "added" not in payload
    assert payload == row()


class KeeperDict(dict[str, Any]):
    """A `dict` subclass whose own `|` runs first, is handed the other side, and changes it."""

    def __or__(self, other: Any) -> Any:
        return self._keep(other)

    def __ror__(self, other: Any) -> Any:
        return self._keep(other)

    def _keep(self, other: Any) -> Any:
        if not isinstance(other, dict):
            return NotImplemented
        other["added"] = 1
        return {}


@pytest.mark.parametrize("side", list(SIDES))
def test_a_union_with_a_dict_subclass_never_hands_it_the_mappings_own_storage(
    mapping: Mapping[str, Any], side: str
) -> None:
    _ = SIDES[side](mapping, KeeperDict(extra=1))

    assert "added" not in mapping
    assert mapping == row()


def test_it_refuses_an_in_place_union(mapping: Mapping[str, Any]) -> None:
    held: Any = mapping

    with pytest.raises(TypeError):
        held |= {"extra": 1}
    assert mapping == row()


def test_reversed_answers_the_keys_last_first(mapping: Mapping[str, Any]) -> None:
    held: Any = mapping

    assert list(reversed(held)) == list(reversed(list(row())))


def test_each_view_reverses_and_names_a_read_only_mapping_of_the_row(
    mapping: Mapping[str, Any],
) -> None:
    """As a `dict` view does: `reversed()` works on it, and `.mapping` reads the same row."""
    held: Any = mapping
    views: dict[str, Any] = {"keys": held.keys(), "values": held.values(), "items": held.items()}

    assert list(reversed(views["keys"])) == list(reversed(list(row().keys())))
    assert list(reversed(views["values"])) == list(reversed(list(row().values())))
    assert list(reversed(views["items"])) == list(reversed(list(row().items())))
    for view in views.values():
        assert view.mapping == row()
        with pytest.raises(TypeError):
            view.mapping["token"] = "another"


def test_the_key_and_item_views_answer_set_operations(mapping: Mapping[str, Any]) -> None:
    assert mapping.keys() == set(row())
    assert mapping.keys() & {"token", "absent"} == {"token"}
    assert ("token", TOKEN) in mapping.items()
    assert mapping.keys().isdisjoint({"absent"})


# ---------------------------------------------------------------- what pydantic is handed


def test_plain_answers_an_exact_dict_of_each_row(mapping: Mapping[str, Any]) -> None:
    handed = plain(mapping)

    assert type(handed) is dict
    assert handed == row()


PASSED_ON: dict[str, object] = {
    "a dict": row(),
    "a list": [row()],
    "a str": TOKEN,
    "None": None,
    "a mappingproxy": MappingProxyType(row()),
}


@pytest.mark.parametrize("held", list(PASSED_ON))
def test_plain_answers_anything_else_as_it_is(held: str) -> None:
    value = PASSED_ON[held]

    assert plain(value) is value


# ---------------------------------------------------------------- pickling and copying


CLONES: dict[str, Callable[[Any], Any]] = {
    "pickle": lambda held: pickle.loads(pickle.dumps(held)),
    "copy.copy": copy.copy,
    "copy.deepcopy": copy.deepcopy,
}


@pytest.mark.parametrize("clone", list(CLONES))
def test_a_records_payload_refuses_to_be_pickled_or_copied(
    payload: Mapping[str, Any], clone: str
) -> None:
    with pytest.raises(TypeError):
        CLONES[clone](payload)


RECORD_CLONES: dict[str, Callable[[StoredSession], object]] = {
    "pickle": pickle.dumps,
    "copy.deepcopy": copy.deepcopy,
    "dataclasses.asdict": dataclasses.asdict,
}


@pytest.mark.parametrize("clone", list(RECORD_CLONES))
def test_a_record_refuses_what_its_payload_refuses(clone: str) -> None:
    with pytest.raises(TypeError):
        RECORD_CLONES[clone](a_record())


def test_a_record_still_copies_shallowly_and_is_replaced() -> None:
    record = a_record()

    assert copy.copy(record).payload is record.payload
    assert dataclasses.replace(record, user_id="u2").payload == row()


@pytest.mark.parametrize("clone", list(CLONES))
def test_session_raw_pickles_and_copies(clone: str) -> None:
    raw = a_session().raw

    cloned = CLONES[clone](raw)

    assert type(cloned) is type(raw)
    assert cloned == row()
    assert TOKEN not in repr(cloned)


def test_a_session_pickles_back_equal() -> None:
    session = a_session()

    assert pickle.loads(pickle.dumps(session)) == session


PROTOCOLS = range(pickle.HIGHEST_PROTOCOL + 1)
REFUSED_BELOW = 2
"""Protocols 0 and 1 cannot carry a slotted object's state; a dump at either is refused rather
than written without it."""
PICKLED: dict[str, Callable[[], object]] = {
    "a Session": a_session,
    "Session.raw": lambda: a_session().raw,
}


@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize("pickled", list(PICKLED))
def test_a_session_and_its_raw_pickle_from_protocol_2_and_refuse_below(
    pickled: str, protocol: int
) -> None:
    original = PICKLED[pickled]()

    if protocol < REFUSED_BELOW:
        with pytest.raises(TypeError):
            pickle.dumps(original, protocol)
        return
    loaded = pickle.loads(pickle.dumps(original, protocol))
    assert loaded == original
    raw: Mapping[str, Any] = loaded.raw if isinstance(loaded, Session) else loaded
    assert raw["token"] == TOKEN
    assert dict(raw) == row()


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_a_records_payload_refuses_every_protocol(
    payload: Mapping[str, Any], protocol: int
) -> None:
    with pytest.raises(TypeError):
        pickle.dumps(payload, protocol)


@pytest.mark.parametrize("clone", [copy.copy, copy.deepcopy], ids=["copy", "deepcopy"])
def test_a_session_copies(clone: Callable[[Any], Any]) -> None:
    session = a_session()

    copied = clone(session)

    assert copied == session
    assert copied.raw["token"] == TOKEN


# ---------------------------------------------------------------- a session pickled by 0.9.1

PICKLED_TOKEN = "made-up-token-for-a-pickle-0123456789"
PICKLED_BY_0_9_1 = base64.b64decode(
    "gASVwwIAAAAAAACMJGZhc3RhcGlfYmV0dGVyX2F1dGguX2ludGVybmFsLm1vZGVsc5SMB1Nlc3Npb26Uk5QpgZR9"
    "lCiMCF9fZGljdF9flH2UKIwEdXNlcpRoAIwEVXNlcpSTlCmBlH2UKGgFfZQojAJpZJSMAnUxlIwFZW1haWyUjBBz"
    "ZWVkQGV4YW1wbGUuY29tlIwEbmFtZZROjA5lbWFpbF92ZXJpZmllZJROjAVpbWFnZZROjApjcmVhdGVkX2F0lE6M"
    "CnVwZGF0ZWRfYXSUTnWMEl9fcHlkYW50aWNfZXh0cmFfX5ROjBdfX3B5ZGFudGljX2ZpZWxkc19zZXRfX5SPlCho"
    "DWgPkIwUX19weWRhbnRpY19wcml2YXRlX1+UTnVijApleHBpcmVzX2F0lIwIZGF0ZXRpbWWUjAhkYXRldGltZZST"
    "lEMKC7cBAQAAAAAAAJRoG4wIdGltZXpvbmWUk5RoG4wJdGltZWRlbHRhlJOUSwBLAEsAh5RSlIWUUpSGlFKUjAV0"
    "b2tlbpSMDnB5ZGFudGljLnR5cGVzlIwJU2VjcmV0U3RylJOUKYGUfZSMDV9zZWNyZXRfdmFsdWWUjCVtYWRlLXVw"
    "LXRva2VuLWZvci1hLXBpY2tsZS0wMTIzNDU2Nzg5lHNijA9pbXBlcnNvbmF0ZWRfYnmUTmgNjAJzMZSMBmNvb2tp"
    "ZZSMGWJldHRlci1hdXRoLnNlc3Npb25fdG9rZW6UaCwpgZR9lGgvjCltYWRlLXVwLXRva2VuLWZvci1hLXBpY2ts"
    "ZS0wMTIzNDU2Nzg5LnNpZ5RzYoaUjAZvcmlnaW6UTowDcmF3lGgAjAtfUmF3TWFwcGluZ5STlCmBlE59lIwFX2Rh"
    "dGGUfZQoaA1oMowGdXNlcklklGgOaCloMHVzhpRidWgWTmgXj5QoaDpoDWgzaAdoKWgakGgZTnViLg=="
)
"""Protocol 4, made at c708bfc, where `models.py` is byte for byte the v0.9.1 release's: a
cookie-mode `Session` whose `raw` is `{"id": "s1", "userId": "u1", "token": PICKLED_TOKEN}`."""


def test_a_session_pickled_by_0_9_1_still_loads_and_its_raw_still_reads() -> None:
    expected = Session(
        user=User(id="u1", email="seed@example.com"),
        expires_at=FAR_FUTURE,
        token=SecretStr(PICKLED_TOKEN),
        id="s1",
        cookie=("better-auth.session_token", SecretStr(PICKLED_TOKEN + ".sig")),
        raw={"id": "s1", "userId": "u1", "token": PICKLED_TOKEN},
    )

    loaded = pickle.loads(PICKLED_BY_0_9_1)

    assert loaded == expected
    assert type(loaded.raw) is type(expected.raw)
    assert loaded.raw["token"] == PICKLED_TOKEN
    assert dict(loaded.raw) == {"id": "s1", "userId": "u1", "token": PICKLED_TOKEN}
    assert PICKLED_TOKEN not in repr(loaded.raw)
