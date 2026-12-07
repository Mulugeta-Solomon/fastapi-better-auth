"""The instrument reads what a reporter writes: a method's `self`, and every carrier it names.

`tests/refusal_frames.py` is the instrument behind D-094; `test_refusal_frames_cookie.py` proves
the one walk from hand-made exceptions. This file proves what the walk reads as a value. A miss
here is the defect - every assertion that rests on `holding` would pass while the promise is
broken - so each case plants the credential in one carrier and asserts it is found, by name.

`self` is a frame local like any other: a reporter that captures locals serializes it. An object
whose attribute carries the credential is found as its method's `self`, and the same object passed
in `ignore` is not, which is how a row puts a test fake or an operator's object out of scope.

Each carrier the walk reads is proved four ways: the credential in it is found; a `SecretStr` in
it is not a hit; an object in it passed in `ignore` is not a hit; and it counts as one level of
depth per container, found at the limit and not one past it. Each is also proved with a needle
that is not a token at all - a plain email in a pydantic model, a dataclass or a mapping - because
the refusals that must not hold a user's details are walked with the same instrument.

`TestKnownLimits` pins what the walk does not read, by name, so that the next reader sees a limit
and not a promise.
"""

from __future__ import annotations

import asyncio
import collections
import functools
import types
import weakref
from collections.abc import Callable, Generator, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

import pytest
from pydantic import BaseModel, SecretStr

from tests.refusal_frames import MAX_DEPTH, TOKEN, Opaque, buried, holding, reaches

FILE = "test_refusal_frames_carriers.py"
INNER = f"{FILE}:_refuse.inner"
"""The one holder each carrier case expects: the frame local that holds the carrier."""

EMAIL = "someone@example.com"
"""A user's detail rather than a credential: nothing about it looks like a token."""

ABSENT = "a needle on no traceback here"


def _leaky(session_token: str) -> None:
    raise ValueError("first")


def _leaked() -> ValueError:
    """A `ValueError` whose own traceback holds `TOKEN` in `_leaky`'s frame, and nothing else."""
    try:
        _leaky(TOKEN)
    except ValueError as caught:
        return caught
    raise AssertionError("_leaky did not raise")  # pragma: no cover


LEAKY = f"{FILE}:_leaky.session_token"


# ---------------------------------------------------------------- `self`


class Keeper:
    """An object that keeps the credential in an attribute, and refuses from a method."""

    def __init__(self, held: object) -> None:
        self.held = held

    def refuse(self) -> None:
        raise ValueError("refused")


class KeptFailure(ValueError):
    """An exception that carries the credential as an attribute and raises from its own method."""

    held: object = None

    def refuse(self) -> None:
        raise RuntimeError("refused")


class TestSelf:
    def test_an_object_carrying_the_credential_is_found_as_its_method_s_self(self) -> None:
        with pytest.raises(ValueError) as caught:
            Keeper(TOKEN).refuse()

        assert holding(caught.value, TOKEN) == [f"{FILE}:refuse.self"]

    def test_the_same_object_passed_in_ignore_is_not_found(self) -> None:
        """The precondition is the exact list: this test's own `keeper` local is on the traceback
        too, and `ignore` takes the one object, so both entries go together."""
        keeper = Keeper(TOKEN)

        with pytest.raises(ValueError) as caught:
            keeper.refuse()

        own_local = f"{FILE}:test_the_same_object_passed_in_ignore_is_not_found.keeper"
        assert holding(caught.value, TOKEN) == [f"{FILE}:refuse.self", own_local]
        assert holding(caught.value, TOKEN, ignore=[keeper]) == []

    def test_a_self_that_is_deeper_than_the_limit_is_not_found(self) -> None:
        """`self` counts as the frame local, depth zero, exactly as any other local does."""
        with pytest.raises(ValueError) as caught:
            Keeper(buried(TOKEN, MAX_DEPTH - 1)).refuse()
        with pytest.raises(ValueError) as beyond:
            Keeper(buried(TOKEN, MAX_DEPTH)).refuse()

        assert holding(caught.value, TOKEN) == [f"{FILE}:refuse.self"]
        assert holding(beyond.value, TOKEN) == []

    def test_an_exception_that_is_the_self_of_a_frame_is_checked_and_still_followed(self) -> None:
        """The failure is `self` in `refuse`, so it is a hit there as a value; it is also entered,
        as a hit under its type's name, and its own traceback is followed to `_leaky`. Passed in
        `ignore`, it is no hit as a value anywhere, and its traceback is still followed."""
        failure = KeptFailure("refused")
        failure.held = TOKEN
        failure.__context__ = _leaked()

        with pytest.raises(RuntimeError) as caught:
            failure.refuse()

        own_local = (
            f"{FILE}:test_an_exception_that_is_the_self_of_a_frame_is_checked_and_still_followed"
            ".failure"
        )
        assert holding(caught.value, TOKEN) == sorted(
            ["(raised):KeptFailure", f"{FILE}:refuse.self", own_local, LEAKY]
        )
        assert holding(caught.value, TOKEN, ignore=[failure]) == [LEAKY]


# ---------------------------------------------------------------- the carriers


def _refuse(inner: object) -> None:
    raise RuntimeError("refused")


def _call(*args: object, **kwargs: object) -> None:
    """A partial's function that keeps nothing itself."""


class _Calling:
    """A callable that keeps `held`: a partial's function, carrying the credential itself."""

    def __init__(self, held: object) -> None:
        self.held = held

    def __call__(self) -> None:
        return None


class _Key:
    """Hashes by identity whatever it holds, so that anything can key a dict."""

    def __init__(self, held: object) -> None:
        self.held = held


class _Slotted:
    __slots__ = ("kept",)


class _SlottedWithSlots(_Slotted):
    """Slots of its own as well: the base class's slot is not in `type(value).__slots__`."""

    __slots__ = ("other",)


class _SlottedWithDict(_Slotted):
    """No `__slots__` of its own, so it has a `__dict__` beside its base class's slot."""

    other: str = ""


def _with_slots(held: object) -> object:
    carrier = _SlottedWithSlots()
    carrier.kept = held
    carrier.other = "beside"
    return carrier


def _with_dict(held: object) -> object:
    carrier = _SlottedWithDict()
    carrier.kept = held
    carrier.other = "beside"
    return carrier


class _Private:
    """A private slot: stored under the mangled name `_Private__kept`."""

    __slots__ = ("__kept",)

    def __init__(self, held: object) -> None:
        self.__kept = held


class _Single:
    """`__slots__` as one bare string, which names one slot and is not a list of letters."""

    __slots__ = "kept"  # noqa: PLC0205 - the legal shape under test, which code elsewhere may use

    def __init__(self, held: object) -> None:
        self.kept = held


@dataclass(frozen=True)
class Carrier:
    """How to put `held` in one carrier, and how many levels below the carrier it then sits."""

    build: Callable[[object], object]
    levels: int


def _done_future(held: object) -> asyncio.Future[object]:
    """A future of a loop already closed, finished with `held` as its result."""
    loop = asyncio.new_event_loop()
    try:
        future: asyncio.Future[object] = loop.create_future()
        future.set_result(held)
        return future
    finally:
        loop.close()


async def _answered(held: object) -> object:
    return held


def _done_task(held: object) -> asyncio.Task[object]:
    """A task run to its end on a loop already closed, its result `held`."""
    loop = asyncio.new_event_loop()
    try:
        task = loop.create_task(_answered(held))
        loop.run_until_complete(task)
        return task
    finally:
        loop.close()


CARRIERS: dict[str, Carrier] = {
    "a done future's result": Carrier(_done_future, 1),
    "a done task's result": Carrier(_done_task, 1),
    "a deque": Carrier(lambda held: collections.deque([held]), 1),
    "a dict's keys view": Carrier(lambda held: {_Key(held): 0}.keys(), 2),
    "a dict's values view": Carrier(lambda held: {"kept": held}.values(), 1),
    "a dict's items view": Carrier(lambda held: {"kept": held}.items(), 2),
    "a partial's positional argument": Carrier(lambda held: functools.partial(_call, held), 1),
    "a partial's keyword argument": Carrier(lambda held: functools.partial(_call, kept=held), 1),
    "a partial's function": Carrier(lambda held: functools.partial(_Calling(held)), 2),
    "a base class's slot under a subclass's slots": Carrier(_with_slots, 1),
    "a base class's slot beside a subclass's dict": Carrier(_with_dict, 1),
    "a private slot": Carrier(_Private, 1),
    "a slot named by a bare string": Carrier(_Single, 1),
    "a bound method's object": Carrier(lambda held: Keeper(held).refuse, 2),
    "a builtin's bound method's object": Carrier(lambda held: [held].append, 2),
}
"""Every carrier the walk reads beyond a list, a tuple, a set, a mapping and an attribute.

A dict's keys view keys a `_Key`, which hashes by identity whatever it holds: one level for the
view and one for the key. An items view is a view of tuples, so the same."""


class Profile(BaseModel):
    email: str


@dataclass
class Account:
    email: str


SHAPES: dict[str, Callable[[], object]] = {
    "a pydantic model field": lambda: Profile(email=EMAIL),
    "a dataclass field": lambda: Account(email=EMAIL),
    "a mapping value": lambda: {"email": EMAIL},
}
"""Where a user's details sit in this library: a parsed model, a record, a mapping."""


class TestCarriers:
    @pytest.mark.parametrize("name", CARRIERS)
    def test_the_credential_in_it_is_found(self, name: str) -> None:
        with pytest.raises(RuntimeError) as caught:
            _refuse(CARRIERS[name].build(TOKEN))

        assert holding(caught.value, TOKEN) == [INNER]

    @pytest.mark.parametrize("name", CARRIERS)
    def test_a_secret_str_in_it_is_not_a_hit(self, name: str) -> None:
        """The precondition is the same carrier with a bare `str`, found."""
        with pytest.raises(RuntimeError) as bare:
            _refuse(CARRIERS[name].build(TOKEN))
        with pytest.raises(RuntimeError) as masked:
            _refuse(CARRIERS[name].build(SecretStr(TOKEN)))

        assert holding(bare.value, TOKEN) == [INNER]
        assert holding(masked.value, TOKEN) == []

    @pytest.mark.parametrize("name", CARRIERS)
    def test_an_ignored_object_in_it_is_not_a_hit(self, name: str) -> None:
        """This test's own `held` local is on the traceback too, so the precondition names both."""
        held = Opaque(TOKEN)

        with pytest.raises(RuntimeError) as caught:
            _refuse(CARRIERS[name].build(held))

        own_local = f"{FILE}:test_an_ignored_object_in_it_is_not_a_hit.held"
        assert holding(caught.value, TOKEN) == [INNER, own_local]
        assert holding(caught.value, TOKEN, ignore=[held]) == []

    @pytest.mark.parametrize("name", CARRIERS)
    def test_it_counts_as_one_level_of_depth_per_container(self, name: str) -> None:
        carrier = CARRIERS[name]
        within = MAX_DEPTH - carrier.levels

        with pytest.raises(RuntimeError) as caught:
            _refuse(carrier.build(buried(TOKEN, within)))
        with pytest.raises(RuntimeError) as beyond:
            _refuse(carrier.build(buried(TOKEN, within + 1)))

        assert holding(caught.value, TOKEN) == [INNER]
        assert holding(beyond.value, TOKEN) == []

    @pytest.mark.parametrize("shape", SHAPES)
    @pytest.mark.parametrize("name", CARRIERS)
    def test_a_user_s_plain_detail_in_it_is_found(self, name: str, shape: str) -> None:
        """The needle need not look like a token: an email in a user's shape, in the carrier."""
        with pytest.raises(RuntimeError) as caught:
            _refuse(CARRIERS[name].build(SHAPES[shape]()))

        assert holding(caught.value, EMAIL) == [INNER]


# ---------------------------------------------------------------- a future's outcome

_LOG_TRACEBACK = vars(asyncio.Future)["_log_traceback"]
"""Whether asyncio would still report a future's exception as never retrieved."""


def _failed_future(error: BaseException) -> asyncio.Future[object]:
    loop = asyncio.new_event_loop()
    try:
        future: asyncio.Future[object] = loop.create_future()
        future.set_exception(error)
        return future
    finally:
        loop.close()


def _unfinished_future() -> tuple[asyncio.AbstractEventLoop, asyncio.Future[object]]:
    """A pending future and its loop, open: the caller closes it."""
    loop = asyncio.new_event_loop()
    return loop, loop.create_future()


_PROXIED: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[object]]] = []
"""The futures a proxy points at, held here so that a test's frame holds the proxy and nothing else:
a `weakref.proxy` does not keep its referent alive, and a future a test also held as a local would
be found there instead."""

FUTURE_KINDS = ("pending", "finished with a result", "finished with an exception")


def _proxy_to_future(kind: str) -> asyncio.Future[object]:
    """A `weakref.proxy` to a future of `kind`, its referent and loop kept in `_PROXIED`."""
    loop = asyncio.new_event_loop()
    future: asyncio.Future[object] = loop.create_future()
    if kind == "finished with a result":
        future.set_result(Opaque(TOKEN))
    elif kind == "finished with an exception":
        future.set_exception(LookupError(Opaque(TOKEN)))
    _PROXIED.append((loop, future))
    return weakref.proxy(future)


@pytest.fixture(autouse=True)
def _release_proxied() -> Iterator[None]:
    yield
    for loop, future in _PROXIED:
        if future.done() and not future.cancelled():
            future.exception()  # retrieved here, so asyncio reports nothing when it is collected
        loop.close()
    _PROXIED.clear()


class TestAFuture:
    """A finished `asyncio.Future` or `Task` keeps its result, or its exception, in C-level
    storage that is neither a `__dict__` nor a slot: the hand-off a shipped store awaits a database
    call through is one, and its result is the rows. The result is read as a value; the exception
    is read as a value and, when the future is a frame local, entered through its traceback, as
    an exception local is. A pending or cancelled future has nothing to read, and reading one
    neither raises nor cancels it; reading a failed one does not mark its exception retrieved."""

    def test_an_exception_it_holds_is_entered_through_its_traceback(self) -> None:
        """The exception's text is "first": only its own traceback holds the credential."""
        future = _failed_future(_leaked())

        with pytest.raises(RuntimeError) as caught:
            _refuse(future)

        found = holding(caught.value, TOKEN)
        still_unretrieved = _LOG_TRACEBACK.__get__(future)
        future.exception()  # retrieved here, so asyncio reports nothing when it is collected
        assert (found, still_unretrieved) == ([LEAKY], True)

    def test_an_exception_it_holds_is_read_as_a_value(self) -> None:
        """Read where the future is a value (`_refuse.inner`, the test's own `future`), and, the
        future being a frame local, entered: the exception is then a hit under its own type."""
        future = _failed_future(LookupError(Opaque(TOKEN)))

        with pytest.raises(RuntimeError) as caught:
            _refuse(future)

        found = holding(caught.value, TOKEN)
        future.exception()  # as above
        own_local = f"{FILE}:test_an_exception_it_holds_is_read_as_a_value.future"
        assert found == ["(raised):LookupError", INNER, own_local]

    def test_a_pending_one_has_nothing_to_read_and_is_left_pending(self) -> None:
        """Once it has a result, the same future is found: the precondition, after the read."""
        loop, future = _unfinished_future()
        try:
            with pytest.raises(RuntimeError) as caught:
                _refuse(future)

            before = holding(caught.value, TOKEN)
            left = (future.done(), future.cancelled())
            future.set_result(Opaque(TOKEN))
            after = holding(caught.value, TOKEN)
        finally:
            loop.close()

        own_local = f"{FILE}:test_a_pending_one_has_nothing_to_read_and_is_left_pending.future"
        assert (before, left, after) == ([], (False, False), [INNER, own_local])

    def test_a_cancelled_one_has_nothing_to_read(self) -> None:
        loop, future = _unfinished_future()
        try:
            future.cancel()
            with pytest.raises(RuntimeError) as caught:
                _refuse(future)
        finally:
            loop.close()

        assert holding(caught.value, TOKEN) == []
        assert future.cancelled()

    @pytest.mark.parametrize("kind", FUTURE_KINDS)
    def test_a_weak_proxy_to_one_as_a_frame_local_is_walked_and_not_read(self, kind: str) -> None:
        """`isinstance` sees the future's class through the proxy, but the C-level descriptors
        refuse a proxy with `TypeError`: the walk must answer, and read nothing through it."""
        with pytest.raises(RuntimeError) as caught:
            _refuse(_proxy_to_future(kind))

        assert holding(caught.value, TOKEN) == []

    @pytest.mark.parametrize("kind", FUTURE_KINDS)
    def test_a_weak_proxy_to_one_as_a_value_is_read_without_raising(self, kind: str) -> None:
        assert reaches(_proxy_to_future(kind), TOKEN) is False


# ------------------------------------------------------------ a container that is also an object


class _DequeAttr(collections.deque[object]):
    def __init__(self, held: object) -> None:
        super().__init__()
        self.kept = held


class _DequeSlot(collections.deque[object]):
    __slots__ = ("kept",)

    def __init__(self, held: object) -> None:
        super().__init__()
        self.kept = held


class _DictAttr(dict[str, object]):
    def __init__(self, held: object) -> None:
        super().__init__()
        self.kept = held


class _DictSlot(dict[str, object]):
    __slots__ = ("kept",)

    def __init__(self, held: object) -> None:
        super().__init__()
        self.kept = held


class _ListAttr(list[object]):
    def __init__(self, held: object) -> None:
        super().__init__()
        self.kept = held


class _ListSlot(list[object]):
    __slots__ = ("kept",)

    def __init__(self, held: object) -> None:
        super().__init__()
        self.kept = held


class _SetAttr(set[object]):
    def __init__(self, held: object) -> None:
        super().__init__()
        self.kept = held


class _SetSlot(set[object]):
    __slots__ = ("kept",)

    def __init__(self, held: object) -> None:
        super().__init__()
        self.kept = held


class _FrozensetAttr(frozenset[object]):
    kept: object = None


class _FrozensetSlot(frozenset[object]):
    __slots__ = ("kept",)


class _TupleAttr(tuple[object, ...]):
    """A `tuple` subclass cannot declare a non-empty `__slots__`, so it has the attribute only."""

    kept: object = None


def _frozenset_attr(held: object) -> object:
    made = _FrozensetAttr()
    made.kept = held
    return made


def _frozenset_slot(held: object) -> object:
    made = _FrozensetSlot()
    made.kept = held
    return made


def _tuple_attr(held: object) -> object:
    made = _TupleAttr()
    made.kept = held
    return made


class _MappingAttr(Mapping[str, object]):
    """An empty mapping that keeps something beside its entries."""

    def __init__(self, held: object) -> None:
        self.kept = held

    def __getitem__(self, key: str) -> object:
        raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


class _MappingSlot(Mapping[str, object]):
    __slots__ = ("kept",)

    def __init__(self, held: object) -> None:
        self.kept = held

    def __getitem__(self, key: str) -> object:
        raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


CONTAINER_SUBCLASSES: dict[str, Callable[[object], object]] = {
    "a deque subclass, on an attribute": _DequeAttr,
    "a deque subclass, in a slot": _DequeSlot,
    "a dict subclass, on an attribute": _DictAttr,
    "a dict subclass, in a slot": _DictSlot,
    "a list subclass, on an attribute": _ListAttr,
    "a list subclass, in a slot": _ListSlot,
    "a set subclass, on an attribute": _SetAttr,
    "a set subclass, in a slot": _SetSlot,
    "a frozenset subclass, on an attribute": _frozenset_attr,
    "a frozenset subclass, in a slot": _frozenset_slot,
    "a tuple subclass, on an attribute": _tuple_attr,
    "a Mapping subclass, on an attribute": _MappingAttr,
    "a Mapping subclass, in a slot": _MappingSlot,
}
"""Each container, empty, with `held` kept on the object itself rather than among its entries."""


class TestAContainerIsAlsoAnObject:
    """A container's own `__dict__` and slots are read as well as its entries: a reporter's
    `repr` of a subclass may show either, and the walk must not stop at the entries."""

    @pytest.mark.parametrize("name", CONTAINER_SUBCLASSES)
    def test_what_it_keeps_beside_its_entries_is_found(self, name: str) -> None:
        with pytest.raises(RuntimeError) as caught:
            _refuse(CONTAINER_SUBCLASSES[name](TOKEN))

        assert holding(caught.value, TOKEN) == [INNER]

    @pytest.mark.parametrize("name", CONTAINER_SUBCLASSES)
    def test_a_user_s_plain_detail_it_keeps_is_found(self, name: str) -> None:
        with pytest.raises(RuntimeError) as caught:
            _refuse(CONTAINER_SUBCLASSES[name](Profile(email=EMAIL)))

        assert holding(caught.value, EMAIL) == [INNER]


# ------------------------------------------------------------ a `__dict__` property


def _property_raises(self: object) -> dict[str, Any]:
    raise RuntimeError("the `__dict__` property ran")


def _property_misses(self: object) -> dict[str, Any]:
    raise AttributeError("the `__dict__` property ran")


def _property_answers_another(self: object) -> dict[str, Any]:
    return {}


DICT_PROPERTIES: dict[str, Callable[[object], dict[str, Any]]] = {
    "one that raises RuntimeError": _property_raises,
    "one that raises AttributeError": _property_misses,
    "one that answers another dict": _property_answers_another,
}
"""A class-level `__dict__` property: none of them is the instance's real storage."""

STORED_BASES: dict[str, type] = {
    "a plain object": object,
    "a dict subclass": dict,
    "a list subclass": list,
    "a deque subclass": collections.deque,
}

ENTRY_SETTERS: dict[str, Callable[[Any, object], None]] = {
    "a dict subclass": lambda made, held: made.__setitem__("kept", held),
    "a list subclass": lambda made, held: made.append(held),
    "a deque subclass": lambda made, held: made.append(held),
}
"""How to put `held` among the entries of each container base above."""


def _with_property(base: type, answer: Callable[[object], dict[str, Any]]) -> Any:
    """An instance of a class with a `__dict__` property and one slot, over a base that stored it.

    The instance's own dict comes from `Stored`, a class with no property: the subclass adds the
    property and a slot. Python 3.10 and 3.13 both let `made.attribute = ...` through, and it
    lands in that dict: assignment does not go through the property.
    """
    stored = type("Stored", (base,), {})
    hidden = type("Hidden", (stored,), {"__slots__": ("slot",), "__dict__": property(answer)})
    return hidden()


class TestADictPropertyIsNeverRun:
    """A class may declare `__dict__` as a property. The walk reads the dict the instance really
    has, and never runs that property: a property is not read, and one that raises, that raises
    `AttributeError` or that answers another dict must not hide what the object keeps."""

    @pytest.mark.parametrize("answer", DICT_PROPERTIES)
    @pytest.mark.parametrize("base", ENTRY_SETTERS)
    def test_the_credential_among_its_entries_is_found(self, base: str, answer: str) -> None:
        made = _with_property(STORED_BASES[base], DICT_PROPERTIES[answer])
        assert reaches(made, TOKEN) is False

        ENTRY_SETTERS[base](made, TOKEN)

        assert reaches(made, TOKEN) is True

    @pytest.mark.parametrize("answer", DICT_PROPERTIES)
    @pytest.mark.parametrize("base", STORED_BASES)
    def test_the_credential_in_its_slot_is_found(self, base: str, answer: str) -> None:
        made = _with_property(STORED_BASES[base], DICT_PROPERTIES[answer])
        assert reaches(made, TOKEN) is False

        made.slot = TOKEN

        assert reaches(made, TOKEN) is True

    @pytest.mark.parametrize("answer", DICT_PROPERTIES)
    @pytest.mark.parametrize("base", STORED_BASES)
    def test_the_credential_on_a_real_instance_attribute_is_found(
        self, base: str, answer: str
    ) -> None:
        made = _with_property(STORED_BASES[base], DICT_PROPERTIES[answer])
        assert reaches(made, TOKEN) is False

        made.attribute = TOKEN

        assert reaches(made, TOKEN) is True


class TestAnInstanceDictInAnyCLevelDescriptor:
    """An instance dict is read whether its class stores it in a getset descriptor (a plain class,
    a function) or in a member descriptor (`SimpleNamespace`), and a bound method gives up the
    attributes of the function it wraps, as it did when `hasattr` forwarded to them."""

    def test_a_simple_namespace_attribute_is_found(self) -> None:
        made = types.SimpleNamespace(other="beside")
        assert reaches(made, TOKEN) is False

        made.kept = TOKEN

        assert reaches(made, TOKEN) is True

    def test_a_function_attribute_is_found(self) -> None:
        """Already green before: a function's `__dict__` is a getset descriptor."""

        def plain() -> None:
            return None

        assert reaches(plain, TOKEN) is False

        plain.kept = TOKEN  # pyright: ignore[reportFunctionMemberAccess]

        assert reaches(plain, TOKEN) is True

    def test_a_bound_method_s_function_attribute_is_found(self) -> None:
        class Plain:
            def method(self) -> None:
                return None

        made = Plain()
        assert reaches(made.method, TOKEN) is False

        Plain.method.kept = TOKEN  # pyright: ignore[reportFunctionMemberAccess]

        assert reaches(made.method, TOKEN) is True

    def test_a_builtin_bound_method_gives_up_only_its_object(self) -> None:
        assert reaches([TOKEN].append, TOKEN) is True
        assert reaches([EMAIL].append, TOKEN) is False


def _fixed_text(self: object) -> str:
    return "refused"


def _token_text(self: object) -> str:
    return TOKEN


def _failure_with(answer: Callable[[object], dict[str, Any]], text: Callable[[object], str]) -> Any:
    """An exception class with a `__dict__` property. `BaseException` stores the real dict, so
    the subclass's property sits over storage that exists."""
    return type("HiddenFailure", (ValueError,), {"__dict__": property(answer), "__str__": text})


class TestAnExceptionWithADictProperty:
    """An exception's `args`, its text and its instance attributes are read whatever its class
    declares `__dict__` to be. `__str__` is fixed in the first and the third, so that the text
    does not show what is under test: the text is read before the rest."""

    @pytest.mark.parametrize("answer", DICT_PROPERTIES)
    def test_its_args_are_read(self, answer: str) -> None:
        failure = _failure_with(DICT_PROPERTIES[answer], _fixed_text)(Opaque(TOKEN))

        assert reaches(failure, TOKEN) is True

    @pytest.mark.parametrize("answer", DICT_PROPERTIES)
    def test_its_text_is_read_and_nothing_else_ends_the_walk(self, answer: str) -> None:
        failure = _failure_with(DICT_PROPERTIES[answer], _token_text)()
        quiet = _failure_with(DICT_PROPERTIES[answer], _fixed_text)()

        assert reaches(failure, TOKEN) is True
        assert reaches(quiet, TOKEN) is False

    @pytest.mark.parametrize("answer", DICT_PROPERTIES)
    def test_its_real_instance_attributes_are_read(self, answer: str) -> None:
        failure = _failure_with(DICT_PROPERTIES[answer], _fixed_text)("refused")
        assert reaches(failure, TOKEN) is False

        failure.attribute = TOKEN

        assert reaches(failure, TOKEN) is True


class TestMemoryview:
    """A `memoryview` is compared like the bytes it shows. It holds no object, so a `SecretStr`
    cannot sit inside one; it is put out of scope by passing the view itself in `ignore`."""

    def test_the_credential_it_shows_is_found(self) -> None:
        with pytest.raises(RuntimeError) as caught:
            _refuse(memoryview(TOKEN.encode()))

        assert holding(caught.value, TOKEN) == [INNER]

    def test_a_user_s_plain_detail_it_shows_is_found(self) -> None:
        with pytest.raises(RuntimeError) as caught:
            _refuse(memoryview(bytearray(EMAIL.encode())))

        assert holding(caught.value, EMAIL) == [INNER]

    def test_an_ignored_view_is_not_a_hit(self) -> None:
        view = memoryview(TOKEN.encode())

        with pytest.raises(RuntimeError) as caught:
            _refuse(view)

        own_local = f"{FILE}:test_an_ignored_view_is_not_a_hit.view"
        assert holding(caught.value, TOKEN) == [INNER, own_local]
        assert holding(caught.value, TOKEN, ignore=[view]) == []

    def test_it_is_read_at_the_depth_limit_and_not_one_past_it(self) -> None:
        def nested(depth: int) -> object:
            held: object = memoryview(TOKEN.encode())
            for _ in range(depth):
                held = [held]
            return held

        with pytest.raises(RuntimeError) as caught:
            _refuse(nested(MAX_DEPTH))
        with pytest.raises(RuntimeError) as beyond:
            _refuse(nested(MAX_DEPTH + 1))

        assert holding(caught.value, TOKEN) == [INNER]
        assert holding(beyond.value, TOKEN) == []

    def test_a_released_view_shows_nothing_and_ends_nothing(self) -> None:
        """Reading a released view raises; the walk treats it as showing no bytes."""
        view = memoryview(TOKEN.encode())
        view.release()

        with pytest.raises(RuntimeError) as caught:
            _refuse([view, TOKEN])

        assert holding(caught.value, TOKEN) == [INNER]


# ---------------------------------------------------------------- an object met twice


def _two(deep: object, shallow: object) -> None:
    raise RuntimeError("refused")


def _deep_then_shallow(lists: int = MAX_DEPTH) -> tuple[object, object]:
    """One `Opaque` holding `TOKEN`, first `lists` lists down, then bare: the same object."""
    held = Opaque(TOKEN)
    deep: object = held
    for _ in range(lists):
        deep = [deep]
    return deep, held


class TestAnObjectMetTwice:
    def test_one_met_past_the_limit_is_still_found_where_it_is_within_it(self) -> None:
        """The walk does not search an object again at a depth it already searched it at, or a
        deeper one. Met first with no room left (`_two.deep`), the object is searched again
        where it has room (`_two.shallow`), in the same `holding` call. A plain visited set
        would skip it there and report nothing."""
        with pytest.raises(RuntimeError) as caught:
            _two(*_deep_then_shallow())

        assert holding(caught.value, TOKEN) == [f"{FILE}:_two.shallow"]

    def test_one_met_past_the_limit_and_then_within_it_in_one_local_is_found(self) -> None:
        """The same, inside one value: the object sits `MAX_DEPTH` levels down the first item,
        searched there with no room left, and one level down as the second item."""
        with pytest.raises(RuntimeError) as caught:
            _refuse(list(_deep_then_shallow(MAX_DEPTH - 1)))

        assert holding(caught.value, TOKEN) == [INNER]

    def test_one_inside_an_ignored_object_is_still_found_where_it_is_not(self) -> None:
        """Reached first only through an object passed in `ignore`, so never searched there; the
        same object held bare in the next local is searched and found."""
        cover = [Opaque(TOKEN)]

        with pytest.raises(RuntimeError) as caught:
            _two(cover, cover[0])

        assert holding(caught.value, TOKEN, ignore=[cover]) == [f"{FILE}:_two.shallow"]

    def test_a_second_call_with_another_needle_is_not_answered_from_the_first(self) -> None:
        """What one call searched without a hit says nothing about another needle. The absent
        needle is a module constant, so no local of this frame (pytest's rewritten asserts keep
        their operands in locals) holds it."""
        with pytest.raises(RuntimeError) as caught:
            _refuse([Opaque(TOKEN)])

        absent = holding(caught.value, ABSENT)
        present = holding(caught.value, TOKEN)

        assert (absent, present) == ([], [INNER])

    def test_a_second_call_with_another_ignore_is_not_answered_from_the_first(self) -> None:
        """What one call searched without a hit, with an object out of scope, says nothing about
        a call where that object is in scope, and the other way round."""
        held = Opaque(TOKEN)

        with pytest.raises(RuntimeError) as caught:
            _refuse([held])

        own = f"{FILE}:test_a_second_call_with_another_ignore_is_not_answered_from_the_first.held"
        assert holding(caught.value, TOKEN, ignore=[held]) == []
        assert holding(caught.value, TOKEN) == [INNER, own]
        assert holding(caught.value, TOKEN, ignore=[held]) == []


# ---------------------------------------------------------------- `reaches`, on one object


class TestReaches:
    """`reaches` reads one object by the rule `holding` applies to each local, with its own
    `ignore`. The needles are module constants, as in the memo tests above."""

    def test_an_object_that_carries_the_credential_only_in_an_inner_object_is_reached(self) -> None:
        outer = [Opaque(TOKEN)]

        assert reaches(outer, TOKEN) is True

    def test_the_inner_object_passed_in_ignore_is_not_reached(self) -> None:
        inner = Opaque(TOKEN)
        outer = [inner]

        assert reaches(outer, TOKEN) is True
        assert reaches(outer, TOKEN, ignore=[inner]) is False

    def test_some_other_object_passed_in_ignore_changes_nothing(self) -> None:
        inner = Opaque(TOKEN)
        outer = [inner]
        other = Opaque(TOKEN)

        assert reaches(outer, TOKEN, ignore=[other]) is True

    def test_a_second_call_with_another_needle_is_not_answered_from_the_first(self) -> None:
        """What one call searched without a hit says nothing about another needle: the memo of a
        call is its own."""
        outer = [Opaque(TOKEN)]

        assert (reaches(outer, ABSENT), reaches(outer, TOKEN)) == (False, True)

    def test_a_second_call_with_another_ignore_is_not_answered_from_the_first(self) -> None:
        """The same pair, the second call under another `ignore`: what the first searched with
        the inner object out of scope says nothing about a call where it is in scope."""
        inner = Opaque(TOKEN)
        outer = [inner]

        assert reaches(outer, ABSENT, ignore=[inner]) is False
        assert reaches(outer, TOKEN, ignore=[inner]) is False
        assert reaches(outer, TOKEN) is True
        assert reaches(outer, ABSENT) is False
        assert reaches(outer, TOKEN, ignore=[inner]) is False


# ---------------------------------------------------------------- what is not read


def _closing_over(held: object) -> Callable[[], object]:
    return lambda: held


def _kept_by(kept: object) -> Generator[None, None, None]:
    yield None


class _Pause:
    def __await__(self) -> Generator[None, None, None]:
        yield None


async def _paused(kept: object) -> None:
    await _Pause()


class TestKnownLimits:
    """Not read, on purpose; each case pins the limit, so a change to it is a decision.

    No reporter's `repr` shows a closure cell, a suspended frame's locals, or what a weak
    reference points to. Measured on this
    package's starting commit, reading both found nothing in any library frame across the unit
    suite and added about 1.5 s to the files that use `holding` (`tests/refusal_frames.py` says
    more). A credential kept in one of these is not found by `holding`.
    """

    def test_a_known_limit_a_closure_cell_is_not_read(self) -> None:
        with pytest.raises(RuntimeError) as caught:
            _refuse(_closing_over(TOKEN))

        assert holding(caught.value, TOKEN) == []

    def test_a_known_limit_a_suspended_generator_s_local_is_not_read(self) -> None:
        generator = _kept_by(TOKEN)
        next(generator)

        with pytest.raises(RuntimeError) as caught:
            _refuse(generator)

        assert holding(caught.value, TOKEN) == []
        generator.close()

    def test_a_known_limit_a_suspended_coroutine_s_local_is_not_read(self) -> None:
        coroutine = _paused(TOKEN)
        coroutine.send(None)

        with pytest.raises(RuntimeError) as caught:
            _refuse(coroutine)

        assert holding(caught.value, TOKEN) == []
        coroutine.close()

    def test_a_known_limit_a_future_s_callbacks_and_cancel_message_are_not_read(self) -> None:
        """A future's `repr` shows neither. A pending future's done callback, and the message a
        cancelled one was cancelled with, are not read; the `CancelledError` that message is
        raised in, once awaited, is an exception like any other and is read."""
        loop, waiting = _unfinished_future()
        other, cancelled = _unfinished_future()
        try:
            waiting.add_done_callback(functools.partial(_call, Opaque(TOKEN)))
            cancelled.cancel(TOKEN)
            with pytest.raises(RuntimeError) as caught:
                _refuse([waiting, cancelled])
        finally:
            loop.close()
            other.close()

        assert holding(caught.value, TOKEN) == []

    def test_a_known_limit_a_weak_reference_is_not_followed(self) -> None:
        """`weakref.ref` is not followed: the frame that holds it does not keep its referent
        alive, and its `repr` names only the referent's type. The referent here is this test's
        own local, which is found; the weak reference in `_refuse` is not. A `weakref.proxy` is
        pinned separately: its referent's attributes are not read either."""
        kept = Keeper(TOKEN)

        with pytest.raises(RuntimeError) as caught:
            _refuse(weakref.ref(kept))

        own_local = f"{FILE}:test_a_known_limit_a_weak_reference_is_not_followed.kept"
        assert holding(caught.value, TOKEN) == [own_local]

    def test_a_known_limit_a_weak_proxy_s_referent_attributes_are_not_read(self) -> None:
        """A `weakref.proxy` is a weak reference as well: the frame does not keep its referent
        alive. The walk reads an object's `__dict__` through the descriptor its class declares,
        and the proxy's class declares none, so the referent's attributes are not read. A
        referent that is a container still gives up its entries, because `isinstance` sees
        the referent's class through the proxy."""

        class Referent(dict[str, object]):
            pass

        kept = Keeper(TOKEN)
        entries = Referent(kept=TOKEN)

        assert reaches(weakref.proxy(kept), TOKEN) is False
        assert reaches(weakref.proxy(entries), TOKEN) is True

    def test_a_known_limit_a_dict_property_in_the_class_that_first_stores_it_hides_it(self) -> None:
        """When the class body that first gives instances a dict is the one that declares the
        `__dict__` property, CPython adds no descriptor for that dict (3.10 and 3.13 alike), so
        it has no accessor short of `gc` or `ctypes`: its attributes are not read, and the
        property is not run. Its entries and its slot are read. The slot sits beside the dict
        by naming `__dict__` in `__slots__`, which the property in the body then replaces."""
        namespace = {"__slots__": ("slot", "__dict__"), "__dict__": property(_property_raises)}
        made: Any = type("OwnBody", (dict,), namespace)()
        made["key"] = "kept in an entry"
        made.slot = "kept in a slot"
        made.attribute = "kept on an attribute"

        assert reaches(made, "kept in an entry") is True
        assert reaches(made, "kept in a slot") is True
        assert reaches(made, "kept on an attribute") is False
