"""What `holding` reads of an exception it meets: everything a reporter writes about it.

`tests/test_refusal_frames_cookie.py` proves the walk's reach. This file proves what is read of
each exception the walk checks as a value, from hand-made exceptions that were never raised, so no
frame holds the credential and only the value check can find it:

* the payload of an exception that is also a `Mapping`, beside its entries;
* the fields the built-in exceptions keep outside `args` and `__dict__` (`OSError.filename`,
  `ImportError.name`, `AttributeError.obj`) and a slot a base class declares;
* the exception's own text, when it is more than the rendering of its `args`;
* `.exceptions`, entered on a group and on nothing else.

A hit is named `(raised):` and the type's name, and no assertion here carries a value.
"""

from __future__ import annotations

import builtins
import sys
from collections.abc import Callable, Iterator, Mapping
from typing import Any, TypeVar, cast

import pytest
from exceptiongroup import BaseExceptionGroup, ExceptionGroup
from pydantic import SecretStr

from tests.refusal_frames import MAX_DEPTH, TOKEN, holding
from tests.skips import platform_lacks_if

Raised = TypeVar("Raised", bound=BaseException)

FILE = "test_refusal_frames_payload.py"
LEAKY = f"{FILE}:_leaky.session_token"


def _raised(kind: str) -> str:
    return f"(raised):{kind}"


def _nested(value: str, depth: int) -> object:
    held: object = value
    for _ in range(depth):
        held = [held]
    return held


def _leaky(session_token: str, error: BaseException) -> None:
    raise error


def _leaked(error: Raised) -> Raised:
    """`error` raised through a frame that holds `TOKEN`, so only that frame carries it."""
    try:
        _leaky(TOKEN, error)
    except BaseException as caught:  # noqa: BLE001 - the caller chooses what is raised
        return cast("Raised", caught)
    raise AssertionError("_leaky did not raise")  # pragma: no cover


ENTRIES: dict[int, dict[str, object]] = {}
"""Each `Keyed`'s entries, kept here so that only the mapping interface reaches them."""


class Keyed(RuntimeError, Mapping[str, object]):
    """An exception that is also a mapping: its entries are what the mapping branch reads."""

    token: str = ""

    def __init__(self, *args: object, **entries: object) -> None:
        super().__init__(*args)
        ENTRIES[id(self)] = dict(entries)

    def __getitem__(self, key: str) -> object:
        return ENTRIES[id(self)][key]

    def __iter__(self) -> Iterator[str]:
        return iter(ENTRIES[id(self)])

    def __len__(self) -> int:
        return len(ENTRIES[id(self)])


class Spoken(Exception):
    """Nothing but its text carries the credential: `args` and attributes are clean."""

    def __str__(self) -> str:
        return f"refused for {TOKEN}"


class Unprintable(Exception):
    token: str = ""

    def __str__(self) -> str:
        raise RuntimeError("this exception has no text")


class Base(Exception):
    __slots__ = ("secret",)


class Derived(Base):
    """A slot declared on a base class of the exception, set on an instance of the subclass."""


def _derived(secret: object) -> Derived:
    error = Derived("refused")
    error.secret = secret
    return error


def _odd() -> Exception:
    """A non-group whose `exceptions` is a property that raises."""

    class Odd(Exception):
        @property
        def exceptions(self) -> tuple[BaseException, ...]:
            raise RuntimeError("this property is not for reading")

    return Odd("refused")


def _faker(member: BaseException) -> Exception:
    """A non-group that carries `.exceptions` as a plain class attribute holding `member`."""

    class Faker(Exception):
        exceptions = (member,)

    return Faker("refused")


class TestAnExceptionThatIsAlsoAMapping:
    def test_its_args_are_read(self) -> None:
        assert holding(Keyed(TOKEN), TOKEN) == [_raised("Keyed")]

    def test_its_attributes_are_read(self) -> None:
        error = Keyed("refused")
        error.token = TOKEN

        assert holding(error, TOKEN) == [_raised("Keyed")]

    def test_its_entries_are_still_read(self) -> None:
        assert holding(Keyed("refused", cookie=TOKEN), TOKEN) == [_raised("Keyed")]

    def test_a_clean_one_is_not_a_hit(self) -> None:
        assert holding(Keyed("refused", cookie="clean"), TOKEN) == []

    def test_a_secret_str_in_it_is_not_a_hit(self) -> None:
        assert holding(Keyed(SecretStr(TOKEN), cookie=SecretStr(TOKEN)), TOKEN) == []


FIELDS: dict[str, Callable[[Any], BaseException]] = {
    "OSError.filename": lambda held: FileNotFoundError(2, "refused", held),
    "OSError.filename2": lambda held: OSError(2, "refused", "a", None, held),
    "ImportError.name": lambda held: ImportError("refused", name=held),
    "ImportError.path": lambda held: ImportError("refused", path=held),
    "AttributeError.name": lambda held: AttributeError("refused", name=held),
    "AttributeError.obj": lambda held: AttributeError("refused", obj=held),
    "NameError.name": lambda held: NameError("refused", name=held),
    "a slot on a base class": lambda held: _derived(held),
}
"""One exception per field kept outside `args` and `__dict__`, each carrying `held` in it."""


class TestWhatAnExceptionKeepsOutsideItsArgs:
    @pytest.mark.parametrize("label", FIELDS)
    def test_the_field_is_read(self, label: str) -> None:
        """Named by type, and the credential is not in the entry."""
        error = FIELDS[label](TOKEN)

        found = holding(error, TOKEN)

        assert found == [_raised(type(error).__name__)]
        assert TOKEN not in " ".join(found)

    @pytest.mark.parametrize("label", FIELDS)
    def test_a_secret_str_in_the_field_is_not_a_hit(self, label: str) -> None:
        assert holding(FIELDS[label](SecretStr(TOKEN)), TOKEN) == []

    @pytest.mark.parametrize("label", FIELDS)
    def test_an_ignored_object_in_the_field_is_not_a_hit(self, label: str) -> None:
        carrier = [TOKEN]

        assert holding(FIELDS[label](carrier), TOKEN) != []
        assert holding(FIELDS[label](carrier), TOKEN, ignore=[carrier]) == []

    @pytest.mark.parametrize("label", FIELDS)
    def test_a_clean_field_is_not_a_hit(self, label: str) -> None:
        assert holding(FIELDS[label]("clean"), TOKEN) == []

    def test_a_class_in_a_field_is_not_followed(self) -> None:
        class Carries:
            token = TOKEN

        assert holding(AttributeError("refused", obj=Carries), TOKEN) == []

    @pytest.mark.parametrize("depth", [MAX_DEPTH - 1, MAX_DEPTH])
    def test_a_field_is_read_to_the_depth_an_attribute_is(self, depth: int) -> None:
        error = ImportError("refused", name=cast("Any", _nested(TOKEN, depth)))

        found = holding(error, TOKEN)

        assert found == ([_raised("ImportError")] if depth < MAX_DEPTH else [])


class TestTheTextOfAnException:
    def test_text_that_nothing_else_carries_is_read(self) -> None:
        assert holding(Spoken("refused"), TOKEN) == [_raised("Spoken")]

    def test_the_text_of_an_os_error_is_read(self) -> None:
        """`str()` renders `filename` into the message, which is what a reporter writes."""
        error = FileNotFoundError(2, "refused", TOKEN)

        assert TOKEN in str(error)
        assert holding(error, TOKEN) == [_raised("FileNotFoundError")]

    def test_text_that_raises_does_not_break_the_walk_or_hide_the_args(self) -> None:
        assert holding(Unprintable(TOKEN), TOKEN) == [_raised("Unprintable")]
        assert holding(Unprintable("refused"), TOKEN) == []

    def test_text_that_raises_does_not_hide_a_field(self) -> None:
        error = Unprintable("refused")
        error.token = TOKEN

        assert holding(error, TOKEN) == [_raised("Unprintable")]


class TestExceptionsAreReadOnlyOnAGroup:
    def test_a_property_that_raises_on_a_plain_exception_is_not_read(self) -> None:
        assert holding(_odd(), TOKEN) == []

    def test_a_plain_exception_carrying_exceptions_does_not_enter_them(self) -> None:
        assert holding(_faker(_leaked(ValueError("clean"))), TOKEN) == []

    def test_the_group_from_the_exceptiongroup_package_enters_its_members(self) -> None:
        group = ExceptionGroup("refused", [_leaked(ValueError("clean"))])

        assert holding(group, TOKEN) == [LEAKY]

    def test_a_base_exception_group_enters_its_members(self) -> None:
        group = BaseExceptionGroup("refused", [_leaked(KeyboardInterrupt("clean"))])

        assert holding(group, TOKEN) == [LEAKY]

    @platform_lacks_if(
        sys.version_info < (3, 11), reason="the built-in group is Python 3.11 and later"
    )
    def test_the_built_in_group_enters_its_members(self) -> None:
        group = cast("Any", builtins).ExceptionGroup("refused", [_leaked(ValueError("clean"))])

        assert holding(group, TOKEN) == [LEAKY]

    def test_a_group_inside_a_group_enters_its_members(self) -> None:
        inner = ExceptionGroup("inner", [_leaked(ValueError("clean"))])

        assert holding(ExceptionGroup("outer", [inner]), TOKEN) == [LEAKY]
