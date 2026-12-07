"""What `holding` reads of an exception it meets: everything a reporter writes about it.

`tests/test_refusal_frames_cookie.py` proves the walk's reach. This file proves what is read of
each exception the walk checks as a value, from hand-made exceptions that were never raised, so no
frame holds the credential and only the value check can find it:

* the payload of an exception that is also a `Mapping`, beside its entries;
* the fields the built-in exceptions keep outside `args` and `__dict__` (`OSError.filename`,
  `ImportError.name`, `AttributeError.obj`) and a slot a base class declares;
* the exception's own text, `str(exc)`, read whole: the depth limit and `ignore` bound the walk
  through objects and not the message, so a case about either carries the token in an `Opaque`;
* a field or a `__str__` that raises, which ends nothing;
* `.exceptions`, entered on a group and on nothing else.

A hit is named `(raised):` and the type's name, and no assertion here carries a value.
"""

from __future__ import annotations

import builtins
import sys
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from typing import Any, TypeVar, cast
from urllib.error import HTTPError

import pytest
from exceptiongroup import BaseExceptionGroup, ExceptionGroup
from pydantic import SecretStr

from tests.refusal_frames import MAX_DEPTH, TOKEN, Opaque, buried, declared_fields, holding
from tests.skips import platform_lacks_if
from tests.user_half import USER_NEEDLES, needled_user, user_payload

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
        """Named by the exception's type."""
        error = FIELDS[label](TOKEN)

        assert holding(error, TOKEN) == [_raised(type(error).__name__)]

    @pytest.mark.parametrize("label", FIELDS)
    def test_a_secret_str_in_the_field_is_not_a_hit(self, label: str) -> None:
        assert holding(FIELDS[label](SecretStr(TOKEN)), TOKEN) == []

    @pytest.mark.parametrize("label", FIELDS)
    def test_an_ignored_object_in_the_field_is_not_a_hit(self, label: str) -> None:
        """An `Opaque`, because `ignore` skips an object as a value and does not edit a message:
        a list in `OSError.filename` is rendered into the text, which is read whole."""
        carrier = Opaque(TOKEN)
        error = FIELDS[label](carrier)

        assert holding(error, TOKEN) == [_raised(type(error).__name__)]
        assert holding(error, TOKEN, ignore=[carrier]) == []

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

    def test_a_group_is_listed_beside_the_member_that_carries_the_credential(self) -> None:
        """The walk enters each member and reports it by its own type, and a real group lists its
        members in `args` on every interpreter, so the group is reported beside the member."""
        group = ExceptionGroup("refused", [ValueError(TOKEN)])

        assert holding(group, TOKEN) == [_raised("ExceptionGroup"), _raised("ValueError")]


class Bad:
    """An object whose own text raises."""

    def __str__(self) -> str:
        raise RuntimeError("this object has no text")


class Tagged(ValueError):
    token: str = ""


class Hostile(Exception):
    """A slot that cannot be read, and one that can: a field read must not end the walk."""

    __slots__ = ("readable", "unreadable")

    def __getattribute__(self, name: str) -> object:
        if name == "unreadable":
            raise KeyError(name)
        return super().__getattribute__(name)


class TestTheTextIsReadWhole:
    """`str(exc)` is read for every exception the walk checks: no comparison against the plain
    rendering of `args`, and no skip because an ignored object is a field. The depth limit and
    `ignore` bound the walk through objects; they do not cut or edit a message, which is read at
    its exception's own depth."""

    def test_a_credential_in_a_deque_is_a_hit_through_the_text(self) -> None:
        """The value walk does not read inside a `deque`; a reporter writes its text."""
        error = RuntimeError(deque([TOKEN]))

        assert TOKEN in str(error)
        assert holding(error, TOKEN) == [_raised("RuntimeError")]

    def test_a_text_is_read_when_the_plain_rendering_of_args_raises(self) -> None:
        assert holding(Spoken(Bad()), TOKEN) == [_raised("Spoken")]

    def test_a_value_past_the_depth_limit_is_a_hit_when_the_message_renders_it(self) -> None:
        error = ValueError("refused", _nested(TOKEN, MAX_DEPTH))

        assert holding(error, TOKEN) == [_raised("ValueError")]

    def test_the_same_value_in_an_opaque_object_past_the_limit_is_not(self) -> None:
        error = ValueError("refused", buried(TOKEN, MAX_DEPTH))

        assert holding(error, TOKEN) == []

    def test_an_ignored_list_holding_the_credential_is_a_hit_through_the_text(self) -> None:
        carrier = [TOKEN]

        assert holding(ValueError("refused", carrier), TOKEN, ignore=[carrier]) == [
            _raised("ValueError")
        ]

    def test_an_ignored_opaque_object_holding_the_credential_is_not(self) -> None:
        carrier = Opaque(TOKEN)

        assert holding(ValueError("refused", carrier), TOKEN, ignore=[carrier]) == []

    def test_a_text_that_carries_the_credential_beside_an_ignored_field_is_a_hit(self) -> None:
        carrier = Opaque("clean")

        assert holding(Spoken(carrier), TOKEN, ignore=[carrier]) == [_raised("Spoken")]

    def test_an_exception_passed_in_ignore_is_skipped_whole_text_included(self) -> None:
        spoken = Spoken("refused")

        assert holding(spoken, TOKEN) == [_raised("Spoken")]
        assert holding(spoken, TOKEN, ignore=[spoken]) == []
        assert holding(RuntimeError("clean"), TOKEN, ignore=[spoken]) == []

    def test_an_exception_passed_in_ignore_is_skipped_when_it_is_a_cause(self) -> None:
        spoken = Spoken("refused")
        refusal = RuntimeError("refused")
        refusal.__cause__ = spoken

        assert holding(refusal, TOKEN, ignore=[spoken]) == []

    def test_a_text_that_raises_ends_nothing_and_an_attribute_is_still_read(self) -> None:
        error = Tagged(Bad())
        with pytest.raises(RuntimeError):
            str(error)

        assert holding(error, TOKEN) == []

        error.token = TOKEN

        assert holding(error, TOKEN) == [_raised("Tagged")]


def _tagged(held: object) -> Tagged:
    error = Tagged("refused")
    error.token = cast("Any", held)
    return error


USER_CARRIERS: dict[str, Callable[[], BaseException]] = {
    "a StoredUser in args": lambda: ValueError("refused", needled_user()),
    "a StoredUser in an attribute": lambda: _tagged(needled_user()),
    "a StoredUser in a field": lambda: ImportError("refused", name=cast("Any", needled_user())),
    "a user payload in args": lambda: ValueError("refused", user_payload()),
}
"""The user half (`tests/user_half.py`) kept by an exception, each way an exception keeps it."""


class TestTheUserHalfInAnException:
    """The frame tables carry the user's email and name as needles too. A `StoredUser` keeps its
    payload out of `repr()`, so no exception's text shows it: only the value walk through the
    exception's payload finds it, and these rows pin that it does."""

    @pytest.mark.parametrize("label", list(USER_CARRIERS))
    @pytest.mark.parametrize("needle", list(USER_NEEDLES))
    def test_the_user_kept_by_an_exception_is_a_hit(self, label: str, needle: str) -> None:
        error = USER_CARRIERS[label]()

        assert holding(error, USER_NEEDLES[needle]) == [_raised(type(error).__name__)]

    def test_a_stored_user_s_text_does_not_show_it(self) -> None:
        """Why the rows above are about the walk and not the text."""
        error = ValueError("refused", needled_user())

        assert not any(needle in str(error) for needle in USER_NEEDLES.values())


class TestWhatTheFieldsHoldThatTheTextDoesNot:
    @pytest.mark.parametrize("name", ["filename", "filename2"])
    def test_a_field_whose_value_is_not_in_the_text_is_read(self, name: str) -> None:
        held = Opaque(TOKEN)
        error = (
            FileNotFoundError(2, "refused", held)
            if name == "filename"
            else OSError(2, "refused", "a", None, held)
        )

        assert TOKEN not in str(error)
        assert holding(error, TOKEN) == [_raised(type(error).__name__)]

    def test_the_rule_covers_getset_descriptors_as_well_as_members(self) -> None:
        """No built-in exception keeps an object in a getset field: `characters_written` is the
        one there is, and it holds an int. The rule over the type is what is pinned, so a
        change that read members only would show here."""
        fields = declared_fields(OSError)

        assert "filename" in fields
        assert "characters_written" in fields
        assert "args" not in fields
        assert not any(name.startswith("__") for name in fields)

    def test_a_field_that_raises_when_read_ends_nothing_and_the_others_are_read(self) -> None:
        error = Hostile("refused")
        error.readable = TOKEN

        assert holding(error, TOKEN) == [_raised("Hostile")]

    def test_an_uninitialised_http_error_is_walked(self) -> None:
        """`HTTPError.characters_written` raises `KeyError` on an instance never initialised, on
        Python 3.13 and 3.14: the real case that a guard on `AttributeError` alone does not
        cover. Where it does not raise, the walk finishes all the same."""
        error = HTTPError.__new__(HTTPError)

        assert holding(error, TOKEN) == []
