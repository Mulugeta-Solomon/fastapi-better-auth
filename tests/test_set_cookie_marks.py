"""Which cookies a response sets, told by name and kept as digests (`_internal/set_cookie.py`).

A transport hands repeated headers over joined with commas, and an `Expires` date and a cookie's
value may carry a comma of their own. So the readiness probe never splits the header: it reads
names. A name read where there is none can only make the probe refuse a server it might have
passed; a name that is missed could make it pass one, so the table leans the other way.
"""

from __future__ import annotations

import pytest

from fastapi_better_auth._internal import set_cookie
from fastapi_better_auth._internal.set_cookie import UNREADABLE, cookie_mark, set_cookie_marks
from tests.refusal_frames import holding

EXPIRES = "Expires=Thu, 01 Jan 1970 00:00:00 GMT"
SESSION = "better-auth.session_token"
VALUE = "made-up-value-9f27c4"

NAMED: dict[str, tuple[str, tuple[str, ...]]] = {
    "one cookie": (f"{SESSION}=; Max-Age=0; Path=/", (SESSION,)),
    "a date in the middle": (f"a=1; {EXPIRES}; Path=/", ("a",)),
    "a date at the end": (f"a=1; {EXPIRES}", ("a",)),
    "a date, then a cookie": (f"a=1; {EXPIRES}, b=2; Path=/", ("a", "b")),
    "a date, a cookie, a date": (f"a=1; {EXPIRES}, b=2; {EXPIRES}", ("a", "b")),
    "a date with dashes": ("a=1; Expires=Thu, 01-Jan-70 00:00:00 GMT, b=2", ("a", "b")),
    "what Better Auth clears": (
        (
            f"{SESSION}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax,"
            " better-auth.session_data=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax,"
            " better-auth.dont_remember=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax"
        ),
        (SESSION, "better-auth.session_data", "better-auth.dont_remember"),
    ),
    "a proxy's cookie before it": (
        f"AWSALB=x+/=; {EXPIRES}; Path=/, __Secure-{SESSION}=; Max-Age=0",
        ("AWSALB", f"__Secure-{SESSION}"),
    ),
    "no space after the comma": ("a=1,b=2", ("a", "b")),
    "padding around the name": ("a=1 ,\t b =2", ("a", "b")),
    "a carriage return before the name": ("a=1,\r b=2", ("a", "b")),
    "a value with equals signs": ("a=x==; Path=/, b=y=z", ("a", "b")),
    "an empty value": ("a=, b=", ("a", "b")),
    "a comma in a value": (f"a=1,{VALUE}; Path=/, b=2", ("a", "b")),
    "a comma and an equals sign in a value": ("a=1,x=2; Path=/", ("a", "x")),
    "a comma and an equals sign in a path": ("a=1; Path=/p,x=1", ("a", "x")),
    "the same name twice": ("a=1, a=2", ("a",)),
    "a name with a space": ("two words=1, b=2", ("two words", "b")),
    "a name that is not ASCII": ("caf\xe9=1, b=2", ("caf\xe9", "b")),
    "a lone surrogate": ("\ud800=1, b=2", ("\ud800", "b")),
    "joined with a line feed": ("a=1; Path=/\nb=2; Path=/", ("a", "b")),
    "a cookie with no name beside one": ("=1; Path=/, b=2", ("b",)),
    "a doubled comma": ("a=1,, b=2", ("a", "b")),
}
"""Each header, and every name a reader must find in it."""


@pytest.mark.parametrize("label", list(NAMED))
def test_every_name_is_read_out_of_a_joined_header(label: str) -> None:
    header, names = NAMED[label]

    assert set_cookie_marks(header) == {cookie_mark(name) for name in names}


def test_no_header_sets_no_cookie() -> None:
    assert set_cookie_marks(None) == frozenset()


@pytest.mark.parametrize(
    "header",
    ["", " ", "=1; Path=/", "no-equals-sign", " =1", EXPIRES.partition("=")[2], b"a=1", 7, ["a=1"]],
    ids=[
        "empty",
        "blank",
        "no name",
        "no pair",
        "a blank name",
        "a date alone",
        "bytes",
        "an int",
        "a list",
    ],
)
def test_a_header_with_no_name_to_read_is_told_from_no_header(header: object) -> None:
    """A transport of the operator's own can hand over anything; the reader raises for none."""
    assert set_cookie_marks(header) == {UNREADABLE}


def test_the_mark_of_a_name_is_not_the_unreadable_one_and_does_not_show_the_name() -> None:
    mark = cookie_mark(SESSION)

    assert mark != UNREADABLE
    assert cookie_mark(UNREADABLE.decode()) != UNREADABLE
    assert SESSION.encode() not in mark
    assert cookie_mark(SESSION.upper()) != mark, "a cookie's name is case-sensitive"


@pytest.mark.parametrize("beneath", ["cookie_mark", "frozenset", "hashlib"])
def test_a_failure_leaves_no_part_of_the_header_in_a_frame(
    beneath: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name can be a piece of a value: `a=1,<a token>=` reads the token as one."""

    def broken(*_args: object) -> object:
        del _args
        raise RuntimeError("broke")

    plant: object = broken
    if beneath == "hashlib":
        plant = type("Hashlib", (), {"sha256": staticmethod(broken)})
    monkeypatch.setattr(set_cookie, beneath, plant, raising=False)

    with pytest.raises(RuntimeError) as caught:
        set_cookie_marks(f"{VALUE}=1, a={VALUE}")

    held = [where for where in holding(caught.value, VALUE) if where.startswith("set_cookie.py")]
    assert held == []
