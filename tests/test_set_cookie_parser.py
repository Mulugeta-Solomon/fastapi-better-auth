"""The cookie-posture lane's `Set-Cookie` reader, held offline against header strings.

`tests/e2e/test_cookie_posture_live.py` cannot use an httpx cookie jar: a response from
`http://localhost:3104` whose cookie says `Domain=harness.test` is dropped by the jar, so the lane
reads the raw headers through `tests/e2e/set_cookie.py`. Every assertion that lane makes about the
server's cookie goes through this parser, so a parser that misread a header would pass or fail
the live lane for the wrong reason.
"""

from __future__ import annotations

import pytest

from tests.e2e.set_cookie import parse_set_cookie

SESSION_VALUE = "tok3n.c2lnbmF0dXJl%2Bv%3D%3D"
"""A made-up signed value, percent-encoded the way better-call writes it."""
POSTURE_HEADER = (
    f"__Secure-harness.session_token={SESSION_VALUE}; Max-Age=604800; Domain=harness.test;"
    " Path=/; HttpOnly; Secure; SameSite=Lax"
)


def test_a_posture_header_reads_as_its_name_value_and_attributes() -> None:
    cookie = parse_set_cookie(POSTURE_HEADER)

    assert cookie.name == "__Secure-harness.session_token"
    assert cookie.value == SESSION_VALUE
    assert cookie.attribute("domain") == "harness.test"
    assert cookie.attribute("path") == "/"
    assert cookie.attribute("samesite") == "Lax"
    assert cookie.attribute("max-age") == "604800"
    assert cookie.flag("secure")
    assert cookie.flag("httponly")


def test_the_value_is_returned_verbatim_never_unquoted() -> None:
    """The verifiers read the value as the browser sends it back, still percent-encoded."""
    assert parse_set_cookie("n=a%2Eb%3D; Path=/").value == "a%2Eb%3D"


def test_the_value_splits_from_the_name_at_the_first_equals_sign_only() -> None:
    """An unencoded base64 signature ends in `=`; it belongs to the value."""
    cookie = parse_set_cookie("n=token.c2ln==; Path=/")

    assert cookie.name == "n"
    assert cookie.value == "token.c2ln=="


def test_an_expires_date_keeps_its_comma() -> None:
    """Why the lane reads `get_list("set-cookie")`: a joined header would split here."""
    cookie = parse_set_cookie("n=v; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Path=/")

    assert cookie.attribute("expires") == "Wed, 09 Jun 2027 10:18:14 GMT"
    assert cookie.attribute("path") == "/"


def test_attribute_names_are_case_insensitive() -> None:
    cookie = parse_set_cookie("n=v; HTTPONLY; secure; SAMESITE=lax; domain=Harness.Test")

    assert cookie.flag("HttpOnly")
    assert cookie.flag("Secure")
    assert cookie.attribute("SameSite") == "lax"
    assert cookie.attribute("Domain") == "Harness.Test"


def test_an_absent_attribute_is_none_and_an_absent_flag_is_false() -> None:
    cookie = parse_set_cookie("better-auth.session_token=v; Path=/; SameSite=Lax")

    assert cookie.attribute("domain") is None
    assert not cookie.flag("secure")
    assert not cookie.flag("httponly")


def test_a_flag_with_a_value_is_not_read_as_an_attribute_missing() -> None:
    """`Secure=` is still the Secure attribute (RFC 6265 section 5.2.5 ignores its value)."""
    assert parse_set_cookie("n=v; Secure=").flag("secure")


def test_a_deletion_header_has_an_empty_value() -> None:
    cookie = parse_set_cookie("__Secure-harness.session_token=; Max-Age=0; Path=/")

    assert cookie.name == "__Secure-harness.session_token"
    assert cookie.value == ""
    assert cookie.attribute("max-age") == "0"


def test_a_trailing_semicolon_adds_no_attribute() -> None:
    assert parse_set_cookie("n=v; Path=/;").attribute_names() == frozenset({"path"})


@pytest.mark.parametrize(
    "header",
    ["no-equals-sign", "=value-without-a-name", " =v; Path=/", ""],
    ids=["no-pair", "no-name", "blank-name", "empty"],
)
def test_a_header_without_a_name_value_pair_is_refused(header: str) -> None:
    with pytest.raises(ValueError, match="name=value"):
        parse_set_cookie(header)


def test_an_attribute_named_twice_is_refused() -> None:
    """A user agent keeps the last one; a test reading the first would pin the wrong one."""
    with pytest.raises(ValueError, match="domain"):
        parse_set_cookie("n=v; Domain=harness.test; domain=evil.test")


def test_neither_the_repr_nor_a_refusal_carries_the_value() -> None:
    """A failing live assertion prints the parsed cookie; the value is a session credential."""
    assert SESSION_VALUE not in repr(parse_set_cookie(POSTURE_HEADER))
    with pytest.raises(ValueError) as refused:
        parse_set_cookie(f"n={SESSION_VALUE}; Path=/; path=/x")
    assert SESSION_VALUE not in str(refused.value)
