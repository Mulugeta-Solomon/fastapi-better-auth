"""`signed_cookie_value`: the value Better Auth itself would set, and what a failure of it leaves."""

from __future__ import annotations

import urllib.parse

import pytest

from fastapi_better_auth._internal import signing
from fastapi_better_auth._internal.cookie_parsing import parse_signed_value
from fastapi_better_auth._internal.signing import signed_cookie_value, verify_signature
from tests.refusal_frames import holding
from tests.remote_fixtures import SECRET, SECRET_VALUE, TOKEN, sign


def test_it_is_the_signed_token_percent_encoded_as_the_server_sets_it() -> None:
    value = signed_cookie_value(SECRET, TOKEN)
    decoded = urllib.parse.unquote(value)

    expected = decoded == sign(TOKEN)
    encoded = urllib.parse.quote(decoded, safe="") == value
    assert expected
    assert encoded


def test_this_librarys_own_check_accepts_it() -> None:
    parsed = parse_signed_value(urllib.parse.unquote(signed_cookie_value(SECRET, TOKEN)))

    verify_signature((SECRET,), parsed.token, parsed.signature, "a marker")


@pytest.mark.parametrize("beneath", ["base64.b64encode", "urllib.parse.quote", "hmac.new"])
def test_a_failure_leaves_no_token_secret_or_signature_in_its_frame(
    beneath: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    module, _, function = beneath.rpartition(".")
    broken = type("Broken", (), {function: staticmethod(raising)})
    target = {"base64": "base64", "urllib.parse": "urllib", "hmac": "hmac"}[module]
    stand_in = type("Holder", (), {"parse": broken}) if target == "urllib" else broken
    monkeypatch.setattr(signing, target, stand_in)

    with pytest.raises(RuntimeError) as caught:
        signed_cookie_value(SECRET, TOKEN)

    signature = sign(TOKEN).rpartition(".")[2]
    held = [
        where
        for needle in (TOKEN, SECRET_VALUE, signature)
        for where in holding(caught.value, needle, ignore=[SECRET])
        if where.startswith("signing.py")
    ]
    assert held == []


def raising(*_args: object, **_kwargs: object) -> object:
    del _args, _kwargs
    raise RuntimeError("broke")
