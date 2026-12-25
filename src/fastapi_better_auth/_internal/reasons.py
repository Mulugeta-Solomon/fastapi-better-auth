"""What an operator-facing `reason` or log line may carry: a fingerprint, a label nobody else wrote,
a status number and a class name."""

from __future__ import annotations

import hashlib
import re
from typing import cast

FINGERPRINT_LENGTH = 8
LABEL_PATTERN = re.compile(r"[A-Za-z0-9_.:+-]{1,64}")
ORIGIN_PATTERN = re.compile(r"[A-Za-z0-9_.:/\[\]+-]{1,128}")
REDACTED = "<redacted>"

UNNAMED = "UnnamedError"
"""The class name a line carries when an exception's class name cannot be read as text."""


def fingerprint(credential: str) -> str:
    """A short, stable label for a credential that cannot be turned back into one.

    `reason` reaches logs and error reporters, so the credential itself can never go there
    (D-018). A truncated digest gives an operator the one thing they actually need from it -
    "this is the same token that failed a minute ago" - and gives an attacker nothing.
    """
    digest = hashlib.sha256(credential.encode("utf-8", "replace")).hexdigest()
    return f"tok_fp={digest[:FINGERPRINT_LENGTH]}"


def safe_label(value: object) -> str:
    """Render an attacker-supplied identifier for a log line, or refuse to.

    A `kid` and an `alg` come out of an unverified token header, which means they are text a
    client chose that ends up in an operator's log. A value that is already a plain
    identifier survives verbatim, because that is what makes the line useful; anything else -
    a newline that would forge a second log entry, a quote that would break a parser, a
    control character, a megabyte of padding - becomes `<redacted>`. The same rule
    `parse_user` applies to a payload-chosen field path (D-069), for the same reason.
    """
    if not isinstance(value, str) or not LABEL_PATTERN.fullmatch(value):
        return REDACTED
    return value


def safe_origin(value: object) -> str:
    """Render an attacker-supplied `Origin` for a log line, or refuse to.

    `safe_label` cannot serve here: an origin contains `//`, which its pattern excludes, so
    every rejected origin would render `<redacted>` and an operator would never learn which
    origin to add to their allowlist. This is the same control one notch wider - the slash and
    the brackets an IPv6 literal needs, and a longer cap - and it is deliberately still an
    allowlist of characters rather than a denylist of dangerous ones.

    It is **not** a credential sanitizer. An `Origin` is a public value a browser serializes
    from the page's own URL; a token passed through here would render verbatim, exactly as it
    would through `safe_label`.
    """
    if not isinstance(value, str) or not ORIGIN_PATTERN.fullmatch(value):
        return REDACTED
    return value


def class_name(kind: type) -> str:
    """The name of an exception's class, as plain text, or `UNNAMED` when it cannot be read."""
    try:
        name: object = getattr(kind, "__name__", None)
    except Exception:  # noqa: BLE001 - a metaclass can make the name itself raise
        return UNNAMED
    return str.__str__(name) if isinstance(name, str) else UNNAMED


def status_number(status: object) -> int | None:
    """An answer's status as a built-in `int`, or `None`: a custom `Transport` can put any object
    there.

    Its type decides, and nothing of its own is asked: an object can equal every number, raise when
    it is compared, or say it is an `int`. So a status is compared and written only through this,
    and what is no number is an answer nobody can use.
    """
    return int.__int__(cast("int", status)) if issubclass(type(status), int) else None


def status_label(status: object) -> str:
    """A status as a number, or `<redacted>`."""
    number = status_number(status)
    return REDACTED if number is None else int.__repr__(number)
