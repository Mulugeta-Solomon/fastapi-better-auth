"""Which cookies an answer sets, by name: all that the readiness probe reads of a `set-cookie`.

A `TransportResponse` joins repeated headers with commas, and an `Expires` date and a cookie's value
may carry a comma of their own, so the header cannot be split into its cookies. It can be read for
names: a cookie's name stands at the start or after a comma, with nothing but its `=` behind it,
and the rest of a date meets a `;`, another comma or the end first.

That misses no name, and it can read one that is none, out of a value such as `a=1,x=2`. In the
answer to the made-up bearer token such a name can only make the probe refuse a server. In the other
two it matters if it is spelled as the server's own cookie: in the bare answer it hides that cookie
from the comparison, and in the answer to the signed cookie it is taken for that cookie.

For the same reason a name can be a piece of a value, and a value is a credential. So no name leaves
this module: a caller is handed digests, which it can compare and can print without harm.
"""

from __future__ import annotations

import hashlib
import re

NAME = re.compile(r"(?:^|[,\n])([^=;,\n]+)=")
"""A line feed too: some HTTP clients join repeated headers with one."""
PADDING = " \t\r"
UNREADABLE = b"a set-cookie with no name to read"
"""The mark of a header that is there and names no cookie. No digest is as long."""


def cookie_mark(name: str) -> bytes:
    """What stands for the cookie `name`, which is case-sensitive."""
    try:
        return hashlib.sha256(name.encode("utf-8", "surrogatepass")).digest()
    finally:
        name = ""


def set_cookie_marks(header: object) -> frozenset[bytes]:
    """The mark of every cookie `header` sets: none for `None`, `UNREADABLE` where no name is read.

    Never raises for what a header holds. A transport of the operator's own hands over what it
    likes, and the advisory half of the probe refuses nobody.
    """
    marks: set[bytes] = set()
    found = name = ""
    try:
        if header is None:
            return frozenset()
        if isinstance(header, str):
            # A loop: below Python 3.12 a comprehension has a frame, which no `finally` here drops.
            for found in NAME.findall(header):
                name = found.strip(PADDING)
                if name:
                    marks.add(cookie_mark(name))
        return frozenset(marks or {UNREADABLE})
    finally:
        header = None
        found = name = ""
