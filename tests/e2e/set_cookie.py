"""One `Set-Cookie` header, read the way a user agent splits it (RFC 6265 section 5.2).

The cookie-posture lane cannot use an httpx cookie jar: for a response from
`http://localhost:3104` whose cookie says `Domain=harness.test`, `resp.cookies.get(...)` answers
`None`, because the jar drops a cookie whose domain is not the request's host. So the lane reads
`resp.headers.get_list("set-cookie")`, one header per cookie; never `.get`, which joins them with
commas, and an `Expires` date carries one. Standard library only, so the published-wheel leg can
import it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

PAIR_SEPARATOR = ";"
NAME_VALUE_SEPARATOR = "="


@dataclass(frozen=True)
class SetCookie:
    """A parsed header. `value` is verbatim, still percent-encoded, and kept out of the repr: it is
    a session credential, and a failing assertion prints whatever it compared."""

    name: str
    value: str = field(repr=False)
    attributes: Mapping[str, str]
    """Lower-cased attribute names; a flag such as `HttpOnly` maps to its (usually empty) value."""

    def attribute(self, name: str) -> str | None:
        return self.attributes.get(name.lower())

    def flag(self, name: str) -> bool:
        return name.lower() in self.attributes

    def attribute_names(self) -> frozenset[str]:
        return frozenset(self.attributes)


def parse_set_cookie(header: str) -> SetCookie:
    """Split one header into its name, its value and its attributes.

    Raises:
        ValueError: The header does not start with `name=value`, or names one attribute twice. A
            user agent would keep the last of two; a test reading one of them could pin the wrong
            one. Neither message carries the value.
    """
    pair, *parts = header.split(PAIR_SEPARATOR)
    name, separator, value = pair.partition(NAME_VALUE_SEPARATOR)
    if not separator or not name.strip():
        raise ValueError("a Set-Cookie header must start with name=value")
    attributes: dict[str, str] = {}
    for part in parts:
        key, _, attribute_value = part.partition(NAME_VALUE_SEPARATOR)
        key = key.strip().lower()
        if not key:
            continue
        if key in attributes:
            raise ValueError(f"a Set-Cookie header names the attribute {key!r} twice")
        attributes[key] = attribute_value.strip()
    return SetCookie(
        name=name.strip(), value=value.strip(), attributes=MappingProxyType(attributes)
    )
