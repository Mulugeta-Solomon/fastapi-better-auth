"""The npm dist-tags the canary sweeps beside its pinned versions: one closed set.

A tag names whatever npm points it at when a leg's harness image is built, so it is never
pinned in the harness lockfile and never listed in `VERIFIED_BETTER_AUTH`; the leg reports the
version it resolved to instead. The version echo, the reporter, the upstream watch and the
guardrail test all read this set. Adding a tag is one line here, plus its entry in each of
canary.yml's version lists, which `tests/test_verified_better_auth.py` then requires.

A tag's kind says what its leg can claim. A `release` tag points at a released version. A
`pre-release` tag points at a version Better Auth has not released: its leg is information
about what is coming, and its failure says nothing about any released version.

Standard library only: the report job runs this with the runner's python3.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final, Literal

Kind = Literal["release", "pre-release"]

DIST_TAGS: Final[Mapping[str, Kind]] = MappingProxyType(
    {
        "latest": "release",  # the newest release
        "release-1.6": "release",  # the maintained 1.6 line
        "beta": "pre-release",  # the next minor, before it is released
    }
)


def is_tag(entry: str) -> bool:
    """Whether a matrix entry is one of the dist-tags rather than a pinned version."""
    return entry in DIST_TAGS


def is_prerelease(entry: str) -> bool:
    """Whether a matrix entry is a tag on Better Auth's pre-release line."""
    return DIST_TAGS.get(entry) == "pre-release"
